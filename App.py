#!/usr/bin/env python3
"""Glandestine - Tk GUI for live PGP/GPG encryption and signing.

Uses the system `gpg` binary when available, or falls back to PGPy (auto-installed via pip if missing).

Run:
    python3 Glandestine.py
"""

from datetime import timedelta
import importlib
import os
import shlex
import shutil
import site
import subprocess
import sys
import tempfile
import threading
from typing import Any
import warnings

APP_NAME = "Glandestine"
GPG_TIMEOUT = 20  # avoid hanging if gpg-agent prompts instead of reading stdin
DEBOUNCE_MS = 350
KEYSTORE_DIR = os.path.join(os.path.expanduser("~"), ".glandestine", "keys")

# Only echo logs to stdout when --debug/-d is passed; keep stdout clean otherwise.
DEBUG = any(a in ("--debug", "-d") for a in sys.argv[1:])


def _log(*args, **kwargs):
    kwargs.setdefault("file", sys.stderr)
    print(*args, **kwargs)
    if DEBUG and kwargs["file"] is sys.stderr:
        kwargs["file"] = sys.stdout
        print(*args, **kwargs)


def _ensure_pip_package(import_name, pip_name):
    """Import a package, installing it with pip --user if needed."""
    try:
        importlib.import_module(import_name)
        return True
    except ImportError:
        pass

    _log(f"[{APP_NAME}] Required package '{pip_name}' is not installed.")
    _log(f"[{APP_NAME}] Installing: {sys.executable} -m pip install --user {pip_name}")
    try:
        subprocess.check_call(
            [sys.executable, "-m", "pip", "install", "--user", pip_name]
        )
    except Exception as exc:
        _log()
        _log("=" * 72)
        _log(f"[{APP_NAME}] Could not auto-install '{pip_name}' ({exc}).")
        _log(f"[{APP_NAME}] Install it manually, then re-run:")
        _log(f"    {sys.executable} -m pip install {pip_name}")
        _log("=" * 72)
        return False

    try:
        user_site = site.getusersitepackages()
        if user_site and user_site not in sys.path:
            site.addsitedir(user_site)
        importlib.invalidate_caches()
        importlib.import_module(import_name)
        _log(f"[{APP_NAME}] Installed '{pip_name}' successfully.\n")
        return True
    except ImportError:
        pass

    # Restart once so a fresh interpreter picks up the new user site-packages.
    if os.environ.get("_GLANDESTINE_REEXEC") != "1":
        _log(f"[{APP_NAME}] Restarting to load '{pip_name}'...")
        sys.stderr.flush()
        sys.stdout.flush()
        env = os.environ.copy()
        env["_GLANDESTINE_REEXEC"] = "1"
        os.execve(sys.executable, [sys.executable] + sys.argv, env)

    _log()
    _log("=" * 72)
    _log(
        f"[{APP_NAME}] '{pip_name}' installed but still cannot import '{import_name}'."
    )
    _log(
        f"[{APP_NAME}] Try: {sys.executable} -m pip install --force-reinstall {pip_name}"
    )
    _log("=" * 72)
    return False


# Python 3.13 removed imghdr, which PGPy still imports at module load time.
_IMGHDR_SHIM_SOURCE = '''"""Minimal imghdr shim for libraries that still import it on Python 3.13+."""


def what(file, h=None):
    if h is None:
        if isinstance(file, (str, bytes)):
            with open(file, "rb") as f:
                h = f.read(32)
        else:
            pos = file.tell()
            h = file.read(32)
            file.seek(pos)
    tests = [
        (b"\\xff\\xd8\\xff", "jpeg"),
        (b"\\x89PNG\\r\\n\\x1a\\n", "png"),
        (b"GIF87a", "gif"),
        (b"GIF89a", "gif"),
        (b"BM", "bmp"),
    ]
    for magic, kind in tests:
        if h.startswith(magic):
            return kind
    return None
'''


def _ensure_imghdr_shim():
    try:
        importlib.import_module("imghdr")
        return
    except ImportError:
        pass
    shim_dir = os.path.join(os.path.expanduser("~"), ".glandestine", "compat")
    os.makedirs(shim_dir, exist_ok=True)
    shim_path = os.path.join(shim_dir, "imghdr.py")
    if not os.path.exists(shim_path):
        with open(shim_path, "w", encoding="utf-8") as f:
            f.write(_IMGHDR_SHIM_SOURCE)
    if shim_dir not in sys.path:
        sys.path.insert(0, shim_dir)
    importlib.invalidate_caches()
    _log(f"[{APP_NAME}] Added local compatibility shim for removed stdlib 'imghdr'.")


try:
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox, scrolledtext
except ImportError:
    _log(f"[{APP_NAME}] Python's tkinter module is missing.")
    _log("Install tkinter through your OS package manager or Python installer:")
    _log("  macOS (Homebrew):  brew install python-tk")
    _log("  Debian/Ubuntu:     sudo apt install python3-tk")
    _log("  Fedora:            sudo dnf install python3-tkinter")
    _log("  Windows:           reinstall Python with the 'tcl/tk' option checked")
    sys.exit(1)


GPG_BIN = shutil.which("gpg") or shutil.which("gpg2") or shutil.which("gpg.exe")
BACKEND_KIND = "cli" if GPG_BIN else "pgpy"

pgpy: Any = None
SymmetricKeyAlgorithm: Any = None
HashAlgorithm: Any = None
CompressionAlgorithm: Any = None
PubKeyAlgorithm: Any = None
KeyFlags: Any = None
PGPY_CIPHERS: dict[str, Any] = {}
PGPY_HASHES: dict[str, Any] = {}
PGPY_COMPRESSION: dict[str, Any] = {}

if BACKEND_KIND == "pgpy":
    _ensure_imghdr_shim()
    if not _ensure_pip_package("pgpy", "PGPy"):
        sys.exit(1)
    if not DEBUG:
        # Silence legacy cipher deprecation warnings emitted when PGPy loads its constants.
        try:
            from cryptography.utils import CryptographyDeprecationWarning  # type: ignore[import-not-found]

            warnings.filterwarnings("ignore", category=CryptographyDeprecationWarning)
        except ImportError:
            warnings.filterwarnings(
                "ignore", category=DeprecationWarning, module=r"pgpy(\.|$)"
            )

    import pgpy as _pgpy  # type: ignore[import-not-found]
    from pgpy.constants import (  # type: ignore[import-not-found]
        SymmetricKeyAlgorithm as _SymmetricKeyAlgorithm,
        HashAlgorithm as _HashAlgorithm,
        CompressionAlgorithm as _CompressionAlgorithm,
        PubKeyAlgorithm as _PubKeyAlgorithm,
        KeyFlags as _KeyFlags,
    )

    pgpy = _pgpy
    SymmetricKeyAlgorithm = _SymmetricKeyAlgorithm
    HashAlgorithm = _HashAlgorithm
    CompressionAlgorithm = _CompressionAlgorithm
    PubKeyAlgorithm = _PubKeyAlgorithm
    KeyFlags = _KeyFlags

    PGPY_CIPHERS = {
        "AES256": SymmetricKeyAlgorithm.AES256,
        "AES192": SymmetricKeyAlgorithm.AES192,
        "AES128": SymmetricKeyAlgorithm.AES128,
        "CAST5": SymmetricKeyAlgorithm.CAST5,
        "TripleDES": SymmetricKeyAlgorithm.TripleDES,
        "Blowfish": SymmetricKeyAlgorithm.Blowfish,
        "IDEA": SymmetricKeyAlgorithm.IDEA,
    }
    PGPY_HASHES = {
        "SHA256": HashAlgorithm.SHA256,
        "SHA1": HashAlgorithm.SHA1,
        "SHA224": HashAlgorithm.SHA224,
        "SHA384": HashAlgorithm.SHA384,
        "SHA512": HashAlgorithm.SHA512,
        "MD5": HashAlgorithm.MD5,
    }
    PGPY_COMPRESSION = {
        "ZIP": CompressionAlgorithm.ZIP,
        "ZLIB": CompressionAlgorithm.ZLIB,
        "BZ2": CompressionAlgorithm.BZ2,
        "Uncompressed": CompressionAlgorithm.Uncompressed,
    }


CLI_CIPHERS = [
    "AES256",
    "AES192",
    "AES128",
    "TWOFISH",
    "CAMELLIA256",
    "CAMELLIA192",
    "CAMELLIA128",
    "3DES",
    "CAST5",
    "BLOWFISH",
]
CLI_DIGESTS = ["SHA256", "SHA1", "SHA224", "SHA384", "SHA512", "RIPEMD160", "MD5"]
CLI_COMPRESS = ["ZIP", "ZLIB", "BZIP2", "Uncompressed"]
CLI_S2K_MODES = ["3 (iterated+salted, default)", "1 (salted)", "0 (simple)"]


class CryptoError(RuntimeError):
    pass


def _common_advanced_args(opts):
    args = []
    if opts.get("cipher"):
        args += ["--cipher-algo", opts["cipher"]]
    if opts.get("digest"):
        args += ["--digest-algo", opts["digest"]]
    if opts.get("cert_digest"):
        args += ["--cert-digest-algo", opts["cert_digest"]]
    if opts.get("compress"):
        c = opts["compress"]
        args += ["--compress-algo", "none" if c == "Uncompressed" else c.lower()]
    if opts.get("compress_level") not in (None, ""):
        args += ["--compress-level", str(opts["compress_level"])]
    if opts.get("s2k_cipher"):
        args += ["--s2k-cipher-algo", opts["s2k_cipher"]]
    if opts.get("s2k_digest"):
        args += ["--s2k-digest-algo", opts["s2k_digest"]]
    if opts.get("s2k_mode") not in (None, ""):
        args += ["--s2k-mode", str(opts["s2k_mode"])[0]]
    if opts.get("s2k_count") not in (None, ""):
        args += ["--s2k-count", str(opts["s2k_count"])]
    if opts.get("extra_args"):
        try:
            args += shlex.split(opts["extra_args"])
        except ValueError as e:
            raise CryptoError(f"Could not parse extra gpg arguments: {e}")
    return args


def gpg_cli_preview(action, opts=None, key_label=None, extra_files=()):
    """Format an equivalent gpg command line for the Replicator log."""
    opts = opts or {}
    args = ["--batch", "--yes", "--pinentry-mode", "loopback"]
    needs_pass = action in (
        "encrypt",
        "decrypt",
        "sign",
        "encrypt-file",
        "decrypt-file",
        "sign-file",
        "generate-key",
    )
    if needs_pass:
        args += ["--passphrase", "****"]
    if key_label and action in ("sign", "sign-file"):
        args += ["--local-user", key_label]

    if action == "encrypt":
        args += ["--symmetric", "--armor"]
    elif action == "decrypt":
        args += ["--decrypt"]
    elif action == "sign":
        args += ["--clearsign"]
    elif action == "verify":
        args += ["--verify"]
    elif action == "encrypt-file":
        args += ["--symmetric", "--armor"]
    elif action == "decrypt-file":
        args += ["--decrypt"]
    elif action == "sign-file":
        args += ["--detach-sign", "--armor"]
    elif action == "verify-file":
        args += ["--verify"]
    elif action == "generate-key":
        args = ["--batch", "--passphrase", "****", "--quick-generate-key"]

    if action != "generate-key":
        try:
            args += _common_advanced_args(opts)
        except CryptoError:
            pass

    args += list(extra_files)
    rendered = [a if a == "****" else shlex.quote(str(a)) for a in args]
    return "gpg " + " ".join(rendered)


class GpgCliBackend:
    """Crypto backend that drives a system gpg binary via subprocess."""

    kind = "cli"

    def __init__(self, gpg_bin):
        self.gpg_bin = gpg_bin

    def version(self):
        try:
            out, _ = self._run(["--version"])
            return out.decode("utf-8", "replace").splitlines()[0]
        except CryptoError:
            return f"gpg ({self.gpg_bin})"

    def _run(self, args, stdin_bytes=None, input_file=None):
        cmd = [self.gpg_bin] + args
        if input_file:
            cmd.append(input_file)
        try:
            proc = subprocess.run(
                cmd,
                input=stdin_bytes,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=GPG_TIMEOUT,
            )
        except subprocess.TimeoutExpired:
            raise CryptoError(
                "gpg timed out waiting for input (pinentry may have intercepted the prompt). "
                "Try: echo allow-loopback-pinentry >> ~/.gnupg/gpg-agent.conf "
                "&& gpgconf --kill gpg-agent"
            )
        err = proc.stderr.decode("utf-8", "replace").strip()
        if proc.returncode != 0:
            raise CryptoError(err or f"gpg exited with status {proc.returncode}")
        return proc.stdout, err

    def _with_temp(self, data, fn):
        fd, path = tempfile.mkstemp(prefix="glandestine_")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            return fn(path)
        finally:
            try:
                os.unlink(path)
            except OSError:
                pass

    def symmetric_encrypt(self, data, passphrase, opts):
        def go(path):
            args = (
                [
                    "--batch",
                    "--yes",
                    "--pinentry-mode",
                    "loopback",
                    "--passphrase-fd",
                    "0",
                    "--symmetric",
                    "--armor",
                ]
                + _common_advanced_args(opts)
                + ["-o", "-"]
            )
            out, _ = self._run(
                args, stdin_bytes=(passphrase + "\n").encode(), input_file=path
            )
            return out

        return self._with_temp(data, go)

    def symmetric_decrypt(self, data, passphrase, opts):
        def go(path):
            args = (
                [
                    "--batch",
                    "--yes",
                    "--pinentry-mode",
                    "loopback",
                    "--passphrase-fd",
                    "0",
                    "--decrypt",
                ]
                + _common_advanced_args(opts)
                + ["-o", "-"]
            )
            out, _ = self._run(
                args, stdin_bytes=(passphrase + "\n").encode(), input_file=path
            )
            return out

        return self._with_temp(data, go)

    def clearsign(self, data, key_id, passphrase, opts):
        def go(path):
            args = [
                "--batch",
                "--yes",
                "--pinentry-mode",
                "loopback",
                "--passphrase-fd",
                "0",
            ]
            if key_id:
                args += ["--local-user", key_id]
            args += _common_advanced_args(opts) + ["--clearsign", "-o", "-"]
            out, _ = self._run(
                args, stdin_bytes=(passphrase + "\n").encode(), input_file=path
            )
            return out

        return self._with_temp(data, go)

    def verify(self, data, opts):
        def go(path):
            try:
                out, err = self._run(
                    ["--batch", "--verify"] + _common_advanced_args(opts),
                    input_file=path,
                )
                return err or out.decode("utf-8", "replace")
            except CryptoError as e:
                return str(e)

        return self._with_temp(data, go)

    def list_secret_keys(self):
        try:
            out, _ = self._run(["--batch", "--list-secret-keys", "--with-colons"])
        except CryptoError:
            return []
        keys = []
        current = None
        for line in out.decode("utf-8", "replace").splitlines():
            f = line.split(":")
            if f[0] == "sec" and len(f) > 4:
                current = f[4]
            elif f[0] == "uid" and current and len(f) > 9:
                keys.append((f"{f[9]}  [{current[-8:]}]", current))
        return keys

    def encrypt_file(self, in_path, out_path, passphrase, opts, armor=True):
        args = [
            "--batch",
            "--yes",
            "--pinentry-mode",
            "loopback",
            "--passphrase-fd",
            "0",
            "--symmetric",
        ]
        if armor:
            args.append("--armor")
        args += _common_advanced_args(opts) + ["-o", out_path]
        self._run(args, stdin_bytes=(passphrase + "\n").encode(), input_file=in_path)

    def decrypt_file(self, in_path, out_path, passphrase, opts):
        args = [
            "--batch",
            "--yes",
            "--pinentry-mode",
            "loopback",
            "--passphrase-fd",
            "0",
            "--decrypt",
        ]
        args += _common_advanced_args(opts) + ["-o", out_path]
        self._run(args, stdin_bytes=(passphrase + "\n").encode(), input_file=in_path)

    def detached_sign_file(self, in_path, out_path, key_id, passphrase, opts):
        args = [
            "--batch",
            "--yes",
            "--pinentry-mode",
            "loopback",
            "--passphrase-fd",
            "0",
        ]
        if key_id:
            args += ["--local-user", key_id]
        args += _common_advanced_args(opts) + [
            "--detach-sign",
            "--armor",
            "-o",
            out_path,
        ]
        self._run(args, stdin_bytes=(passphrase + "\n").encode(), input_file=in_path)

    def verify_file(self, path, opts, sig_path=None):
        try:
            args = ["--batch", "--verify"] + _common_advanced_args(opts)
            args += [sig_path, path] if sig_path else [path]
            out, err = self._run(args)
            return err or out.decode("utf-8", "replace")
        except CryptoError as e:
            return str(e)


class PgpyBackend:
    """Pure-Python OpenPGP backend used when no system gpg is found."""

    kind = "pgpy"

    def __init__(self):
        os.makedirs(KEYSTORE_DIR, exist_ok=True)
        self._keys = {}
        self._load_keystore()

    def version(self):
        ver = getattr(pgpy, "__version__", "?")
        return f"PGPy {ver} (pure-Python fallback, no gpg found on PATH)"

    def _load_keystore(self):
        for fn in os.listdir(KEYSTORE_DIR):
            if fn.endswith(".asc"):
                try:
                    key, _ = pgpy.PGPKey.from_file(os.path.join(KEYSTORE_DIR, fn))
                    self._keys[self._label_for(key)] = key
                except Exception:
                    continue

    def _label_for(self, key):
        uid = key.userids[0] if key.userids else None
        name = uid.name if uid else "unknown"
        return f"{name}  [{str(key.fingerprint)[-8:]}]"

    def list_secret_keys(self):
        return [(label, label) for label, k in self._keys.items() if k.is_secret]

    def generate_key(
        self,
        name,
        email,
        passphrase,
        key_size,
        hash_name,
        cipher_name,
        compression_name,
        expire_days,
    ):
        key = pgpy.PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, int(key_size))
        uid = pgpy.PGPUID.new(name, email=email)
        kwargs = dict(
            usage={
                KeyFlags.Sign,
                KeyFlags.EncryptCommunications,
                KeyFlags.EncryptStorage,
            },
            hashes=[PGPY_HASHES[hash_name]],
            ciphers=[PGPY_CIPHERS[cipher_name]],
            compression=[PGPY_COMPRESSION[compression_name]],
        )
        if expire_days and int(expire_days) > 0:
            kwargs["key_expiration"] = timedelta(days=int(expire_days))
        try:
            key.add_uid(uid, **kwargs)
        except TypeError:
            kwargs.pop("key_expiration", None)
            key.add_uid(uid, **kwargs)
        if passphrase:
            key.protect(passphrase, PGPY_CIPHERS[cipher_name], PGPY_HASHES[hash_name])
        label = self._label_for(key)
        self._keys[label] = key
        safe_name = (email or name or "key").replace(" ", "_").replace("/", "_")
        with open(
            os.path.join(KEYSTORE_DIR, f"{safe_name}.asc"), "w", encoding="utf-8"
        ) as f:
            f.write(str(key))
        return label

    def import_key(self, path):
        key, _ = pgpy.PGPKey.from_file(path)
        label = self._label_for(key)
        self._keys[label] = key
        try:
            with open(
                os.path.join(KEYSTORE_DIR, os.path.basename(path)),
                "w",
                encoding="utf-8",
            ) as f:
                f.write(str(key))
        except OSError:
            pass
        return label

    def export_key(self, label, out_path, secret=False):
        key = self._keys.get(label)
        if not key:
            raise CryptoError("Unknown key.")
        target = key if secret else key.pubkey
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(str(target))

    def _message_from_bytes(self, data, compression):
        try:
            return pgpy.PGPMessage.new(data.decode("utf-8"), compression=compression)
        except UnicodeDecodeError:
            return pgpy.PGPMessage.new(bytearray(data), compression=compression)

    def symmetric_encrypt(self, data, passphrase, opts):
        compression = PGPY_COMPRESSION[opts.get("compress", "ZIP")]
        msg = self._message_from_bytes(data, compression)
        cipher = PGPY_CIPHERS[opts.get("cipher", "AES256")]
        try:
            enc = msg.encrypt(passphrase, cipher=cipher)
        except TypeError:
            enc = msg.encrypt(passphrase)
        return str(enc).encode("utf-8")

    def symmetric_decrypt(self, data, passphrase, opts):
        msg = pgpy.PGPMessage.from_blob(data.decode("utf-8", "replace"))
        try:
            dec = msg.decrypt(passphrase)
        except Exception as e:
            raise CryptoError(str(e))
        content = dec.message
        if isinstance(content, (bytes, bytearray)):
            return bytes(content)
        return str(content).encode("utf-8")

    def clearsign(self, data, key_label, passphrase, opts):
        key = self._keys.get(key_label)
        if not key:
            raise CryptoError(
                "Pick a key in Advanced -> Keys (generate or import one first)."
            )
        msg = pgpy.PGPMessage.new(data.decode("utf-8", "replace"), cleartext=True)
        hash_alg = PGPY_HASHES.get(opts.get("hash", "SHA256"))

        def do_sign():
            try:
                return key.sign(msg, hash=hash_alg)
            except TypeError:
                return key.sign(msg)

        try:
            if key.is_protected:
                with key.unlock(passphrase):
                    sig = do_sign()
            else:
                sig = do_sign()
        except Exception as e:
            raise CryptoError(str(e))
        msg |= sig
        return str(msg).encode("utf-8")

    def verify(self, data, opts):
        try:
            msg = pgpy.PGPMessage.from_blob(data.decode("utf-8", "replace"))
        except Exception as e:
            return f"Could not parse signed data: {e}"
        for label, key in self._keys.items():
            try:
                pub = key.pubkey if key.is_secret else key
                if pub.verify(msg):
                    return f"Good signature from {label}"
            except Exception:
                continue
        return "No loaded key verified this signature (import the signer's public key first)."

    def encrypt_file(self, in_path, out_path, passphrase, opts, armor=True):
        compression = PGPY_COMPRESSION[opts.get("compress", "ZIP")]
        msg = pgpy.PGPMessage.new(in_path, file=True, compression=compression)
        cipher = PGPY_CIPHERS[opts.get("cipher", "AES256")]
        try:
            enc = msg.encrypt(passphrase, cipher=cipher)
        except TypeError:
            enc = msg.encrypt(passphrase)
        if armor:
            with open(out_path, "w", encoding="utf-8") as f:
                f.write(str(enc))
        else:
            with open(out_path, "wb") as f:
                f.write(bytes(enc))

    def decrypt_file(self, in_path, out_path, passphrase, opts):
        msg = pgpy.PGPMessage.from_file(in_path)
        try:
            dec = msg.decrypt(passphrase)
        except Exception as e:
            raise CryptoError(str(e))
        content = dec.message
        if isinstance(content, str):
            raw = content.encode("utf-8")
        elif isinstance(content, (bytes, bytearray)):
            raw = bytes(content)
        else:
            raw = str(content).encode("utf-8")
        with open(out_path, "wb") as f:
            f.write(raw)

    def detached_sign_file(self, in_path, out_path, key_label, passphrase, opts):
        key = self._keys.get(key_label)
        if not key:
            raise CryptoError("Pick a key in Advanced -> Keys first.")
        msg = pgpy.PGPMessage.new(in_path, file=True)
        hash_alg = PGPY_HASHES.get(opts.get("hash", "SHA256"))

        def do_sign():
            try:
                return key.sign(msg, hash=hash_alg)
            except TypeError:
                return key.sign(msg)

        if key.is_protected:
            with key.unlock(passphrase):
                sig = do_sign()
        else:
            sig = do_sign()
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(str(sig))

    def verify_file(self, path, opts, sig_path=None):
        try:
            with open(path, "rb") as f:
                raw = f.read()
            msg = pgpy.PGPMessage.from_blob(raw.decode("utf-8", "replace"))
            for label, key in self._keys.items():
                try:
                    pub = key.pubkey if key.is_secret else key
                    if pub.verify(msg):
                        return f"Good signature from {label}"
                except Exception:
                    continue
            return "No loaded key verified this signature."
        except Exception as e:
            return f"Could not verify: {e}"


def make_backend():
    if BACKEND_KIND == "cli":
        return GpgCliBackend(GPG_BIN)
    return PgpyBackend()


class _Theme:
    root: Any = None
    bg = "#1e1e1e"
    fg = "#f2f2f2"
    muted = "#9a9a9e"
    accent = "#0a84ff"
    field_bg = "#2c2c2e"
    error = "#ff6b61"


THEME = _Theme()

UI_FONT = "Segoe UI" if sys.platform.startswith("win") else "Helvetica"
MONO_FONT = {"darwin": "Menlo", "win32": "Consolas"}.get(
    sys.platform, "DejaVu Sans Mono"
)


def apply_theme(root):
    """Read live colors from the platform's native ttk theme so non-ttk widgets match."""
    style = ttk.Style(root)

    def lookup(widget_style, option, fallback):
        for src in (widget_style, "."):
            try:
                val = style.lookup(src, option)
            except tk.TclError:
                val = ""
            if val:
                return val
        return fallback

    THEME.root = root
    THEME.bg = lookup("TFrame", "background", THEME.bg)
    THEME.fg = lookup("TLabel", "foreground", THEME.fg)
    THEME.field_bg = lookup("TEntry", "fieldbackground", THEME.field_bg)
    THEME.muted = THEME.fg if THEME.fg == THEME.bg else _dim(THEME.fg, THEME.bg)
    THEME.accent = lookup("TCheckbutton", "focuscolor", THEME.accent) or THEME.accent

    try:
        root.configure(bg=THEME.bg)
    except tk.TclError:
        pass
    return style


def _mix_hex(c1, c2, t):
    """Blend two Tk colors (including named platform colors) via winfo_rgb."""
    widget = THEME.root
    if widget is None:
        return c1
    try:
        r1, g1, b1 = (v / 256 for v in widget.winfo_rgb(c1))
        r2, g2, b2 = (v / 256 for v in widget.winfo_rgb(c2))
    except tk.TclError:
        return c1
    r = max(0, min(255, round(r1 + (r2 - r1) * t)))
    g = max(0, min(255, round(g1 + (g2 - g1) * t)))
    b = max(0, min(255, round(b1 + (b2 - b1) * t)))
    return f"#{r:02x}{g:02x}{b:02x}"


def _dim(fg, bg, factor=0.55):
    return _mix_hex(fg, bg, factor)


class Tooltip:
    """Delayed hover tooltip for any Tk/ttk widget."""

    def __init__(self, widget, text, delay=450, wraplength=360):
        self.widget = widget
        self.text = text
        self.delay = delay
        self.wraplength = wraplength
        self._after_id = None
        self._tip = None
        widget.bind("<Enter>", self._schedule, add="+")
        widget.bind("<Leave>", self._hide, add="+")
        widget.bind("<ButtonPress>", self._hide, add="+")

    def _schedule(self, _event=None):
        self._cancel_timer()
        self._after_id = self.widget.after(self.delay, self._show)

    def _cancel_timer(self):
        if self._after_id:
            try:
                self.widget.after_cancel(self._after_id)
            except tk.TclError:
                pass
            self._after_id = None

    def _show(self):
        if self._tip or not self.text:
            return
        x = self.widget.winfo_rootx() + 12
        y = self.widget.winfo_rooty() + self.widget.winfo_height() + 8
        border = _mix_hex(THEME.field_bg, THEME.fg, 0.28)
        self._tip = tk.Toplevel(self.widget)
        self._tip.wm_overrideredirect(True)
        try:
            self._tip.wm_attributes("-topmost", True)
        except tk.TclError:
            pass
        self._tip.configure(bg=border, highlightthickness=0, bd=0)
        self._tip.wm_geometry(f"+{x}+{y}")
        tk.Label(
            self._tip,
            text=self.text,
            justify="left",
            wraplength=self.wraplength,
            background=THEME.field_bg,
            foreground=THEME.fg,
            borderwidth=0,
            highlightthickness=0,
            font=(UI_FONT, 11),
            padx=14,
            pady=10,
        ).pack(padx=1, pady=1)

    def _hide(self, _event=None):
        self._cancel_timer()
        if self._tip:
            self._tip.destroy()
            self._tip = None


def tip(widget, text):
    Tooltip(widget, text)
    return widget


def style_scrollbar(scrolled_text):
    """Match ScrolledText's classic scrollbar to the theme and auto-hide when unneeded."""
    vbar = scrolled_text.vbar
    try:
        vbar.configure(
            bg=THEME.field_bg,
            activebackground=THEME.accent,
            troughcolor=THEME.bg,
            highlightthickness=0,
            relief="flat",
            bd=0,
            width=10,
        )
    except tk.TclError:
        pass

    # Debounce visibility changes: Tk fires yscrollcommand in bursts on tab switches,
    # and calling pack/pack_forget on every event causes noticeable relayout stutter.
    state = {"shown": True, "after_id": None}

    def _apply_visibility(want_shown):
        state["after_id"] = None
        if want_shown == state["shown"]:
            return
        if want_shown:
            vbar.pack(side="right", fill="y")
        else:
            vbar.pack_forget()
        state["shown"] = want_shown

    def _auto_set(lo, hi):
        lo, hi = float(lo), float(hi)
        vbar.set(lo, hi)
        want_shown = not (lo <= 0.0 and hi >= 1.0)
        if state["after_id"]:
            scrolled_text.after_cancel(state["after_id"])
        state["after_id"] = scrolled_text.after(
            30, lambda: _apply_visibility(want_shown)
        )

    scrolled_text.configure(yscrollcommand=_auto_set)
    scrolled_text.after_idle(lambda: _auto_set(*scrolled_text.yview()))


def add_text_context_menu(widget, on_change=None):
    """Add right-click Cut/Copy/Paste/Select All and Ctrl+C/V/X bindings."""
    is_entry = isinstance(widget, (tk.Entry, ttk.Entry, ttk.Combobox))
    menu = tk.Menu(
        widget,
        tearoff=0,
        bg=THEME.field_bg,
        fg=THEME.fg,
        activebackground=THEME.accent,
        activeforeground="white",
        relief="flat",
        bd=0,
    )

    def fire(virtual_event):
        def _run(_e=None):
            try:
                widget.event_generate(virtual_event)
            except tk.TclError:
                pass
            if on_change:
                widget.after(1, on_change)

        return _run

    def select_all(_e=None):
        if is_entry:
            widget.selection_range(0, "end")
        else:
            widget.tag_add("sel", "1.0", "end-1c")
        return "break"

    menu.add_command(label="Cut", command=fire("<<Cut>>"))
    menu.add_command(label="Copy", command=fire("<<Copy>>"))
    menu.add_command(label="Paste", command=fire("<<Paste>>"))
    menu.add_separator()
    menu.add_command(label="Select All", command=select_all)

    def popup(event):
        try:
            widget.focus_set()
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()
        return "break"

    for seq in ("<Button-3>", "<Button-2>", "<Control-Button-1>"):
        widget.bind(seq, popup, add="+")

    for key in ("v", "V"):
        widget.bind(f"<Control-{key}>", fire("<<Paste>>"), add="+")
    for key in ("c", "C"):
        widget.bind(f"<Control-{key}>", fire("<<Copy>>"), add="+")
    for key in ("x", "X"):
        widget.bind(f"<Control-{key}>", fire("<<Cut>>"), add="+")

    return widget


def collapsible(parent, title):
    """Disclosure-style expandable section; returns (container, content_frame)."""
    container = ttk.Frame(parent)
    state = {"open": False}
    content = ttk.Frame(container, padding=(22, 10, 0, 4))
    hover_bg = _mix_hex(THEME.bg, THEME.fg, 0.08)

    header = tk.Frame(container, bg=THEME.bg, cursor="hand2")
    header.pack(fill="x", pady=(2, 2))

    arrow = tk.Label(
        header, text="▸", fg=THEME.muted, bg=THEME.bg, font=(UI_FONT, 9), padx=6, pady=3
    )
    arrow.pack(side="left")
    label = tk.Label(
        header, text=title, fg=THEME.fg, bg=THEME.bg, font=(UI_FONT, 10), pady=3
    )
    label.pack(side="left")

    parts = (header, arrow, label)

    def set_hover(hovering):
        bg = hover_bg if hovering else THEME.bg
        for w in parts:
            w.configure(bg=bg)

    def toggle(_event=None):
        if state["open"]:
            content.pack_forget()
            arrow.config(text="▸")
        else:
            content.pack(fill="x", pady=(0, 4))
            arrow.config(text="▾")
        state["open"] = not state["open"]

    for w in parts:
        w.bind("<Button-1>", toggle, add="+")
        w.bind("<Enter>", lambda _e: set_hover(True), add="+")
        w.bind("<Leave>", lambda _e: set_hover(False), add="+")

    return container, content


class ReplicatorPanel(ttk.Frame):
    """Collapsible bottom drawer showing equivalent gpg commands and action history."""

    def __init__(self, master):
        super().__init__(master)
        self._open = False
        self.history = []
        self.cursor = -1
        hover_bg = _mix_hex(THEME.bg, THEME.fg, 0.08)

        header = tk.Frame(self, bg=THEME.bg, cursor="hand2")
        header.pack(fill="x")
        self._arrow = tk.Label(
            header,
            text="▸",
            fg=THEME.muted,
            bg=THEME.bg,
            font=(UI_FONT, 9),
            padx=6,
            pady=3,
        )
        self._arrow.pack(side="left")
        title = tk.Label(
            header,
            text="Replicator",
            fg=THEME.fg,
            bg=THEME.bg,
            font=(UI_FONT, 10),
            pady=3,
        )
        title.pack(side="left")
        parts = (header, self._arrow, title)

        def set_hover(hovering):
            bg = hover_bg if hovering else THEME.bg
            for w in parts:
                w.configure(bg=bg)

        for w in parts:
            w.bind("<Button-1>", lambda _e: self.toggle(), add="+")
            w.bind("<Enter>", lambda _e: set_hover(True), add="+")
            w.bind("<Leave>", lambda _e: set_hover(False), add="+")

        self.content = ttk.Frame(self, padding=(4, 4, 4, 2))

        toolbar = ttk.Frame(self.content)
        toolbar.pack(fill="x")
        ttk.Label(
            toolbar,
            text="What each action actually runs under the hood (passphrases shown as ****):",
            foreground=THEME.muted,
            font=(UI_FONT, 9),
        ).pack(side="left")

        nav = ttk.Frame(toolbar)
        nav.pack(side="right")
        self.back_btn = tip(
            ttk.Button(nav, text="◀", width=3, command=self.go_back),
            "Step back to the previous action and restore its options, input, and output.",
        )
        self.back_btn.pack(side="left")
        self.position_lbl = ttk.Label(
            nav,
            text="",
            foreground=THEME.muted,
            font=(UI_FONT, 9),
            width=7,
            anchor="center",
        )
        self.position_lbl.pack(side="left", padx=4)
        self.fwd_btn = tip(
            ttk.Button(nav, text="▶", width=3, command=self.go_forward),
            "Step forward toward the latest action.",
        )
        self.fwd_btn.pack(side="left")
        tip(
            ttk.Button(toolbar, text="Clear", command=self.clear), "Clear the history."
        ).pack(side="right", padx=(0, 12))

        self.text = scrolledtext.ScrolledText(
            self.content,
            height=7,
            wrap="word",
            font=(MONO_FONT, 10),
            background=THEME.field_bg,
            foreground=THEME.fg,
            insertbackground=THEME.accent,
            relief="flat",
            borderwidth=0,
            highlightthickness=0,
            padx=8,
            pady=6,
        )
        self.text.pack(fill="both", expand=True, pady=(4, 0))
        self.text.configure(state="disabled")
        style_scrollbar(self.text)
        add_text_context_menu(self.text)
        self.text.tag_configure(
            "action", foreground=THEME.fg, font=(UI_FONT, 10, "bold")
        )
        self.text.tag_configure(
            "command", foreground=THEME.accent, font=(MONO_FONT, 10)
        )
        self._update_nav()

    def toggle(self):
        if self._open:
            self.content.pack_forget()
            self._arrow.config(text="▸")
        else:
            self.content.pack(fill="both", expand=True, pady=(2, 0))
            self._arrow.config(text="▾")
        self._open = not self._open

    def log(self, action, command, tab=None, state=None):
        self.history.append(
            {"action": action, "command": command, "tab": tab, "state": state}
        )
        self.cursor = len(self.history) - 1
        self._render_current()

    def _render_current(self):
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        if 0 <= self.cursor < len(self.history):
            entry = self.history[self.cursor]
            self.text.insert("end", entry["action"], "action")
            self.text.insert("end", "\n")
            self.text.insert("end", entry["command"], "command")
        self.text.configure(state="disabled")
        self.text.see("end")
        self._update_nav()

    def _update_nav(self):
        n = len(self.history)
        self.position_lbl.config(text=f"{self.cursor + 1} / {n}" if n else "")
        self.back_btn.config(state="normal" if self.cursor > 0 else "disabled")
        self.fwd_btn.config(state="normal" if 0 <= self.cursor < n - 1 else "disabled")

    def go_back(self):
        if self.cursor > 0:
            self.cursor -= 1
            self._jump_to_cursor()

    def go_forward(self):
        if self.cursor < len(self.history) - 1:
            self.cursor += 1
            self._jump_to_cursor()

    def _jump_to_cursor(self):
        self._render_current()
        entry = self.history[self.cursor]
        tab, state = entry["tab"], entry["state"]
        if tab is not None and state is not None:
            tab.restore_state(state)
            try:
                tab.master.select(tab)
            except tk.TclError:
                pass

    def clear(self):
        self.history.clear()
        self.cursor = -1
        self._render_current()


class LiveCryptoTab(ttk.Frame):
    """Symmetric Encrypt/Decrypt tab with live text preview and binary file support."""

    def __init__(self, master, backend, log_fn=None):
        super().__init__(master, padding=10)
        self.backend = backend
        self.log_fn = log_fn
        self.binary_path = None
        self._after_id = None

        row1 = ttk.Frame(self)
        row1.pack(fill="x", pady=(0, 4))
        self.mode = tk.StringVar(value="encrypt")
        tip(
            ttk.Radiobutton(
                row1,
                text="Encrypt",
                variable=self.mode,
                value="encrypt",
                command=self._on_mode_change,
            ),
            "Scramble the input into ciphertext.",
        ).pack(side="left")
        tip(
            ttk.Radiobutton(
                row1,
                text="Decrypt",
                variable=self.mode,
                value="decrypt",
                command=self._on_mode_change,
            ),
            "Unscramble pasted ciphertext back into plaintext.",
        ).pack(side="left", padx=(8, 20))
        ttk.Label(row1, text="Passphrase:").pack(side="left")
        self.show_pass = tk.BooleanVar(value=False)
        self.pass_entry = tip(
            ttk.Entry(row1, show="*", width=24),
            "Shared secret used to derive the encryption key.",
        )
        self.pass_entry.pack(side="left", padx=(6, 6))
        self.pass_entry.bind("<KeyRelease>", self.schedule_recompute)
        add_text_context_menu(self.pass_entry, on_change=self.schedule_recompute)
        tip(
            ttk.Checkbutton(
                row1, text="show", variable=self.show_pass, command=self._toggle_show
            ),
            "Show the passphrase in plain text.",
        ).pack(side="left")

        row2 = ttk.Frame(self)
        row2.pack(fill="x", pady=(0, 4))
        tip(
            ttk.Button(row2, text="Load File...", command=self.load_file),
            "Load a file into the input box (text loads live; binary uses the file buttons below).",
        ).pack(side="left")
        tip(
            ttk.Button(row2, text="Save Output...", command=self.save_output),
            "Write the current output pane to a file.",
        ).pack(side="left", padx=(8, 0))
        tip(
            ttk.Button(row2, text="⇄  Swap & Flip Direction", command=self.swap),
            "Swap input/output and flip Encrypt/Decrypt in one click.",
        ).pack(side="left", padx=(8, 0))

        adv_container, self.adv_body = collapsible(self, "Advanced options")
        adv_container.pack(fill="x", pady=(2, 8))
        self._build_advanced()

        panes = ttk.Panedwindow(self, orient="horizontal")
        panes.pack(fill="both", expand=True)

        left = ttk.Frame(panes)
        self.input_label = ttk.Label(
            left,
            text="INPUT  (plaintext)",
            foreground=THEME.muted,
            font=(UI_FONT, 9, "bold"),
        )
        self.input_label.pack(anchor="w", pady=(0, 4))
        self.input_text = scrolledtext.ScrolledText(
            left,
            wrap="word",
            height=18,
            undo=True,
            font=(MONO_FONT, 11),
            background=THEME.field_bg,
            foreground=THEME.fg,
            insertbackground=THEME.accent,
            relief="flat",
            borderwidth=0,
            highlightthickness=0,
            padx=8,
            pady=8,
        )
        self.input_text.pack(fill="both", expand=True)
        self.input_text.bind("<KeyRelease>", self.schedule_recompute)
        style_scrollbar(self.input_text)
        add_text_context_menu(self.input_text, on_change=self.schedule_recompute)
        panes.add(left, weight=1)

        right = ttk.Frame(panes)
        self.output_label = ttk.Label(
            right,
            text="OUTPUT  (ciphertext)",
            foreground=THEME.muted,
            font=(UI_FONT, 9, "bold"),
        )
        self.output_label.pack(anchor="w", pady=(0, 4))
        self.output_text = scrolledtext.ScrolledText(
            right,
            wrap="word",
            height=18,
            font=(MONO_FONT, 11),
            background=THEME.field_bg,
            foreground=THEME.fg,
            insertbackground=THEME.accent,
            relief="flat",
            borderwidth=0,
            highlightthickness=0,
            padx=8,
            pady=8,
        )
        self.output_text.pack(fill="both", expand=True)
        style_scrollbar(self.output_text)
        add_text_context_menu(self.output_text, on_change=self.schedule_recompute)
        panes.add(right, weight=1)

        binrow = ttk.Frame(self)
        binrow.pack(fill="x", pady=(8, 0))
        self.bin_label = ttk.Label(binrow, text="", foreground=THEME.muted)
        self.bin_label.pack(side="left")
        tip(
            ttk.Button(
                binrow,
                text="Decrypt File to...",
                command=lambda: self.process_binary_file("decrypt"),
            ),
            "Decrypt the loaded binary file and write the result to a new file.",
        ).pack(side="right", padx=(8, 0))
        tip(
            ttk.Button(
                binrow,
                text="Encrypt File to...",
                command=lambda: self.process_binary_file("encrypt"),
            ),
            "Encrypt the loaded binary file and write the result to a new file.",
        ).pack(side="right")

        self.status = ttk.Label(self, text="", foreground=THEME.error, wraplength=900)
        self.status.pack(fill="x", pady=(6, 0))

    def _build_advanced(self):
        f = self.adv_body
        self.opt_vars = {}

        def labeled_combo(parent, label, values, default, key, width=16, tooltip=None):
            row = ttk.Frame(parent)
            row.pack(fill="x", pady=3)
            lbl = ttk.Label(row, text=label, width=16, anchor="w")
            lbl.pack(side="left")
            var = tk.StringVar(value=default)
            cb = ttk.Combobox(
                row, textvariable=var, values=values, width=width, state="readonly"
            )
            cb.pack(side="left")
            cb.bind("<<ComboboxSelected>>", self.schedule_recompute)
            self.opt_vars[key] = var
            if tooltip:
                tip(lbl, tooltip)
                tip(cb, tooltip)
            return var

        if self.backend.kind == "cli":
            labeled_combo(
                f,
                "Cipher:",
                CLI_CIPHERS,
                "AES256",
                "cipher",
                tooltip="Symmetric cipher used to encrypt the data. AES256 is the modern default.",
            )
            labeled_combo(
                f,
                "Compression:",
                CLI_COMPRESS,
                "ZIP",
                "compress",
                tooltip="Compress plaintext before encrypting. ZIP is GnuPG's default.",
            )
            row = ttk.Frame(f)
            row.pack(fill="x", pady=3)
            lbl = ttk.Label(row, text="Compress level:", width=16, anchor="w")
            lbl.pack(side="left")
            self.opt_vars["compress_level"] = tk.StringVar(value="")
            ent = ttk.Entry(row, textvariable=self.opt_vars["compress_level"], width=6)
            ent.pack(side="left")
            hint = ttk.Label(
                row, text="(blank = gpg default, 0-9)", foreground=THEME.muted
            )
            hint.pack(side="left", padx=(6, 0))
            for w in (lbl, ent, hint):
                tip(w, "Compression effort: 0 = none/fastest, 9 = smallest/slowest.")

            labeled_combo(
                f,
                "S2K cipher:",
                CLI_CIPHERS,
                "AES256",
                "s2k_cipher",
                tooltip="Cipher used to protect the passphrase-derived key (String-to-Key).",
            )
            labeled_combo(
                f,
                "S2K digest:",
                CLI_DIGESTS,
                "SHA256",
                "s2k_digest",
                tooltip="Hash used when turning your passphrase into an encryption key.",
            )
            labeled_combo(
                f,
                "S2K mode:",
                CLI_S2K_MODES,
                CLI_S2K_MODES[0],
                "s2k_mode",
                width=26,
                tooltip="How the passphrase is hashed into a key. Mode 3 is the secure default.",
            )

            row = ttk.Frame(f)
            row.pack(fill="x", pady=3)
            lbl = ttk.Label(row, text="S2K count:", width=16, anchor="w")
            lbl.pack(side="left")
            self.opt_vars["s2k_count"] = tk.StringVar(value="")
            ent = ttk.Entry(row, textvariable=self.opt_vars["s2k_count"], width=10)
            ent.pack(side="left")
            hint = ttk.Label(
                row, text="(65536-65011712, blank = default)", foreground=THEME.muted
            )
            hint.pack(side="left", padx=(6, 0))
            for w in (lbl, ent, hint):
                tip(
                    w,
                    "Passphrase-hashing iterations; higher values slow down brute-force attacks.",
                )

            row = ttk.Frame(f)
            row.pack(fill="x", pady=(8, 2))
            lbl = ttk.Label(row, text="Extra gpg args:", width=16, anchor="w")
            lbl.pack(side="left")
            self.opt_vars["extra_args"] = tk.StringVar(value="")
            entry = ttk.Entry(row, textvariable=self.opt_vars["extra_args"])
            entry.pack(side="left", fill="x", expand=True)
            entry.bind("<KeyRelease>", self.schedule_recompute)
            add_text_context_menu(entry, on_change=self.schedule_recompute)
            extra_tip = "Additional gpg command-line flags, appended verbatim."
            tip(lbl, extra_tip)
            tip(entry, extra_tip)
            ttk.Label(
                f,
                text="Anything typed here is appended verbatim to the gpg command.",
                wraplength=820,
                foreground=THEME.muted,
            ).pack(anchor="w", pady=(4, 0))
        else:
            labeled_combo(
                f,
                "Cipher:",
                list(PGPY_CIPHERS),
                "AES256",
                "cipher",
                tooltip="Symmetric cipher used to encrypt the data. AES256 is the modern default.",
            )
            labeled_combo(
                f,
                "Compression:",
                list(PGPY_COMPRESSION),
                "ZIP",
                "compress",
                tooltip="Compress plaintext before encrypting.",
            )
            ttk.Label(
                f,
                text="Running on the pure-Python PGPy backend (no system gpg found), "
                "so S2K tuning and raw-flag passthrough aren't available here.",
                wraplength=820,
                foreground=THEME.muted,
            ).pack(anchor="w", pady=(8, 0))

    def _gather_opts(self):
        opts = {}
        for k, v in self.opt_vars.items():
            val = v.get()
            if k == "s2k_mode" and val:
                val = val.split()[0]
            opts[k] = val
        return opts

    def _toggle_show(self):
        self.pass_entry.config(show="" if self.show_pass.get() else "*")

    def _update_direction_labels(self):
        if self.mode.get() == "encrypt":
            self.input_label.config(text="INPUT  (plaintext)")
            self.output_label.config(text="OUTPUT  (ciphertext)")
        else:
            self.input_label.config(text="INPUT  (ciphertext)")
            self.output_label.config(text="OUTPUT  (plaintext)")

    def _on_mode_change(self):
        self._update_direction_labels()
        self.schedule_recompute()

    def swap(self):
        in_text = self.input_text.get("1.0", "end-1c")
        out_text = self.output_text.get("1.0", "end-1c")
        self.mode.set("decrypt" if self.mode.get() == "encrypt" else "encrypt")
        self.input_text.delete("1.0", tk.END)
        self.input_text.insert("1.0", out_text)
        self.output_text.delete("1.0", tk.END)
        self.output_text.insert("1.0", in_text)
        self._update_direction_labels()
        self.schedule_recompute()

    def _set_output(self, text):
        self.output_text.delete("1.0", tk.END)
        self.output_text.insert("1.0", text)

    def schedule_recompute(self, *_):
        if self._after_id:
            self.after_cancel(self._after_id)
        self._after_id = self.after(DEBOUNCE_MS, self.recompute)

    def _snapshot_state(self):
        return {
            "mode": self.mode.get(),
            "passphrase": self.pass_entry.get(),
            "opts": {k: v.get() for k, v in self.opt_vars.items()},
            "input": self.input_text.get("1.0", "end-1c"),
            "output": self.output_text.get("1.0", "end-1c"),
        }

    def restore_state(self, state):
        """Restore exact input, options, and output from a Replicator history entry."""
        self.mode.set(state["mode"])
        self.pass_entry.delete(0, "end")
        self.pass_entry.insert(0, state["passphrase"])
        for k, v in self.opt_vars.items():
            if k in state["opts"]:
                v.set(state["opts"][k])
        self.input_text.delete("1.0", tk.END)
        self.input_text.insert("1.0", state["input"])
        self._set_output(state["output"])
        self._update_direction_labels()
        self.status.config(text="")
        # Cancel any recompute triggered by setting mode/options above.
        if self._after_id:
            self.after_cancel(self._after_id)
            self._after_id = None

    def recompute(self):
        self.status.config(text="")
        if self.binary_path:
            return
        passphrase = self.pass_entry.get()
        data = self.input_text.get("1.0", "end-1c").encode("utf-8")
        if not data:
            self._set_output("")
            return
        if not passphrase:
            self.status.config(text="Enter a passphrase to see live output.")
            self._set_output("")
            return
        opts = self._gather_opts()
        try:
            if self.mode.get() == "encrypt":
                out = self.backend.symmetric_encrypt(data, passphrase, opts)
                action, preview = "Encrypt", gpg_cli_preview("encrypt", opts)
            else:
                out = self.backend.symmetric_decrypt(data, passphrase, opts)
                action, preview = "Decrypt", gpg_cli_preview("decrypt", opts)
            self._set_output(out.decode("utf-8", "replace"))
            if self.log_fn:
                self.log_fn(action, preview, tab=self, state=self._snapshot_state())
        except CryptoError as e:
            self._set_output("")
            self.status.config(text=str(e))

    def load_file(self):
        path = filedialog.askopenfilename()
        if not path:
            return
        with open(path, "rb") as f:
            data = f.read()
        try:
            text = data.decode("utf-8")
            self.binary_path = None
            self.bin_label.config(text="")
            self.input_text.delete("1.0", tk.END)
            self.input_text.insert("1.0", text)
            self.schedule_recompute()
        except UnicodeDecodeError:
            self.binary_path = path
            self.bin_label.config(
                text=f"Binary file loaded: {os.path.basename(path)} ({len(data)} bytes) - use the buttons below."
            )
            self.input_text.delete("1.0", tk.END)
            self._set_output("")

    def process_binary_file(self, action):
        in_path = self.binary_path
        if not in_path:
            messagebox.showinfo(
                "No binary file", "Use Load File... to pick a non-text file first."
            )
            return
        passphrase = self.pass_entry.get()
        if not passphrase:
            messagebox.showinfo("Passphrase needed", "Enter a passphrase first.")
            return
        out_path = filedialog.asksaveasfilename(
            defaultextension=".gpg" if action == "encrypt" else ""
        )
        if not out_path:
            return
        opts = self._gather_opts()
        log_fn = self.log_fn

        def work():
            try:
                in_name = os.path.basename(in_path)
                out_name = os.path.basename(out_path)
                if action == "encrypt":
                    self.backend.encrypt_file(
                        in_path, out_path, passphrase, opts, armor=True
                    )
                    if log_fn:
                        cmd = gpg_cli_preview(
                            "encrypt-file", opts, extra_files=["-o", out_name, in_name]
                        )
                        self.after(0, log_fn, "Encrypt File", cmd)
                else:
                    self.backend.decrypt_file(in_path, out_path, passphrase, opts)
                    if log_fn:
                        cmd = gpg_cli_preview(
                            "decrypt-file", opts, extra_files=["-o", out_name, in_name]
                        )
                        self.after(0, log_fn, "Decrypt File", cmd)
                self.after(0, messagebox.showinfo, "Done", f"Wrote {out_path}")
            except CryptoError as e:
                self.after(0, messagebox.showerror, "Error", str(e))

        threading.Thread(target=work, daemon=True).start()

    def save_output(self):
        text = self.output_text.get("1.0", "end-1c")
        if not text:
            return
        path = filedialog.asksaveasfilename()
        if not path:
            return
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)


class SignVerifyTab(ttk.Frame):
    """Sign/Verify tab with live text signing, file operations, and key management."""

    def __init__(self, master, backend, log_fn=None):
        super().__init__(master, padding=10)
        self.backend = backend
        self.log_fn = log_fn
        self.binary_path = None
        self._after_id = None
        self.key_map = {}

        row1 = ttk.Frame(self)
        row1.pack(fill="x", pady=(0, 4))
        self.mode = tk.StringVar(value="sign")
        tip(
            ttk.Radiobutton(
                row1,
                text="Sign",
                variable=self.mode,
                value="sign",
                command=self._mode_changed,
            ),
            "Sign the input with your private key.",
        ).pack(side="left")
        tip(
            ttk.Radiobutton(
                row1,
                text="Verify",
                variable=self.mode,
                value="verify",
                command=self._mode_changed,
            ),
            "Check a signed block against your loaded public keys.",
        ).pack(side="left", padx=(8, 20))

        row1b = ttk.Frame(self)
        row1b.pack(fill="x", pady=(0, 4))
        ttk.Label(row1b, text="Key:").pack(side="left")
        self.key_combo = tip(
            ttk.Combobox(row1b, width=34, state="readonly"),
            "Secret key to sign with (Sign mode), or loaded keys to verify against.",
        )
        self.key_combo.pack(side="left", padx=(6, 6))
        self.key_combo.bind("<<ComboboxSelected>>", self.schedule_recompute)
        tip(
            ttk.Button(row1b, text="Refresh keys", command=self.refresh_keys),
            "Reload available keys.",
        ).pack(side="left")
        ttk.Label(row1b, text="Passphrase:").pack(side="left", padx=(20, 0))
        self.pass_entry = tip(
            ttk.Entry(row1b, show="*", width=20),
            "Passphrase that unlocks the selected private key.",
        )
        self.pass_entry.pack(side="left", padx=(6, 0))
        self.pass_entry.bind("<KeyRelease>", self.schedule_recompute)
        add_text_context_menu(self.pass_entry, on_change=self.schedule_recompute)

        row2 = ttk.Frame(self)
        row2.pack(fill="x", pady=(0, 4))
        tip(
            ttk.Button(row2, text="Load File...", command=self.load_file),
            "Load a file into the input box (text loads live; binary uses the file buttons below).",
        ).pack(side="left")
        tip(
            ttk.Button(row2, text="Save Output...", command=self.save_output),
            "Write the current output pane to a file.",
        ).pack(side="left", padx=(8, 0))

        adv_container, self.adv_body = collapsible(self, "Advanced options")
        adv_container.pack(fill="x", pady=(2, 8))
        self._build_advanced()

        panes = ttk.Panedwindow(self, orient="horizontal")
        panes.pack(fill="both", expand=True)

        left = ttk.Frame(panes)
        ttk.Label(
            left,
            text="INPUT  (plaintext to sign, or a signed block to verify)",
            foreground=THEME.muted,
            font=(UI_FONT, 9, "bold"),
        ).pack(anchor="w", pady=(0, 4))
        self.input_text = scrolledtext.ScrolledText(
            left,
            wrap="word",
            height=16,
            undo=True,
            font=(MONO_FONT, 11),
            background=THEME.field_bg,
            foreground=THEME.fg,
            insertbackground=THEME.accent,
            relief="flat",
            borderwidth=0,
            highlightthickness=0,
            padx=8,
            pady=8,
        )
        self.input_text.pack(fill="both", expand=True)
        self.input_text.bind("<KeyRelease>", self.schedule_recompute)
        style_scrollbar(self.input_text)
        add_text_context_menu(self.input_text, on_change=self.schedule_recompute)
        panes.add(left, weight=1)

        right = ttk.Frame(panes)
        ttk.Label(
            right, text="OUTPUT", foreground=THEME.muted, font=(UI_FONT, 9, "bold")
        ).pack(anchor="w", pady=(0, 4))
        self.output_text = scrolledtext.ScrolledText(
            right,
            wrap="word",
            height=16,
            state="disabled",
            font=(MONO_FONT, 11),
            background=THEME.bg,
            foreground=THEME.fg,
            relief="flat",
            borderwidth=0,
            highlightthickness=0,
            padx=8,
            pady=8,
        )
        self.output_text.pack(fill="both", expand=True)
        style_scrollbar(self.output_text)
        add_text_context_menu(self.output_text, on_change=self.schedule_recompute)
        panes.add(right, weight=1)

        binrow = ttk.Frame(self)
        binrow.pack(fill="x", pady=(8, 0))
        self.bin_label = ttk.Label(binrow, text="", foreground=THEME.muted)
        self.bin_label.pack(side="left")
        tip(
            ttk.Button(binrow, text="Verify File...", command=self.verify_binary_file),
            "Check a file's signature against your loaded keys.",
        ).pack(side="right", padx=(8, 0))
        tip(
            ttk.Button(
                binrow, text="Detached-sign File...", command=self.sign_binary_file
            ),
            "Create a separate .asc signature file instead of embedding the signature.",
        ).pack(side="right")

        self.status = ttk.Label(self, text="", foreground=THEME.error, wraplength=900)
        self.status.pack(fill="x", pady=(6, 0))

        self.refresh_keys()
        self._mode_changed()

    def _build_advanced(self):
        f = self.adv_body
        self.opt_vars = {}

        def labeled_combo(parent, label, values, default, key, width=16, tooltip=None):
            row = ttk.Frame(parent)
            row.pack(fill="x", pady=3)
            lbl = ttk.Label(row, text=label, width=16, anchor="w")
            lbl.pack(side="left")
            var = tk.StringVar(value=default)
            cb = ttk.Combobox(
                row, textvariable=var, values=values, width=width, state="readonly"
            )
            cb.pack(side="left")
            cb.bind("<<ComboboxSelected>>", self.schedule_recompute)
            self.opt_vars[key] = var
            if tooltip:
                tip(lbl, tooltip)
                tip(cb, tooltip)
            return var

        if self.backend.kind == "cli":
            labeled_combo(
                f,
                "Digest (hash):",
                CLI_DIGESTS,
                "SHA256",
                "digest",
                tooltip="Hash algorithm used to fingerprint the message before signing.",
            )
            labeled_combo(
                f,
                "Cert digest:",
                CLI_DIGESTS,
                "SHA256",
                "cert_digest",
                tooltip="Hash algorithm used for key/UID certifications.",
            )
            labeled_combo(
                f,
                "Compression:",
                CLI_COMPRESS,
                "ZIP",
                "compress",
                tooltip="Compression applied to the message before signing.",
            )
            row = ttk.Frame(f)
            row.pack(fill="x", pady=(8, 2))
            lbl = ttk.Label(row, text="Extra gpg args:", width=16, anchor="w")
            lbl.pack(side="left")
            self.opt_vars["extra_args"] = tk.StringVar(value="")
            entry = ttk.Entry(row, textvariable=self.opt_vars["extra_args"])
            entry.pack(side="left", fill="x", expand=True)
            entry.bind("<KeyRelease>", self.schedule_recompute)
            add_text_context_menu(entry, on_change=self.schedule_recompute)
            extra_tip = "Additional gpg command-line flags, appended verbatim."
            tip(lbl, extra_tip)
            tip(entry, extra_tip)
            ttk.Label(
                f,
                text="Anything typed here is appended verbatim to the gpg command.",
                wraplength=820,
                foreground=THEME.muted,
            ).pack(anchor="w", pady=(4, 8))
            ttk.Separator(f).pack(fill="x", pady=4)
            ttk.Label(
                f,
                text="Keys are your real GnuPG secret keys (gpg --list-secret-keys). "
                "Manage them with gpg itself; this app only lists and uses them.",
                wraplength=820,
                foreground=THEME.muted,
            ).pack(anchor="w", pady=(4, 0))
        else:
            labeled_combo(
                f,
                "Hash:",
                list(PGPY_HASHES),
                "SHA256",
                "hash",
                tooltip="Hash algorithm used to fingerprint the message before signing.",
            )
            labeled_combo(
                f,
                "Compression:",
                list(PGPY_COMPRESSION),
                "ZIP",
                "compress",
                tooltip="Compression applied to the message before signing.",
            )
            ttk.Separator(f).pack(fill="x", pady=8)
            ttk.Label(
                f,
                text="Key management  (pure-Python keystore at ~/.glandestine/keys)",
                font=(UI_FONT, 9, "bold"),
            ).pack(anchor="w")

            genrow = ttk.Frame(f)
            genrow.pack(fill="x", pady=(8, 4))

            def field(col, label_text, make_widget, tooltip, padleft=20):
                cell = ttk.Frame(genrow)
                cell.grid(
                    row=0, column=col, sticky="nw", padx=(0 if col == 0 else padleft, 0)
                )
                lbl = ttk.Label(
                    cell, text=label_text, foreground=THEME.muted, font=(UI_FONT, 9)
                )
                lbl.pack(anchor="w")
                widget = make_widget(cell)
                widget.pack(anchor="w", pady=(3, 0))
                if tooltip:
                    tip(lbl, tooltip)
                    tip(widget, tooltip)
                return widget

            self.gen_name = field(
                0,
                "Name",
                lambda p: ttk.Entry(p, width=18),
                "Shown in the key's user ID.",
            )
            self.gen_email = field(
                1,
                "Email",
                lambda p: ttk.Entry(p, width=24),
                "Shown in the key's user ID; also used as the default file name on save.",
            )
            self.gen_size = field(
                2,
                "Key size",
                lambda p: ttk.Combobox(
                    p, values=["2048", "3072", "4096"], width=7, state="readonly"
                ),
                "RSA key size in bits (4096 is a safe modern default).",
            )
            self.gen_size.set("4096")
            self.gen_expire = field(
                3,
                "Expires (days, 0=never)",
                lambda p: ttk.Entry(p, width=9),
                "Days until the key expires; 0 means no expiration.",
            )
            self.gen_expire.insert(0, "0")

            genrow2 = ttk.Frame(f)
            genrow2.pack(fill="x", pady=(12, 4))
            pp_cell = ttk.Frame(genrow2)
            pp_cell.pack(side="left")
            ttk.Label(
                pp_cell,
                text="New key passphrase",
                foreground=THEME.muted,
                font=(UI_FONT, 9),
            ).pack(anchor="w")
            self.gen_pass = tip(
                ttk.Entry(pp_cell, show="*", width=24),
                "Protects the new private key at rest; leave blank for an unprotected key.",
            )
            self.gen_pass.pack(anchor="w", pady=(3, 0))
            tip(
                ttk.Button(genrow2, text="Generate Key", command=self.generate_key),
                "Generate a new RSA keypair and add it to the keystore.",
            ).pack(side="left", padx=(20, 0), pady=(14, 0))

            ttk.Label(
                f,
                text="Import or export keys",
                foreground=THEME.muted,
                font=(UI_FONT, 9),
            ).pack(anchor="w", pady=(14, 3))
            genrow3 = ttk.Frame(f)
            genrow3.pack(fill="x")
            tip(
                ttk.Button(genrow3, text="Import Key File...", command=self.import_key),
                "Import an existing .asc key file.",
            ).pack(side="left")
            tip(
                ttk.Button(
                    genrow3,
                    text="Export Public Key...",
                    command=lambda: self.export_key(False),
                ),
                "Save the selected key's public half to share with others.",
            ).pack(side="left", padx=(10, 0))
            tip(
                ttk.Button(
                    genrow3,
                    text="Export Private Key...",
                    command=lambda: self.export_key(True),
                ),
                "Save the selected key's private half to a file. Keep this secret.",
            ).pack(side="left", padx=(10, 0))

    def _mode_changed(self):
        verify_mode = self.mode.get() == "verify"
        self.key_combo.config(state="disabled" if verify_mode else "readonly")
        self.pass_entry.config(state="disabled" if verify_mode else "normal")
        self.schedule_recompute()

    def _gather_opts(self):
        return {k: v.get() for k, v in self.opt_vars.items()}

    def refresh_keys(self):
        keys = self.backend.list_secret_keys()
        self.key_map = {label: key_id for label, key_id in keys}
        self.key_combo["values"] = list(self.key_map.keys())
        if keys and not self.key_combo.get():
            self.key_combo.current(0)
        if not keys:
            self.status.config(text="No secret keys found yet.")

    def generate_key(self):
        backend = self.backend
        if not isinstance(backend, PgpyBackend):
            return
        name = self.gen_name.get().strip()
        email = self.gen_email.get().strip()
        passphrase = self.gen_pass.get()
        if not name:
            messagebox.showinfo("Name needed", "Enter a name for the new key.")
            return
        opts = self._gather_opts()
        key_size = self.gen_size.get()
        expire_days = self.gen_expire.get() or "0"
        log_fn = self.log_fn

        def work():
            try:
                backend.generate_key(
                    name,
                    email,
                    passphrase,
                    key_size,
                    opts.get("hash", "SHA256"),
                    "AES256",
                    opts.get("compress", "ZIP"),
                    expire_days,
                )
                self.after(0, self.refresh_keys)
                if log_fn:
                    uid = f"{name} <{email}>" if email else name
                    cmd = (
                        gpg_cli_preview("generate-key")
                        + f" --expert full {shlex.quote(uid)}"
                    )
                    self.after(0, log_fn, "Generate Key", cmd)
                self.after(0, messagebox.showinfo, "Done", "Key generated and saved.")
            except Exception as e:
                self.after(0, messagebox.showerror, "Error", str(e))

        threading.Thread(target=work, daemon=True).start()

    def import_key(self):
        backend = self.backend
        if not isinstance(backend, PgpyBackend):
            return
        path = filedialog.askopenfilename(title="Select a key file (.asc)")
        if not path:
            return
        try:
            backend.import_key(path)
            self.refresh_keys()
            if self.log_fn:
                self.log_fn(
                    "Import Key", f"gpg --import {shlex.quote(os.path.basename(path))}"
                )
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def export_key(self, secret):
        backend = self.backend
        if not isinstance(backend, PgpyBackend):
            return
        label = self.key_combo.get()
        if not label:
            messagebox.showinfo("No key", "Select a key first.")
            return
        out_path = filedialog.asksaveasfilename(defaultextension=".asc")
        if not out_path:
            return
        try:
            backend.export_key(label, out_path, secret=secret)
            if self.log_fn:
                flag = "--export-secret-keys" if secret else "--export"
                key_id = self.key_map.get(label, label)
                cmd = (
                    f"gpg --armor {flag} {shlex.quote(key_id)} "
                    f"> {shlex.quote(os.path.basename(out_path))}"
                )
                self.log_fn(
                    "Export Private Key" if secret else "Export Public Key", cmd
                )
            messagebox.showinfo("Done", f"Wrote {out_path}")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def _set_output(self, text):
        self.output_text.config(state="normal")
        self.output_text.delete("1.0", tk.END)
        self.output_text.insert("1.0", text)
        self.output_text.config(state="disabled")

    def schedule_recompute(self, *_):
        if self._after_id:
            self.after_cancel(self._after_id)
        self._after_id = self.after(DEBOUNCE_MS, self.recompute)

    def _snapshot_state(self):
        return {
            "mode": self.mode.get(),
            "passphrase": self.pass_entry.get(),
            "key_label": self.key_combo.get(),
            "opts": {k: v.get() for k, v in self.opt_vars.items()},
            "input": self.input_text.get("1.0", "end-1c"),
            "output": self.output_text.get("1.0", "end-1c"),
        }

    def restore_state(self, state):
        """Restore exact input, options, and output from a Replicator history entry."""
        self.mode.set(state["mode"])
        self.pass_entry.delete(0, "end")
        self.pass_entry.insert(0, state["passphrase"])
        if state.get("key_label"):
            self.key_combo.set(state["key_label"])
        for k, v in self.opt_vars.items():
            if k in state["opts"]:
                v.set(state["opts"][k])
        self.input_text.delete("1.0", tk.END)
        self.input_text.insert("1.0", state["input"])
        self._set_output(state["output"])
        self.status.config(text="")
        if self._after_id:
            self.after_cancel(self._after_id)
            self._after_id = None

    def recompute(self):
        self.status.config(text="")
        if self.binary_path:
            return
        data = self.input_text.get("1.0", "end-1c").encode("utf-8")
        if not data:
            self._set_output("")
            return
        opts = self._gather_opts()
        try:
            if self.mode.get() == "sign":
                passphrase = self.pass_entry.get()
                if not passphrase:
                    self.status.config(
                        text="Enter the key's passphrase to see live output."
                    )
                    self._set_output("")
                    return
                label = self.key_combo.get()
                key_id = self.key_map.get(label)
                out = self.backend.clearsign(data, key_id, passphrase, opts)
                self._set_output(out.decode("utf-8", "replace"))
                if self.log_fn:
                    self.log_fn(
                        "Sign",
                        gpg_cli_preview("sign", opts, key_label=key_id),
                        tab=self,
                        state=self._snapshot_state(),
                    )
            else:
                self._set_output(self.backend.verify(data, opts))
                if self.log_fn:
                    self.log_fn(
                        "Verify",
                        gpg_cli_preview("verify", opts),
                        tab=self,
                        state=self._snapshot_state(),
                    )
        except CryptoError as e:
            self._set_output("")
            self.status.config(text=str(e))

    def load_file(self):
        path = filedialog.askopenfilename()
        if not path:
            return
        with open(path, "rb") as f:
            data = f.read()
        try:
            text = data.decode("utf-8")
            self.binary_path = None
            self.bin_label.config(text="")
            self.input_text.delete("1.0", tk.END)
            self.input_text.insert("1.0", text)
            self.schedule_recompute()
        except UnicodeDecodeError:
            self.binary_path = path
            self.bin_label.config(
                text=f"Binary file loaded: {os.path.basename(path)} ({len(data)} bytes) - use the buttons below."
            )
            self.input_text.delete("1.0", tk.END)
            self._set_output("")

    def sign_binary_file(self):
        in_path = self.binary_path
        if not in_path:
            messagebox.showinfo(
                "No binary file", "Use Load File... to pick a file first."
            )
            return
        passphrase = self.pass_entry.get()
        if not passphrase:
            messagebox.showinfo(
                "Passphrase needed", "Enter the key's passphrase first."
            )
            return
        label = self.key_combo.get()
        key_id = self.key_map.get(label)
        opts = self._gather_opts()
        log_fn = self.log_fn

        def work():
            try:
                out_path = in_path + ".asc"
                self.backend.detached_sign_file(
                    in_path, out_path, key_id, passphrase, opts
                )
                if log_fn:
                    cmd = gpg_cli_preview(
                        "sign-file",
                        opts,
                        key_label=key_id,
                        extra_files=[
                            "-o",
                            os.path.basename(out_path),
                            os.path.basename(in_path),
                        ],
                    )
                    self.after(0, log_fn, "Sign File", cmd)
                self.after(0, messagebox.showinfo, "Done", f"Wrote {out_path}")
            except CryptoError as e:
                self.after(0, messagebox.showerror, "Error", str(e))

        threading.Thread(target=work, daemon=True).start()

    def verify_binary_file(self):
        path = filedialog.askopenfilename(
            title="File to verify (signed, or the original if picking a detached .asc next)"
        )
        if not path:
            return
        opts = self._gather_opts()
        log_fn = self.log_fn

        def work():
            msg = self.backend.verify_file(path, opts)
            self.after(0, self._set_output, msg)
            if log_fn:
                cmd = gpg_cli_preview(
                    "verify-file", opts, extra_files=[os.path.basename(path)]
                )
                self.after(0, log_fn, "Verify File", cmd)

        threading.Thread(target=work, daemon=True).start()

    def save_output(self):
        text = self.output_text.get("1.0", "end-1c")
        if not text:
            return
        path = filedialog.asksaveasfilename()
        if not path:
            return
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.withdraw()
        self.title(APP_NAME)
        self.minsize(900, 600)
        self._center_window(1150, 780)

        apply_theme(self)

        outer = ttk.Frame(self, padding=(14, 12, 14, 0))
        outer.pack(fill="both", expand=True)

        backend = make_backend()

        self.log_panel = ReplicatorPanel(outer)
        self.log_panel.pack(fill="x", side="bottom", pady=(8, 0))

        notebook = ttk.Notebook(outer)
        notebook.pack(fill="both", expand=True)
        tab1 = LiveCryptoTab(notebook, backend, log_fn=self.log_panel.log)
        tab2 = SignVerifyTab(notebook, backend, log_fn=self.log_panel.log)
        notebook.add(tab1, text="Symmetric Encrypt / Decrypt")
        notebook.add(tab2, text="Sign / Verify")
        self._tabs = (tab1, tab2)

        ttk.Separator(self, orient="horizontal").pack(fill="x", side="bottom")
        ttk.Label(
            self,
            text=backend.version(),
            anchor="w",
            foreground=THEME.muted,
            padding=(14, 6),
        ).pack(fill="x", side="bottom")

        # Hook both WM_DELETE_WINDOW and macOS Cmd+Q/Dock Quit for a clean shutdown.
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        if sys.platform == "darwin":
            try:
                self.createcommand("tk::mac::Quit", self._on_close)
            except tk.TclError:
                pass

        self.deiconify()

    def _center_window(self, width, height):
        self.update_idletasks()
        screen_w = self.winfo_screenwidth()
        screen_h = self.winfo_screenheight()
        win_w = min(width, screen_w)
        win_h = min(height, screen_h)
        x = max(0, (screen_w - win_w) // 2)
        y = max(0, (screen_h - win_h) // 2)
        self.geometry(f"{win_w}x{win_h}+{x}+{y}")

    def _on_close(self):
        # Cancel pending debounced callbacks before tearing down widgets.
        for tab in getattr(self, "_tabs", ()):
            after_id = getattr(tab, "_after_id", None)
            if after_id:
                try:
                    tab.after_cancel(after_id)
                except tk.TclError:
                    pass
        self.destroy()
        sys.exit(0)


if __name__ == "__main__":
    App().mainloop()
