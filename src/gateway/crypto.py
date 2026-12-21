"""RFC 5869 HKDF-SHA256 key derivation and atomic 0600 master key storage.

Security boundary:
    HKDF provides deterministic, domain-separated secret derivation for
    capability handle HMACs, session tokens, and approval MACs with key
    versioning (`key_id`). It does NOT encrypt CAS payloads at rest;
    at-rest encryption is a separate security layer.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import stat
import threading
import re
from contextlib import contextmanager, nullcontext
from pathlib import Path
from typing import Dict, Optional, Tuple


DEFAULT_HOME_DIR = Path.home() / ".actp"


def reject_symlinks(path: Path) -> None:
    path = path.absolute()
    if any(part.is_symlink() for part in (path, *path.parents)):
        raise ValueError("Symlinks are not supported in secure paths.")


def regular_state_file(path: Path, *, optional=False):
    reject_symlinks(path)
    try:
        st = path.lstat()
    except FileNotFoundError:
        if optional:
            return None
        raise
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Expected a regular file: {path.name}")
    return st


def check_database_paths(path: Path) -> None:
    for suffix in ("", "-wal", "-shm", "-journal"):
        regular_state_file(path.with_name(path.name + suffix), optional=True)


MAX_STATE_BYTES = 8 * 1024 * 1024


def read_state_text(path: Path, *, private=False, max_bytes=MAX_STATE_BYTES):
    regular_state_file(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("Expected a regular state file")
        if private and os.name == "posix" and st.st_mode & 0o077:
            raise PermissionError(f"Insecure permissions on {path.name}, expected 0600.")
        if max_bytes < 0 or st.st_size > max_bytes:
            raise ValueError("State file exceeds size limit")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            raw = stream.read(min(max_bytes, st.st_size) + 1)
        if len(raw) != st.st_size or len(raw) > max_bytes:
            raise ValueError("State file changed during read or exceeds size limit")
        return raw.decode("utf-8"), st
    finally:
        os.close(fd)


def ensure_secure_dir(path: Path) -> Path:
    """Create directory if missing and enforce 0700 permissions on POSIX."""
    reject_symlinks(path)
    path.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(path, 0o700)
    return path


def atomic_write_secret(path: Path, data: bytes) -> None:
    """Atomically write secret bytes with 0600 permissions (never world-readable)."""
    if len(data) > MAX_STATE_BYTES:
        raise ValueError("State file exceeds size limit")
    ensure_secure_dir(path.parent)
    tmp_path = path.parent / f".{path.name}.{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(tmp_path), flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if os.name == "posix":
            os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """RFC 5869 HKDF-Extract using HMAC-SHA256."""
    if not salt:
        salt = b"\x00" * hashlib.sha256().digest_size
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int = 32) -> bytes:
    """RFC 5869 HKDF-Expand using HMAC-SHA256."""
    hash_len = hashlib.sha256().digest_size
    if length <= 0 or length > 255 * hash_len:
        raise ValueError(f"Invalid HKDF output length: {length}")
    okm = bytearray()
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


def hkdf_sha256(ikm: bytes, *, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """Full RFC 5869 HKDF-SHA256 (Extract + Expand)."""
    prk = hkdf_extract(salt, ikm)
    return hkdf_expand(prk, info, length)


@contextmanager
def secret_lock(path):
    # Lock a stable sibling because atomic replacement changes the secret file inode.
    regular_state_file(path, optional=True)
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags, 0o600), "r+b") as lock:
        opened = os.fstat(lock.fileno())
        if not stat.S_ISREG(opened.st_mode):
            raise ValueError("Expected regular lock file")
        if not getattr(os, "O_NOFOLLOW", 0):
            current = os.lstat(path)
            if not stat.S_ISREG(current.st_mode) or not os.path.samestat(opened, current):
                raise ValueError("Lock file changed while opening")
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(lock, fcntl.LOCK_EX)
        yield  # Closing the handle releases the lock, including on error.


class KeyRing:
    """Versioned master key ring stored atomically at `<home>/master.key` (0600).

    Supports key rotation (`key_id`) while preserving historical keys for
    validating existing persistent CAS handles during migration.
    """

    def __init__(self, home_dir: Optional[Path] = None, *, initialize: bool = True) -> None:
        base = Path(home_dir) if home_dir else DEFAULT_HOME_DIR
        self.home_dir = ensure_secure_dir(base) if initialize else base
        self._initialize = initialize
        self._lock = threading.RLock()
        self.key_path = self.home_dir / "master.key"
        self._active_key_id: str = ""
        self._keys: Dict[str, bytes] = {}
        with secret_lock(self.home_dir / "master.lock") if initialize else nullcontext():
            self._load_or_init()

    def _signature(self, st=None):
        if st is None:
            st = regular_state_file(self.key_path)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("Expected a regular master.key file.")
        return st.st_dev, st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_mode

    def _refresh(self):
        if self._signature() != self._sig:
            self._load_or_init()

    def _load_or_init(self) -> None:
        if regular_state_file(self.key_path, optional=True) is None:
            if not self._initialize or self._keys:
                raise FileNotFoundError(self.key_path)
            key_id = "k1"
            raw = secrets.token_bytes(32)
            payload = {"active_key_id": key_id, "keys": {key_id: raw.hex()}}
            atomic_write_secret(self.key_path, json.dumps(payload, indent=2).encode("utf-8"))
            self._keys = {key_id: raw}
            self._active_key_id = key_id
            self._sig = self._signature()
            return

        raw_text, st = read_state_text(self.key_path, private=True)
        signature = self._signature(st)
        try:
            data = json.loads(raw_text)
        except RecursionError as exc:
            raise ValueError("Invalid master.key") from exc
        if not isinstance(data, dict):
            raise ValueError("Invalid master.key")
        active, keys = data.get("active_key_id"), data.get("keys")
        if (not isinstance(keys, dict) or not isinstance(active, str) or active not in keys
                or not all(k.strip() and isinstance(v, str) and re.fullmatch("[0-9a-fA-F]{64}", v)
                           for k, v in keys.items())):
            raise ValueError("Invalid master.key record")
        self._keys = {k: bytes.fromhex(v) for k, v in keys.items()}
        self._active_key_id = active
        self._sig = signature

    @property
    def active_key_id(self) -> str:
        with self._lock:
            self._refresh()
            return self._active_key_id

    @property
    def key_ids(self) -> Tuple[str, ...]:
        with self._lock:
            self._refresh()
            return tuple(self._keys)

    def rotate_key(self) -> str:
        """Generate a new active master key while keeping older keys for migration."""
        with self._lock, secret_lock(self.home_dir / "master.lock"):
            if not self.key_path.exists():
                raise FileNotFoundError(self.key_path)
            self._load_or_init()
            return self._rotate_locked()

    def _rotate_locked(self):
        idx = len(self._keys) + 1
        while f"k{idx}" in self._keys:
            idx += 1
        new_id = f"k{idx}"
        keys = {**self._keys, new_id: secrets.token_bytes(32)}
        payload = {
            "active_key_id": new_id,
            "keys": {k: v.hex() for k, v in keys.items()},
        }
        atomic_write_secret(self.key_path, json.dumps(payload, indent=2).encode("utf-8"))
        self._keys = keys
        self._active_key_id = new_id
        self._sig = self._signature()
        return new_id

    def derive_secret(
        self,
        *,
        gateway_id: str,
        principal_id: str,
        session_id: str,
        purpose: str = "cas-session",
        key_id: Optional[str] = None,
        length: int = 32,
    ) -> Tuple[str, bytes]:
        """Derive a domain-separated secret using RFC 5869 HKDF-SHA256."""
        with self._lock:
            self._refresh()
            kid = key_id or self._active_key_id
            if kid not in self._keys:
                raise KeyError(f"Unknown master key_id: {kid}")
            ikm = self._keys[kid]
        salt = hashlib.sha256(f"actp-salt-v1|{kid}|{gateway_id}".encode("utf-8")).digest()
        info = f"actp-hkdf-v1|{purpose}|{gateway_id}|{principal_id}|{session_id}".encode("utf-8")
        fields = [purpose, gateway_id, principal_id, session_id]
        if any("|" in part for part in fields):
            info = b"actp-hkdf-v2:" + json.dumps(fields, separators=(",", ":")).encode()
        return kid, hkdf_sha256(ikm, salt=salt, info=info, length=length)

    def sign_record(self, domain: str, canonical_payload: str, key_id: Optional[str] = None) -> Tuple[str, str]:
        """Compute an HMAC-SHA256 tag bound to a specific domain and key_id."""
        kid, subkey = self.derive_secret(
            gateway_id="local",
            principal_id="system",
            session_id=domain,
            purpose=f"mac-{domain}",
            key_id=key_id,
        )
        sig = hmac.new(subkey, canonical_payload.encode("utf-8"), hashlib.sha256).hexdigest()
        return kid, sig

    def verify_record(self, domain: str, canonical_payload: str, key_id: str, expected_sig: str) -> bool:
        """Constant-time verification of a domain-separated record MAC."""
        if key_id not in self.key_ids:
            return False
        _, actual = self.sign_record(domain, canonical_payload, key_id=key_id)
        return isinstance(expected_sig, str) and expected_sig.isascii() and hmac.compare_digest(actual, expected_sig)
