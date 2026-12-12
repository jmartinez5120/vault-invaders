"""Sealed, hash-chained audit log.

Records are sealed to an X25519 public key so agent processes can append but
not read; only the holder of the private key (the unlocked TUI) can decrypt.
Each line carries the SHA-256 of the previous line, so edits and deletions are
detectable.
"""
import base64
import binascii
import fcntl
import hashlib
import json
import os
import stat
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .paths import UnsafePathError, audit_log_path, audit_pub_path, ensure_agent_dir, write_private

ALLOWED_ONCE = "allowed-once"
ALLOWED_SESSION = "allowed-session"
DENIED = "denied"
TIMEOUT = "timeout"
RATE_LIMITED = "rate-limited"
EXPIRED = "expired"
LOCKED = "locked"
NOT_ALLOWED = "command-not-allowed"
INVALID_TOKEN = "invalid-token"
COMPLETED = "completed"
LISTED = "listed"
REVOKED = "revoked"
ISSUED = "issued"
LOG_ROTATED = "log-rotated"

GENESIS = "0" * 64
_INFO = b"vault-invaders-audit-v1"
_RAW = serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()


@dataclass
class AuditReadResult:
    records: list
    line_count: int          # number of verified lines
    head: str                # hash of the last verified line (GENESIS if none)
    broken_at: "int | None"
    tripwire: "str | None"


def generate_keypair() -> "tuple[bytes, bytes]":
    priv = X25519PrivateKey.generate()
    return priv.private_bytes(*_RAW), priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def write_public_key(pub: bytes) -> None:
    ensure_agent_dir()
    write_private(audit_pub_path(), pub)


def read_public_key() -> "bytes | None":
    try:
        fd = os.open(str(audit_pub_path()), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        data = os.read(fd, 64)
    except OSError:
        return None
    finally:
        os.close(fd)
    return data if len(data) == 32 else None


def _derive(shared: bytes, epk: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=epk, info=_INFO).derive(shared)


def _seal(pub: bytes, prev: str, record: dict) -> str:
    eph = X25519PrivateKey.generate()
    epk = eph.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    key = _derive(eph.exchange(X25519PublicKey.from_public_bytes(pub)), epk)
    nonce = os.urandom(12)
    ct = ChaCha20Poly1305(key).encrypt(
        nonce, json.dumps(record, separators=(",", ":")).encode(), prev.encode())
    b64 = lambda b: base64.b64encode(b).decode()
    return json.dumps({"v": 1, "prev": prev, "epk": b64(epk), "n": b64(nonce), "ct": b64(ct)},
                      separators=(",", ":"))


def _sha(line: bytes) -> str:
    return hashlib.sha256(line).hexdigest()


def _last_line(fd: int) -> "tuple[bytes, bool]":
    """Return (last non-empty line without newline, file ends with newline)
    by reading backwards from the end of the file."""
    size = os.fstat(fd).st_size
    if size == 0:
        return b"", True
    ends_nl = os.pread(fd, 1, size - 1) == b"\n"
    buf = b""
    pos = size
    while pos > 0:
        step = min(65536, pos)
        pos -= step
        buf = os.pread(fd, step, pos) + buf
        stripped = buf.rstrip(b"\n")
        if b"\n" in stripped or pos == 0:
            return stripped.rsplit(b"\n", 1)[-1], ends_nl
    return b"", ends_nl


def append(record: dict, pub: "bytes | None" = None) -> str:
    if pub is None:
        pub = read_public_key()
    if pub is None:
        return ""
    rec = dict(record)
    rec.setdefault("ts", time.time())
    ensure_agent_dir()
    try:
        fd = os.open(str(audit_log_path()),
                     os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                     0o600)
    except OSError as e:
        raise UnsafePathError(f"cannot open audit log: {e}") from e
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise UnsafePathError("audit log is not a regular file")
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            last, ends_nl = _last_line(fd)
            prev = _sha(last) if last else GENESIS
            line = _seal(pub, prev, rec).encode()
            data = (b"" if ends_nl else b"\n") + line + b"\n"
            while data:
                data = data[os.write(fd, data):]
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)
    return _sha(line)


def _open_line(priv: X25519PrivateKey, line: bytes, prev: str) -> "dict | None":
    """Return the decrypted record, or None if the line is invalid."""
    try:
        obj = json.loads(line)
        if not isinstance(obj, dict) or obj.get("v") != 1 or obj.get("prev") != prev:
            return None
        epk = base64.b64decode(obj["epk"], validate=True)
        nonce = base64.b64decode(obj["n"], validate=True)
        ct = base64.b64decode(obj["ct"], validate=True)
        key = _derive(priv.exchange(X25519PublicKey.from_public_bytes(epk)), epk)
        rec = json.loads(ChaCha20Poly1305(key).decrypt(nonce, ct, prev.encode()))
    except (ValueError, KeyError, TypeError, binascii.Error, InvalidTag, RecursionError):
        return None
    return rec if isinstance(rec, dict) else None


def _not_regular() -> AuditReadResult:
    return AuditReadResult([], 0, "", 0, "log is not a regular file")


def read_all(priv: bytes, expected_head: "tuple[int, str] | None" = None) -> AuditReadResult:
    try:
        fd = os.open(str(audit_log_path()), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        raw = b""
    except OSError:
        return _not_regular()
    else:
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return _not_regular()
            with os.fdopen(fd, "rb", closefd=False) as f:
                raw = f.read()
        except OSError:
            return _not_regular()
        finally:
            os.close(fd)
    lines = [ln for ln in raw.split(b"\n") if ln]
    try:
        key = X25519PrivateKey.from_private_bytes(priv)
    except ValueError:
        key = None
    records, prev, broken = [], GENESIS, None
    for i, ln in enumerate(lines):
        rec = _open_line(key, ln, prev) if key else None
        if rec is None:
            broken = i
            break
        records.append(rec)
        prev = _sha(ln)
    tripwire = None
    if expected_head is not None:
        count, h = expected_head
        if len(lines) < count or (count > 0 and _sha(lines[count - 1]) != h):
            tripwire = "log truncated or replaced"
    return AuditReadResult(records, len(records), prev, broken, tripwire)


def rotate_log(now: "float | None" = None) -> str:
    """Move audit.log aside as ``audit.log.<unix_ts>.broken`` so a new chain can
    start. Renames the path itself (a symlink or other non-regular file is moved,
    never followed) and never overwrites an earlier archive. Returns the archive's
    file name, or "" when there was no log."""
    ensure_agent_dir()
    src = audit_log_path()
    if not os.path.lexists(src):
        return ""
    stem = f"{src.name}.{int(time.time() if now is None else now)}"
    for n in range(1000):
        dst = src.with_name(f"{stem}.broken" if n == 0 else f"{stem}.{n}.broken")
        if os.path.lexists(dst):
            continue
        try:
            # link + unlink refuses an existing destination (rename would clobber it)
            os.link(src, dst, follow_symlinks=False)
        except FileExistsError:
            continue
        except OSError:
            if os.path.lexists(dst):
                continue
            os.rename(src, dst)  # e.g. a directory: cannot be hard-linked
            return dst.name
        os.unlink(src)
        return dst.name
    raise OSError("too many archived audit logs")
