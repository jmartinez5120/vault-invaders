# SPDX-License-Identifier: MIT
# Copyright (c) 2026 John Robert Martinez
"""Sealed, hash-chained audit log.

Records are sealed to a public key so agent processes can append but not
read; only the holder of the private key (the unlocked TUI) can decrypt. Each
line carries the SHA-256 of the previous line, so edits and deletions are
detectable.

Key formats (raw bytes):
  hybrid (current)  private = X25519 key (32) || ML-KEM-1024 seed (64)
                    public  = X25519 key (32) || ML-KEM-1024 key (1568)
  legacy            private = X25519 key (32); public = X25519 key (32)

Record versions:
  v2  hybrid: an ephemeral X25519 exchange AND an ML-KEM-1024 encapsulation;
      both shared secrets go through HKDF, so a record stays confidential as
      long as either X25519 or ML-KEM holds (a quantum computer breaks X25519).
  v1  legacy: X25519 only. Still written while audit.pub is a legacy key, and
      always readable, because upgrading keeps the X25519 half of the key.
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
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM1024PrivateKey, MLKEM1024PublicKey,
)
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
UPDATED = "updated"
LOG_ROTATED = "log-rotated"

GENESIS = "0" * 64
_APPEND_ATTEMPTS = 5
_INFO = b"vault-invaders-audit-v1"
_INFO2 = b"vault-invaders-audit-v2-x25519-mlkem1024"
_RAW = serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
_PUB_RAW = serialization.Encoding.Raw, serialization.PublicFormat.Raw
X_LEN, MLKEM_SEED_LEN, MLKEM_PUB_LEN, MLKEM_CT_LEN = 32, 64, 1568, 1568
LEGACY_PUB_LEN, HYBRID_PUB_LEN = X_LEN, X_LEN + MLKEM_PUB_LEN
LEGACY_PRIV_LEN, HYBRID_PRIV_LEN = X_LEN, X_LEN + MLKEM_SEED_LEN


@dataclass
class AuditReadResult:
    records: list
    line_count: int          # number of verified lines
    head: str                # hash of the last verified line (GENESIS if none)
    broken_at: "int | None"
    tripwire: "str | None"


def generate_keypair() -> "tuple[bytes, bytes]":
    """A new hybrid (X25519 + ML-KEM-1024) key pair: (private, public)."""
    priv = upgrade_private_key(X25519PrivateKey.generate().private_bytes(*_RAW))
    return priv, public_key_for(priv)


def upgrade_private_key(priv: bytes) -> bytes:
    """Legacy X25519-only private key -> hybrid, keeping the X25519 half so
    records already written (v1) stay readable. A hybrid key is returned as is."""
    if len(priv) == HYBRID_PRIV_LEN:
        return priv
    if len(priv) != LEGACY_PRIV_LEN:
        raise ValueError("not an audit private key")
    return priv + MLKEM1024PrivateKey.generate().private_bytes_raw()


def public_key_for(priv: bytes) -> bytes:
    """The public key (as written to audit.pub) for a legacy or hybrid private key."""
    x, m = _private_keys(priv)
    if x is None:
        raise ValueError("not an audit private key")
    pub = x.public_key().public_bytes(*_PUB_RAW)
    return pub + m.public_key().public_bytes_raw() if m is not None else pub


def _private_keys(priv: bytes) -> "tuple[X25519PrivateKey | None, MLKEM1024PrivateKey | None]":
    try:
        if len(priv) == LEGACY_PRIV_LEN:
            return X25519PrivateKey.from_private_bytes(priv), None
        if len(priv) == HYBRID_PRIV_LEN:
            return (X25519PrivateKey.from_private_bytes(priv[:X_LEN]),
                    MLKEM1024PrivateKey.from_seed_bytes(priv[X_LEN:]))
    except ValueError:
        pass
    return None, None


def write_public_key(pub: bytes) -> None:
    ensure_agent_dir()
    write_private(audit_pub_path(), pub)


def read_public_key() -> "bytes | None":
    try:
        fd = os.open(str(audit_pub_path()), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        data = os.read(fd, HYBRID_PUB_LEN + 1)
    except OSError:
        return None
    finally:
        os.close(fd)
    return data if len(data) in (LEGACY_PUB_LEN, HYBRID_PUB_LEN) else None


def _derive(shared: bytes, epk: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=epk, info=_INFO).derive(shared)


def _derive_hybrid(ss_x: bytes, ss_m: bytes, epk: bytes, kem_ct: bytes, x_pub: bytes) -> bytes:
    """One key from both shared secrets. The salt binds the record's two
    ciphertexts and the info binds the recipient's X25519 key, so a secret
    cannot be replayed into another record or key."""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=epk + kem_ct,
                info=_INFO2 + x_pub).derive(ss_m + ss_x)


def _seal(pub: bytes, prev: str, record: dict) -> str:
    x_pub = pub[:X_LEN]
    eph = X25519PrivateKey.generate()
    epk = eph.public_key().public_bytes(*_PUB_RAW)
    ss_x = eph.exchange(X25519PublicKey.from_public_bytes(x_pub))
    b64 = lambda b: base64.b64encode(b).decode()
    if len(pub) == HYBRID_PUB_LEN:
        ss_m, kem_ct = MLKEM1024PublicKey.from_public_bytes(pub[X_LEN:]).encapsulate()
        key, head = (_derive_hybrid(ss_x, ss_m, epk, kem_ct, x_pub),
                     {"v": 2, "prev": prev, "epk": b64(epk), "kem": b64(kem_ct)})
    else:
        key, head = _derive(ss_x, epk), {"v": 1, "prev": prev, "epk": b64(epk)}
    nonce = os.urandom(12)
    ct = ChaCha20Poly1305(key).encrypt(
        nonce, json.dumps(record, separators=(",", ":")).encode(), prev.encode())
    return json.dumps({**head, "n": b64(nonce), "ct": b64(ct)}, separators=(",", ":"))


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
    path = audit_log_path()
    for _attempt in range(_APPEND_ATTEMPTS):
        try:
            fd = os.open(str(path),
                         os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
                         0o600)
        except OSError as e:
            raise UnsafePathError(f"cannot open audit log: {e}") from e
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise UnsafePathError("audit log is not a regular file")
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                # rotate_log may have swapped the file while we waited for the
                # lock: never write into the archived inode, follow the live one.
                try:
                    cur = os.lstat(path)
                except FileNotFoundError:
                    continue
                if (cur.st_dev, cur.st_ino) != (st.st_dev, st.st_ino):
                    continue
                last, ends_nl = _last_line(fd)
                prev = _sha(last) if last else GENESIS
                line = _seal(pub, prev, rec).encode()
                data = (b"" if ends_nl else b"\n") + line + b"\n"
                while data:
                    data = data[os.write(fd, data):]
                return _sha(line)
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
    raise UnsafePathError("audit log kept being replaced; record not written")


def _open_line(keys: tuple, line: bytes, prev: str) -> "dict | None":
    """Return the decrypted record, or None if the line is invalid. keys is
    (X25519 private key, ML-KEM private key or None): a v2 line needs both."""
    x, m = keys
    try:
        obj = json.loads(line)
        if not isinstance(obj, dict) or obj.get("v") not in (1, 2) or obj.get("prev") != prev:
            return None
        epk = base64.b64decode(obj["epk"], validate=True)
        nonce = base64.b64decode(obj["n"], validate=True)
        ct = base64.b64decode(obj["ct"], validate=True)
        ss_x = x.exchange(X25519PublicKey.from_public_bytes(epk))
        if obj["v"] == 2:
            if m is None:
                return None
            kem_ct = base64.b64decode(obj["kem"], validate=True)
            if len(kem_ct) != MLKEM_CT_LEN:
                return None
            key = _derive_hybrid(ss_x, m.decapsulate(kem_ct), epk, kem_ct,
                                 x.public_key().public_bytes(*_PUB_RAW))
        else:
            key = _derive(ss_x, epk)
        rec = json.loads(ChaCha20Poly1305(key).decrypt(nonce, ct, prev.encode()))
    except (ValueError, KeyError, TypeError, binascii.Error, InvalidTag, RecursionError):
        return None
    return rec if isinstance(rec, dict) else None


def _not_regular() -> AuditReadResult:
    return AuditReadResult([], 0, "", 0, "log is not a regular file")


_READ_LOCK_TRIES = 10
_READ_LOCK_WAIT = 0.02  # s between tries: at most ~0.2 s, then read unlocked


def _lock_shared(fd: int) -> bool:
    """Try for a shared lock so a concurrent append or rotation is not read
    half-written; never block for long: give up and read unlocked."""
    for i in range(_READ_LOCK_TRIES):
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            if i + 1 < _READ_LOCK_TRIES:
                time.sleep(_READ_LOCK_WAIT)
        except OSError:
            return False
    return False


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
            locked = _lock_shared(fd)
            try:
                with os.fdopen(fd, "rb", closefd=False) as f:
                    raw = f.read()
            finally:
                if locked:
                    fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            return _not_regular()
        finally:
            os.close(fd)
    lines = [ln for ln in raw.split(b"\n") if ln]
    keys = _private_keys(priv)
    records, prev, broken = [], GENESIS, None
    for i, ln in enumerate(lines):
        rec = _open_line(keys, ln, prev) if keys[0] is not None else None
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



def _install_new_log(src, data: bytes, how: str) -> None:
    """Write ``data`` to a temp file in the log's directory and put it at
    ``src``: ``how`` is "replace" (atomic rename over the old path) or
    "create" (hard link; FileExistsError if something appeared there)."""
    tmp = src.with_name(f".{src.name}.{os.urandom(6).hex()}.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        try:
            os.fchmod(fd, 0o600)
            while data:
                data = data[os.write(fd, data):]
            os.fsync(fd)
        finally:
            os.close(fd)
        if how == "replace":
            os.rename(tmp, src)
        else:
            os.link(tmp, src, follow_symlinks=False)
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass


def _archive_name(src, now: "float | None") -> "list":
    stem = f"{src.name}.{int(time.time() if now is None else now)}"
    return [src.with_name(f"{stem}.broken" if n == 0 else f"{stem}.{n}.broken")
            for n in range(1000)]


def _first_record(pub: bytes, reason: str) -> "tuple[bytes, str]":
    line = _seal(pub, GENESIS, {"decision": LOG_ROTATED, "reason": reason,
                                "ts": time.time()}).encode()
    return line + b"\n", _sha(line)


def rotate_log(now: "float | None" = None, pub: "bytes | None" = None) -> str:
    """Archive audit.log as ``audit.log.<unix_ts>.broken`` and start a new log
    whose first record is LOG_ROTATED (its reason names the archive).

    For a regular log this happens under the log's exclusive flock: the old
    path is hard-linked to the archive and a fully written new log is renamed
    over it before the lock is released, so the path never goes missing and
    appenders waiting on the old inode notice the swap and re-open (see
    append). A non-regular path (symlink, directory, fifo) is moved aside
    itself, never followed. Never overwrites an earlier archive. Returns the
    archive's file name, or "" when there was no log."""
    if pub is None:
        pub = read_public_key()
    if pub is None:
        raise OSError("audit public key missing")
    ensure_agent_dir()
    src = audit_log_path()
    for _attempt in range(5):
        try:
            fd = os.open(str(src), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            data, _ = _first_record(pub, "previous log was missing; new log started")
            try:
                _install_new_log(src, data, "create")
            except FileExistsError:
                continue  # an appender created it meanwhile: rotate that one
            return ""
        except OSError:
            fd = None  # symlink (ELOOP) or otherwise unopenable: move the path itself
        if fd is not None:
            try:
                regular = stat.S_ISREG(os.fstat(fd).st_mode)
                if not regular:
                    os.close(fd); fd = None
            except OSError:
                os.close(fd); fd = None
        if fd is None:
            for dst in _archive_name(src, now):
                if os.path.lexists(dst):
                    continue
                try:
                    os.link(src, dst, follow_symlinks=False)
                    os.unlink(src)
                except FileExistsError:
                    continue
                except OSError:
                    if os.path.lexists(dst):
                        continue
                    os.rename(src, dst)  # e.g. a directory: cannot be hard-linked
                data, _ = _first_record(pub, f"previous log archived as {dst.name}")
                try:
                    _install_new_log(src, data, "create")
                except FileExistsError:
                    pass  # an appender started a new regular log first; keep it
                return dst.name
            raise OSError("too many archived audit logs")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                st = os.fstat(fd)
                try:
                    cur = os.lstat(src)
                except FileNotFoundError:
                    continue
                if (cur.st_dev, cur.st_ino) != (st.st_dev, st.st_ino):
                    continue  # swapped under us: start over on the live file
                for dst in _archive_name(src, now):
                    if os.path.lexists(dst):
                        continue
                    try:
                        os.link(src, dst, follow_symlinks=False)
                    except FileExistsError:
                        continue
                    data, _ = _first_record(pub, f"previous log archived as {dst.name}")
                    _install_new_log(src, data, "replace")
                    return dst.name
                raise OSError("too many archived audit logs")
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)
    raise OSError("audit log kept changing during rotation")
