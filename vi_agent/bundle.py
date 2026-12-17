# SPDX-License-Identifier: MIT
# Copyright (c) 2026 John Robert Martinez
"""Scoped, token-keyed encrypted bundles holding only agent-flagged entries."""
import base64
import binascii
import json
import os
import re
import secrets
import stat
import struct
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .paths import bundles_dir, ensure_agent_dir, write_private

MAGIC = b"VIB1"
NONCE_LEN = 12
_ID_RE = re.compile(r"[0-9a-f]{16}")


@dataclass
class Policy:
    allow_reveal: bool
    rate_limit: int
    allowed_programs: "list[str] | None"


@dataclass
class BundleHeader:
    token_id: str
    name: str
    created: float
    expires: float
    policy: Policy


class InvalidToken(Exception):
    pass


class BundleExpired(Exception):
    pass


def make_token() -> "tuple[str, str, bytes]":
    token_id = secrets.token_hex(8)
    secret = secrets.token_bytes(32)
    b32 = base64.b32encode(secret).decode("ascii").rstrip("=")
    return f"vit_{token_id}_{b32}", token_id, secret


def parse_token(token: str) -> "tuple[str, bytes]":
    if not isinstance(token, str):
        raise InvalidToken("malformed token")
    parts = token.split("_")
    if len(parts) != 3 or parts[0] != "vit":
        raise InvalidToken("malformed token")
    token_id, b32 = parts[1], parts[2]
    if not _ID_RE.fullmatch(token_id):
        raise InvalidToken("malformed token")
    try:
        secret = base64.b32decode(b32 + "=" * (-len(b32) % 8))
    except (binascii.Error, ValueError):
        raise InvalidToken("malformed token")
    if len(secret) != 32:
        raise InvalidToken("malformed token")
    return token_id, secret


def bundle_path(token_id: str) -> Path:
    return bundles_dir() / f"{token_id}.bundle"


def _keys(secret: bytes, token_id: str) -> "tuple[bytes, bytes]":
    okm = HKDF(
        algorithm=hashes.SHA256(), length=64,
        salt=token_id.encode(), info=b"vault-invaders-bundle-v1",
    ).derive(secret)
    return okm[:32], okm[32:]


def _seal(header: BundleHeader, entries: "list[dict]", secret: bytes) -> bytes:
    hdr = json.dumps(asdict(header), sort_keys=True).encode("utf-8")
    aad = MAGIC + struct.pack(">I", len(hdr)) + hdr
    key_aes, key_cha = _keys(secret, header.token_id)
    n1, n2 = os.urandom(NONCE_LEN), os.urandom(NONCE_LEN)
    ct1 = AESGCM(key_aes).encrypt(n1, json.dumps(entries).encode("utf-8"), aad)
    ct2 = ChaCha20Poly1305(key_cha).encrypt(n2, ct1, aad)
    return aad + n1 + n2 + ct2


def write_bundle(header: BundleHeader, entries: "list[dict]", secret: bytes) -> Path:
    ensure_agent_dir()
    path = bundle_path(header.token_id)
    write_private(path, _seal(header, entries, secret))
    return path


def replace_bundle(header: BundleHeader, entries: "list[dict]", secret: bytes,
                   before_commit=None) -> Path:
    """Rewrite an existing token's bundle atomically: a server opening it at
    any moment sees either the old bundle or the new one, never a torn file.
    before_commit() runs once the new bundle is on disk but not yet live; if
    it raises, the old bundle stays and the exception propagates."""
    ensure_agent_dir()
    path = bundle_path(header.token_id)
    tmp = path.with_name(f"{path.name}.{secrets.token_hex(6)}.tmp")
    try:
        write_private(tmp, _seal(header, entries, secret))
        if before_commit is not None:
            before_commit()
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    return path


def open_bundle(token: str, now: "float | None" = None) -> "tuple[BundleHeader, list[dict]]":
    token_id, secret = parse_token(token)
    try:
        raw = bundle_path(token_id).read_bytes()
    except OSError:
        raise InvalidToken("invalid token")
    try:
        if len(raw) < 8 or raw[:4] != MAGIC:
            raise InvalidToken("invalid token")
        (hlen,) = struct.unpack(">I", raw[4:8])
        if len(raw) < 8 + hlen + 2 * NONCE_LEN:
            raise InvalidToken("invalid token")
        aad = raw[:8 + hlen]
        off = 8 + hlen
        n1 = raw[off:off + NONCE_LEN]
        n2 = raw[off + NONCE_LEN:off + 2 * NONCE_LEN]
        ct2 = raw[off + 2 * NONCE_LEN:]
        key_aes, key_cha = _keys(secret, token_id)
        ct1 = ChaCha20Poly1305(key_cha).decrypt(n2, ct2, aad)
        plaintext = AESGCM(key_aes).decrypt(n1, ct1, aad)
        h = json.loads(aad[8:].decode("utf-8"))
        entries = json.loads(plaintext.decode("utf-8"))
        header = BundleHeader(
            h["token_id"], h["name"], h["created"], h["expires"], Policy(**h["policy"]),
        )
    except (InvalidTag, ValueError, KeyError, TypeError, struct.error):
        raise InvalidToken("invalid token")
    if header.token_id != token_id:
        raise InvalidToken("invalid token")
    if (time.time() if now is None else now) > header.expires:
        raise BundleExpired("token expired")
    return header, entries


def delete_bundle(token_id: str) -> bool:
    if not _ID_RE.fullmatch(token_id):
        return False
    path = bundle_path(token_id)
    try:
        fd = os.open(str(path), os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return False
    except OSError:
        # Symlink (ELOOP) or otherwise unopenable: remove the path itself only.
        if path.is_dir() and not path.is_symlink():
            return False
        try:
            path.unlink()
        except FileNotFoundError:
            return False
        except OSError:
            return False
        return True
    try:
        st = os.fstat(fd)
        if stat.S_ISREG(st.st_mode):
            os.write(fd, b"\0" * st.st_size)
            os.fsync(fd)
    finally:
        os.close(fd)
    path.unlink()
    return True
