#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 John Robert Martinez
"""
╔══════════════════════════════════════════════════════════════╗
║               V A U L T   I N V A D E R S                   ║
║     Quantum-Hardened Encrypted Password Manager TUI          ║
║                                                              ║
║  Encryption stack:                                           ║
║   ┌─ Argon2id KDF (memory-hard, quantum-resistant)           ║
║   ├─ SHAKE-256 key expansion (SHA-3 sponge, post-quantum)    ║
║   ├─ AES-256-GCM  (layer 1 — 128-bit post-quantum security) ║
║   └─ ChaCha20-Poly1305 (layer 2 — defense in depth)         ║
║  Agent audit log: hybrid X25519 + ML-KEM-1024 (FIPS 203)     ║
╚══════════════════════════════════════════════════════════════╝

Usage:
  python3 vault_invaders.py

Dependencies:
  pip3 install cryptography argon2-cffi

Add to .zshrc:
  alias vault='python3 ~/vault_invaders.py'
"""

import curses
import json
import os
import queue
import sys
import time
import hashlib
import base64
import subprocess
import random
import math
import threading
import ctypes
import secrets
import shlex
import string
import textwrap
from pathlib import Path

# Must stay 3.9-parsable up to here: stock macOS python3 is 3.9.
if sys.version_info < (3, 10):
    print("Vault Invaders now needs Python 3.10+. Re-run install.sh to rebuild its virtualenv.",
          file=sys.stderr)
    sys.exit(1)

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
except ImportError:
    print("\n  ⚠  pip3 install cryptography\n")
    sys.exit(1)

try:
    from argon2.low_level import hash_secret_raw, Type
except ImportError:
    print("\n  ⚠  pip3 install argon2-cffi\n")
    sys.exit(1)

try:  # the audit log needs ML-KEM (cryptography 51+); older virtualenvs must upgrade
    import cryptography.hazmat.primitives.asymmetric.mlkem  # noqa: F401
except ImportError:
    print("Vault Invaders needs cryptography 51 or newer (for ML-KEM). Re-run install.sh to upgrade its virtualenv.", file=sys.stderr)
    sys.exit(1)

# vi_agent needs cryptography, so it comes after the friendly hints above.
from vi_agent.bundle import bundle_path
from vi_agent.paths import UnsafePathError, agent_state_path, ensure_agent_dir, socket_path
from vi_agent.tokens import (
    BUNDLE_KEYS, TTL_CHOICES, IssueError, RevokeError, issue_token, resolve_allowlist, revoke_all,
    revoke_token, token_status, update_token,
)
from vi_agent.audit import generate_keypair, write_public_key
from vi_agent import audit as agent_audit
from vi_agent.allowlist import resolve_program
from vi_agent.entries import AmbiguousEntry, EntryNotFound, find_entry, list_matching
from vi_agent.ipc import AgentSocketServer, AlreadyRunning
from vi_agent.runner import ALLOWED_FIELDS

# ── Secure memory utilities ────────────────────────────────────────────
def secure_zero(obj):
    """Zero out a bytearray to prevent sensitive data lingering in RAM."""
    if isinstance(obj, bytearray) and len(obj) > 0:
        ctypes.memset((ctypes.c_char * len(obj)).from_buffer(obj), 0, len(obj))

def secure_mlock(obj):
    """Lock memory pages to prevent swapping to disk."""
    if not isinstance(obj, bytearray) or len(obj) == 0:
        return
    try:
        libname = "libc.dylib" if sys.platform == "darwin" else "libc.so.6"
        libc = ctypes.CDLL(libname)
        buf = (ctypes.c_char * len(obj)).from_buffer(obj)
        libc.mlock(buf, len(obj))
    except Exception:
        pass

def secure_munlock(obj):
    """Unlock memory pages after zeroing."""
    if not isinstance(obj, bytearray) or len(obj) == 0:
        return
    try:
        libname = "libc.dylib" if sys.platform == "darwin" else "libc.so.6"
        libc = ctypes.CDLL(libname)
        buf = (ctypes.c_char * len(obj)).from_buffer(obj)
        libc.munlock(buf, len(obj))
    except Exception:
        pass

def make_session_key() -> bytearray:
    """Generate a random 32-byte session key for fast in-memory encryption."""
    key = bytearray(os.urandom(32))
    secure_mlock(key)
    return key

def encrypt_entry_fast(entry: dict, session_key: bytes) -> bytes:
    """Encrypt a single entry with AES-256-GCM using the session key (no KDF)."""
    nonce = os.urandom(12)
    plaintext = json.dumps(entry, ensure_ascii=False).encode("utf-8")
    ct = AESGCM(bytes(session_key)).encrypt(nonce, plaintext, None)
    return nonce + ct

def decrypt_entry_fast(blob: bytes, session_key: bytes) -> dict:
    """Decrypt a single entry with AES-256-GCM using the session key (no KDF)."""
    nonce = blob[:12]
    ct = blob[12:]
    plaintext = AESGCM(bytes(session_key)).decrypt(nonce, ct, None)
    return json.loads(plaintext.decode("utf-8"))

# ── Config file ─────────────────────────────────────────────────────────
_VI_HOME = os.environ.get("VAULT_INVADERS_HOME")
if _VI_HOME:
    # Relocated state dir (used by tests so they never touch the real vault).
    _VI_HOME_PATH = Path(_VI_HOME)
    if _VI_HOME_PATH.is_symlink():
        sys.exit(f"vault_invaders: refusing to use symlinked VAULT_INVADERS_HOME: {_VI_HOME_PATH}")
    _VI_HOME_PATH.mkdir(mode=0o700, parents=True, exist_ok=True)
    _VI_HOME_PATH.chmod(0o700)
    CONFIG_PATH = _VI_HOME_PATH / "vault_invaders.conf"
    DEFAULT_VAULT = _VI_HOME_PATH / "vault_invaders.enc"
    LOCKOUT_PATH = _VI_HOME_PATH / "vault_invaders.lock"
else:
    CONFIG_PATH = Path.home() / ".vault_invaders.conf"
    DEFAULT_VAULT = Path.home() / ".vault_invaders.enc"
    LOCKOUT_PATH = Path.home() / ".vault_invaders.lock"

def load_config() -> dict:
    defaults = {"vault_path": str(DEFAULT_VAULT)}
    if CONFIG_PATH.exists():
        try:
            cfg = json.loads(CONFIG_PATH.read_text())
            defaults.update(cfg)
        except Exception:
            pass
    return defaults

def save_config(cfg: dict):
    CONFIG_PATH.write_text(json.dumps(cfg, indent=2))
    CONFIG_PATH.chmod(0o600)

def get_vault_path() -> Path:
    return Path(load_config()["vault_path"])

def load_lockout() -> tuple:
    try:
        data = json.loads(LOCKOUT_PATH.read_text())
        return data.get("attempts", 0), data.get("until", 0)
    except Exception:
        return 0, 0

def save_lockout(attempts: int, until: float):
    LOCKOUT_PATH.write_text(json.dumps({"attempts": attempts, "until": until}))
    LOCKOUT_PATH.chmod(0o600)

def clear_lockout():
    LOCKOUT_PATH.unlink(missing_ok=True)

# ── Crypto constants ────────────────────────────────────────────────────
SALT_LEN = 32
NONCE_GCM = 12
NONCE_CHA = 12
KEY_LEN = 32
ARGON2_TIME = 4
ARGON2_MEM = 256 * 1024  # 256 MB
ARGON2_PARALLEL = 2

VAULT_VERSION = b'\x02'  # v2 = quantum-hardened

# ── Quantum-Hardened Crypto ─────────────────────────────────────────────
def derive_master_key(password: str, salt: bytes) -> bytes:
    raw = hash_secret_raw(
        secret=password.encode(), salt=salt,
        time_cost=ARGON2_TIME, memory_cost=ARGON2_MEM,
        parallelism=ARGON2_PARALLEL, hash_len=64, type=Type.ID,
    )
    shake = hashlib.shake_256(salt + raw + b"vault-invaders-quantum-v2")
    return shake.digest(64)

def encrypt_vault(data: list, password: str) -> bytes:
    salt = os.urandom(SALT_LEN)
    master = derive_master_key(password, salt)
    key_aes, key_cha = master[:32], master[32:]
    nonce1 = os.urandom(NONCE_GCM)
    nonce2 = os.urandom(NONCE_CHA)
    plaintext = json.dumps(data, ensure_ascii=False).encode("utf-8")
    ct1 = AESGCM(key_aes).encrypt(nonce1, plaintext, salt)
    ct2 = ChaCha20Poly1305(key_cha).encrypt(nonce2, ct1, salt)
    blob = VAULT_VERSION + salt + nonce1 + nonce2 + ct2
    return base64.b64encode(blob)

def decrypt_vault(blob: bytes, password: str) -> list:
    raw = base64.b64decode(blob)
    ver = raw[0:1]
    if ver == VAULT_VERSION:
        off = 1
        salt = raw[off:off+SALT_LEN]; off += SALT_LEN
        nonce1 = raw[off:off+NONCE_GCM]; off += NONCE_GCM
        nonce2 = raw[off:off+NONCE_CHA]; off += NONCE_CHA
        ct2 = raw[off:]
        master = derive_master_key(password, salt)
        key_aes, key_cha = master[:32], master[32:]
        ct1 = ChaCha20Poly1305(key_cha).decrypt(nonce2, ct2, salt)
        plaintext = AESGCM(key_aes).decrypt(nonce1, ct1, salt)
        return json.loads(plaintext.decode("utf-8"))
    else:
        # Legacy v1 — decrypt then auto-upgrade to v2
        salt = raw[:16]; nonce = raw[16:28]; ct = raw[28:]
        key = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000, dklen=32)
        pt = AESGCM(key).decrypt(nonce, ct, None)
        entries = json.loads(pt.decode())
        # Auto-upgrade to v2 format
        save_vault(entries, password)
        return entries

# ── Agent state (encrypted with the master password) ────────────────────
def load_agent_state(master_pw: str) -> dict:
    """Load the encrypted agent state, or return a fresh one if none exists.

    State: {"audit_private_key": b64, "tokens": [...], "audit_head": {...}}.
    audit_private_key is a hybrid X25519 + ML-KEM-1024 key (96 bytes), or a
    legacy X25519 key (32 bytes) that VaultApp upgrades on first use.
    A fresh state generates a new audit keypair and writes the public key
    (audit.pub). If the state file is missing but audit.pub exists, audit.pub
    is overwritten: the old audit log becomes unreadable, which is acceptable
    since it means the state was deleted. If the state file EXISTS but cannot
    be decrypted (wrong password / corruption) we raise and never regenerate
    keys, which would orphan the audit log. The fresh state is not written
    to disk here; callers persist it via save_agent_state.
    """
    sp = agent_state_path()
    if not sp.exists() and not sp.is_symlink():
        priv, pub = generate_keypair()
        write_public_key(pub)
        return {"audit_private_key": base64.b64encode(priv).decode("ascii"),
                "tokens": [], "audit_head": {"count": 0, "hash": ""}}
    fd = os.open(str(sp), os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as f:
        blob = f.read()
    # Never let decrypt_vault's legacy v1 branch run (it would save_vault()).
    if base64.b64decode(blob)[0:1] != VAULT_VERSION:
        raise ValueError("unsupported agent state version")
    state = decrypt_vault(blob, master_pw)
    if not isinstance(state, dict):
        raise ValueError("corrupt agent state")
    return state

def save_agent_state(state: dict, master_pw: str) -> None:
    """Atomically write the encrypted agent state (temp file + fsync + replace)."""
    ensure_agent_dir()
    sp = agent_state_path()
    blob = encrypt_vault(state, master_pw)
    tmp = sp.with_name(f"{sp.name}.{os.urandom(6).hex()}.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            fd = -1
            f.write(blob)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, sp)
    except BaseException:
        if fd != -1:
            os.close(fd)
        try:
            tmp.unlink()
        except OSError:
            pass
        raise

def toggle_agent_access(form: dict) -> bool:
    """Flip the agent_access flag in a form dict; returns the new value."""
    form["agent_access"] = form.get("agent_access") is not True
    return form["agent_access"]

# ── Agent access settings (config keys; all default off) ─────────────────
AGENT_DEFAULTS = {
    "agent_interactive": False,
    "agent_unattended": False,
    "agent_allow_reveal": False,
    "agent_rate_limit": 10,
    "agent_approval_timeout": 60,
    "agent_restrict_commands": True,
    "agent_default_programs": [],
}
RATE_LIMIT_CHOICES = [5, 10, 30, 60, 0]  # 0 = unlimited
TIMEOUT_CHOICES = [30, 60, 120]
TTL_KEYS = list(TTL_CHOICES)
ANY_PROGRAM_LABEL = "ANY (no shells/interpreters)"
ALLOWLIST_WARNING = "⚠ The agent picks the args: allow only programs safe with any argv"
AGENT_SCRIPT = str(Path(__file__).resolve().parent / "vault_agent.py")
# Rows of the Agent Access screen, in display order.
AGENT_ROWS = ["agent_interactive", "agent_unattended", "agent_allow_reveal",
              "agent_rate_limit", "agent_approval_timeout", "agent_restrict_commands",
              "agent_default_programs", "issue"]
AGENT_ROW_LABELS = {
    "agent_interactive": "Interactive mode", "agent_unattended": "Unattended mode",
    "agent_allow_reveal": "Allow raw reveal", "agent_rate_limit": "Rate limit",
    "agent_approval_timeout": "Approval timeout", "agent_restrict_commands": "Restrict commands",
    "agent_default_programs": "Default programs", "issue": "[ISSUE TOKEN]",
}

def agent_settings(cfg: dict) -> dict:
    """AGENT_DEFAULTS overlaid with cfg (defaults' lists are copied, never shared)."""
    s = {k: (list(v) if isinstance(v, list) else v) for k, v in AGENT_DEFAULTS.items()}
    s.update(cfg)
    return s

def agent_flag(settings: dict, key: str) -> bool:
    """Read a boolean agent setting strictly: anything but a real bool falls back
    to the safe value (off; on for restrict_commands)."""
    if key == "agent_restrict_commands":
        return settings.get(key) is not False
    return settings.get(key) is True

def _choice(value, choices, default):
    # bool is an int (False == 0 == "unlimited"): never accept one as a choice.
    return value if value in choices and not isinstance(value, bool) else default

# Entry fields in the [i] info pop-up, in order. "shared" = copied into a token's bundle.
_INFO_FIELDS = [("SYSTEM", "system", True), ("USERNAME", "username", True),
                ("PASSWORD", "password", True), ("ENVIRONMENT", "env", True),
                ("TAG", "tag", False), ("HOSTNAME", "hostname", False), ("PORT", "port", False),
                ("URL", "url", False), ("DESCRIPTION", "description", False), ("NOTES", "notes", False)]

def entry_info_lines(e: dict, show_password: bool) -> "list[tuple[str, str, bool]]":
    """(label, value, shared with agents) for every field of an entry. The
    first four always appear; optional fields only when set. The password is
    masked (fixed width, so its length is not shown) unless show_password."""
    out = []
    for label, key, always in _INFO_FIELDS:
        val = e.get(key)
        if key == "env" and not val:
            val = "DEV"
        val = "" if val is None else str(val)
        if not val and not always:
            continue
        if key == "password" and not show_password:
            val = "••••••••" if val else ""
        out.append((label, val, key in BUNDLE_KEYS))
    return out

def rate_limit_label(n: int) -> str:
    return "unlimited" if n == 0 else f"{n} req/min"

def parse_programs(text: str) -> "list[str]":
    """Comma-separated program list -> stripped, de-duplicated, non-empty names."""
    out = []
    for p in text.split(","):
        p = p.strip()
        if p and p not in out:
            out.append(p)
    return out

def flagged_entry_indices(index: list) -> "list[int]":
    """Indices of entries flagged for agent access (the only ones a bundle may hold)."""
    return [i for i, e in enumerate(index) if e.get("agent_access") is True]

def issue_policy(settings: dict, resolved_programs: "list[str] | None") -> dict:
    """issue_token keyword args from the settings. programs=None means unrestricted."""
    return {
        "allow_reveal": agent_flag(settings, "agent_allow_reveal"),
        "rate_limit": _choice(settings.get("agent_rate_limit"), RATE_LIMIT_CHOICES,
                              AGENT_DEFAULTS["agent_rate_limit"]),
        "programs": list(resolved_programs or []) if agent_flag(settings, "agent_restrict_commands") else None,
    }

def agent_setup_line(token: str, python: "str | None" = None, script: "str | None" = None) -> str:
    """The command that registers the MCP server with Claude Code for this token."""
    python = sys.executable if python is None else python
    script = AGENT_SCRIPT if script is None else script
    return (f"claude mcp add vault-invaders -e VAULT_INVADERS_TOKEN={shlex.quote(token)} -- "
            f"{shlex.quote(python)} {shlex.quote(script)}")

def cycle_choice(choices: list, current, step: int):
    """Next/previous value in choices (wrapping); an unknown value restarts at the first."""
    if current not in choices:
        return choices[0]
    return choices[(choices.index(current) + step) % len(choices)]

def format_countdown(seconds: float) -> str:
    secs = max(0, int(seconds))
    d, rem = divmod(secs, 86400)
    h, rem = divmod(rem, 3600)
    m = rem // 60
    if d:
        return f"{d}d {h:02d}h"
    if h:
        return f"{h}h {m:02d}m"
    return f"{m}m"

def active_tokens(state: "dict | None", now: "float | None" = None) -> "list[dict]":
    """The active token records, in issue order (the ACTIVE TOKENS list)."""
    if state is None:
        return []
    now = time.time() if now is None else now
    return [r for r in state.get("tokens", []) if token_status(r, now) == "active"]

def active_token_rows(state: dict, now: "float | None" = None) -> "list[tuple[str, str, bool]]":
    """(name, time left, unrestricted) for each active token."""
    now = time.time() if now is None else now
    return [(str(r.get("name", "")), format_countdown(r["expires"] - now),
             r.get("allowed_programs") is None)
            for r in active_tokens(state, now)]

def _safe_text(text) -> str:
    """Untrusted text (from an agent) made safe to draw: no control characters."""
    return "".join(c if c.isprintable() else "?" for c in str(text))

def _ascii_text(text) -> str:
    """Untrusted text made safe to draw AND measure: no control characters,
    and every non-ASCII character shown as \\uXXXX / \\UXXXXXXXX. Wide (2-column)
    and zero-width characters otherwise make len() disagree with what the
    terminal draws, so wrapping by len() could clip part of a command off
    screen while reporting that everything was shown."""
    return "".join(c if c.isascii() else
                   (f"\\u{ord(c):04x}" if ord(c) <= 0xFFFF else f"\\U{ord(c):08x}")
                   for c in _safe_text(text))

def ellipsize(text: str, width: int) -> str:
    """Cut text to width columns, marking the cut with an ellipsis."""
    width = max(1, width)
    return text if len(text) <= width else text[:width - 1] + "…"

def wrap_fixed(text: str, width: int) -> "list[str]":
    width = max(1, width)
    return [text[i:i + width] for i in range(0, len(text), width)] or [""]

def fit_wrapped(blocks: "list[tuple[str, str]]", width: int,
                max_rows: int) -> "tuple[list[str], int]":
    """Wrap each (prefix, text) block to `width` columns, continuation rows
    indented under the prefix. Returns (rows, hidden): every row when they all
    fit in max_rows (hidden == 0); otherwise the first max_rows - 1 rows, one
    row left for an overflow notice, and hidden = characters of text not shown."""
    rows, sizes = [], []
    for prefix, text in blocks:
        chunks = wrap_fixed(text, width - len(prefix))
        pad = " " * len(prefix)
        rows += [(prefix if i == 0 else pad) + c for i, c in enumerate(chunks)]
        sizes += [len(c) for c in chunks]
    if len(rows) <= max_rows:
        return rows, 0
    keep = max(0, max_rows - 1)
    return rows[:keep], sum(sizes[keep:])

def agent_command_blocks(m) -> "list[tuple[str, str]]":
    """The program and argv of a request, made safe to draw."""
    return [("  program: ", _ascii_text(m.program or "?")),
            ("  $ ", _ascii_text(shlex.join(m.argv or [])))]

def agent_modal_layout(m, queued: int, armed: bool, viewed: bool, h: int, w: int,
                       nudged: bool = False) -> "tuple[int, list[tuple[str, str]], int]":
    """Approval modal content: (box width, [(text, style)], hidden chars).
    The command is wrapped over as many rows as the screen allows; when some
    of it still cannot be shown, hidden > 0 and allowing needs a [V] view."""
    bw = max(20, min(w - 2, 66))
    tw = bw - 4  # text width inside the borders
    reveal = m.tool == "get_secret"
    e = m.entry
    target = f"{e.get('system', '')} / {e.get('username', '')}"
    if e.get("env") is not None:
        target += f"  [{e.get('env')}]"
    head = [(f"{_ascii_text(m.client)} (pid {m.pid}) wants:", "green")]
    if reveal:
        head.append(("  ⚠ REVEAL RAW SECRET", "alert"))
    head.append((f"  {m.tool}  {target}", "alert" if reveal else "cyan"))
    tail = [(f"  fields: {', '.join(m.fields)}", "dim")]
    if queued:
        tail.append((f"  +{queued} more waiting", "dim"))
    tail.append(("", "plain"))
    head = [(ellipsize(_safe_text(t), tw), st) for t, st in head]
    tail = [(ellipsize(_safe_text(t), tw), st) for t, st in tail]
    cmd, hidden = [], 0
    if not reveal:
        room = max(1, h - 2 - len(head) - len(tail) - 1)  # 2 borders, 1 options row
        rows, hidden = fit_wrapped(agent_command_blocks(m), tw, room)
        cmd = [(r, "green") for r in rows]
        if hidden:
            cmd.append((ellipsize(f"  … +{hidden} more chars — press [V] to view all", tw), "warn"))
    if reveal:
        opts = "[1] Allow once  [3] Deny  [L] Lock"
    elif hidden and not viewed:
        opts = ("Allow needs [V] first: view it all  [3] Deny  [L] Lock" if nudged
                else "[V] View all (needed to allow)  [3] Deny  [L] Lock")
    else:
        opts = "[1] Allow once  [2] Allow for session  [3] Deny  [L] Lock"
    style = "warn" if nudged and hidden and not viewed else "opts" if armed else "dim"
    lines = head + cmd + tail + [(ellipsize(opts, tw), style)]
    return bw, lines, hidden

# ── Audit view helpers (pure; records come from the decrypted audit log) ──
# Records are untrusted: anyone holding audit.pub can append a well-formed one,
# so every field may be any JSON type and is sanitised before it is drawn.
AUDIT_DENIED_CLASS = frozenset({
    agent_audit.DENIED, agent_audit.TIMEOUT, agent_audit.RATE_LIMITED,
    agent_audit.NOT_ALLOWED, agent_audit.EXPIRED, agent_audit.INVALID_TOKEN,
    agent_audit.LOCKED})
AUDIT_ALLOWED_CLASS = frozenset({agent_audit.ALLOWED_ONCE, agent_audit.ALLOWED_SESSION})
AUDIT_DIM_CLASS = frozenset({agent_audit.LISTED, agent_audit.COMPLETED})
# Bookkeeping, not agent requests: not counted as "requests today".
AUDIT_NOT_REQUESTS = frozenset({agent_audit.COMPLETED, agent_audit.ISSUED, agent_audit.UPDATED,
                                agent_audit.REVOKED, agent_audit.LOG_ROTATED})
AUDIT_MODES = ["interactive", "unattended"]

def _rec_str(rec: dict, key: str) -> str:
    v = rec.get(key)
    return "" if v is None else str(v)

def _rec_ts(rec: dict) -> "float | None":
    v = rec.get("ts")
    if isinstance(v, bool) or not isinstance(v, (int, float)) or v != v:
        return None
    return float(v)

def filter_audit(records: "list[dict]", agent: "str | None", entry: "str | None",
                 decision: "str | None", mode: "str | None") -> "list[dict]":
    """Records matching every given filter; entry is a case-insensitive
    substring of the record's system."""
    needle = (entry or "").lower()
    out = []
    for r in records:
        if agent is not None and _rec_str(r, "client") != agent:
            continue
        if needle and needle not in _rec_str(r, "system").lower():
            continue
        if decision is not None and _rec_str(r, "decision") != decision:
            continue
        if mode is not None and _rec_str(r, "mode") != mode:
            continue
        out.append(r)
    return out

def audit_summary(records: "list[dict]", now: float) -> str:
    lt = time.localtime(now)
    midnight = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1))
    agents = {_rec_str(r, "client") for r in records if _rec_str(r, "client")}
    today = [r for r in records
             if (_rec_ts(r) or -1) >= midnight and _rec_str(r, "decision") not in AUDIT_NOT_REQUESTS]
    denied = sum(1 for r in today if _rec_str(r, "decision") in AUDIT_DENIED_CLASS)
    return f"{len(agents)} agents · {len(today)} requests today · {denied} denied"

def decision_class(decision) -> str:
    """'allowed' (green), 'denied' (red), 'dim' or 'other'."""
    d = "" if decision is None else str(decision)
    if d in AUDIT_ALLOWED_CLASS:
        return "allowed"
    if d in AUDIT_DENIED_CLASS:
        return "denied"
    if d in AUDIT_DIM_CLASS:
        return "dim"
    return "other"

def _audit_time(rec: dict) -> str:
    ts = _rec_ts(rec)
    if ts is None:
        return "??-?? ??:??:??"
    try:
        return time.strftime("%m-%d %H:%M:%S", time.localtime(ts))
    except (OverflowError, OSError, ValueError):
        return "??-?? ??:??:??"

def _audit_target(rec: dict) -> str:
    t = f"{_rec_str(rec, 'system')}/{_rec_str(rec, 'username')}".strip("/")
    if rec.get("env") is not None:
        t += f" [{_rec_str(rec, 'env')}]"
    return t

def audit_row(rec: dict) -> str:
    """One event-list line: time, agent, entry, tool, decision (sanitised)."""
    return _safe_text(f"{_audit_time(rec)}  {ellipsize(_rec_str(rec, 'client') or '-', 18):<18}  "
                      f"{ellipsize(_audit_target(rec) or '-', 28):<28}  "
                      f"{ellipsize(_rec_str(rec, 'tool') or '-', 16):<16}  "
                      f"{_rec_str(rec, 'decision')}")

_RACE_KEYS = ("client", "pid", "tool", "system", "username", "env", "argv", "program")

def lost_race(records: "list[dict]", i: int) -> bool:
    """True when records[i] is an approval immediately followed by a timeout
    for the same request: the approval lost the race and nothing was sent."""
    if not 0 <= i < len(records) - 1:
        return False
    a, b = records[i], records[i + 1]
    return (_rec_str(a, "decision") in AUDIT_ALLOWED_CLASS
            and _rec_str(b, "decision") == agent_audit.TIMEOUT
            and all(a.get(k) == b.get(k) for k in _RACE_KEYS))

def audit_detail_lines(rec: dict, lost: bool) -> "list[str]":
    """Every field of a record as 'key: value' lines (sanitised, unwrapped)."""
    lines = []
    for k in rec:
        v = rec[k]
        if k == "ts" and _rec_ts(rec) is not None:
            shown = f"{_audit_time(rec)}  ({v})"
        elif k == "argv" and isinstance(v, list) and all(isinstance(a, str) for a in v):
            shown = shlex.join(v)
        elif isinstance(v, (dict, list)):
            shown = json.dumps(v, ensure_ascii=False)
        else:
            shown = "" if v is None else str(v)
        label = "client (unverified)" if k == "client" else str(k)
        lines.append(_safe_text(f"{label}: {shown}"))
    if lost:
        lines.append("")
        lines.append("Note: the approval lost the race to the timeout recorded right after it;"
                     " nothing was sent to the agent.")
    return lines

def audit_banners(result) -> "list[str]":
    """Separate alarms for a broken chain and for the head tripwire."""
    out = []
    if result.broken_at is not None:
        out.append(f"⚠ AUDIT LOG TAMPERED AT ENTRY {result.broken_at + 1}")
    if result.tripwire:
        extra = "" if result.tripwire == "log truncated or replaced" else f" ({_safe_text(result.tripwire)})"
        out.append(f"⚠ AUDIT LOG TRUNCATED OR REPLACED{extra}")
    return out

def audit_token_rows(state: dict, now: "float | None" = None) -> "list[dict]":
    """Tokens panel rows: id, name, status, expiry, entries, programs."""
    now = time.time() if now is None else now
    rows = []
    for r in state.get("tokens", []):
        status = token_status(r, now)
        exp = r.get("expires", 0)
        expiry = (f"in {format_countdown(exp - now)}" if status == "active"
                  else time.strftime("%Y-%m-%d %H:%M", time.localtime(exp)))
        ents = ", ".join(f"{e.get('system', '')}/{e.get('username', '')}"
                         + (f" [{e['env']}]" if e.get("env") else "")
                         for e in r.get("entries", []))
        progs = r.get("allowed_programs")
        rows.append({"id": r.get("id"), "name": _safe_text(r.get("name", "")), "status": status,
                     "expiry": expiry, "entries": _safe_text(ents) or "-",
                     "programs": "UNRESTRICTED" if progs is None
                     else ANY_PROGRAM_LABEL if not progs
                     else _safe_text(", ".join(os.path.basename(p) for p in progs))})
    return rows

def save_vault(entries: list, password: str):
    vp = get_vault_path()
    vp.write_bytes(encrypt_vault(entries, password))
    vp.chmod(0o600)

def load_vault_data(password: str) -> list:
    return decrypt_vault(get_vault_path().read_bytes(), password)

# ── Clipboard ───────────────────────────────────────────────────────────
def copy_to_clipboard(text: str) -> bool:
    try:
        if sys.platform == "darwin":
            subprocess.run(["pbcopy"], input=text.encode(), check=True)
        elif sys.platform.startswith("linux"):
            for cmd in [["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"], ["wl-copy"]]:
                try:
                    subprocess.run(cmd, input=text.encode(), check=True)
                    return True
                except FileNotFoundError:
                    continue
            return False
        else:
            return False
        return True
    except Exception:
        return False

_clip_lock = threading.Lock()
_clip_pending: set = set()  # delayed clears not yet run

def clear_clipboard_now() -> None:
    """Empty the clipboard (best effort, never raises)."""
    try:
        if sys.platform == "darwin":
            subprocess.run(["pbcopy"], input=b"", check=True, timeout=2)
        elif sys.platform.startswith("linux"):
            for cmd in [["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"], ["wl-copy", "--clear"]]:
                try:
                    subprocess.run(cmd, input=b"", check=True, timeout=2)
                    return
                except FileNotFoundError:
                    continue
    except Exception:
        pass

def clear_clipboard_after(seconds: int = 15):
    """Clear clipboard after a delay (runs in background thread)."""
    ticket = object()
    with _clip_lock:
        _clip_pending.add(ticket)
    def _clear():
        time.sleep(seconds)
        clear_clipboard_now()
        with _clip_lock:
            _clip_pending.discard(ticket)
    threading.Thread(target=_clear, daemon=True).start()

def clear_pending_clipboard() -> bool:
    """Run any pending delayed clear now (lock/quit). True if one was pending."""
    with _clip_lock:
        pending = bool(_clip_pending)
        _clip_pending.clear()
    if pending:
        clear_clipboard_now()
    return pending

MAX_PASTE = 1 << 20  # 1 MiB: plenty for notes, bounds a runaway paste

def sanitize_paste(text: str) -> str:
    """Normalise pasted text for the notes editor: \\r\\n and \\r become \\n,
    tabs become 4 spaces, other control characters are dropped."""
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\t", "    ")
    return "".join(ch for ch in text
                   if ch == "\n" or (ord(ch) >= 32 and not 0x7F <= ord(ch) <= 0x9F))

def insert_text(lines: list, cy: int, cx: int, text: str) -> tuple:
    """Insert (possibly multi-line) text at (cy, cx) in place; return new (cy, cx)."""
    parts = text.split("\n")
    head, tail = lines[cy][:cx], lines[cy][cx:]
    if len(parts) == 1:
        lines[cy] = head + parts[0] + tail
        return cy, cx + len(parts[0])
    lines[cy] = head + parts[0]
    lines[cy + 1:cy + 1] = parts[1:-1] + [parts[-1] + tail]
    return cy + len(parts) - 1, len(parts[-1])

def read_from_clipboard() -> str:
    try:
        if sys.platform == "darwin":
            r = subprocess.run(["pbpaste"], capture_output=True, check=True)
            return r.stdout.decode("utf-8", errors="replace")
        elif sys.platform.startswith("linux"):
            for cmd in [["xclip", "-selection", "clipboard", "-o"], ["xsel", "--clipboard", "--output"], ["wl-paste"]]:
                try:
                    r = subprocess.run(cmd, capture_output=True, check=True)
                    return r.stdout.decode("utf-8", errors="replace")
                except FileNotFoundError:
                    continue
        return ""
    except Exception:
        return ""

# ── Fuzzy match ─────────────────────────────────────────────────────────
def fuzzy_match(needle: str, haystack: str) -> bool:
    n, h, j = needle.lower(), haystack.lower(), 0
    for ch in h:
        if j < len(n) and ch == n[j]:
            j += 1
    return j == len(n)

# ── Sprites ─────────────────────────────────────────────────────────────
INVADER_1 = [
    "  ▀▄   ▄▀  ", " ▄█▀███▀█▄ ", "█▀███████▀█",
    "█ █▀▀▀▀▀█ █", "   ▀▀ ▀▀   ",
]
INVADER_SM = ["▄▀ ▀▄", "██▀██", " ▀ ▀ "]

ALIEN_LOGO = [
    "    █     █     █    ",
    "     █   █ █   █     ",
    "     █████████████     ",
    "    ███ ███████ ███    ",
    "   █████████████████   ",
    "   █ █████████████ █   ",
    "   █ █           █ █   ",
    "        ██   ██        ",
]
LOGO = [
    "██╗   ██╗ █████╗ ██╗   ██╗██╗  ████████╗",
    "██║   ██║██╔══██╗██║   ██║██║  ╚══██╔══╝",
    "██║   ██║███████║██║   ██║██║     ██║   ",
    "╚██╗ ██╔╝██╔══██║██║   ██║██║     ██║   ",
    " ╚████╔╝ ██║  ██║╚██████╔╝███████╗██║   ",
    "  ╚═══╝  ╚═╝  ╚═╝ ╚═════╝ ╚══════╝╚═╝   ",
]
TITLE_LINE = "▓▓ I N V A D E R S ▓▓"

# ── Colors & Themes ────────────────────────────────────────────────────
C_GREEN, C_DIM, C_RED, C_YELLOW, C_CYAN = 1, 2, 3, 4, 5
C_BG, C_SELECTED = 6, 7
C_GREEN_INV, C_RED_INV, C_YELLOW_INV, C_CYAN_INV = 8, 9, 10, 11
C_WHITE, C_STARS, C_MAGENTA = 12, 13, 14

THEMES = {
    "green": curses.COLOR_GREEN,
    "blue": curses.COLOR_CYAN,
    "amber": curses.COLOR_YELLOW,
    "red": curses.COLOR_RED,
}
THEME_NAMES = list(THEMES.keys())

def init_colors(theme="green"):
    curses.start_color()
    curses.use_default_colors()
    primary = THEMES.get(theme, curses.COLOR_GREEN)
    curses.init_pair(C_GREEN, primary, -1)
    curses.init_pair(C_DIM, 8, -1)
    curses.init_pair(C_RED, curses.COLOR_RED, -1)
    curses.init_pair(C_YELLOW, curses.COLOR_YELLOW, -1)
    curses.init_pair(C_CYAN, curses.COLOR_CYAN, -1)
    curses.init_pair(C_BG, primary, -1)
    curses.init_pair(C_SELECTED, curses.COLOR_BLACK, primary)
    curses.init_pair(C_GREEN_INV, curses.COLOR_BLACK, primary)
    curses.init_pair(C_RED_INV, curses.COLOR_BLACK, curses.COLOR_RED)
    curses.init_pair(C_YELLOW_INV, curses.COLOR_BLACK, curses.COLOR_YELLOW)
    curses.init_pair(C_CYAN_INV, curses.COLOR_BLACK, curses.COLOR_CYAN)
    curses.init_pair(C_WHITE, curses.COLOR_WHITE, -1)
    curses.init_pair(C_STARS, curses.COLOR_WHITE, -1)
    curses.init_pair(C_MAGENTA, curses.COLOR_MAGENTA, -1)

# ── Password Strength ─────────────────────────────────────────────────
def _password_strength(pw):
    """Returns (entropy_bits, label, color_pair)."""
    if not pw:
        return 0, "", C_DIM
    pool = 0
    if any(c.islower() for c in pw): pool += 26
    if any(c.isupper() for c in pw): pool += 26
    if any(c.isdigit() for c in pw): pool += 10
    if any(not c.isalnum() for c in pw): pool += 32
    if pool == 0: pool = 26
    entropy = len(pw) * math.log2(pool)
    if entropy < 30: return int(entropy), "WEAK", C_RED
    if entropy < 50: return int(entropy), "FAIR", C_YELLOW
    if entropy < 70: return int(entropy), "GOOD", C_CYAN
    if entropy < 90: return int(entropy), "STRONG", C_GREEN
    return int(entropy), "EXCELLENT", C_GREEN

# ── Stars ───────────────────────────────────────────────────────────────
class Stars:
    def __init__(self, h, w):
        self.stars = [(random.randint(0, h-1), random.randint(0, w-1),
                       random.uniform(0.5, 3.0), random.random()*3) for _ in range(30)]
        self.t0 = time.time()

    def draw(self, scr):
        t = time.time() - self.t0
        for r, c, freq, phase in self.stars:
            brightness = (math.sin((t + phase) * freq) + 1) / 2
            ch = "·" if brightness < 0.5 else "∗" if brightness < 0.8 else "✦"
            try:
                scr.addstr(r, c, ch, curses.color_pair(C_DIM) if brightness < 0.5 else curses.color_pair(C_WHITE))
            except curses.error:
                pass

# ═══════════════════════════════════════════════════════════════════════
# TUI App
# ═══════════════════════════════════════════════════════════════════════
TABS = ["⌕ Credentials", "+ Add New", "📥 Import", "⚙ Config", "🛡 Audit"]
TAGS = ["WORK", "PERSONAL", "FINANCE", "SERVER", "SOCIAL"]
TAG_COLORS = {"WORK": C_CYAN_INV, "PERSONAL": C_GREEN_INV, "FINANCE": C_YELLOW_INV,
              "SERVER": C_RED_INV, "SOCIAL": C_MAGENTA}

class VaultApp:
    def __init__(self, scr):
        self.scr = scr
        self.entries = []           # NOT used for storage anymore — see _encrypted_entries
        self._encrypted_entries = [] # list of encrypted bytearray blobs (one per entry)
        self._entry_index = []       # list of {system, username, env} for display
        self._master_pw_buf = bytearray()  # mlock'd master password buffer
        self.master_pw = ""
        self.search = ""
        self.cursor = 0
        self.scroll = 0
        self.tab = 0
        self.mode = "list"
        self.last_activity = time.time()
        self.inactivity_timeout = load_config().get("auto_lock", 120)
        self.toast_msg = ""
        self.toast_time = 0
        self.show_pw = False
        self.form = {}
        self.form_field = 0
        self.form_fields = ["system", "username", "password", "hostname", "port", "url", "description", "notes", "env", "tag", "agent_access"]
        self._agent_state_cache = None
        # Password generator state
        self.pg_length = 16
        self.pg_upper = True
        self.pg_lower = True
        self.pg_digits = True
        self.pg_symbols = False
        self.pg_result = ""
        self._pg_return_mode = "form"
        self._tag_custom_mode = False
        self.stars = None
        self.detail_cursor = 0
        self.confirm_input = ""
        self.click_zones = []
        self._edit_idx = None
        # Notes editor state
        self.notes_lines = [""]
        self.notes_cx = 0
        self.notes_cy = 0
        self.notes_scroll = 0
        self._notes_backup = ""
        # Config state
        self.cfg_cursor = 0
        self.cfg_mode = "menu"
        self.cfg_pw_fields = {"current": "", "new": "", "confirm": ""}
        self.cfg_pw_field = 0
        self.cfg_path_input = ""
        self.cfg_error = ""
        # Export/Import file state
        self.cfg_export_fields = {"password": "", "confirm": ""}
        self.cfg_export_field = 0
        self.cfg_import_fields = {"path": str(Path.home() / "vault-invaders-export.enc"), "password": ""}
        self.cfg_import_field = 0
        self.cfg_import_preview = None
        self.cfg_erase_pw = ""
        self._cfg_theme_choice = load_config().get("theme", "green")
        # Agent Access state
        self.agent_cursor = 0
        self.agent_prog_edit = None      # str buffer while editing default programs
        self.agent_issue = {}            # issue-token form (no secrets)
        self._agent_token_buf = None     # bytearray; only while on agent_token_show
        self._agent_footer_err = ""
        # Interactive agent listener + approval modal
        self.agent_server = None         # AgentSocketServer while listening
        self.agent_queue = []            # AgentRequests waiting for the modal
        self.agent_modal = None          # AgentRequest shown in the modal
        self._agent_modal_since = 0.0    # monotonic time the modal appeared
        self._agent_viewed = None        # request whose full command was opened with [V]
        self._agent_fullview = None      # request shown in the [V] full-command view
        self._agent_fullview_top = 0
        self._agent_nudged = None        # request whose blocked allow key was pressed
        self._agent_timeout = AGENT_DEFAULTS["agent_approval_timeout"]
        # AUDIT tab (decrypted metadata only; cleared on lock)
        self.audit_view = None
        # Import state
        self.import_buffer = ""
        self.import_error = ""
        self.import_preview = None

    # ── Secure entry management ─────────────────────────────────────
    @staticmethod
    def _make_index(e):
        return {
            "system": e.get("system", ""),
            "username": e.get("username", ""),
            "env": e.get("env", "DEV"),
            "favorite": e.get("favorite", False),
            "tag": e.get("tag", ""),
            "agent_access": e.get("agent_access") is True,
        }

    def _init_secure_storage(self, entries, master_pw):
        """Initialize encrypted per-entry storage from plaintext entries."""
        self.master_pw = master_pw
        self._master_pw_buf = bytearray(master_pw.encode("utf-8"))
        secure_mlock(self._master_pw_buf)
        self._session_key = make_session_key()
        self._encrypted_entries = []
        self._entry_index = []
        for e in entries:
            blob = bytearray(encrypt_entry_fast(e, self._session_key))
            self._encrypted_entries.append(blob)
            self._entry_index.append(self._make_index(e))
        self.entries = []  # clear plaintext

    def _decrypt_entry(self, idx):
        """Decrypt a single entry on demand (fast — no KDF)."""
        if 0 <= idx < len(self._encrypted_entries):
            return decrypt_entry_fast(bytes(self._encrypted_entries[idx]), self._session_key)
        return {}

    def _encrypt_and_store(self, idx, entry):
        """Re-encrypt an entry and update the index."""
        blob = bytearray(encrypt_entry_fast(entry, self._session_key))
        if idx < len(self._encrypted_entries):
            secure_zero(self._encrypted_entries[idx])
            self._encrypted_entries[idx] = blob
            self._entry_index[idx] = self._make_index(entry)
        else:
            self._encrypted_entries.append(blob)
            self._entry_index.append(self._make_index(entry))

    def _add_secure_entry(self, entry):
        """Encrypt and add a new entry."""
        self._encrypt_and_store(len(self._encrypted_entries), entry)

    def _delete_secure_entry(self, idx):
        """Remove an entry, zeroing its encrypted blob."""
        if 0 <= idx < len(self._encrypted_entries):
            secure_zero(self._encrypted_entries[idx])
            self._encrypted_entries.pop(idx)
            self._entry_index.pop(idx)

    def _decrypt_all(self):
        """Decrypt all entries (for save_vault, export). Returns list of dicts."""
        return [self._decrypt_entry(i) for i in range(len(self._encrypted_entries))]

    def _save_vault_from_secure(self):
        """Decrypt all, save to disk, entries stay encrypted in memory."""
        all_entries = self._decrypt_all()
        save_vault(all_entries, self.master_pw)

    def _rebuild_secure_storage(self):
        """Reload vault from disk into secure storage."""
        entries = load_vault_data(self.master_pw)
        self._init_secure_storage(entries, self.master_pw)

    def agent_state(self) -> dict:
        """Agent state, loaded lazily (one Argon2 derivation) and cached until lock."""
        if self._agent_state_cache is None:
            self._agent_state_cache = load_agent_state(self.master_pw)
            self._ensure_hybrid_audit_key(self._agent_state_cache)
        return self._agent_state_cache

    def _ensure_hybrid_audit_key(self, state: dict) -> None:
        """Bring the audit key up to hybrid X25519 + ML-KEM-1024 and make sure
        audit.pub matches it (best effort, never raises).

        Order matters: the upgraded private key is saved first, and only then
        is audit.pub switched, because agents seal new records to audit.pub. A
        record sealed to an ML-KEM key that was never saved would be lost. The
        X25519 half is kept, so records written before the upgrade stay readable."""
        try:
            priv = base64.b64decode(state["audit_private_key"])
            if len(priv) == agent_audit.LEGACY_PRIV_LEN and agent_state_path().exists():
                old = state["audit_private_key"]
                state["audit_private_key"] = base64.b64encode(
                    agent_audit.upgrade_private_key(priv)).decode("ascii")
                try:
                    save_agent_state(state, self.master_pw)
                except Exception:
                    state["audit_private_key"] = old  # keep sealing to the saved key
                    return
                priv = base64.b64decode(state["audit_private_key"])
            want = agent_audit.public_key_for(priv)
            if agent_state_path().exists() and agent_audit.read_public_key() != want:
                write_public_key(want)  # missing, legacy, or not ours: repair from the state
        except Exception:
            pass

    def persist_agent_state(self) -> None:
        save_agent_state(self.agent_state(), self.master_pw)

    def _secure_cleanup(self):
        """Zero all sensitive data from memory on lock/quit."""
        try:  # back to normal terminal mode (raw/bracketed paste are editor-only)
            self._set_editor_terminal(False)
        except Exception:
            pass
        try:
            self.stop_agent_listener()  # first: no request may be served past this point
        except Exception:
            pass  # never let it skip the zeroisation below
        self._agent_state_cache = None  # holds the audit private key
        self.audit_view = None          # decrypted audit records
        self._wipe_agent_token()
        try:  # never leave a copied password or token behind on lock/quit
            clear_pending_clipboard()
        except Exception:
            pass
        # Zero session key
        if hasattr(self, '_session_key'):
            secure_zero(self._session_key)
            secure_munlock(self._session_key)
            self._session_key = bytearray()
        # Zero master password
        secure_zero(self._master_pw_buf)
        secure_munlock(self._master_pw_buf)
        self._master_pw_buf = bytearray()
        self.master_pw = ""
        # Zero all encrypted entry blobs
        for blob in self._encrypted_entries:
            secure_zero(blob)
        self._encrypted_entries.clear()
        self._entry_index.clear()
        self.entries.clear()
        # Zero form/notes/config sensitive data
        self.form = {}
        self.cfg_pw_fields = {"current": "", "new": "", "confirm": ""}
        self.cfg_export_fields = {"password": "", "confirm": ""}
        self.cfg_import_fields = {"path": "", "password": ""}
        self.cfg_erase_pw = ""
        self.confirm_input = ""

    def toast(self, msg):
        self.toast_msg = msg
        self.toast_time = time.time()

    def zone(self, y, x, h, w, action, data=None):
        self.click_zones.append((y, x, h, w, action, data))

    def filtered(self):
        """Returns list of (original_index, index_dict) tuples. Favorites first, then alphabetical."""
        indexed = list(enumerate(self._entry_index))
        if self.search:
            indexed = [(i, e) for i, e in indexed if fuzzy_match(self.search, e.get("system","")) or fuzzy_match(self.search, e.get("username","")) or fuzzy_match(self.search, e.get("tag",""))]
        return sorted(indexed, key=lambda x: (not x[1].get("favorite", False), x[1].get("system", "").lower()))

    def draw_box(self, y, x, h, w, color=C_GREEN):
        cp = curses.color_pair(color)
        try:
            self.scr.addstr(y, x, "┌" + "─"*(w-2) + "┐", cp)
            for i in range(1, h-1):
                self.scr.addstr(y+i, x, "│", cp)
                self.scr.addstr(y+i, x+w-1, "│", cp)
            self.scr.addstr(y+h-1, x, "└" + "─"*(w-2) + "┘", cp)
        except curses.error:
            pass

    def s(self, y, x, text, attr=0):
        """Safe addstr."""
        h, w = self.scr.getmaxyx()
        if y < 0 or y >= h or x >= w:
            return
        text = text[:max(0, w - x - 1)]
        try:
            self.scr.addstr(y, x, text, attr)
        except curses.error:
            pass

    # ── Header + Tabs ───────────────────────────────────────────────
    def draw_header(self):
        h, w = self.scr.getmaxyx()
        cp = curses.color_pair(C_GREEN) | curses.A_BOLD
        self.s(0, 0, "─"*w, curses.color_pair(C_DIM))
        self.s(1, 2, "👾", cp)
        self.s(1, 5, " VAULT INVADERS ", cp)
        count = f" {len(self._entry_index)} entries "
        self.s(1, w - len(count) - 16, count, curses.color_pair(C_DIM))
        # Inactivity countdown
        remaining = max(0, int(self.inactivity_timeout - (time.time() - self.last_activity)))
        mins, secs = divmod(remaining, 60)
        timer_str = f" {mins}:{secs:02d} "
        if remaining <= 5:
            timer_attr = curses.color_pair(C_RED) | curses.A_BOLD | curses.A_BLINK
        elif remaining <= 15:
            timer_attr = curses.color_pair(C_RED) | curses.A_BOLD
        elif remaining <= 30:
            timer_attr = curses.color_pair(C_YELLOW)
        else:
            timer_attr = curses.color_pair(C_DIM)
        self.s(0, w - len(timer_str), timer_str, timer_attr)

        self.s(1, w - 15, "[R]EFRESH", curses.color_pair(C_CYAN))
        self.zone(1, w-15, 1, 9, "refresh")
        self.s(1, w - 5, "[L]CK", curses.color_pair(C_RED))
        self.zone(1, w-5, 1, 5, "lock")
        self.s(2, 0, "─"*w, curses.color_pair(C_DIM))

        # Tab bar
        tx = 1
        for i, label in enumerate(TABS):
            is_active = i == self.tab
            if is_active and self.mode == "tabs":
                # Focused + selected: blinking cursor style
                attr = curses.color_pair(C_GREEN_INV) | curses.A_BOLD | curses.A_BLINK
            elif is_active:
                attr = curses.color_pair(C_GREEN_INV) | curses.A_BOLD
            else:
                attr = curses.color_pair(C_DIM)
            padded = f" {label} "
            self.s(3, tx, padded, attr)
            self.zone(3, tx, 1, len(padded), "tab", i)
            tx += len(padded) + 1

        # Tab focus arrows hint
        if self.mode == "tabs":
            self.s(3, tx + 1, "◄ ► ENTER", curses.color_pair(C_DIM))

        enc_label = " 🛡 QUANTUM "
        self.s(3, w - len(enc_label) - 1, enc_label, curses.color_pair(C_MAGENTA))
        self.s(4, 0, "═"*w, curses.color_pair(C_DIM))

    # ── Search bar ──────────────────────────────────────────────────
    def draw_search(self, y, x, w):
        cp = curses.color_pair(C_GREEN)
        self.draw_box(y, x, 3, w, C_DIM)
        label = f" ⌕ {self.search}" if self.search else " ⌕ fuzzy search..."
        attr = cp if self.search else curses.color_pair(C_DIM)
        self.s(y+1, x+1, label[:w-3], attr)
        if self.mode == "list" and self.tab == 0:
            cx = x + 4 + len(self.search)
            if cx < x + w - 2:
                self.s(y+1, cx, "█", cp | curses.A_BOLD)

    # ── Entry list ──────────────────────────────────────────────────
    def draw_list(self, y, x, w, max_h):
        items = self.filtered()
        if not items:
            msg = "NO ENTRIES" if not self._entry_index else "NO MATCH"
            self.s(y+2, x + w//2 - len(msg)//2, msg, curses.color_pair(C_DIM))
            return

        visible = max_h
        if self.cursor >= self.scroll + visible:
            self.scroll = self.cursor - visible + 1
        if self.cursor < self.scroll:
            self.scroll = self.cursor

        for i in range(self.scroll, min(len(items), self.scroll + visible)):
            _oidx, e = items[i]
            row = y + (i - self.scroll) * 2
            is_sel = i == self.cursor
            self.zone(row, x, 2, w, "select_entry", i)

            if is_sel and self.mode in ("list", "detail"):
                active = self.mode == "detail"
                sel_c = C_RED_INV if active else C_GREEN_INV
                sel_attr = curses.color_pair(sel_c) | curses.A_BOLD
                self.s(row, x, " " * w, sel_attr)
                self.s(row+1, x, " " * w, sel_attr)
                if active:
                    border_c = curses.color_pair(C_RED) | curses.A_BOLD
                    try:
                        self.scr.addstr(row, x, "▐", border_c)
                        self.scr.addstr(row, x + w - 1, "▌", border_c)
                        self.scr.addstr(row+1, x, "▐", border_c)
                        self.scr.addstr(row+1, x + w - 1, "▌", border_c)
                    except curses.error:
                        pass
                fav = "★ " if e.get("favorite") else ""
                self.s(row, x+2, " ▸ ", sel_attr)
                self.s(row, x+5, fav + e.get("system","")[:w-20], sel_attr)
                self.s(row+1, x+2, " └ " + e.get("username","")[:w-12], sel_attr)
            else:
                fav = "★ " if e.get("favorite") else ""
                fc = curses.color_pair(C_YELLOW) if fav else curses.color_pair(C_DIM)
                self.s(row, x, "  ", curses.color_pair(C_DIM))
                if fav:
                    self.s(row, x+2, "★", curses.color_pair(C_YELLOW))
                    self.s(row, x+4, e.get("system","")[:w-18], curses.color_pair(C_GREEN))
                else:
                    self.s(row, x+2, e.get("system","")[:w-16], curses.color_pair(C_GREEN))
                self.s(row+1, x+2, "└ " + e.get("username","")[:w-10], curses.color_pair(C_DIM))

            # env badge
            env = e.get("env", "DEV")
            env_c = {"DEV": C_GREEN_INV, "TEST": C_YELLOW_INV, "PROD": C_RED_INV}
            badge = f" {env} "
            badge_attr = curses.color_pair(env_c.get(env, C_GREEN_INV))
            if is_sel:
                badge_attr |= curses.A_BOLD
            self.s(row, x + w - len(badge) - 1, badge, badge_attr)
            if e.get("agent_access"):
                ai_attr = curses.color_pair(C_DIM)
                self.s(row, x + w - len(badge) - 5, " AI ", ai_attr)

    # ── Detail view ─────────────────────────────────────────────────
    def draw_detail(self, y, x, w):
        items = self.filtered()
        if not items or self.cursor >= len(items):
            for i, ln in enumerate(INVADER_1):
                self.s(y+4+i, x + w//2 - len(ln)//2, ln, curses.color_pair(C_DIM))
            self.s(y+10, x + w//2 - 8, "SELECT AN ENTRY", curses.color_pair(C_DIM))
            return

        orig_idx, _idx_data = items[self.cursor]
        e = self._decrypt_entry(orig_idx)
        env = e.get("env", "DEV")
        env_c = {"DEV": C_GREEN_INV, "TEST": C_YELLOW_INV, "PROD": C_RED_INV}
        env_t = {"DEV": C_GREEN, "TEST": C_YELLOW, "PROD": C_RED}
        ec = curses.color_pair(env_t.get(env, C_GREEN))

        self.s(y, x+2, "╔"+"═"*(w-6)+"╗", ec)
        self.s(y+1, x+2, "║", ec)
        fav_str = "★ " if e.get("favorite") else ""
        self.s(y+1, x+4, fav_str + e.get("system","")[:w-16], curses.color_pair(C_GREEN)|curses.A_BOLD)
        # Tag + Env badges
        bx_r = x+w-4
        badge = f" {env} "
        self.s(y+1, bx_r-len(badge)-1, badge, curses.color_pair(env_c.get(env, C_GREEN_INV)))
        tag = e.get("tag", "")
        if tag:
            tbadge = f" {tag} "
            self.s(y+1, bx_r-len(badge)-len(tbadge)-2, tbadge, curses.color_pair(TAG_COLORS.get(tag, C_WHITE)))
        self.s(y+1, x+w-4, "║", ec)
        self.s(y+2, x+2, "╚"+"═"*(w-6)+"╝", ec)

        row = y + 4
        # Username
        self.s(row, x+2, "USERNAME", curses.color_pair(C_DIM))
        self.s(row+1, x+4, e.get("username",""), curses.color_pair(C_GREEN))
        b = "[C]opy User"
        bx = x+w-len(b)-3
        self.s(row+1, bx, b, curses.color_pair(C_CYAN))
        self.zone(row+1, bx, 1, len(b), "copy_user")
        row += 3

        # Password
        self.s(row, x+2, "PASSWORD", curses.color_pair(C_DIM))
        pw = e.get("password","")
        disp = pw if self.show_pw else "•"*min(len(pw), 16)
        self.s(row+1, x+4, disp, curses.color_pair(C_GREEN))
        sb = "[S]how" if not self.show_pw else "[H]ide"
        sx = x+w-22
        self.s(row+1, sx, sb, curses.color_pair(C_YELLOW))
        self.zone(row+1, sx, 1, len(sb), "toggle_pw")
        pb = "[P]opy Pass"
        px = x+w-len(pb)-3
        self.s(row+1, px, pb, curses.color_pair(C_CYAN))
        self.zone(row+1, px, 1, len(pb), "copy_pass")
        row += 3

        # Optional fields in a compact section
        opt_fields = [
            ("HOSTNAME", "hostname"),
            ("PORT", "port"),
            ("URL", "url"),
            ("DESCRIPTION", "description"),
            ("NOTES", "notes"),
        ]
        for label, key_name in opt_fields:
            val = e.get(key_name, "")
            if val or key_name == "notes":
                self.s(row, x+2, label, curses.color_pair(C_DIM))
                if key_name == "url":
                    ub = "[U]rl Copy"
                    ux = x + w - len(ub) - 3
                    self.s(row, ux, ub, curses.color_pair(C_CYAN))
                    self.zone(row, ux, 1, len(ub), "copy_url")
                if key_name == "notes":
                    nb = "[N]otes"
                    nx = x + w - len(nb) - 3
                    self.s(row, nx, nb, curses.color_pair(C_CYAN))
                    self.zone(row, nx, 1, len(nb), "open_notes")
                if val:
                    cw = max(1, w-8)
                    display = val.replace("\n", " ")
                    lines = [display[i:i+cw] for i in range(0, len(display), cw)]
                    for li, ln in enumerate(lines[:3]):
                        self.s(row+1+li, x+4, ln, curses.color_pair(C_GREEN))
                    row += 1 + min(len(lines), 3) + 1
                else:
                    self.s(row+1, x+4, "(empty)", curses.color_pair(C_DIM))
                    row += 3
                continue
            if val:
                self.s(row, x+2, label, curses.color_pair(C_DIM))
                cw = max(1, w-8)
                lines = [val[i:i+cw] for i in range(0, len(val), cw)]
                for li, ln in enumerate(lines[:3]):
                    self.s(row+1+li, x+4, ln, curses.color_pair(C_GREEN))
                row += 1 + min(len(lines), 3) + 1

        # Separator + actions
        self.s(row, x+2, "─"*(w-6), curses.color_pair(C_DIM))
        row += 1
        ox = x + 4
        for act, aid in [("[E]dit","edit_entry"), ("[W] Dup","dup_entry"), ("[X]port","export_entry"), ("[D]elete","delete_entry"), ("[B]ack","back")]:
            c = C_RED if "Delete" in act else C_CYAN if "port" in act else C_GREEN
            self.s(row, ox, act, curses.color_pair(c))
            self.zone(row, ox, 1, len(act), aid)
            ox += len(act) + 3

    # ── Add/Edit form ───────────────────────────────────────────────
    def draw_form(self, y, x, w):
        title = "EDIT ENTRY" if self._edit_idx is not None else "✦ ADD NEW CREDENTIALS ✦"
        for i, ln in enumerate(INVADER_SM):
            self.s(y+i, x + w//2 - len(ln)//2, ln, curses.color_pair(C_CYAN))
        self.s(y+3, x + w//2 - len(title)//2, title, curses.color_pair(C_CYAN)|curses.A_BOLD)

        labels = {"system":"SYSTEM NAME *","username":"USERNAME *","password":"PASSWORD *",
                  "hostname":"HOSTNAME","port":"PORT","url":"URL",
                  "description":"DESCRIPTION","notes":"NOTES","env":"ENVIRONMENT","tag":"TAG","agent_access":"AGENT ACCESS"}

        row = y + 5
        for fi, field in enumerate(self.form_fields):
            active = fi == self.form_field
            lc = curses.color_pair(C_GREEN) if active else curses.color_pair(C_DIM)
            self.s(row, x+2, labels[field], lc)
            self.zone(row, x, 2, w, "form_field", fi)
            if field == "agent_access":
                on = self.form.get("agent_access") is True
                mark = "[x]" if on else "[ ]"
                self.s(row, x+2+len(labels[field])+2, f"{mark} allow AI agents read access",
                       curses.color_pair(C_GREEN) if on else curses.color_pair(C_DIM))
                self.zone(row, x+2, 1, w-4, "toggle_agent_access")
                if active:
                    self.s(row, x + w - 16, "SPACE: toggle", curses.color_pair(C_DIM))
                row += 1  # compact: one row plus spacing
                continue
            row += 1
            if field == "env":
                ex = x + 4
                for env in ["DEV","TEST","PROD"]:
                    ec = {"DEV":C_GREEN_INV,"TEST":C_YELLOW_INV,"PROD":C_RED_INV}
                    a = curses.color_pair(ec[env]) if self.form.get("env")==env else curses.color_pair(C_DIM)
                    self.s(row, ex, f" {env} ", a)
                    self.zone(row, ex, 1, 6, "set_env", env)
                    ex += 8
                if active:
                    self.s(row, ex+2, "← → to change", curses.color_pair(C_DIM))
            elif field == "tag":
                cur_tag = self.form.get("tag", "")
                if self._tag_custom_mode and active:
                    # Custom tag text input mode
                    self.s(row, x+4, "Type tag: ", curses.color_pair(C_DIM))
                    d = cur_tag if cur_tag else ""
                    self.s(row, x+14, d[:w-18], curses.color_pair(C_GREEN))
                    cx = x + 14 + len(d)
                    if cx < x + w - 2:
                        self.s(row, cx, "█", curses.color_pair(C_GREEN) | curses.A_BOLD)
                    self.s(row + 1, x+4, "[ENTER] Accept  [ESC] Cancel", curses.color_pair(C_DIM))
                    row += 1
                else:
                    ex = x + 4
                    # None option
                    a = curses.color_pair(C_GREEN_INV) | curses.A_BOLD if not cur_tag else curses.color_pair(C_DIM)
                    self.s(row, ex, " NONE ", a)
                    ex += 7
                    # Predefined tags
                    for tag in TAGS:
                        a = curses.color_pair(TAG_COLORS.get(tag, C_WHITE)) if cur_tag == tag else curses.color_pair(C_DIM)
                        padded = f" {tag} "
                        self.s(row, ex, padded, a)
                        self.zone(row, ex, 1, len(padded), "set_tag", tag)
                        ex += len(padded) + 1
                    if active:
                        self.s(row, ex + 1, "← → or ENTER:Custom", curses.color_pair(C_DIM))
                    # Show custom tag if set
                    if cur_tag and cur_tag not in TAGS:
                        self.s(row, x+4, f" {cur_tag} ", curses.color_pair(C_WHITE) | curses.A_BOLD)
            elif field == "notes":
                val = self.form.get(field, "")
                preview = val.replace("\n", " ")[:w-20] if val else "(empty)"
                line_count = len(val.split("\n")) if val else 0
                self.s(row, x+4, preview, curses.color_pair(C_GREEN) if val else curses.color_pair(C_DIM))
                if active:
                    hint = f"[ENTER] Edit ({line_count} lines)" if line_count > 0 else "[ENTER] Edit"
                    self.s(row, x + w - len(hint) - 2, hint, curses.color_pair(C_CYAN))
            else:
                val = self.form.get(field, "")
                reveal = field == "password" and self.show_pw
                if field == "password" and val and not reveal:
                    d = "•"*len(val)
                else:
                    d = val if val else "(empty)"
                self.s(row, x+4, d[:w-8], curses.color_pair(C_GREEN) if val else curses.color_pair(C_DIM))
                if active:
                    cx = x+4+(len(val) if (reveal or field != "password") else (len("•"*len(val)) if val else 0))
                    if not val:
                        cx = x+4
                    if cx < x+w-2:
                        self.s(row, cx, "█", curses.color_pair(C_GREEN)|curses.A_BOLD)
                # Password strength meter
                if field == "password" and val:
                    bits, label, sc = _password_strength(val)
                    bar_w = 16
                    filled = min(bar_w, int(bar_w * min(bits, 100) / 100))
                    bar = "█" * filled + "░" * (bar_w - filled)
                    meter = f"[{bar}] {label} ({bits} bits)"
                    row += 1
                    self.s(row, x+4, meter, curses.color_pair(sc))
                    if active:
                        hint = "[^G]Gen [^T]" + ("Hide" if self.show_pw else "Show")
                        self.s(row, x + w - len(hint) - 2, hint, curses.color_pair(C_CYAN))
                elif field == "password" and active:
                    hint = "[^G]Gen [^T]" + ("Hide" if self.show_pw else "Show")
                    self.s(row, x + w - len(hint) - 2, hint, curses.color_pair(C_CYAN))
            row += 2
        row += 1
        self.s(row, x+4, "[ENTER] Save", curses.color_pair(C_CYAN)|curses.A_BOLD)
        self.zone(row, x+4, 1, 12, "form_save")
        self.s(row, x+22, "[ESC] Cancel", curses.color_pair(C_DIM))
        self.zone(row, x+22, 1, 12, "form_cancel")

    # ── Confirm delete ──────────────────────────────────────────────
    def draw_confirm(self):
        h, w = self.scr.getmaxyx()
        items = self.filtered()
        name = items[self.cursor][1].get("system","?") if items and self.cursor < len(items) else "?"
        bw = max(44, len(name)+12)
        bh = 9
        bx, by = w//2 - bw//2, h//2 - bh//2
        for row in range(by, by+bh):
            self.s(row, bx, " "*bw, curses.color_pair(C_RED))
        self.draw_box(by, bx, bh, bw, C_RED)
        self.s(by+1, bx+bw//2-8, "⚠ CONFIRM DELETE", curses.color_pair(C_RED)|curses.A_BOLD)
        self.s(by+3, bx+3, f'Destroy "{name}"?', curses.color_pair(C_GREEN))
        self.s(by+5, bx+3, 'Type "delete" to confirm:', curses.color_pair(C_DIM))
        self.s(by+6, bx+3, "> "+self.confirm_input, curses.color_pair(C_RED)|curses.A_BOLD)
        cx = bx+5+len(self.confirm_input)
        if cx < bx+bw-2:
            self.s(by+6, cx, "█", curses.color_pair(C_RED)|curses.A_BOLD)
        self.s(by+7, bx+3, "[ESC] Cancel", curses.color_pair(C_DIM))

    # ── Agent approval modal ────────────────────────────────────────
    def _agent_screen_size(self) -> "tuple[int, int]":
        scr = getattr(self, "scr", None)
        return scr.getmaxyx() if scr is not None else (24, 80)

    def _agent_modal_hidden(self, m) -> int:
        """Characters of m's command the modal cannot show at this screen size."""
        h, w = self._agent_screen_size()
        return agent_modal_layout(m, len(self.agent_queue), True, False, h, w)[2]

    def draw_agent_modal(self):
        m = self.agent_modal
        if m is None:
            return
        if getattr(self, "_agent_fullview", None) is m:
            self.draw_agent_fullview(m)
            return
        h, w = self.scr.getmaxyx()
        reveal = m.tool == "get_secret"
        armed = time.monotonic() - self._agent_modal_since >= self.AGENT_MODAL_ARM
        viewed = getattr(self, "_agent_viewed", None) is m
        nudged = getattr(self, "_agent_nudged", None) is m
        bw, lines, _ = agent_modal_layout(m, len(self.agent_queue), armed, viewed, h, w, nudged)
        red, green, dim = (curses.color_pair(C_RED), curses.color_pair(C_GREEN),
                           curses.color_pair(C_DIM))
        styles = {"green": green, "alert": red | curses.A_BOLD, "dim": dim, "plain": 0,
                  "cyan": curses.color_pair(C_CYAN) | curses.A_BOLD,
                  "warn": curses.color_pair(C_YELLOW) | curses.A_BOLD,
                  "opts": curses.color_pair(C_YELLOW) | curses.A_BOLD}
        bh = len(lines) + 2
        bx, by = max(0, w // 2 - bw // 2), max(0, h // 2 - bh // 2)
        box = red if reveal else curses.color_pair(C_YELLOW)
        for row in range(by, by + bh):
            self.s(row, bx, " " * bw, box)
        title = "═ AGENT REQUEST "
        self.s(by, bx, "╔" + title + "═" * max(0, bw - 2 - len(title)) + "╗", box | curses.A_BOLD)
        for i, (text, style) in enumerate(lines, 1):
            self.s(by + i, bx, "║", box | curses.A_BOLD)
            self.s(by + i, bx + 2, text, styles[style])
            self.s(by + i, bx + bw - 1, "║", box | curses.A_BOLD)
        self._draw_agent_countdown(m, by + bh - 1, bx, bw, box)

    def _draw_agent_countdown(self, m, y, bx, bw, box):
        left = max(0, int(m.created + self._agent_timeout - time.time()))
        cd = f" {left}s "
        tail = "══════╝"
        self.s(y, bx, "╚" + "═" * max(0, bw - 1 - len(cd) - len(tail)) + cd + tail,
               box | curses.A_BOLD)

    def draw_agent_fullview(self, m):
        """[V] view: the whole command, scrollable; the request stays pending."""
        h, w = self.scr.getmaxyx()
        bw, bh = max(20, w - 2), max(5, h - 2)
        bx, by = max(0, w // 2 - bw // 2), max(0, h // 2 - bh // 2)
        rows, _ = fit_wrapped(agent_command_blocks(m), bw - 4, 10**9)
        view = max(1, bh - 4)  # borders, footer, spacer
        top = max(0, min(self._agent_fullview_top, len(rows) - view))
        self._agent_fullview_top = top
        box = curses.color_pair(C_YELLOW)
        for row in range(by, by + bh):
            self.s(row, bx, " " * bw, box)
        title = f"═ FULL COMMAND ({len(rows)} rows) "
        self.s(by, bx, "╔" + title + "═" * max(0, bw - 2 - len(title)) + "╗", box | curses.A_BOLD)
        for i in range(1, bh - 1):
            self.s(by + i, bx, "║", box | curses.A_BOLD)
            self.s(by + i, bx + bw - 1, "║", box | curses.A_BOLD)
        for i, text in enumerate(rows[top:top + view]):
            self.s(by + 1 + i, bx + 2, text, curses.color_pair(C_GREEN))
        more = f"rows {top + 1}-{min(len(rows), top + view)} of {len(rows)}"
        foot = f"↑↓/PgUp/PgDn scroll  {more}  [ESC] Back  [3] Deny  [L] Lock"
        self.s(by + bh - 2, bx + 2, ellipsize(foot, bw - 4),
               curses.color_pair(C_YELLOW) | curses.A_BOLD)
        self._draw_agent_countdown(m, by + bh - 1, bx, bw, box)

    # ── Notes editor popup ──────────────────────────────────────────
    def draw_notes_editor(self):
        h, w = self.scr.getmaxyx()
        bw = min(w - 4, max(60, int(w * 0.8)))
        bh = min(h - 4, max(16, int(h * 0.8)))
        bx = w // 2 - bw // 2
        by = h // 2 - bh // 2
        text_w = bw - 4
        text_h = bh - 5

        # Background fill
        for row in range(by, by + bh):
            self.s(row, bx, " " * bw, curses.color_pair(C_GREEN))
        self.draw_box(by, bx, bh, bw, C_GREEN)

        # Title
        title = " NOTES VIEWER " if self._notes_readonly else " NOTES EDITOR "
        self.s(by, bx + bw // 2 - len(title) // 2, title, curses.color_pair(C_GREEN) | curses.A_BOLD)

        # Scroll if cursor is off screen
        if self.notes_cy < self.notes_scroll:
            self.notes_scroll = self.notes_cy
        if self.notes_cy >= self.notes_scroll + text_h:
            self.notes_scroll = self.notes_cy - text_h + 1

        # Draw lines
        for i in range(text_h):
            li = i + self.notes_scroll
            if li < len(self.notes_lines):
                line = self.notes_lines[li][:text_w]
                self.s(by + 2 + i, bx + 2, line, curses.color_pair(C_GREEN))

        # Cursor (edit mode only)
        if not self._notes_readonly:
            cy_screen = self.notes_cy - self.notes_scroll
            if 0 <= cy_screen < text_h:
                cx_draw = bx + 2 + min(self.notes_cx, text_w)
                self.s(by + 2 + cy_screen, cx_draw, "█", curses.color_pair(C_GREEN) | curses.A_BOLD)

        # Line count and position
        pos = f"Ln {self.notes_cy+1}/{len(self.notes_lines)}  Col {self.notes_cx+1}"
        self.s(by + bh - 2, bx + 2, pos, curses.color_pair(C_DIM))

        # Footer
        if self._notes_readonly:
            footer = "[C] Copy   [ESC] Close"
        else:
            footer = "[ESC] Save   [CTRL+V] Paste   [CTRL+C] Copy all   [CTRL+X] Cancel"
            if len(footer) > bw - 4:
                footer = "ESC Save  ^V Paste  ^C Copy  ^X Cancel"
        self.s(by + bh - 1, bx + bw // 2 - len(footer) // 2, footer, curses.color_pair(C_DIM))

    # ── Notes editor terminal mode + paste ──────────────────────────
    def _set_editor_terminal(self, on: bool):
        """Raw mode + bracketed paste while the notes editor is open, so
        Ctrl+C / Ctrl+V reach us and a terminal paste arrives as one block."""
        if getattr(self, "_editor_term_on", False) == on:
            return
        self._editor_term_on = on
        try:
            if on:
                curses.raw()
            else:
                curses.noraw()
                curses.cbreak()
        except curses.error:
            pass
        try:
            sys.stdout.write("\x1b[?2004h" if on else "\x1b[?2004l")
            sys.stdout.flush()
        except Exception:
            pass

    def _read_bracketed_paste(self):
        """Called after ESC. If ESC [200~ follows, read the pasted block up to
        ESC [201~ and return it decoded; otherwise push the peeked keys back
        and return None (a plain ESC)."""
        self.scr.timeout(30)
        got = []
        try:
            for want in b"[200~":
                k = self.scr.getch()
                if k != -1:
                    got.append(k)
                if k != want:
                    for c in reversed(got):
                        curses.ungetch(c)
                    return None
            buf, idle, end = bytearray(), 0, b"\x1b[201~"
            while len(buf) < MAX_PASTE:
                k = self.scr.getch()
                if k == -1:
                    idle += 1
                    if idle >= 20:  # ~0.6 s of silence: terminator lost, stop
                        break
                    continue
                idle = 0
                if k == curses.KEY_ENTER:
                    k = 10
                if 0 <= k <= 255:
                    buf.append(k)
                    if buf.endswith(end):
                        del buf[-len(end):]
                        break
            return buf.decode("utf-8", errors="replace")
        finally:
            self.scr.timeout(150)

    def _read_utf8_tail(self, first: int) -> str:
        """Typed non-ASCII arrives as UTF-8 bytes; collect the continuation bytes."""
        need = 1 if first < 0xE0 else 2 if first < 0xF0 else 3
        buf = bytearray([first])
        self.scr.timeout(30)
        try:
            for _ in range(need):
                k = self.scr.getch()
                if not 0x80 <= k <= 0xBF:
                    if k != -1:
                        curses.ungetch(k)
                    break
                buf.append(k)
        finally:
            self.scr.timeout(150)
        return buf.decode("utf-8", errors="replace")

    def _notes_insert(self, text: str):
        text = sanitize_paste(text)
        if text:
            self.notes_cy, self.notes_cx = insert_text(
                self.notes_lines, self.notes_cy, self.notes_cx, text)

    def _notes_copy_all(self):
        if copy_to_clipboard("\n".join(self.notes_lines)):
            self.toast("NOTES COPIED")
        else:
            self.toast("CLIPBOARD FAILED")

    def handle_notes_editor_input(self, key):
        lines = self.notes_lines
        cy, cx = self.notes_cy, self.notes_cx

        if key == 27:  # ESC — or the start of a bracketed paste
            if not self._notes_readonly:
                pasted = self._read_bracketed_paste()
                if pasted is not None:
                    self._notes_insert(pasted)
                    return
            if self._notes_readonly:
                self._cancel_notes_editor()
            else:
                self._save_notes_editor()
            return
        if key == 3:  # CTRL+C — copy all notes (editor and viewer)
            self._notes_copy_all()
            return
        if self._notes_readonly:
            # View mode: scrolling and copy
            if key in (ord("c"), ord("C")):
                text = "\n".join(lines)
                if copy_to_clipboard(text):
                    self.toast("NOTES COPIED")
                else:
                    self.toast("CLIPBOARD FAILED")
            elif key == curses.KEY_UP and cy > 0:
                self.notes_cy -= 1
            elif key == curses.KEY_DOWN and cy < len(lines) - 1:
                self.notes_cy += 1
            elif key == curses.KEY_HOME:
                self.notes_cy = 0
            elif key == curses.KEY_END:
                self.notes_cy = len(lines) - 1
            return
        if key == 24:  # CTRL+X — cancel
            self._cancel_notes_editor()
        elif key == 22:  # CTRL+V — paste from the system clipboard
            text = read_from_clipboard()
            if text:
                self._notes_insert(text)
            else:
                self.toast("CLIPBOARD EMPTY")
        elif 0xC2 <= key <= 0xF4:  # first byte of a typed UTF-8 character
            self._notes_insert(self._read_utf8_tail(key))
        elif key in (ord("\n"), 13, curses.KEY_ENTER):  # Enter — new line (13 in raw mode)
            rest = lines[cy][cx:]
            lines[cy] = lines[cy][:cx]
            lines.insert(cy + 1, rest)
            self.notes_cy += 1
            self.notes_cx = 0
        elif key in (127, curses.KEY_BACKSPACE, 8):  # Backspace
            if cx > 0:
                lines[cy] = lines[cy][:cx-1] + lines[cy][cx:]
                self.notes_cx -= 1
            elif cy > 0:
                self.notes_cx = len(lines[cy - 1])
                lines[cy - 1] += lines.pop(cy)
                self.notes_cy -= 1
        elif key == curses.KEY_DC:  # Delete
            if cx < len(lines[cy]):
                lines[cy] = lines[cy][:cx] + lines[cy][cx+1:]
            elif cy < len(lines) - 1:
                lines[cy] += lines.pop(cy + 1)
        elif key == curses.KEY_LEFT:
            if cx > 0:
                self.notes_cx -= 1
            elif cy > 0:
                self.notes_cy -= 1
                self.notes_cx = len(lines[self.notes_cy])
        elif key == curses.KEY_RIGHT:
            if cx < len(lines[cy]):
                self.notes_cx += 1
            elif cy < len(lines) - 1:
                self.notes_cy += 1
                self.notes_cx = 0
        elif key == curses.KEY_UP:
            if cy > 0:
                self.notes_cy -= 1
                self.notes_cx = min(self.notes_cx, len(lines[self.notes_cy]))
        elif key == curses.KEY_DOWN:
            if cy < len(lines) - 1:
                self.notes_cy += 1
                self.notes_cx = min(self.notes_cx, len(lines[self.notes_cy]))
        elif key == curses.KEY_HOME:
            self.notes_cx = 0
        elif key == curses.KEY_END:
            self.notes_cx = len(lines[cy])
        elif 32 <= key < 127:  # Printable char
            lines[cy] = lines[cy][:cx] + chr(key) + lines[cy][cx:]
            self.notes_cx += 1

    # ── Password generator popup ─────────────────────────────────────
    def _open_password_gen(self, return_mode):
        self._pg_return_mode = return_mode
        self._generate_password()
        self.mode = "password_gen"

    def _generate_password(self):
        charset = ""
        if self.pg_upper: charset += string.ascii_uppercase
        if self.pg_lower: charset += string.ascii_lowercase
        if self.pg_digits: charset += string.digits
        if self.pg_symbols: charset += "!@#$%^&*()-_=+[]{}|;:,.<>?"
        if not charset: charset = string.ascii_lowercase
        self.pg_result = "".join(secrets.choice(charset) for _ in range(self.pg_length))

    def draw_password_gen(self):
        h, w = self.scr.getmaxyx()
        bw = min(w - 4, 52)
        bh = 16
        bx = w // 2 - bw // 2
        by = h // 2 - bh // 2
        for row in range(by, by + bh):
            self.s(row, bx, " " * bw, curses.color_pair(C_GREEN))
        self.draw_box(by, bx, bh, bw, C_GREEN)
        title = " PASSWORD GENERATOR "
        self.s(by, bx + bw // 2 - len(title) // 2, title, curses.color_pair(C_GREEN) | curses.A_BOLD)
        r = by + 2
        self.s(r, bx + 3, f"LENGTH:  ◄ {self.pg_length:2d} ►", curses.color_pair(C_GREEN) | curses.A_BOLD)
        r += 2
        opts = [
            ("U", "Uppercase", self.pg_upper),
            ("L", "Lowercase", self.pg_lower),
            ("D", "Digits", self.pg_digits),
            ("S", "Symbols", self.pg_symbols),
        ]
        col1 = bx + 3
        col2 = bx + bw // 2 + 1
        for i, (key, label, on) in enumerate(opts):
            cx = col1 if i % 2 == 0 else col2
            ry = r + (i // 2)
            status = "ON " if on else "OFF"
            sc = C_GREEN if on else C_RED
            self.s(ry, cx, f"[{key}] {label:<10s} {status}", curses.color_pair(sc))
        r += 3
        self.s(r, bx + 3, "─" * (bw - 6), curses.color_pair(C_DIM))
        r += 1
        pw_display = self.pg_result[:bw - 6]
        self.s(r, bx + 3, pw_display, curses.color_pair(C_GREEN) | curses.A_BOLD)
        r += 1
        self.s(r, bx + 3, "─" * (bw - 6), curses.color_pair(C_DIM))
        r += 1
        # Strength meter
        bits, label, sc = _password_strength(self.pg_result)
        bar_w = 16
        filled = min(bar_w, int(bar_w * min(bits, 100) / 100))
        bar = "█" * filled + "░" * (bar_w - filled)
        self.s(r, bx + 3, f"[{bar}] {label} ({bits} bits)", curses.color_pair(sc))
        r += 2
        self.s(r, bx + 3, "[R] Regen", curses.color_pair(C_CYAN))
        self.s(r, bx + 15, "[ENTER] Use", curses.color_pair(C_CYAN) | curses.A_BOLD)
        self.s(r, bx + 29, "[ESC] Cancel", curses.color_pair(C_DIM))

    def handle_password_gen_input(self, key):
        if key == 27:
            self.mode = self._pg_return_mode
        elif key == ord("\n"):
            if self._pg_return_mode == "form":
                self.form["password"] = self.pg_result
                self.toast("PASSWORD SET")
            else:
                if copy_to_clipboard(self.pg_result):
                    clear_clipboard_after(15)
                    self.toast("PASSWORD COPIED (15s)")
                else:
                    self.toast("CLIPBOARD FAILED")
            self.mode = self._pg_return_mode
        elif key == curses.KEY_LEFT:
            self.pg_length = max(8, self.pg_length - 1)
            self._generate_password()
        elif key == curses.KEY_RIGHT:
            self.pg_length = min(64, self.pg_length + 1)
            self._generate_password()
        elif key in (ord("u"), ord("U")):
            self.pg_upper = not self.pg_upper
            self._generate_password()
        elif key in (ord("l"), ord("L")):
            self.pg_lower = not self.pg_lower
            self._generate_password()
        elif key in (ord("d"), ord("D")):
            self.pg_digits = not self.pg_digits
            self._generate_password()
        elif key in (ord("s"), ord("S")):
            self.pg_symbols = not self.pg_symbols
            self._generate_password()
        elif key in (ord("r"), ord("R")):
            self._generate_password()

    # ── Config screen ───────────────────────────────────────────────
    def draw_config(self, y, x, w):
        self.s(y, x + w//2 - 8, "⚙ CONFIGURATION", curses.color_pair(C_CYAN)|curses.A_BOLD)

        row = y + 2
        self.s(row, x+2, "ENCRYPTION", curses.color_pair(C_DIM))
        info = "Argon2id + AES-256-GCM + ChaCha20-Poly1305 + SHAKE-256"
        self.s(row+1, x+4, info[:w-8], curses.color_pair(C_GREEN))

        row += 3
        self.s(row, x+2, "VAULT LOCATION", curses.color_pair(C_DIM))
        self.s(row+1, x+4, str(get_vault_path())[:w-8], curses.color_pair(C_GREEN))

        row += 3
        self.s(row, x+2, "ENTRIES", curses.color_pair(C_DIM))
        sz = get_vault_path().stat().st_size if get_vault_path().exists() else 0
        self.s(row+1, x+4, f"{len(self._entry_index)} credentials   ({sz:,} bytes on disk)", curses.color_pair(C_GREEN))

        row += 3
        self.s(row, x+2, "─"*(w-6), curses.color_pair(C_DIM))
        row += 1

        if self.cfg_mode == "menu":
            opts = [
                ("1","Change Master Password","change_pw"),
                ("2","Change Vault Location","change_path"),
                ("3","Export All Credentials","export"),
                ("4","Import Credentials File","import_file"),
                ("5","Erase All Credentials","erase_all"),
                ("6","Auto-Lock Timer","auto_lock"),
                ("7","Theme","theme"),
                ("8","Agent Access","agent"),
            ]
            for oi, (num, label, act) in enumerate(opts):
                sel = oi == self.cfg_cursor
                pref = "▸ " if sel else "  "
                c = C_RED if act == "erase_all" else C_GREEN
                a = curses.color_pair(c)|curses.A_BOLD if sel else curses.color_pair(c)
                self.s(row, x+2, pref, a)
                self.s(row, x+4, f"[{num}] {label}", a)
                self.zone(row, x+2, 1, w-4, act)
                row += 2

        elif self.cfg_mode == "change_pw":
            self.s(row, x+2, "CHANGE MASTER PASSWORD", curses.color_pair(C_YELLOW)|curses.A_BOLD)
            row += 2
            for pi, (pl, pk) in enumerate(zip(["CURRENT PASSWORD","NEW PASSWORD","CONFIRM NEW PASSWORD"], ["current","new","confirm"])):
                active = pi == self.cfg_pw_field
                self.s(row, x+4, pl, curses.color_pair(C_GREEN) if active else curses.color_pair(C_DIM))
                self.zone(row, x+2, 2, w-4, "cfg_pw_field", pi)
                row += 1
                val = self.cfg_pw_fields.get(pk, "")
                d = "•"*len(val) if val else "(empty)"
                self.s(row, x+6, d[:w-12], curses.color_pair(C_GREEN) if val else curses.color_pair(C_DIM))
                if active:
                    cx = x+6+(len("•"*len(val)) if val else 0)
                    if cx < x+w-2:
                        self.s(row, cx, "█", curses.color_pair(C_GREEN)|curses.A_BOLD)
                row += 2
            self.s(row, x+4, "[ENTER] Apply", curses.color_pair(C_CYAN)|curses.A_BOLD)
            self.zone(row, x+4, 1, 13, "cfg_pw_save")
            self.s(row, x+22, "[ESC] Cancel", curses.color_pair(C_DIM))
            self.zone(row, x+22, 1, 12, "cfg_cancel")
            if self.cfg_error:
                self.s(row+2, x+4, f"⚠ {self.cfg_error}", curses.color_pair(C_RED)|curses.A_BOLD)

        elif self.cfg_mode == "change_path":
            self.s(row, x+2, "CHANGE VAULT LOCATION", curses.color_pair(C_YELLOW)|curses.A_BOLD)
            row += 2
            self.s(row, x+4, "CURRENT:", curses.color_pair(C_DIM))
            self.s(row+1, x+6, str(get_vault_path())[:w-10], curses.color_pair(C_GREEN))
            row += 3
            self.s(row, x+4, "NEW PATH:", curses.color_pair(C_GREEN))
            row += 1
            val = self.cfg_path_input
            d = val if val else str(get_vault_path())
            self.s(row, x+6, d[:w-10], curses.color_pair(C_GREEN) if val else curses.color_pair(C_DIM))
            cx = x+6+len(val)
            if cx < x+w-2:
                self.s(row, cx, "█", curses.color_pair(C_GREEN)|curses.A_BOLD)
            row += 2
            self.s(row, x+4, "[ENTER] Apply", curses.color_pair(C_CYAN)|curses.A_BOLD)
            self.zone(row, x+4, 1, 13, "cfg_path_save")
            self.s(row, x+22, "[ESC] Cancel", curses.color_pair(C_DIM))
            self.zone(row, x+22, 1, 12, "cfg_cancel")
            if self.cfg_error:
                self.s(row+2, x+4, f"⚠ {self.cfg_error}", curses.color_pair(C_RED)|curses.A_BOLD)

        elif self.cfg_mode == "export":
            self.s(row, x+2, "EXPORT ALL CREDENTIALS", curses.color_pair(C_YELLOW)|curses.A_BOLD)
            row += 2
            # Security warnings
            warn_attr = curses.color_pair(C_RED)|curses.A_BOLD
            warnings = [
                "╔══════════════════════════════════════════════╗",
                "║         ⚠  SECURITY WARNING  ⚠              ║",
                "╠══════════════════════════════════════════════╣",
                "║ This exports ALL credentials + passwords.   ║",
                "║ Anyone with the export password can read     ║",
                "║ EVERYTHING in your vault.                    ║",
                "║                                              ║",
                "║ If you lose the password, the exported file  ║",
                "║ CANNOT be recovered. There is no reset.      ║",
                "║                                              ║",
                "║ DO NOT share this file over email, chat,     ║",
                "║ or any insecure channel.                     ║",
                "╚══════════════════════════════════════════════╝",
            ]
            for wl in warnings:
                self.s(row, x+2, wl[:w-4], warn_attr)
                row += 1
            row += 1
            for pi, (pl, pk) in enumerate(zip(["EXPORT PASSWORD","CONFIRM PASSWORD"], ["password","confirm"])):
                active = pi == self.cfg_export_field
                self.s(row, x+4, pl, curses.color_pair(C_GREEN) if active else curses.color_pair(C_DIM))
                row += 1
                val = self.cfg_export_fields.get(pk, "")
                d = "•"*len(val) if val else "(empty)"
                self.s(row, x+6, d[:w-12], curses.color_pair(C_GREEN) if val else curses.color_pair(C_DIM))
                if active:
                    cx = x+6+(len("•"*len(val)) if val else 0)
                    if cx < x+w-2:
                        self.s(row, cx, "█", curses.color_pair(C_GREEN)|curses.A_BOLD)
                row += 2
            out_path = str(Path.home() / "vault-invaders-export.enc")
            self.s(row, x+4, f"Output: {out_path}"[:w-8], curses.color_pair(C_DIM))
            row += 2
            self.s(row, x+4, "[ENTER] Export", curses.color_pair(C_CYAN)|curses.A_BOLD)
            self.s(row, x+22, "[ESC] Cancel", curses.color_pair(C_DIM))
            if self.cfg_error:
                self.s(row+2, x+4, f"⚠ {self.cfg_error}", curses.color_pair(C_RED)|curses.A_BOLD)

        elif self.cfg_mode == "import_file":
            self.s(row, x+2, "IMPORT CREDENTIALS FILE", curses.color_pair(C_YELLOW)|curses.A_BOLD)
            row += 2
            warn_attr = curses.color_pair(C_YELLOW)|curses.A_BOLD
            warnings = [
                "╔══════════════════════════════════════════════╗",
                "║         ⚠  IMPORT WARNING  ⚠                ║",
                "╠══════════════════════════════════════════════╣",
                "║ Imported credentials will be ADDED to your  ║",
                "║ vault. Duplicates will NOT be detected.      ║",
                "║                                              ║",
                "║ Only import files from TRUSTED sources.      ║",
                "║ A tampered file could inject bad data.       ║",
                "╚══════════════════════════════════════════════╝",
            ]
            for wl in warnings:
                self.s(row, x+2, wl[:w-4], warn_attr)
                row += 1
            row += 1
            if self.cfg_import_preview is not None:
                count = len(self.cfg_import_preview)
                self.s(row, x+4, f"Found {count} credentials. Import them?", curses.color_pair(C_GREEN)|curses.A_BOLD)
                row += 2
                self.s(row, x+4, "[Y] Confirm Import", curses.color_pair(C_CYAN)|curses.A_BOLD)
                self.s(row, x+26, "[N] Cancel", curses.color_pair(C_DIM))
            else:
                fields = [("FILE PATH", "path"), ("IMPORT PASSWORD", "password")]
                for pi, (pl, pk) in enumerate(fields):
                    active = pi == self.cfg_import_field
                    self.s(row, x+4, pl, curses.color_pair(C_GREEN) if active else curses.color_pair(C_DIM))
                    row += 1
                    val = self.cfg_import_fields.get(pk, "")
                    if pk == "password":
                        d = "•"*len(val) if val else "(empty)"
                    else:
                        d = val if val else "(empty)"
                    self.s(row, x+6, d[:w-12], curses.color_pair(C_GREEN) if val else curses.color_pair(C_DIM))
                    if active:
                        cx = x+6+(len("•"*len(val)) if pk == "password" and val else len(val) if val else 0)
                        if cx < x+w-2:
                            self.s(row, cx, "█", curses.color_pair(C_GREEN)|curses.A_BOLD)
                    row += 2
                self.s(row, x+4, "[ENTER] Import", curses.color_pair(C_CYAN)|curses.A_BOLD)
                self.s(row, x+22, "[ESC] Cancel", curses.color_pair(C_DIM))
            if self.cfg_error:
                self.s(row+2, x+4, f"⚠ {self.cfg_error}", curses.color_pair(C_RED)|curses.A_BOLD)

        elif self.cfg_mode == "erase_all":
            self.s(row, x+2, "ERASE ALL CREDENTIALS", curses.color_pair(C_RED)|curses.A_BOLD)
            row += 2
            warn_attr = curses.color_pair(C_RED)|curses.A_BOLD
            warnings = [
                "╔══════════════════════════════════════════════╗",
                "║      ⚠  DANGER — IRREVERSIBLE ACTION  ⚠     ║",
                "╠══════════════════════════════════════════════╣",
                "║ This will PERMANENTLY DELETE every single    ║",
                "║ credential stored in your vault.             ║",
                "║                                              ║",
                "║ There is NO undo. There is NO recovery.      ║",
                "║ If you have not exported a backup, all       ║",
                "║ passwords will be LOST FOREVER.              ║",
                "║                                              ║",
                "║ Enter your master password to confirm.       ║",
                "╚══════════════════════════════════════════════╝",
            ]
            for wl in warnings:
                self.s(row, x+2, wl[:w-4], warn_attr)
                row += 1
            row += 1
            self.s(row, x+4, "MASTER PASSWORD", curses.color_pair(C_RED))
            row += 1
            val = self.cfg_erase_pw
            d = "•"*len(val) if val else "(empty)"
            self.s(row, x+6, d[:w-12], curses.color_pair(C_RED) if val else curses.color_pair(C_DIM))
            cx = x+6+(len("•"*len(val)) if val else 0)
            if cx < x+w-2:
                self.s(row, cx, "█", curses.color_pair(C_RED)|curses.A_BOLD)
            row += 2
            count = len(self._entry_index)
            self.s(row, x+4, f"This will destroy {count} credential{'s' if count != 1 else ''}.", curses.color_pair(C_RED))
            row += 2
            self.s(row, x+4, "[ENTER] Erase Everything", curses.color_pair(C_RED)|curses.A_BOLD)
            self.s(row, x+32, "[ESC] Cancel", curses.color_pair(C_DIM))
            if self.cfg_error:
                self.s(row+2, x+4, f"⚠ {self.cfg_error}", curses.color_pair(C_RED)|curses.A_BOLD)

        elif self.cfg_mode == "auto_lock":
            self.s(row, x+2, "AUTO-LOCK TIMER", curses.color_pair(C_YELLOW)|curses.A_BOLD)
            row += 2
            self.s(row, x+4, "Lock the vault after inactivity:", curses.color_pair(C_DIM))
            row += 2
            options = [("2 MIN", 120), ("5 MIN", 300), ("15 MIN", 900)]
            ox = x + 4
            for label, val in options:
                is_sel = self.inactivity_timeout == val
                if is_sel:
                    attr = curses.color_pair(C_GREEN_INV) | curses.A_BOLD
                else:
                    attr = curses.color_pair(C_DIM)
                padded = f" {label} "
                self.s(row, ox, padded, attr)
                self.zone(row, ox, 1, len(padded), "set_auto_lock", val)
                ox += len(padded) + 3
            row += 2
            mins = self.inactivity_timeout // 60
            self.s(row, x+4, f"Current: {mins} minute{'s' if mins != 1 else ''}", curses.color_pair(C_GREEN))
            row += 2
            self.s(row, x+4, "[←→] Change", curses.color_pair(C_CYAN))
            self.s(row, x+20, "[ENTER] Save", curses.color_pair(C_CYAN)|curses.A_BOLD)
            self.s(row, x+36, "[ESC] Cancel", curses.color_pair(C_DIM))

        elif self.cfg_mode == "theme":
            self.s(row, x+2, "THEME", curses.color_pair(C_YELLOW)|curses.A_BOLD)
            row += 2
            self.s(row, x+4, "Choose your terminal color scheme:", curses.color_pair(C_DIM))
            row += 2
            current_theme = load_config().get("theme", "green")
            ox = x + 4
            for name in THEME_NAMES:
                is_sel = self._cfg_theme_choice == name
                if is_sel:
                    attr = curses.color_pair(C_GREEN_INV) | curses.A_BOLD
                else:
                    attr = curses.color_pair(C_DIM)
                padded = f" {name.upper()} "
                self.s(row, ox, padded, attr)
                ox += len(padded) + 2
            row += 2
            self.s(row, x+4, f"Current: {current_theme.upper()}", curses.color_pair(C_GREEN))
            row += 2
            self.s(row, x+4, "[←→] Change", curses.color_pair(C_CYAN))
            self.s(row, x+20, "[ENTER] Apply", curses.color_pair(C_CYAN)|curses.A_BOLD)
            self.s(row, x+36, "[ESC] Cancel", curses.color_pair(C_DIM))

        elif self.cfg_mode == "agent":
            self.draw_agent_settings(row, x, w)
        elif self.cfg_mode == "agent_issue":
            self.draw_agent_issue(row, x, w)
        elif self.cfg_mode == "agent_token_show":
            self.draw_agent_token(row, x, w)

    # ── Agent Access screens ─────────────────────────────────────
    def _draw_cfg_error(self, row, x, w):
        if self.cfg_error:
            for i, ln in enumerate(wrap_fixed(f"⚠ {self.cfg_error}", w-8)[:3]):
                self.s(row+i, x+4, ln, curses.color_pair(C_RED)|curses.A_BOLD)

    def draw_agent_settings(self, row, x, w):
        st = self._agent_cfg()
        self.s(row, x+2, "AGENT ACCESS", curses.color_pair(C_YELLOW)|curses.A_BOLD)
        self.s(row, x+16, "AI agents get read-only, audited access", curses.color_pair(C_DIM))
        row += 2
        vx = x + 26
        for ri, key in enumerate(AGENT_ROWS):
            sel = ri == self.agent_cursor
            pref = "▸ " if sel else "  "
            base = curses.color_pair(C_GREEN)|curses.A_BOLD if sel else curses.color_pair(C_GREEN)
            self.s(row, x+2, pref, base)
            self.zone(row, x+2, 1, w-4, "agent_row", ri)
            if key == "issue":
                self.s(row, x+4, AGENT_ROW_LABELS[key], curses.color_pair(C_CYAN)|curses.A_BOLD)
                row += 1
                continue
            self.s(row, x+4, AGENT_ROW_LABELS[key], base)
            if key == "agent_rate_limit":
                v = _choice(st.get(key), RATE_LIMIT_CHOICES, AGENT_DEFAULTS[key])
                self.s(row, vx, f"◂ {rate_limit_label(v)} ▸", base)
                if v == 0:
                    self.s(row, vx+15, "no cap on agent requests", curses.color_pair(C_RED))
            elif key == "agent_approval_timeout":
                v = _choice(st.get(key), TIMEOUT_CHOICES, AGENT_DEFAULTS[key])
                self.s(row, vx, f"◂ {v} s ▸", base)
            elif key == "agent_default_programs":
                if self.agent_prog_edit is not None and sel:
                    txt = self.agent_prog_edit
                    shown = txt[-(w-34):] if len(txt) > w-34 else txt
                    self.s(row, vx, shown, curses.color_pair(C_GREEN))
                    self.s(row, vx+len(shown), "█", curses.color_pair(C_GREEN)|curses.A_BOLD)
                else:
                    progs = st.get(key) if isinstance(st.get(key), list) else []
                    txt = ", ".join(str(p) for p in progs) or "(none)"
                    self.s(row, vx, txt[:w-34], base if progs else curses.color_pair(C_DIM))
            else:
                on = agent_flag(st, key)
                if on:
                    c = C_RED_INV if key == "agent_allow_reveal" else C_GREEN_INV
                    self.s(row, vx, " ON  ", curses.color_pair(c)|curses.A_BOLD)
                else:
                    self.s(row, vx, " OFF ", curses.color_pair(C_DIM))
                if key == "agent_allow_reveal" and on:
                    self.s(row, vx+7, "agents may read raw secret values", curses.color_pair(C_RED))
                if key == "agent_restrict_commands" and not on:
                    self.s(row, vx+7, "new tokens may run ANY command", curses.color_pair(C_RED))
            row += 1
        row += 1
        self.s(row, x+2, "─"*(w-6), curses.color_pair(C_DIM))
        row += 1
        state = self._agent_state_cache
        rows = active_token_rows(state) if state is not None else []
        self.s(row, x+2, f"ACTIVE TOKENS ({len(rows)})", curses.color_pair(C_DIM))
        if rows:
            self.s(row, x+22, "↓ select · ENTER edits", curses.color_pair(C_DIM))
        row += 1
        if self._agent_footer_err:
            self.s(row, x+4, self._agent_footer_err[:w-8], curses.color_pair(C_RED))
            row += 1
        elif not rows:
            self.s(row, x+4, "(none)", curses.color_pair(C_DIM))
            row += 1
        h, _ = self.scr.getmaxyx()
        room = max(1, h - 4 - row - (4 if self.cfg_error else 0))
        for ti, (name, left, unrestricted) in enumerate(rows):
            if ti == room - 1 and len(rows) > room:
                self.s(row, x+4, f"+{len(rows) - ti} more (see AUDIT tab)", curses.color_pair(C_DIM))
                row += 1
                break
            tsel = self.agent_cursor == len(AGENT_ROWS) + ti
            tattr = curses.color_pair(C_GREEN) | (curses.A_BOLD if tsel else 0)
            self.s(row, x+2, "▸ " if tsel else "  ", tattr)
            self.s(row, x+4, _safe_text(name)[:24], tattr)
            self.zone(row, x+2, 1, w-4, "agent_token", ti)
            self.s(row, x+30, f"expires in {left}", curses.color_pair(C_DIM))
            if unrestricted:
                self.s(row, x+50, "UNRESTRICTED", curses.color_pair(C_RED)|curses.A_BOLD)
            row += 1
        self._draw_cfg_error(row+1, x, w)

    def draw_agent_issue(self, row, x, w):
        st = self._agent_cfg()
        f = self.agent_issue
        editing = f.get("edit_id") is not None
        self.s(row, x+2, "EDIT TOKEN" if editing else "ISSUE UNATTENDED TOKEN",
               curses.color_pair(C_YELLOW)|curses.A_BOLD)
        if editing:
            self.s(row, x+14, "same token string; saving rewrites what it can do",
                   curses.color_pair(C_DIM))
        row += 2
        flagged = flagged_entry_indices(self._entry_index)
        unattended = agent_flag(st, "agent_unattended")
        if not unattended or not flagged:
            why = ("Unattended mode is off. Turn it on in Agent Access first."
                   if not unattended else
                   "No entry is flagged for agent access. Edit an entry and set AGENT ACCESS.")
            self.s(row, x+4, why[:w-8], curses.color_pair(C_YELLOW))
            row += 2
            self.s(row, x+4, "[ISSUE] disabled", curses.color_pair(C_DIM))
            self.s(row, x+24, "[ESC] Back", curses.color_pair(C_DIM))
            self.zone(row, x+24, 1, 10, "agent_back")
            self._draw_cfg_error(row+2, x, w)
            return
        fields = self._agent_issue_fields(st)
        cur = fields[min(f["field"], len(fields)-1)]
        lx, vx = x+4, x+22

        def label(name, text, r):
            self.s(r, lx, text, curses.color_pair(C_GREEN) if cur == name else curses.color_pair(C_DIM))
            self.zone(r, x+2, 1, w-4, "agent_issue_field", fields.index(name))

        label("name", "NAME", row)
        nm = f["name"]
        self.s(row, vx, (nm or "(empty)")[:w-26], curses.color_pair(C_GREEN) if nm else curses.color_pair(C_DIM))
        if cur == "name":
            self.s(row, vx+len(nm[:w-26]), "█", curses.color_pair(C_GREEN)|curses.A_BOLD)
        row += 2
        label("ttl", "EXPIRES IN", row)
        ox = vx
        for k in self._issue_ttl_keys():
            padded = f" keep ({f['keep_left']}) " if k == "keep" else f" {k} "
            a = curses.color_pair(C_GREEN_INV)|curses.A_BOLD if f["ttl"] == k else curses.color_pair(C_DIM)
            self.s(row, ox, padded, a)
            self.zone(row, ox, 1, len(padded), "agent_issue_ttl", k)
            ox += len(padded) + 1
        if cur == "ttl":
            self.s(row, ox+1, "← →", curses.color_pair(C_DIM))
        row += 2
        label("entries", "CREDENTIALS", row)
        mode = f.get("cred_mode", "all")
        ox = vx
        for k, text in (("all", f" ALL ({len(flagged)}) "), ("selected", " SELECTED ")):
            a = curses.color_pair(C_GREEN_INV)|curses.A_BOLD if mode == k else curses.color_pair(C_DIM)
            self.s(row, ox, text, a)
            self.zone(row, ox, 1, len(text), "agent_issue_cred", k)
            ox += len(text) + 1
        if cur == "entries":
            self.s(row, ox+1, "← →" + ("  ENTER: choose" if mode == "selected" else ""),
                   curses.color_pair(C_DIM))
        row += 1
        if mode == "selected":
            sel = f.get("selected") or set()
            chosen = [self._entry_index[i] for i in flagged if i in sel]
            names = ", ".join(_safe_text(f"{e.get('system','')}/{e.get('username','')} [{e.get('env','')}]")
                              for e in chosen)
            text = (f"{len(chosen)} of {len(flagged)}: {names}" if chosen
                    else "none ticked · ENTER to choose")
            self.s(row, vx, ellipsize(text, max(1, w-26)),
                   curses.color_pair(C_GREEN) if chosen else curses.color_pair(C_RED))
            self.zone(row, vx, 1, max(1, w-26), "agent_issue_pick")
        else:
            self.s(row, vx, "every AI-enabled entry, copied as it is now"[:max(1, w-26)],
                   curses.color_pair(C_DIM))
        row += 2
        if "programs" in fields:
            label("programs", "ALLOWED PROGRAMS", row)
            pv = f["programs"]
            shown = pv[-(w-28):] if len(pv) > w-28 else pv
            self.s(row, vx, shown or "(empty)", curses.color_pair(C_GREEN) if pv else curses.color_pair(C_DIM))
            if cur == "programs":
                self.s(row, vx+len(shown), "█", curses.color_pair(C_GREEN)|curses.A_BOLD)
            self.s(row+1, vx, ("comma-separated, e.g. psql, curl  ·  optional" if pv else
                               "optional · empty = any program but shells")[:max(1, w-26)],
                   curses.color_pair(C_DIM))
            self.s(row+2, lx, ALLOWLIST_WARNING[:w-8], curses.color_pair(C_YELLOW))
            row += 4
        else:
            self.s(row, lx, "UNRESTRICTED: agent may run ANY command with these secrets"[:w-8],
                   curses.color_pair(C_RED)|curses.A_BOLD)
            row += 2
        reveal = "ON" if agent_flag(st, "agent_allow_reveal") else "off"
        pol = issue_policy(st, None)
        how = "applied to the token on save" if editing else "frozen into the token"
        self.s(row, lx, f"POLICY  raw reveal {reveal} · {rate_limit_label(pol['rate_limit'])} · {how}"[:w-8],
               curses.color_pair(C_RED) if reveal == "ON" else curses.color_pair(C_DIM))
        row += 2
        if f.get("warnings"):
            for wmsg in f["warnings"]:
                self.s(row, lx, f"⚠ {wmsg}"[:w-8], curses.color_pair(C_RED)|curses.A_BOLD)
                row += 1
            self.s(row, lx, ("Allows: " + ", ".join(f["resolved"] or []))[:w-8], curses.color_pair(C_RED))
            row += 1
            self.s(row, lx, f"Press ENTER again to {'save' if editing else 'issue'} anyway.",
                   curses.color_pair(C_RED))
            row += 2
        a = curses.color_pair(C_CYAN)|curses.A_BOLD
        if cur == "issue":
            a |= curses.A_REVERSE
        self.s(row, lx, "[ENTER] Save " if editing else "[ENTER] Issue", a)
        self.zone(row, lx, 1, 13, "agent_issue_go")
        self.s(row, x+22, "[ESC] Back", curses.color_pair(C_DIM))
        self.zone(row, x+22, 1, 10, "agent_back")
        self._draw_cfg_error(row+2, x, w)
        if f.get("picker") is not None:
            self._draw_cred_picker(flagged)
        if f.get("info") is not None:
            self._draw_cred_info()

    def _popup_frame(self, bh, bw, color):
        """Clear and frame a centred pop-up; clicks outside it do nothing."""
        h, w = self.scr.getmaxyx()
        bw, bh = max(20, min(bw, w - 2)), max(5, min(bh, h - 2))
        bx, by = max(0, (w - bw) // 2), max(0, (h - bh) // 2)
        self.zone(0, 0, h, w, "noop")
        for r in range(by, by + bh):
            self.s(r, bx, " " * bw, curses.color_pair(color))
        self.draw_box(by, bx, bh, bw, color)
        return by, bx, bh, bw

    def _env_attr(self, env: str):
        return curses.color_pair({"DEV": C_GREEN_INV, "TEST": C_YELLOW_INV,
                                  "PROD": C_RED_INV}.get(env, C_GREEN_INV))

    def _draw_cred_picker(self, flagged: list):
        f = self.agent_issue
        cursor = min(f["picker"].get("cursor", 0), max(0, len(flagged) - 1))
        sel = f.get("selected") or set()
        h, _ = self.scr.getmaxyx()
        n = len(flagged)
        vis = max(1, min(n, h - 12))
        by, bx, bh, bw = self._popup_frame(vis + 7, 78, C_CYAN)
        vis = max(1, min(vis, bh - 7))
        tw = bw - 4
        n_sel = sum(1 for i in flagged if i in sel)
        self.s(by+1, bx+2, "SELECT CREDENTIALS", curses.color_pair(C_CYAN)|curses.A_BOLD)
        self.s(by+1, bx+22, f"{n_sel} of {n} ticked", curses.color_pair(C_DIM))
        sw, uw = max(8, (tw - 22) // 2), max(8, (tw - 22) - (tw - 22) // 2)
        self.s(by+3, bx+2, f"    {'SYSTEM':<{sw}} {'USERNAME':<{uw}} ENV    TAG"[:tw], curses.color_pair(C_DIM))
        top = min(max(0, cursor - vis + 1), max(0, n - vis))
        for k, r in enumerate(range(top, min(n, top + vis))):
            e = self._entry_index[flagged[r]]
            on = flagged[r] in sel
            y = by + 4 + k
            attr = curses.color_pair(C_GREEN) if on else curses.color_pair(C_DIM)
            if r == cursor:
                attr |= curses.A_REVERSE
            sysn = ellipsize(_safe_text(e.get("system", "")), sw)
            user = ellipsize(_safe_text(e.get("username", "")), uw)
            self.s(y, bx+2, f"[{'x' if on else ' '}] {sysn:<{sw}} {user:<{uw}}"[:tw], attr)
            ex = bx + 2 + 4 + sw + 1 + uw + 1
            env = str(e.get("env") or "DEV")
            self.s(y, ex, f" {ellipsize(_safe_text(env), 5)} ", self._env_attr(env))
            tag = _safe_text(e.get("tag") or "")
            if tag and ex + 8 < bx + bw - 2:
                self.s(y, ex + 8, ellipsize(tag, bx + bw - 3 - (ex + 8)), curses.color_pair(C_DIM))
            self.zone(y, bx+1, 1, bw-2, "agent_pick_row", r)
        if top > 0:
            self.s(by+3, bx+bw-12, f"↑ {top} more", curses.color_pair(C_DIM))
        if top + vis < n:
            self.s(by+4+vis, bx+bw-12, f"↓ {n - top - vis} more", curses.color_pair(C_DIM))
        foot = "SPACE tick  [A] all/none  [I] info  [ENTER] done"
        self.s(by+bh-2, bx+2, foot[:tw], curses.color_pair(C_CYAN))
        self.zone(by+bh-2, bx+2, 1, len(foot[:tw]), "agent_pick_done")

    def _draw_cred_info(self):
        inf = self.agent_issue["info"]
        e = self._decrypt_entry(inf["idx"])
        try:
            lines = entry_info_lines(e, inf["show"])
        finally:
            e.clear()
            del e
        h, _ = self.scr.getmaxyx()
        bw = min(78, self.scr.getmaxyx()[1] - 2)
        vw = max(10, bw - 20)  # value column width
        rows = []  # (label, text, shared, first line of the field)
        for label, val, shared in lines:
            parts = []
            for ln in (val.split("\n") if val else [""]):
                parts += wrap_fixed(_safe_text(ln), vw)
            for j, part in enumerate(parts):
                rows.append((label if j == 0 else "", part, shared, j == 0))
            if not shared:
                rows.append(("", "not shared with agents", None, False))
        room = max(3, h - 8)
        hidden = max(0, len(rows) - room)
        rows = rows[:room]
        by, bx, bh, bw = self._popup_frame(len(rows) + 5 + (1 if hidden else 0), bw, C_YELLOW)
        name = dict((l, v) for l, v, _ in lines)
        title = _safe_text(f"{name.get('SYSTEM', '')} / {name.get('USERNAME', '')}")
        self.s(by+1, bx+2, ellipsize(title, bw - 14), curses.color_pair(C_YELLOW)|curses.A_BOLD)
        env = name.get("ENVIRONMENT", "DEV")
        self.s(by+1, bx+bw-3-len(env)-2, f" {env} ", self._env_attr(env))
        for k, (label, text, shared, _first) in enumerate(rows):
            y = by + 3 + k
            self.s(y, bx+2, label, curses.color_pair(C_DIM))
            col = (curses.color_pair(C_DIM) if shared is None or shared is False
                   else curses.color_pair(C_GREEN))
            self.s(y, bx+17, text, col)
        if hidden:
            self.s(by+3+len(rows), bx+17, f"… {hidden} more lines", curses.color_pair(C_DIM))
        foot = f"[S] {'hide' if inf['show'] else 'show'} password  [ESC] back"
        self.s(by+bh-2, bx+2, foot, curses.color_pair(C_CYAN))
        self.zone(by+bh-2, bx+2, 1, 4 + 5 + 9, "agent_info_show")
        self.zone(by+bh-2, bx+bw-14, 1, 12, "agent_info_close")

    def draw_agent_token(self, row, x, w):
        buf = self._agent_token_buf
        if buf is None:
            return
        token = buf.decode("ascii")
        self.s(row, x+2, "TOKEN ISSUED", curses.color_pair(C_YELLOW)|curses.A_BOLD)
        row += 1
        self.s(row, x+4, "Shown once: it is cleared from the screen when you leave."[:w-8],
               curses.color_pair(C_RED)|curses.A_BOLD)
        row += 2
        for ln in wrap_fixed(token, w-6):  # one line on an 80-col box
            self.s(row, x+4, ln, curses.color_pair(C_GREEN)|curses.A_BOLD)
            row += 1
        row += 1
        self.s(row, x+4, "CLAUDE CODE SETUP  (press S to copy it whole)", curses.color_pair(C_DIM))
        row += 1
        for ln in textwrap.wrap(agent_setup_line(token), w-6, break_on_hyphens=False):
            self.s(row, x+4, ln, curses.color_pair(C_GREEN))
            row += 1
        row += 1
        self.s(row, x+4, "[C] Copy token", curses.color_pair(C_CYAN)|curses.A_BOLD)
        self.zone(row, x+4, 1, 14, "agent_token_copy")
        self.s(row, x+22, "[S] Copy setup line", curses.color_pair(C_CYAN)|curses.A_BOLD)
        self.zone(row, x+22, 1, 19, "agent_token_copy_setup")
        self.s(row, x+45, "[ESC] Done", curses.color_pair(C_DIM))
        self.zone(row, x+45, 1, 10, "agent_token_done")
        self._draw_cfg_error(row+2, x, w)

    # ── Import screen ─────────────────────────────────────────────
    def draw_import(self, y, x, w):
        self.s(y, x + w//2 - 10, "📥 IMPORT CREDENTIALS", curses.color_pair(C_CYAN)|curses.A_BOLD)

        row = y + 2
        self.s(row, x+2, "Paste a JSON credential into your clipboard,", curses.color_pair(C_DIM))
        row += 1
        self.s(row, x+2, "then press ENTER to import it.", curses.color_pair(C_DIM))
        row += 2

        self.s(row, x+2, "EXPECTED FORMAT:", curses.color_pair(C_YELLOW))
        row += 1
        sample = '{"system":"...","username":"...","password":"...",'
        self.s(row, x+4, sample[:w-8], curses.color_pair(C_DIM))
        row += 1
        sample2 = ' "hostname":"...","port":"...","env":"DEV"}'
        self.s(row, x+4, sample2[:w-8], curses.color_pair(C_DIM))
        row += 2

        self.s(row, x+2, "─"*(w-6), curses.color_pair(C_DIM))
        row += 1

        # Action buttons
        imp_btn = "▸ [ENTER] Read from Clipboard & Import"
        self.s(row, x+4, imp_btn, curses.color_pair(C_GREEN)|curses.A_BOLD)
        self.zone(row, x+4, 1, len(imp_btn), "do_import")
        row += 2

        # Preview / error
        if self.import_error:
            self.s(row, x+4, f"⚠ {self.import_error}", curses.color_pair(C_RED)|curses.A_BOLD)
            row += 2

        if self.import_preview:
            self.s(row, x+2, "PREVIEW:", curses.color_pair(C_YELLOW)|curses.A_BOLD)
            row += 1
            preview_fields = [
                ("System", self.import_preview.get("system","")),
                ("User", self.import_preview.get("username","")),
                ("Pass", "•"*len(self.import_preview.get("password",""))),
                ("Host", self.import_preview.get("hostname","")),
                ("Port", self.import_preview.get("port","")),
                ("URL", self.import_preview.get("url","")),
                ("Env", self.import_preview.get("env","DEV")),
                ("Desc", self.import_preview.get("description","")),
            ]
            for label, val in preview_fields:
                if val:
                    self.s(row, x+4, f"{label}: ", curses.color_pair(C_DIM))
                    self.s(row, x+4+len(label)+2, val[:w-len(label)-10], curses.color_pair(C_GREEN))
                    row += 1
            row += 1
            confirm_btn = "▸ [Y] Confirm Import"
            self.s(row, x+4, confirm_btn, curses.color_pair(C_GREEN)|curses.A_BOLD)
            self.zone(row, x+4, 1, len(confirm_btn), "confirm_import")
            cancel_btn = "[N] Cancel"
            self.s(row, x+30, cancel_btn, curses.color_pair(C_RED))
            self.zone(row, x+30, 1, len(cancel_btn), "cancel_import")

    def _do_import(self):
        """Read clipboard, parse JSON, show preview."""
        self.import_error = ""
        self.import_preview = None
        raw = read_from_clipboard().strip()
        if not raw:
            self.import_error = "CLIPBOARD IS EMPTY"
            return
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as e:
            self.import_error = f"INVALID JSON: {e}"
            return
        if isinstance(data, list):
            if not data:
                self.import_error = "EMPTY ARRAY"; return
            data = data[0]  # take first entry
        if not isinstance(data, dict):
            self.import_error = "EXPECTED JSON OBJECT"; return
        if not data.get("system") or not data.get("username") or not data.get("password"):
            self.import_error = "MISSING: system, username, or password"; return
        # Normalize fields
        entry = {}
        for field in self.form_fields:
            if field == "agent_access":
                entry[field] = False  # never enabled by import
                continue
            entry[field] = str(data.get(field, ""))
        if not entry.get("env") or entry["env"] not in ("DEV","TEST","PROD"):
            entry["env"] = "DEV"
        self.import_preview = entry

    def _confirm_import(self):
        if self.import_preview:
            self._add_secure_entry(dict(self.import_preview))
            self._save_vault_from_secure()
            self.toast("CREDENTIAL IMPORTED")
            self.import_preview = None
            self.import_error = ""
            self.tab = 0
            self.mode = "list"

    def _export_entry(self):
        items = self.filtered()
        if items and self.cursor < len(items):
            orig_idx, _ = items[self.cursor]
            e = self._decrypt_entry(orig_idx)
            export = {}
            for field in self.form_fields:
                if field == "agent_access":
                    continue
                val = e.get(field, "")
                if val:
                    export[field] = val
            json_str = json.dumps(export, indent=2, ensure_ascii=False)
            if copy_to_clipboard(json_str):
                self.toast("JSON COPIED TO CLIPBOARD")
            else:
                self.toast("CLIPBOARD FAILED")

    # ── Toast ───────────────────────────────────────────────────────
    def draw_toast(self):
        if self.toast_msg and time.time() - self.toast_time < 2:
            h, w = self.scr.getmaxyx()
            msg = f" 👾 {self.toast_msg} "
            self.s(h-2, w//2 - len(msg)//2, msg, curses.color_pair(C_GREEN_INV)|curses.A_BOLD)
        elif time.time() - self.toast_time >= 2:
            self.toast_msg = ""

    def draw_help(self):
        h, w = self.scr.getmaxyx()
        helps = {
            "tabs": " ←→/Tab:Switch  ENTER/↓:Open  R:Refresh  Q:Quit  L:Lock ",
            "list": "",
            "detail": " C:User P:Pass U:URL S:Show F:Fav G:Gen N:Notes E:Edit W:Dup X:Export D:Del ESC:Back ",
            "form": " TAB/↑↓:Fields  ENTER:Save  ESC:Back  ←→:Env ",
            "confirm_delete": ' Type "delete" + ENTER   ESC:Cancel ',
            "config": " ↑↓:Navigate  ENTER:Select  ESC:Tab Bar ",
            "import": " ENTER:Read Clipboard  Y:Confirm  N:Cancel  ESC:Tab Bar ",
            "notes_editor": "",
        }
        ht = helps.get(self.mode, "")
        if self.mode == "config" and self.cfg_mode == "agent":
            ht = (" Type list  ENTER:Save  ESC:Cancel " if self.agent_prog_edit is not None
                  else " ↑↓:Navigate  ENTER/SPACE:Toggle  ←→:Change  ESC:Back ")
        elif self.mode == "config" and self.cfg_mode == "agent_issue":
            fi = self.agent_issue
            if fi.get("info") is not None:
                ht = " S:Show/hide password  ESC:Back to list "
            elif fi.get("picker") is not None:
                ht = " ↑↓:Move  SPACE:Tick  A:All/none  I:Info  ENTER/ESC:Done "
            else:
                ht = f" ↑↓:Fields  ←→:Change  ENTER:{'Save' if fi.get('edit_id') else 'Issue'}  ESC:Back "
        elif self.mode == "config" and self.cfg_mode == "agent_token_show":
            ht = " C:Copy token  S:Copy setup line  ESC/ENTER:Done (token is erased) "
        elif self.mode == "config" and self.cfg_mode != "menu":
            ht = " TAB/↑↓:Fields  ENTER:Apply  ESC:Cancel "
        elif self.mode == "audit" and self.audit_view is not None:
            ht = self._audit_help()
        self.s(h-1, 0, ht[:w-1], curses.color_pair(C_DIM))

    # ── Main draw ───────────────────────────────────────────────────
    def draw(self):
        self.scr.erase()
        self.click_zones = []
        h, w = self.scr.getmaxyx()
        if self.stars:
            self.stars.draw(self.scr)
        self.draw_header()
        cy = 5

        if self.tab == 0:
            split = min(40, w//3)
            self.draw_search(cy, 0, split)
            self.zone(cy, 0, 3, split, "focus_search")
            for i in range(cy, h-2):
                self.s(i, split, "│", curses.color_pair(C_DIM))
            max_vis = max(1, (h - cy - 6) // 2)
            self.draw_list(cy+3, 0, split-1, max_vis)
            self.s(h-3, 1, "[+] NEW ENTRY", curses.color_pair(C_CYAN)|curses.A_BOLD)
            self.zone(h-3, 1, 1, 13, "add_entry")
            rx, rw = split+2, w-split-3
            if self.mode == "form":
                self.draw_form(cy, rx, rw)
            else:
                self.draw_detail(cy, rx, rw)

        elif self.tab == 1:
            fw = min(70, w-4)
            if self.mode == "form":
                self.draw_form(cy, max(1, w//2-fw//2), fw)
            else:
                # Passive view — show prompt to press Enter
                self.s(cy+4, w//2-12, "Press ENTER to add new", curses.color_pair(C_DIM))
                for i, ln in enumerate(INVADER_SM):
                    self.s(cy+1+i, w//2 - len(ln)//2, ln, curses.color_pair(C_CYAN))

        elif self.tab == 2:
            iw = min(70, w-4)
            if self.mode == "import":
                self.draw_import(cy, max(1, w//2-iw//2), iw)
            else:
                self.s(cy+3, w//2-14, "Press ENTER to import", curses.color_pair(C_DIM))
                self.s(cy+1, w//2-3, "📥 📥 📥", curses.color_pair(C_CYAN))

        elif self.tab == 3:
            cw = min(80, w-4)
            if self.mode == "config":
                self.draw_config(cy, max(1, w//2-cw//2), cw)
            else:
                self.s(cy+4, w//2-14, "Press ENTER to configure", curses.color_pair(C_DIM))
                self.s(cy+2, w//2-3, "⚙ ⚙ ⚙", curses.color_pair(C_CYAN))

        elif self.tab == 4:
            if self.mode == "audit" and self.audit_view is not None:
                self.draw_audit(cy, 1, max(10, w-2))
            else:
                self.s(cy+4, w//2-12, "Press ENTER to view audit", curses.color_pair(C_DIM))
                self.s(cy+2, w//2-3, "🛡 🛡 🛡", curses.color_pair(C_CYAN))

        self.draw_toast()
        if self.mode == "confirm_delete":
            self.draw_confirm()
        if self.mode == "notes_editor":
            self.draw_notes_editor()
        if self.mode == "password_gen":
            self.draw_password_gen()
        self.draw_help()
        self.draw_agent_modal()  # last: above every other mode
        self.scr.refresh()

    # ── Input handlers ──────────────────────────────────────────────
    def _tab_switches_tabs(self) -> bool:
        """Tab/Shift-Tab change the top tab only while browsing. Inside a screen
        that is being filled in or confirmed, Tab belongs to that screen."""
        m = self.mode
        if m in ("form", "notes_editor", "password_gen", "confirm_delete"):
            return False
        if m == "config":
            return getattr(self, "cfg_mode", "menu") == "menu"
        if m == "import":
            return getattr(self, "import_preview", None) is None
        if m == "audit":
            v = getattr(self, "audit_view", None)
            return v is None or (v.get("confirm") is None and v.get("panel") == "events")
        return True

    def handle_tabs_input(self, key):
        """Tab bar is focused. ←→/Tab switch tabs, Enter/↓ dives into content."""
        if key in (curses.KEY_LEFT, curses.KEY_BTAB):
            self.tab = (self.tab - 1) % len(TABS)
        elif key in (curses.KEY_RIGHT, ord("\t")):
            self.tab = (self.tab + 1) % len(TABS)
        elif key in (ord("\n"), curses.KEY_DOWN):
            self._enter_tab()
        elif key in (ord("q"), ord("Q")):
            return "quit"
        elif key in (ord("l"), ord("L")):
            return "lock"
        elif key in (ord("r"), ord("R")):
            self._refresh_vault()
        return None

    def _enter_tab(self):
        """Dive into the currently selected tab's content."""
        if self.tab == 0:
            self.mode = "list"
        elif self.tab == 1:
            self._open_add_form()
        elif self.tab == 2:
            self.mode = "import"
            self.import_error = ""
            self.import_preview = None
        elif self.tab == 3:
            self.mode = "config"
            self.cfg_mode = "menu"
            self.cfg_error = ""
        elif self.tab == 4:
            self._open_audit(reset_panel=True)

    def handle_list_input(self, key):
        items = self.filtered()
        if key == 27:  # ESC → clear search or tab bar
            if self.search:
                self.search = ""
                self.cursor = 0
                self.scroll = 0
            else:
                self.mode = "tabs"
        elif key == curses.KEY_UP:
            self.cursor = max(0, self.cursor-1)
        elif key == curses.KEY_DOWN:
            self.cursor = min(len(items)-1, self.cursor+1) if items else 0
        elif key == ord("\n"):
            if items:
                self.mode = "detail"
                self.show_pw = False
        elif key in (127, curses.KEY_BACKSPACE, 8):
            self.search = self.search[:-1]; self.cursor = 0
        elif 32 <= key < 127:
            self.search += chr(key); self.cursor = 0
        return None

    def handle_detail_input(self, key):
        items = self.filtered()
        if not items or self.cursor >= len(items):
            self.mode = "list"; return None
        orig_idx, _ = items[self.cursor]
        e = self._decrypt_entry(orig_idx)
        if key == 27:
            self.mode = "list"; self.show_pw = False
        elif key in (ord("c"), ord("C")):
            self.toast("USERNAME COPIED" if copy_to_clipboard(e.get("username","")) else "CLIPBOARD FAILED")
        elif key in (ord("p"), ord("P")):
            ok = copy_to_clipboard(e.get("password",""))
            if ok:
                clear_clipboard_after(15)
                self.toast("PASSWORD COPIED (15s)")
            else:
                self.toast("CLIPBOARD FAILED")
        elif key in (ord("s"), ord("S"), ord("h"), ord("H")):
            self.show_pw = not self.show_pw
        elif key in (ord("e"), ord("E")):
            self._open_edit_form(e, orig_idx)
        elif key in (ord("d"), ord("D")):
            self.confirm_input = ""; self.mode = "confirm_delete"
        elif key in (ord("x"), ord("X")):
            self._export_entry()
        elif key in (ord("w"), ord("W")):
            self._open_duplicate_form(e)
        elif key in (ord("g"), ord("G")):
            self._open_password_gen("detail")
        elif key in (ord("f"), ord("F")):
            e["favorite"] = not e.get("favorite", False)
            self._encrypt_and_store(orig_idx, e)
            self._save_vault_from_secure()
            self.toast("★ FAVORITED" if e["favorite"] else "☆ UNFAVORITED")
        elif key in (ord("u"), ord("U")):
            url = e.get("url", "")
            if url:
                self.toast("URL COPIED" if copy_to_clipboard(url) else "CLIPBOARD FAILED")
            else:
                self.toast("NO URL SET")
        elif key in (ord("n"), ord("N")):
            self._open_notes_editor(entry=e, readonly=True, orig_idx=orig_idx)
        elif key in (ord("b"), ord("B")):
            self.mode = "list"; self.show_pw = False
        return None

    def handle_form_input(self, key):
        field = self.form_fields[self.form_field]
        if key == 27:
            self._close_form()
            self.mode = "tabs"
            return None
        elif key in (ord("\t"), curses.KEY_DOWN):
            self.form_field = (self.form_field+1) % len(self.form_fields)
        elif key == curses.KEY_UP:
            self.form_field = (self.form_field-1) % len(self.form_fields)
        elif key == curses.KEY_LEFT and field == "env":
            envs = ["DEV","TEST","PROD"]
            self.form["env"] = envs[(envs.index(self.form.get("env","DEV"))-1)%3]
        elif key == curses.KEY_RIGHT and field == "env":
            envs = ["DEV","TEST","PROD"]
            self.form["env"] = envs[(envs.index(self.form.get("env","DEV"))+1)%3]
        elif key == curses.KEY_LEFT and field == "tag" and not self._tag_custom_mode:
            cur = self.form.get("tag", "")
            # Cycle: NONE → predefined tags → CUSTOM
            all_opts = [""] + TAGS
            try: ci = all_opts.index(cur)
            except ValueError: ci = 0
            ci = (ci - 1) % len(all_opts)
            self.form["tag"] = all_opts[ci]
        elif key == curses.KEY_RIGHT and field == "tag" and not self._tag_custom_mode:
            cur = self.form.get("tag", "")
            all_opts = [""] + TAGS
            try: ci = all_opts.index(cur)
            except ValueError: ci = 0
            ci = (ci + 1) % len(all_opts)
            self.form["tag"] = all_opts[ci]
        elif field == "agent_access" and key in (ord(" "), curses.KEY_LEFT, curses.KEY_RIGHT):
            toggle_agent_access(self.form)
        elif key == 7 and field == "password":  # Ctrl+G
            self._open_password_gen("form")
        elif key == 20 and field == "password":  # Ctrl+T toggle show/hide
            self.show_pw = not self.show_pw
        elif key == ord("\n") and field == "tag" and not self._tag_custom_mode:
            # Enter on tag field activates custom mode
            self._tag_custom_mode = True
            self.form["tag"] = ""
        elif key == ord("\n"):
            if field == "tag" and self._tag_custom_mode:
                self._tag_custom_mode = False  # Accept custom tag
                return None
            if field == "notes":
                self._open_notes_editor()
                return None
            self._save_form()
        elif field == "tag" and self._tag_custom_mode:
            if key == 27:
                self._tag_custom_mode = False
                self.form["tag"] = ""
            elif key in (127, curses.KEY_BACKSPACE, 8):
                self.form["tag"] = self.form.get("tag", "")[:-1]
            elif 32 <= key < 127:
                self.form["tag"] = (self.form.get("tag", "") + chr(key).upper())[:20]
        elif field not in ("env", "notes", "tag", "agent_access"):
            if key in (127, curses.KEY_BACKSPACE, 8):
                self.form[field] = self.form.get(field,"")[:-1]
            elif 32 <= key < 127:
                self.form[field] = self.form.get(field,"") + chr(key)
        return None

    def handle_confirm_input(self, key):
        if key == 27:
            self.mode = "detail"; self.confirm_input = ""
        elif key == ord("\n"):
            if self.confirm_input.strip().lower() == "delete":
                items = self.filtered()
                if items and self.cursor < len(items):
                    orig_idx, _ = items[self.cursor]
                    self._delete_secure_entry(orig_idx)
                    self._save_vault_from_secure()
                    self.cursor = max(0, self.cursor-1)
                    self.toast("ENTRY DESTROYED")
                self.mode = "list"; self.show_pw = False
            else:
                self.toast("TYPE 'delete' TO CONFIRM")
            self.confirm_input = ""
        elif key in (127, curses.KEY_BACKSPACE, 8):
            self.confirm_input = self.confirm_input[:-1]
        elif 32 <= key < 127:
            self.confirm_input += chr(key)
        return None

    def handle_config_input(self, key):
        if self.cfg_mode == "menu":
            if key == curses.KEY_UP:
                self.cfg_cursor = max(0, self.cfg_cursor-1)
            elif key == curses.KEY_DOWN:
                self.cfg_cursor = min(7, self.cfg_cursor+1)
            elif key == ord("\n") or ord("1") <= key <= ord("8"):
                if key != ord("\n"):  # a digit selects its item, then activates it
                    self.cfg_cursor = key - ord("1")
                [self._open_change_pw, self._open_change_path, self._open_export, self._open_import_file, self._open_erase_all, self._open_auto_lock, self._open_theme, self._open_agent][self.cfg_cursor]()
            elif key == 27:
                self.mode = "tabs"
            elif key in (ord("q"), ord("Q")):
                return "quit"
            elif key in (ord("l"), ord("L")):
                return "lock"
        elif self.cfg_mode == "change_pw":
            if key == 27:
                self.cfg_mode = "menu"; self.cfg_error = ""
            elif key in (ord("\t"), curses.KEY_DOWN):
                self.cfg_pw_field = (self.cfg_pw_field+1)%3
            elif key == curses.KEY_UP:
                self.cfg_pw_field = (self.cfg_pw_field-1)%3
            elif key == ord("\n"):
                self._apply_change_pw()
            else:
                pk = ["current","new","confirm"][self.cfg_pw_field]
                if key in (127, curses.KEY_BACKSPACE, 8):
                    self.cfg_pw_fields[pk] = self.cfg_pw_fields[pk][:-1]
                elif 32 <= key < 127:
                    self.cfg_pw_fields[pk] += chr(key)
        elif self.cfg_mode == "change_path":
            if key == 27:
                self.cfg_mode = "menu"; self.cfg_error = ""
            elif key == ord("\n"):
                self._apply_change_path()
            elif key in (127, curses.KEY_BACKSPACE, 8):
                self.cfg_path_input = self.cfg_path_input[:-1]
            elif 32 <= key < 127:
                self.cfg_path_input += chr(key)
        elif self.cfg_mode == "export":
            if key == 27:
                self.cfg_mode = "menu"; self.cfg_error = ""
            elif key in (ord("\t"), curses.KEY_DOWN):
                self.cfg_export_field = (self.cfg_export_field + 1) % 2
            elif key == curses.KEY_UP:
                self.cfg_export_field = (self.cfg_export_field - 1) % 2
            elif key == ord("\n"):
                self._apply_export()
            else:
                pk = ["password", "confirm"][self.cfg_export_field]
                if key in (127, curses.KEY_BACKSPACE, 8):
                    self.cfg_export_fields[pk] = self.cfg_export_fields[pk][:-1]
                elif 32 <= key < 127:
                    self.cfg_export_fields[pk] += chr(key)
        elif self.cfg_mode == "theme":
            if key == 27:
                self._cfg_theme_choice = load_config().get("theme", "green")
                self.cfg_mode = "menu"
            elif key in (curses.KEY_LEFT, curses.KEY_RIGHT):
                try: ci = THEME_NAMES.index(self._cfg_theme_choice)
                except ValueError: ci = 0
                if key == curses.KEY_RIGHT:
                    ci = (ci + 1) % len(THEME_NAMES)
                else:
                    ci = (ci - 1) % len(THEME_NAMES)
                self._cfg_theme_choice = THEME_NAMES[ci]
            elif key == ord("\n"):
                self._apply_theme()
        elif self.cfg_mode == "auto_lock":
            if key == 27:
                self.cfg_mode = "menu"
            elif key in (curses.KEY_LEFT, curses.KEY_RIGHT):
                opts = [120, 300, 900]
                try:
                    ci = opts.index(self.inactivity_timeout)
                except ValueError:
                    ci = 0
                if key == curses.KEY_RIGHT:
                    ci = min(len(opts)-1, ci+1)
                else:
                    ci = max(0, ci-1)
                self.inactivity_timeout = opts[ci]
            elif key == ord("\n"):
                self._apply_auto_lock()
        elif self.cfg_mode == "erase_all":
            if key == 27:
                self.cfg_mode = "menu"; self.cfg_error = ""
            elif key == ord("\n"):
                self._apply_erase_all()
            elif key in (127, curses.KEY_BACKSPACE, 8):
                self.cfg_erase_pw = self.cfg_erase_pw[:-1]
            elif 32 <= key < 127:
                self.cfg_erase_pw += chr(key)
        elif self.cfg_mode == "import_file":
            if key == 27:
                self.cfg_mode = "menu"; self.cfg_error = ""; self.cfg_import_preview = None
            elif self.cfg_import_preview is not None:
                if key in (ord("y"), ord("Y")):
                    self._confirm_import_file()
                elif key in (ord("n"), ord("N")):
                    self.cfg_import_preview = None; self.cfg_error = ""
            elif key in (ord("\t"), curses.KEY_DOWN):
                self.cfg_import_field = (self.cfg_import_field + 1) % 2
            elif key == curses.KEY_UP:
                self.cfg_import_field = (self.cfg_import_field - 1) % 2
            elif key == ord("\n"):
                self._apply_import_file()
            else:
                pk = ["path", "password"][self.cfg_import_field]
                if key in (127, curses.KEY_BACKSPACE, 8):
                    self.cfg_import_fields[pk] = self.cfg_import_fields[pk][:-1]
                elif 32 <= key < 127:
                    self.cfg_import_fields[pk] += chr(key)
        elif self.cfg_mode == "agent":
            self._handle_agent_input(key)
        elif self.cfg_mode == "agent_issue":
            self._handle_agent_issue_input(key)
        elif self.cfg_mode == "agent_token_show":
            if key in (ord("c"), ord("C")):
                self._copy_agent_token()
            elif key in (ord("s"), ord("S")):
                self._copy_agent_token(setup=True)
            elif key in (27, ord("\n")):
                self._leave_agent_token()
        return None

    def _handle_agent_input(self, key):
        if self.agent_prog_edit is not None:
            if key == 27:
                self.agent_prog_edit = None
            elif key == ord("\n"):
                progs = parse_programs(self.agent_prog_edit)
                self.agent_prog_edit = None
                self._set_agent_config("agent_default_programs", progs)
                self.toast("DEFAULT PROGRAMS SAVED")
            elif key in (127, curses.KEY_BACKSPACE, 8):
                self.agent_prog_edit = self.agent_prog_edit[:-1]
            elif 32 <= key < 127 and len(self.agent_prog_edit) < 300:
                self.agent_prog_edit += chr(key)
            return
        # Rows 0..len(AGENT_ROWS)-1 are settings; after them come the active tokens.
        last = len(AGENT_ROWS) - 1 + len(active_tokens(self._agent_state_cache))
        self.agent_cursor = min(self.agent_cursor, last)
        on_token = self.agent_cursor >= len(AGENT_ROWS)
        if key == 27:
            self.cfg_mode = "menu"; self.cfg_error = ""
        elif key in (curses.KEY_UP, curses.KEY_BTAB):
            self.agent_cursor = max(0, self.agent_cursor - 1)
        elif key in (curses.KEY_DOWN, ord("\t")):
            self.agent_cursor = min(last, self.agent_cursor + 1)
        elif key in (ord("\n"), ord(" ")):
            if on_token:
                self._open_agent_edit(self.agent_cursor - len(AGENT_ROWS))
            else:
                self._activate_agent_row(self.agent_cursor, 1)
        elif key in (curses.KEY_LEFT, curses.KEY_RIGHT) and not on_token:
            if AGENT_ROWS[self.agent_cursor] not in ("agent_default_programs", "issue"):
                self._activate_agent_row(self.agent_cursor, 1 if key == curses.KEY_RIGHT else -1)

    def _handle_agent_issue_input(self, key):
        f = self.agent_issue
        fields = self._agent_issue_fields(self._agent_cfg())
        f["field"] = min(f["field"], len(fields) - 1)
        cur = fields[f["field"]]
        if f.get("info") is not None:
            self._handle_cred_info_input(key)
            return
        if f.get("picker") is not None:
            self._handle_cred_picker_input(key)
            return
        if key == 27:
            self.cfg_mode = "agent"; self.cfg_error = ""; self.agent_issue = {}
        elif cur == "entries" and key in (curses.KEY_LEFT, curses.KEY_RIGHT):
            self._set_cred_mode("selected" if f.get("cred_mode", "all") == "all" else "all")
        elif cur == "entries" and (key == ord(" ") or
                                   (key == ord("\n") and f.get("cred_mode") == "selected")):
            if f.get("cred_mode") == "selected":
                self._open_cred_picker()
            else:
                self._set_cred_mode("selected")
        elif key in (curses.KEY_DOWN, ord("\t")):
            f["field"] = (f["field"] + 1) % len(fields)
        elif key in (curses.KEY_UP, curses.KEY_BTAB):
            f["field"] = (f["field"] - 1) % len(fields)
        elif key == ord("\n"):
            self._apply_agent_issue()
        elif cur == "ttl" and key in (curses.KEY_LEFT, curses.KEY_RIGHT):
            f["ttl"] = cycle_choice(self._issue_ttl_keys(), f["ttl"], 1 if key == curses.KEY_RIGHT else -1)
        elif cur in ("name", "programs"):
            limit = 40 if cur == "name" else 300
            if key in (127, curses.KEY_BACKSPACE, 8):
                f[cur] = f[cur][:-1]
            elif 32 <= key < 127 and len(f[cur]) < limit:
                f[cur] += chr(key)
            else:
                return
            if cur == "programs":  # edited: any earlier confirmation no longer applies
                f["resolved"], f["warnings"] = None, []
            self.cfg_error = ""

    # ── Input: import ─────────────────────────────────────────────
    def handle_import_input(self, key):
        if key == 27:
            self.mode = "tabs"
            self.import_preview = None
            self.import_error = ""
        elif key == ord("\n"):
            if self.import_preview is None:
                self._do_import()
        elif key in (ord("y"), ord("Y")):
            if self.import_preview:
                self._confirm_import()
        elif key in (ord("n"), ord("N")):
            self.import_preview = None
            self.import_error = ""
        return None

    # ── Actions ─────────────────────────────────────────────────────
    def _switch_tab(self, idx):
        self.tab = idx

    def _refresh_vault(self):
        """Re-read vault from disk."""
        try:
            self._rebuild_secure_storage()
            self.cursor = min(self.cursor, max(0, len(self._entry_index)-1))
            self.toast("VAULT RELOADED")
        except Exception as e:
            self.toast(f"RELOAD FAILED: {e}"[:40])

    def _open_add_form(self):
        self.form = {"system":"","username":"","password":"","hostname":"","port":"","url":"","description":"","notes":"","env":"DEV","tag":"","agent_access":False}
        self.form_field = 0; self._edit_idx = None
        self.show_pw = False
        self.mode = "form"; self.tab = 1

    def _open_edit_form(self, entry, orig_idx=None):
        self.form = {k: entry.get(k,"") for k in self.form_fields}
        self.form["agent_access"] = entry.get("agent_access") is True
        self.form_field = 0; self._edit_idx = orig_idx
        self.show_pw = False
        self.mode = "form"

    def _open_duplicate_form(self, entry):
        self.form = {k: entry.get(k,"") for k in self.form_fields}
        self.form["notes"] = ""  # notes are never duplicated
        self.form["agent_access"] = False  # access is never duplicated
        self.form_field = 0; self._edit_idx = None
        self.show_pw = False
        self.mode = "form"; self.tab = 1

    def _close_form(self):
        self._edit_idx = None
        self.show_pw = False
        self.tab = 0
        self.mode = "list"

    def _save_form(self):
        if not self.form.get("system") or not self.form.get("username") or not self.form.get("password"):
            self.toast("FILL REQUIRED FIELDS"); return
        entry = dict(self.form)
        entry["agent_access"] = entry.get("agent_access") is True
        if self._edit_idx is not None:
            self._encrypt_and_store(self._edit_idx, entry)
            self.toast("ENTRY UPDATED")
        else:
            self._add_secure_entry(entry)
            self.toast("ENTRY ADDED")
        self._save_vault_from_secure()
        self._edit_idx = None
        self.tab = 0
        self.mode = "list"

    def _open_notes_editor(self, entry=None, readonly=False, orig_idx=None):
        self._notes_entry = entry
        self._notes_readonly = readonly
        self._notes_orig_idx = orig_idx
        if entry is not None:
            text = entry.get("notes", "")
            self._notes_return_mode = self.mode
        else:
            text = self.form.get("notes", "")
            self._notes_return_mode = "form"
        self._notes_backup = text
        self.notes_lines = text.split("\n") if text else [""]
        self.notes_cy = 0
        self.notes_cx = 0
        self.notes_scroll = 0
        self.mode = "notes_editor"

    def _save_notes_editor(self):
        text = "\n".join(self.notes_lines)
        if self._notes_entry is not None and self._notes_orig_idx is not None:
            self._notes_entry["notes"] = text
            self._encrypt_and_store(self._notes_orig_idx, self._notes_entry)
            self._save_vault_from_secure()
            self.toast("NOTES SAVED")
        else:
            self.form["notes"] = text
        self.mode = self._notes_return_mode

    def _cancel_notes_editor(self):
        if self._notes_entry is None:
            self.form["notes"] = self._notes_backup
        self.mode = self._notes_return_mode

    def _open_change_pw(self):
        self.cfg_mode = "change_pw"
        self.cfg_pw_fields = {"current":"","new":"","confirm":""}
        self.cfg_pw_field = 0; self.cfg_error = ""

    def _apply_change_pw(self):
        self.cfg_error = ""
        cur, new, conf = self.cfg_pw_fields["current"], self.cfg_pw_fields["new"], self.cfg_pw_fields["confirm"]
        if cur != self.master_pw:
            self.cfg_error = "WRONG CURRENT PASSWORD"; return
        if len(new) < 8:
            self.cfg_error = "MIN 8 CHARACTERS"; return
        if new != conf:
            self.cfg_error = "PASSWORDS DON'T MATCH"; return
        if new == cur:
            self.cfg_error = "SAME AS CURRENT"; return
        all_entries = self._decrypt_all()
        # Re-encrypt agent state under the new password BEFORE the vault; on
        # failure abort with both files still on the old password.
        state_moved = False
        if agent_state_path().exists():
            try:
                save_agent_state(self.agent_state(), new)
                state_moved = True
            except Exception:
                self.cfg_error = "AGENT STATE RE-ENCRYPT FAILED"; return
        try:
            save_vault(all_entries, new)
        except Exception:
            if state_moved:
                try:
                    save_agent_state(self.agent_state(), cur)
                except Exception:
                    self.cfg_error = "VAULT SAVE FAILED; AGENT STATE ON NEW PW - DO NOT LOCK, RETRY"
                    return
            self.cfg_error = "VAULT SAVE FAILED"; return
        self.master_pw = new
        secure_zero(self._master_pw_buf)
        self._master_pw_buf = bytearray(new.encode("utf-8"))
        secure_mlock(self._master_pw_buf)
        self._rebuild_secure_storage()
        self.cfg_mode = "menu"
        self.toast("PASSWORD CHANGED")

    def _open_change_path(self):
        self.cfg_mode = "change_path"
        self.cfg_path_input = str(get_vault_path()); self.cfg_error = ""

    def _apply_change_path(self):
        self.cfg_error = ""
        new_path = self.cfg_path_input.strip()
        if not new_path:
            self.cfg_error = "PATH CANNOT BE EMPTY"; return
        new_path = Path(os.path.expanduser(new_path)).resolve()
        old_path = get_vault_path()
        if new_path.is_symlink():
            self.cfg_error = "SYMLINKS NOT ALLOWED"; return
        if new_path.parent.is_symlink():
            self.cfg_error = "PARENT DIR IS A SYMLINK"; return
        try:
            new_path.parent.mkdir(parents=True, exist_ok=True)
        except Exception as e:
            self.cfg_error = f"CANNOT CREATE DIR: {e}"; return
        if old_path.exists() and old_path != new_path:
            try:
                import shutil
                shutil.move(str(old_path), str(new_path))
            except Exception as e:
                self.cfg_error = f"MOVE FAILED: {e}"; return
        cfg = load_config(); cfg["vault_path"] = str(new_path); save_config(cfg)
        self.cfg_mode = "menu"
        self.toast("VAULT RELOCATED")

    def _open_auto_lock(self):
        self.cfg_mode = "auto_lock"

    def _apply_auto_lock(self):
        cfg = load_config()
        cfg["auto_lock"] = self.inactivity_timeout
        save_config(cfg)
        self.last_activity = time.time()
        self.cfg_mode = "menu"
        mins = self.inactivity_timeout // 60
        self.toast(f"AUTO-LOCK SET TO {mins} MIN")

    def _open_theme(self):
        self._cfg_theme_choice = load_config().get("theme", "green")
        self.cfg_mode = "theme"

    def _apply_theme(self):
        cfg = load_config()
        cfg["theme"] = self._cfg_theme_choice
        save_config(cfg)
        init_colors(self._cfg_theme_choice)
        self.cfg_mode = "menu"
        self.toast(f"THEME: {self._cfg_theme_choice.upper()}")

    # ── Interactive agent listener + approval ──────────────────────
    AGENT_MODAL_ARM = 0.75  # s: keys typed just as the modal pops up are ignored

    def start_agent_listener(self) -> bool:
        """Listen for agent requests while unlocked with interactive mode on.
        Returns True when a listener is running afterwards."""
        if getattr(self, "agent_server", None) is not None:
            return True
        if not getattr(self, "_session_key", None):
            return False  # locked
        st = self._agent_cfg()
        if not agent_flag(st, "agent_interactive"):
            return False
        if agent_audit.read_public_key() is None:
            # Every decision must be audited: make sure the audit keypair exists.
            try:
                fresh = not agent_state_path().exists()
                self.agent_state()
                if fresh:
                    self.persist_agent_state()
            except Exception:
                pass
            if agent_audit.read_public_key() is None:
                self.toast("AUDIT LOG UNAVAILABLE — AGENT LISTENER OFF")
                return False
        timeout = _choice(st.get("agent_approval_timeout"), TIMEOUT_CHOICES,
                          AGENT_DEFAULTS["agent_approval_timeout"])
        rate = _choice(st.get("agent_rate_limit"), RATE_LIMIT_CHOICES,
                       AGENT_DEFAULTS["agent_rate_limit"])
        srv = AgentSocketServer(socket_path(), list_fn=self._agent_list,
                                approval_timeout=timeout, rate_limit=rate)
        try:
            srv.start()
        except AlreadyRunning:
            self.toast("AGENT LISTENER ALREADY RUNNING IN ANOTHER WINDOW")
            return False
        except Exception as e:
            self.toast(f"AGENT LISTENER FAILED: {e}"[:60])
            return False
        self.agent_server = srv
        self._agent_timeout = timeout
        return True

    def stop_agent_listener(self):
        """Stop listening: delete the socket, drop session grants, answer and
        forget every request still waiting for the user."""
        srv = getattr(self, "agent_server", None)
        self.agent_server = None
        drained = []
        if srv is not None:
            # stop() drops whatever is still in pending: take it first (and
            # again after, for a put racing stop) so each gets a LOCKED record.
            drained += self._agent_drain_pending(srv)
            try:
                srv.stop()
            except Exception:
                pass
            drained += self._agent_drain_pending(srv)
        modal = getattr(self, "agent_modal", None)
        left = (([modal] if modal is not None else []) + list(getattr(self, "agent_queue", []))
                + drained)
        self.agent_modal = None
        self._agent_fullview = self._agent_viewed = self._agent_nudged = None
        self.agent_queue = []
        for req in left:
            req.respond({"ok": False, "error": "locked"})  # no-op if already answered
            self._agent_audit_dropped(req, toast=False)

    @staticmethod
    def _agent_drain_pending(srv) -> list:
        out = []
        while True:
            try:
                out.append(srv.pending.get_nowait())
            except queue.Empty:
                return out

    def _agent_list(self, query: str, client: str, pid: int) -> "list[dict]":
        """list_credentials (listener thread): public fields only, audited."""
        items = list_matching(list(self._entry_index), query)
        if not self._agent_audit({"decision": agent_audit.LISTED, "mode": "interactive",
                                  "client": client, "pid": pid,
                                  "query": query, "count": len(items)}):
            raise RuntimeError("audit log unavailable")  # client gets "internal"
        return items

    @staticmethod
    def _agent_audit(record: dict) -> bool:
        """Append an audit record; False when it was not written."""
        try:
            return bool(agent_audit.append(record))
        except (UnsafePathError, OSError):
            return False

    @staticmethod
    def _agent_record(req, decision: str, reason: "str | None" = None) -> dict:
        e = req.entry
        rec = {"decision": decision, "mode": "interactive", "client": req.client,
               "pid": req.pid, "tool": req.tool, "system": e.get("system"),
               "username": e.get("username"), "env": e.get("env"),
               "argv": req.argv, "program": req.program, "fields": list(req.fields)}
        if reason:
            rec["reason"] = reason
        return rec

    def _agent_audit_dropped(self, req, toast=True):
        """Audit a request answered without the user (timeout, lock, disconnect)."""
        err = (req.response or {}).get("error")
        if err == "timeout":
            rec = self._agent_record(req, agent_audit.TIMEOUT)
        elif err == "locked":
            rec = self._agent_record(req, agent_audit.LOCKED)
        else:
            rec = self._agent_record(req, agent_audit.DENIED, f"cancelled: {err}")
        if not self._agent_audit(rec) and toast:
            self.toast("AUDIT LOG UNAVAILABLE")

    def _agent_precheck(self, req, settings: dict) -> "tuple[str, str] | None":
        """(error for the client, audit reason) when the request can never be
        allowed, whatever the user decides; None when it may be shown."""
        if req.tool not in ("run_with_secret", "get_secret"):
            return "unknown tool", "unknown tool"
        if req.tool == "get_secret" and not agent_flag(settings, "agent_allow_reveal"):
            return "raw reveal disabled in Vault Invaders settings", "raw reveal disabled"
        bad = [f for f in req.fields if f not in ALLOWED_FIELDS]
        if not req.fields or bad:
            return f"field not allowed: {', '.join(bad) or '(none)'}", "field not allowed"
        if req.tool == "get_secret" and len(req.fields) != 1:
            return "bad request", "bad request"
        if req.tool == "run_with_secret":
            if not req.argv or not req.argv[0] or not req.program:
                return "bad request", "missing command"
            if not self._agent_program_ok(req):  # never trust the client's resolution
                return "program mismatch", "program mismatch"
        return None

    @staticmethod
    def _agent_program_ok(req) -> bool:
        """Re-resolve argv[0] exactly as the MCP server did (its PATH and cwd)
        and require the same real, absolute, executable file."""
        prog, name = req.program, req.argv[0]
        try:
            if "/" in name and not os.path.isabs(name):
                if not req.cwd or not os.path.isabs(req.cwd):
                    return False
                name = os.path.join(req.cwd, name)
            mine = resolve_program(name, path_env=req.path)
            return (mine is not None and mine == prog and os.path.isabs(prog)
                    and prog == os.path.realpath(prog) and os.path.isfile(prog)
                    and os.access(prog, os.X_OK))
        except (ValueError, OSError, TypeError):
            return False

    def _agent_lookup(self, req) -> "tuple[dict | None, str | None]":
        """({field: value} for the requested fields, None) or (None, error)."""
        e = req.entry
        try:
            i = find_entry(list(self._entry_index), e["system"], e["username"], e.get("env"))
        except EntryNotFound:
            where = f" [{e['env']}]" if e.get("env") is not None else ""
            return None, f"no entry matches {e['system']}/{e['username']}{where}"
        except AmbiguousEntry as ex:
            names = ", ".join(f"{m['system']}/{m['username']} [{m['env']}]" for m in ex.matches)
            return None, f"several entries match ({names}); pass environment to choose one"
        entry = self._decrypt_entry(i)
        try:
            return {f: str(entry.get(f, "") or "") for f in req.fields}, None
        finally:
            entry.clear()

    def resolve_agent_request(self, req, decision: str) -> dict:
        """The single decision point for an agent request: answers it, grants
        the session if asked, and writes exactly one audit record (two only if
        an approval loses a last-moment race to the server's timeout)."""
        if req.event.is_set():  # already answered (timeout / lock / disconnect)
            self._agent_audit_dropped(req)
            return req.response
        if decision not in (agent_audit.ALLOWED_ONCE, agent_audit.ALLOWED_SESSION):
            return self._agent_reject(req, "denied", "denied by user")
        if req.tool == "get_secret":
            decision = agent_audit.ALLOWED_ONCE  # raw reveal is never granted for a session
        bad = self._agent_precheck(req, self._agent_cfg())
        if bad:
            self.toast(f"AI ▸ {_safe_text(req.client)[:24]} DENIED: {_safe_text(bad[1])}")
            return self._agent_reject(req, *bad)
        values, err = self._agent_lookup(req)
        if err:
            return self._agent_reject(req, err, "entry lookup failed")
        # Fail closed: the allow record must be written before any secret leaves.
        if not self._agent_audit(self._agent_record(req, decision)):
            self.toast("AUDIT LOG UNAVAILABLE — REQUEST DENIED")
            resp = {"ok": False, "error": "denied: audit log unavailable"}
            req.respond(resp)
            return req.response
        resp = {"ok": True, "fields": values}
        req.respond(resp)
        if req.response is not resp or req.cancelled:
            # Lost the race to the server's timeout: nothing was sent.
            self._agent_audit_dropped(req)
            return req.response
        if decision == agent_audit.ALLOWED_SESSION and self.agent_server is not None:
            self.agent_server.grant(req)
        return resp

    def _agent_reject(self, req, error: str, reason: str) -> dict:
        resp = {"ok": False, "error": error}
        req.respond(resp)
        if req.response is not resp:
            self._agent_audit_dropped(req)
        elif not self._agent_audit(self._agent_record(req, agent_audit.DENIED, reason)):
            self.toast("AUDIT LOG UNAVAILABLE")
        return req.response

    def _agent_decide(self, req, decision: str) -> None:
        """resolve_agent_request for the UI: never raises, toasts what ran."""
        try:
            resp = self.resolve_agent_request(req, decision)
        except Exception:
            req.respond({"ok": False, "error": "internal"})
            self.toast("AGENT REQUEST FAILED")
            return
        if isinstance(resp, dict) and resp.get("ok") is True:
            client = _safe_text(req.client)[:24]
            system = _safe_text(req.entry.get("system", ""))[:24]
            if req.tool == "run_with_secret":
                prog = _safe_text(os.path.basename(req.program or ""))[:24]
                self.toast(f"AI ▸ {client} ran {prog} with {system}")
            else:
                self.toast(f"AI ▸ {client} read {req.fields[0]} of {system}")

    def _agent_pump(self) -> None:
        """One main-loop step: drain listener notices and requests, keep the
        modal in sync. Never touches last_activity."""
        srv = self.agent_server
        if srv is None:
            return
        while True:
            try:
                n = srv.notices.get_nowait()
            except queue.Empty:
                break
            if not isinstance(n, dict) or n.get("kind") != "rate-limited":
                continue
            client = str(n.get("client", ""))
            self.toast(f"AI ▸ {_safe_text(client)[:24]} RATE LIMITED")
            e = n.get("entry") or {}
            if not self._agent_audit({"decision": agent_audit.RATE_LIMITED, "mode": "interactive",
                                      "client": client, "pid": n.get("pid"), "tool": n.get("tool"),
                                      "system": e.get("system"), "username": e.get("username"),
                                      "env": e.get("env")}):
                self.toast("AUDIT LOG UNAVAILABLE")
        settings = None
        while True:
            try:
                req = srv.pending.get_nowait()
            except queue.Empty:
                break
            if req.event.is_set():  # client gone / timed out before we saw it
                self._agent_audit_dropped(req)
                continue
            if settings is None:
                settings = self._agent_cfg()
            bad = self._agent_precheck(req, settings)
            if bad:  # never shown: it could not be allowed
                self.toast(f"AI ▸ {_safe_text(req.client)[:24]} DENIED: {_safe_text(bad[1])}")
                self._agent_reject(req, *bad)  # an audit failure toast wins
            elif req.pre_approved:
                self._agent_decide(req, agent_audit.ALLOWED_SESSION)
            else:
                self.agent_queue.append(req)
        while True:
            m = self.agent_modal
            if m is None:
                if not self.agent_queue:
                    break
                self.agent_modal = self.agent_queue.pop(0)
                self._agent_modal_since = time.monotonic()
                continue
            if m.event.is_set():
                self.agent_modal = None
                self._agent_audit_dropped(m)
            elif time.time() >= m.created + self._agent_timeout:
                self.agent_modal = None
                m.respond({"ok": False, "error": "timeout"})
                self._agent_audit_dropped(m)
            else:
                break

    def _agent_modal_key(self, key) -> bool:
        """Keys while the modal is open. Returns True when consumed (always,
        if a modal is shown: nothing reaches the screen underneath)."""
        m = self.agent_modal
        if m is None:
            return False
        if time.monotonic() - self._agent_modal_since < self.AGENT_MODAL_ARM:
            return True
        if getattr(self, "_agent_fullview", None) is m:
            return self._agent_fullview_key(m, key)
        if key in (ord("v"), ord("V")) and m.tool != "get_secret":
            self._agent_fullview, self._agent_fullview_top = m, 0
            self._agent_viewed = m
            return True
        if (key in (ord("1"), ord("2")) and getattr(self, "_agent_viewed", None) is not m
                and self._agent_modal_hidden(m)):
            self.toast("PRESS [V] TO VIEW THE FULL COMMAND BEFORE ALLOWING")
            self._agent_nudged = m  # the modal hides the toast: it shows the hint itself
            return True
        if key == ord("1"):
            decision = agent_audit.ALLOWED_ONCE
        elif key == ord("2") and m.tool != "get_secret":
            decision = agent_audit.ALLOWED_SESSION
        elif key in (ord("3"), 27):
            decision = agent_audit.DENIED
        else:
            return True
        self.agent_modal = None
        self._agent_decide(m, decision)
        return True

    def _agent_fullview_key(self, m, key) -> bool:
        """Keys in the [V] full-command view: scroll, go back, or deny."""
        page = max(1, self._agent_screen_size()[0] - 6)
        steps = {curses.KEY_UP: -1, ord("k"): -1, curses.KEY_DOWN: 1, ord("j"): 1,
                 curses.KEY_PPAGE: -page, curses.KEY_NPAGE: page,
                 curses.KEY_HOME: -10**9, curses.KEY_END: 10**9}
        if key in (27, ord("v"), ord("V")):
            self._agent_fullview = None
        elif key == ord("3"):
            self._agent_fullview = self.agent_modal = None
            self._agent_decide(m, agent_audit.DENIED)
        elif key in steps:  # draw clamps to the last page
            self._agent_fullview_top = max(0, min(10**9, self._agent_fullview_top + steps[key]))
        return True

    # ── Agent Access actions ───────────────────────────────────────
    def _agent_cfg(self) -> dict:
        return agent_settings(load_config())

    def _set_agent_config(self, key, value):
        cfg = load_config()
        cfg[key] = value
        save_config(cfg)

    def _open_agent(self):
        self.cfg_mode = "agent"
        self.cfg_error = ""
        self.agent_prog_edit = None
        self._agent_footer_err = ""
        # Load (never create) the state for the token list: viewing must not
        # generate a fresh audit keypair as a side effect.
        if self._agent_state_cache is None and agent_state_path().exists():
            try:
                self.agent_state()
            except Exception:
                self._agent_footer_err = "agent state unreadable; token list unavailable"

    def _activate_agent_row(self, ri, step):
        key = AGENT_ROWS[ri]
        if key == "issue":
            self._open_agent_issue()
        elif key == "agent_default_programs":
            progs = self._agent_cfg().get(key)
            self.agent_prog_edit = ", ".join(str(p) for p in progs) if isinstance(progs, list) else ""
        elif key in ("agent_rate_limit", "agent_approval_timeout"):
            choices = RATE_LIMIT_CHOICES if key == "agent_rate_limit" else TIMEOUT_CHOICES
            new = cycle_choice(choices, self._agent_cfg().get(key), step)
            self._set_agent_config(key, new)
            shown = rate_limit_label(new) if key == "agent_rate_limit" else f"{new} s"
            self.toast(f"{AGENT_ROW_LABELS[key].upper()}: {shown.upper()}")
        else:
            self._toggle_agent_setting(key)

    def _toggle_agent_setting(self, key):
        new = not agent_flag(self._agent_cfg(), key)
        self._set_agent_config(key, new)
        self.cfg_error = ""
        if key == "agent_interactive":
            if new:
                if self.start_agent_listener() is False:
                    return  # keep the toast saying why it is not listening
            else:
                self.stop_agent_listener()
        if key == "agent_unattended" and not new:
            self._revoke_all_tokens()
        else:
            self.toast(f"{AGENT_ROW_LABELS[key].upper()} {'ON' if new else 'OFF'}")

    def _persist_agent_state_safely(self) -> str:
        try:
            self.persist_agent_state()
        except Exception as e:
            return f"AGENT STATE NOT SAVED: {e}"
        return ""

    def _revoke_all_tokens(self):
        if self._agent_state_cache is None and not agent_state_path().exists():
            self.toast("0 TOKENS REVOKED")  # nothing was ever issued
            return
        try:
            state = self.agent_state()
        except Exception as e:
            self.cfg_error = f"AGENT STATE UNAVAILABLE; TOKENS NOT REVOKED: {e}"
            return
        count, err = None, ""
        try:
            count = revoke_all(state)
        except (RevokeError, UnsafePathError, OSError) as e:
            err = f"REVOKE INCOMPLETE: {e}"
        finally:
            perr = self._persist_agent_state_safely()
        err = err or perr
        if err:
            self.cfg_error = err
        else:
            self.toast(f"{count} TOKENS REVOKED")

    def _set_cred_mode(self, mode: str):
        """CREDENTIALS: "all", or "selected", which opens the picker. A selection
        that is empty or covers everything starts the picker with nothing ticked."""
        f = self.agent_issue
        flagged = set(flagged_entry_indices(self._entry_index))
        self.cfg_error = ""
        if mode == "all":
            f["cred_mode"], f["picker"] = "all", None
            return
        if f.get("cred_mode") != "selected":
            sel = f.get("selected") or set()
            if not sel or sel >= flagged:
                f["selected"] = set()
        f["cred_mode"] = "selected"
        self._open_cred_picker()

    def _open_cred_picker(self):
        self.agent_issue["picker"] = {"cursor": 0}
        self.agent_issue["info"] = None
        self.cfg_error = ""

    def _pick_toggle(self, row: int):
        """Tick or untick the row-th AI-enabled entry in the picker."""
        f = self.agent_issue
        flagged = flagged_entry_indices(self._entry_index)
        if 0 <= row < len(flagged):
            f.setdefault("selected", set()).symmetric_difference_update({flagged[row]})
            f["picker"]["cursor"] = row

    def _handle_cred_picker_input(self, key):
        f = self.agent_issue
        p = f["picker"]
        flagged = flagged_entry_indices(self._entry_index)
        n = len(flagged)
        p["cursor"] = min(p.get("cursor", 0), max(0, n - 1))
        if key in (27, ord("\n")):
            f["picker"] = None
        elif key == curses.KEY_UP:
            p["cursor"] = max(0, p["cursor"] - 1)
        elif key == curses.KEY_DOWN:
            p["cursor"] = min(max(0, n - 1), p["cursor"] + 1)
        elif key == ord(" "):
            self._pick_toggle(p["cursor"])
        elif key in (ord("a"), ord("A")):
            f["selected"] = set() if f.get("selected", set()) >= set(flagged) else set(flagged)
        elif key in (ord("i"), ord("I")) and n:
            f["info"] = {"idx": flagged[p["cursor"]], "show": False}

    def _handle_cred_info_input(self, key):
        f = self.agent_issue
        if key in (ord("s"), ord("S")):
            f["info"]["show"] = not f["info"]["show"]
        elif key in (27, ord("\n"), ord("i"), ord("I")):
            f["info"] = None

    def _agent_issue_fields(self, settings) -> list:
        if agent_flag(settings, "agent_restrict_commands"):
            return ["name", "ttl", "entries", "programs", "issue"]
        return ["name", "ttl", "entries", "issue"]

    def _issue_ttl_keys(self) -> list:
        """Expiry choices: editing adds "keep" (the token's current expiry) first."""
        return (["keep"] if self.agent_issue.get("edit_id") is not None else []) + TTL_KEYS

    def _open_agent_edit(self, k: int):
        """Edit form for the k-th active token, pre-filled from its record."""
        toks = active_tokens(self._agent_state_cache)
        if not 0 <= k < len(toks):
            return
        rec = toks[k]
        if not rec.get("token"):
            self.cfg_error = (f"'{_safe_text(rec.get('name', ''))}' WAS ISSUED BEFORE TOKENS COULD BE "
                              "EDITED: ISSUE A NEW ONE AND REVOKE THIS ONE (AUDIT TAB)")
            return
        # Compare with the index's defaults (see _make_index): records keep raw values.
        def ident(e):
            return (e.get("system") or "", e.get("username") or "",
                    "DEV" if e.get("env") is None else e.get("env"))
        covered = {ident(e) for e in rec.get("entries", [])}
        selected = {i for i in flagged_entry_indices(self._entry_index)
                    if ident(self._entry_index[i]) in covered}
        self.agent_issue = {
            "name": str(rec.get("name", "")), "ttl": "keep", "field": 0,
            "programs": ", ".join(str(p) for p in rec.get("allowed_programs") or []),
            "resolved": None, "warnings": [], "selected": selected,
            "cred_mode": "all" if selected == set(flagged_entry_indices(self._entry_index)) else "selected",
            "picker": None, "info": None, "edit_id": rec["id"], "keep_left": format_countdown(rec["expires"] - time.time()),
        }
        self.cfg_mode = "agent_issue"
        self.cfg_error = ""

    def _open_agent_issue(self):
        progs = self._agent_cfg().get("agent_default_programs")
        self.agent_issue = {
            "name": "", "ttl": TTL_KEYS[0], "field": 0,
            "programs": ", ".join(str(p) for p in progs) if isinstance(progs, list) else "",
            "resolved": None, "warnings": [],
            # CREDENTIALS: ALL (every AI-enabled entry) or SELECTED (ticked in a pop-up)
            "cred_mode": "all", "selected": set(), "picker": None, "info": None,
        }
        self.cfg_mode = "agent_issue"
        self.cfg_error = ""

    def _apply_agent_issue(self):
        st = self._agent_cfg()
        f = self.agent_issue
        self.cfg_error = ""
        if not agent_flag(st, "agent_unattended"):
            self.cfg_error = "UNATTENDED MODE IS OFF"
            return
        idxs = flagged_entry_indices(self._entry_index)
        if not idxs:
            self.cfg_error = "NO ENTRIES FLAGGED FOR AGENT ACCESS"
            return
        if f.get("cred_mode") == "selected":
            selected = f.get("selected") or set()
            idxs = [i for i in idxs if i in selected]
        if not idxs:
            self.cfg_error = "SELECT AT LEAST ONE CREDENTIAL"
            return
        resolved = None
        if agent_flag(st, "agent_restrict_commands"):
            resolved = f.get("resolved")
            if resolved is None:
                # Resolve once; the confirmed absolute paths are what gets stored.
                try:
                    resolved, warnings = resolve_allowlist(parse_programs(f["programs"]))
                except IssueError as e:
                    self.cfg_error = f"CANNOT ISSUE: {e}"
                    return
                if warnings:
                    f["resolved"], f["warnings"] = resolved, warnings
                    return
        try:
            state = self.agent_state()
        except Exception as e:
            self.cfg_error = f"AGENT STATE UNAVAILABLE: {e}"
            return
        if f.get("edit_id") is not None:
            self._apply_agent_edit(state, f, idxs, issue_policy(st, resolved))
            return
        n_before = len(state.get("tokens", []))
        entries = [self._decrypt_entry(i) for i in idxs]
        token, err, persist = None, "", True
        try:
            token = issue_token(state, f["name"].strip(), f["ttl"], entries, **issue_policy(st, resolved))
        except IssueError as e:
            err, persist = f"CANNOT ISSUE: {e}", False  # raised before any change
        except Exception as e:
            # A record was appended but no token came back (the ISSUED audit
            # failed): the token string is lost and must not stay live.
            err = self._revoke_new_token(state, n_before) or f"CANNOT ISSUE: {e}"
        finally:
            entries.clear()
            del entries
            if persist:
                perr = self._persist_agent_state_safely()
                if perr and token is not None:
                    # The TUI could never revoke a token it has no record of.
                    token = None
                    perr = self._revoke_new_token(state, n_before, perr) or perr
                if perr:  # state not saved is the more dangerous: show it first
                    err = f"{perr} | {err}" if err else perr
        if err:
            self.cfg_error = err
            return
        self._show_agent_token(token)
        token = None

    def _apply_agent_edit(self, state: dict, f: dict, idxs: list, policy: dict):
        """Save the edit form: rewrite the token's bundle in place (all or nothing)."""
        name = f["name"].strip()
        ttl = None if f["ttl"] == "keep" else f["ttl"]
        entries = [self._decrypt_entry(i) for i in idxs]
        try:
            update_token(state, f["edit_id"], name, ttl, entries, **policy)
        except Exception as e:
            self.cfg_error = f"CANNOT SAVE: {e}"  # nothing changed
            return
        finally:
            entries.clear()
            del entries
        perr = self._persist_agent_state_safely()
        self.agent_issue = {}
        self.cfg_mode = "agent"
        if perr:
            # The bundle already holds the new policy; only the list shown here may lag.
            self.cfg_error = f"TOKEN UPDATED, BUT {perr}"
        else:
            self.toast(f"TOKEN '{_safe_text(name)[:24]}' UPDATED")

    def _revoke_new_token(self, state: dict, n_before: int,
                          why: str = "AUDIT LOG UNAVAILABLE") -> "str | None":
        """Revoke the record issue_token appended at index n_before, if any.
        Returns the message to show, or None when no record was appended."""
        tokens = state.get("tokens", [])
        if len(tokens) <= n_before:
            return None
        rec = tokens[n_before]
        try:
            revoke_token(state, rec["id"])
        except Exception:
            pass  # judged below by whether the bundle is really gone
        if os.path.lexists(bundle_path(rec["id"])):
            return f"{why} — REVOKE INCOMPLETE, TOKEN {rec.get('name', '')} MAY BE LIVE"
        return f"{why} — TOKEN REVOKED, NOT ISSUED"

    def _show_agent_token(self, token: str):
        self._wipe_agent_token()
        self._agent_token_buf = bytearray(token.encode("ascii"))
        secure_mlock(self._agent_token_buf)
        self.agent_issue = {}
        self.cfg_mode = "agent_token_show"
        self.cfg_error = ""

    def _wipe_agent_token(self):
        buf = getattr(self, "_agent_token_buf", None)
        if buf is not None:
            secure_zero(buf)
            secure_munlock(buf)
        self._agent_token_buf = None

    def _leave_agent_token(self):
        self._wipe_agent_token()
        self.cfg_mode = "agent"
        self.cfg_error = ""
        self.toast("token cleared from the screen")

    def _enforce_token_screen(self):
        """The token lives only while its screen is showing: wipe it on any exit."""
        if self._agent_token_buf is not None and not (
                self.mode == "config" and self.cfg_mode == "agent_token_show"):
            self._wipe_agent_token()

    def _copy_agent_token(self, setup=False):
        if self._agent_token_buf is None:
            return
        token = self._agent_token_buf.decode("ascii")
        if copy_to_clipboard(agent_setup_line(token) if setup else token):
            clear_clipboard_after(30)
            self.toast("SETUP LINE COPIED (30s)" if setup else "TOKEN COPIED (30s)")
        else:
            self.toast("CLIPBOARD FAILED")

    def _open_erase_all(self):
        self.cfg_mode = "erase_all"
        self.cfg_erase_pw = ""
        self.cfg_error = ""

    def _apply_erase_all(self):
        if not self.cfg_erase_pw:
            self.cfg_error = "ENTER YOUR MASTER PASSWORD"; return
        if self.cfg_erase_pw != self.master_pw:
            self.cfg_error = "WRONG MASTER PASSWORD"; return
        count = len(self._entry_index)
        for blob in self._encrypted_entries:
            secure_zero(blob)
        self._encrypted_entries.clear()
        self._entry_index.clear()
        save_vault([], self.master_pw)
        self.cfg_erase_pw = ""
        self.cfg_mode = "menu"
        self.cfg_error = ""
        self.cursor = 0
        self.scroll = 0
        self.toast(f"ERASED {count} CREDENTIALS")

    def _open_export(self):
        self.cfg_mode = "export"
        self.cfg_export_fields = {"password": "", "confirm": ""}
        self.cfg_export_field = 0
        self.cfg_error = ""

    def _apply_export(self):
        pw = self.cfg_export_fields["password"]
        confirm = self.cfg_export_fields["confirm"]
        if len(pw) < 8:
            self.cfg_error = "MIN 8 CHARACTERS"; return
        if pw != confirm:
            self.cfg_error = "PASSWORDS DON'T MATCH"; return
        if not self._encrypted_entries:
            self.cfg_error = "NO CREDENTIALS TO EXPORT"; return
        try:
            all_entries = self._decrypt_all()
            encrypted = encrypt_vault(all_entries, pw)
            out_path = Path.home() / "vault-invaders-export.enc"
            out_path.write_bytes(b"VAULTEXP" + encrypted)
            out_path.chmod(0o600)
            count = len(all_entries)
            self.cfg_mode = "menu"
            self.cfg_error = ""
            self.toast(f"EXPORTED {count} CREDENTIALS")
        except Exception as e:
            self.cfg_error = f"EXPORT FAILED: {e}"

    def _open_import_file(self):
        self.cfg_mode = "import_file"
        self.cfg_import_fields = {"path": str(Path.home() / "vault-invaders-export.enc"), "password": ""}
        self.cfg_import_field = 0
        self.cfg_import_preview = None
        self.cfg_error = ""

    def _apply_import_file(self):
        path_str = self.cfg_import_fields["path"].strip()
        pw = self.cfg_import_fields["password"]
        if not path_str:
            self.cfg_error = "PATH CANNOT BE EMPTY"; return
        if not pw:
            self.cfg_error = "PASSWORD REQUIRED"; return
        fpath = Path(os.path.expanduser(path_str)).resolve()
        if not fpath.exists():
            self.cfg_error = "FILE NOT FOUND"; return
        try:
            raw = fpath.read_bytes()
        except Exception as e:
            self.cfg_error = f"READ FAILED: {e}"; return
        if not raw.startswith(b"VAULTEXP"):
            self.cfg_error = "NOT A VALID EXPORT FILE"; return
        try:
            entries = decrypt_vault(raw[8:], pw)
        except Exception:
            self.cfg_error = "WRONG PASSWORD OR CORRUPTED FILE"; return
        if not isinstance(entries, list):
            self.cfg_error = "INVALID FILE CONTENT"; return
        self.cfg_import_preview = entries
        self.cfg_error = ""

    def _confirm_import_file(self):
        if self.cfg_import_preview:
            count = len(self.cfg_import_preview)
            for entry in self.cfg_import_preview:
                self._add_secure_entry(entry)
            self._save_vault_from_secure()
            self.cfg_import_preview = None
            self.cfg_mode = "menu"
            self.cfg_error = ""
            self.toast(f"IMPORTED {count} CREDENTIALS")

    # ── Mouse ───────────────────────────────────────────────────────
    # ── AUDIT tab ───────────────────────────────────────────────────
    # Keys (events panel): ↑↓ move, ENTER detail, a/d/m cycle agent/decision/
    # mode, / edit entry filter, t Tokens, s Sessions, A acknowledge a tamper
    # alarm (uppercase only, behind a Y/N confirmation), L lock, ESC tab bar.
    # Tab/Shift-Tab stay global (they switch tabs from every audit panel).
    def _open_audit(self, reset_panel: bool = False):
        """(Re)load the audit log. Needs the private key from the agent state,
        so the first open costs one Argon2 derivation. Never creates state."""
        old = getattr(self, "audit_view", None) or {}
        v = {"panel": "events", "result": None, "empty": False, "banners": [], "error": "",
             "agent": None, "entry": "", "decision": None, "mode": None, "entry_edit": None,
             "cursor": 0, "scroll": 0, "detail_scroll": 0, "tok_cursor": 0, "sess_cursor": 0,
             "confirm": None}
        for k in ("agent", "entry", "decision", "mode"):
            if k in old:
                v[k] = old[k]
        if not reset_panel:
            for k in ("panel", "cursor", "scroll", "detail_scroll", "tok_cursor", "sess_cursor"):
                if k in old:
                    v[k] = old[k]
        self.audit_view = v
        self.mode = "audit"
        if self._agent_state_cache is None and not os.path.lexists(agent_state_path()):
            v["empty"] = True  # agent access never used: no keys, nothing to read
            return
        try:
            state = self.agent_state()
            priv = base64.b64decode(state["audit_private_key"])
        except Exception as e:
            v["error"] = f"AGENT STATE UNAVAILABLE: {e}"
            return
        head = state.get("audit_head")
        count = head.get("count") if isinstance(head, dict) else None
        hsh = head.get("hash") if isinstance(head, dict) else None
        if isinstance(count, bool) or not isinstance(count, int) or count < 0 \
                or not isinstance(hsh, str):
            count, hsh = 0, ""
        res = agent_audit.read_all(priv, expected_head=(count, hsh))
        v["result"] = res
        v["banners"] = audit_banners(res)
        if res.broken_at is None and not res.tripwire:
            new = {"count": res.line_count, "hash": res.head if res.line_count else ""}
            if new != head:
                state["audit_head"] = new
                v["error"] = self._persist_agent_state_safely()
        self._audit_clamp()

    def _audit_records(self) -> list:
        v = self.audit_view
        return list(v["result"].records) if v and v["result"] is not None else []

    def _audit_visible_indexed(self) -> "list[tuple[int, dict]]":
        """(chronological index, record) after filters, newest first."""
        v = self.audit_view
        recs = self._audit_records()
        keep = {id(r) for r in filter_audit(recs, v["agent"], v["entry"], v["decision"], v["mode"])}
        return [(i, r) for i, r in reversed(list(enumerate(recs))) if id(r) in keep]

    def _audit_visible(self) -> "list[dict]":
        return [r for _, r in self._audit_visible_indexed()]

    def _audit_choices(self, key: str) -> list:
        if key == "mode":
            return [None] + AUDIT_MODES
        field = "client" if key == "agent" else "decision"
        return [None] + sorted({_rec_str(r, field) for r in self._audit_records()
                                if _rec_str(r, field)})

    def _audit_clamp(self):
        v = self.audit_view
        n = len(self._audit_visible_indexed())
        v["cursor"] = max(0, min(v["cursor"], n - 1))
        st = self._agent_state_cache
        nt = len(st.get("tokens", [])) if isinstance(st, dict) else 0
        v["tok_cursor"] = max(0, min(v["tok_cursor"], nt - 1))
        ng = len(self._audit_grants() or [])
        v["sess_cursor"] = max(0, min(v["sess_cursor"], ng - 1))

    def _audit_grants(self) -> "list[tuple] | None":
        """Current session grants, or None when no listener is running."""
        srv = getattr(self, "agent_server", None)
        return None if srv is None else srv.grants_snapshot()

    def _audit_token_rows(self) -> list:
        st = self._agent_state_cache
        return audit_token_rows(st) if isinstance(st, dict) else []

    def _audit_rotate(self):
        """Acknowledge a tamper alarm: archive the log, restart the chain."""
        v = self.audit_view
        try:
            state = self.agent_state()
        except Exception as e:
            v["error"] = f"AGENT STATE UNAVAILABLE: {e}"
            return
        try:
            # Archives the log and writes log-rotated as the new log's first
            # record, all under the log's lock, before the slow persist below.
            agent_audit.rotate_log()
        except (UnsafePathError, OSError) as e:
            v["error"] = f"LOG NOT ROTATED: {e}"
            return
        state["audit_head"] = {"count": 0, "hash": ""}
        err = self._persist_agent_state_safely()
        self._open_audit()  # verifies the new chain and stores its head
        if err:
            self.audit_view["error"] = err
        else:
            self.toast("AUDIT LOG ROTATED")

    def _audit_revoke_token(self, token_id: str):
        v = self.audit_view
        try:
            state = self.agent_state()
        except Exception as e:
            v["error"] = f"AGENT STATE UNAVAILABLE; TOKEN NOT REVOKED: {e}"
            return
        err = ""
        try:
            revoke_token(state, token_id)
        except (RevokeError, UnsafePathError, OSError) as e:
            err = f"REVOKE INCOMPLETE: {e}"
        finally:
            perr = self._persist_agent_state_safely()
        self._open_audit()  # shows the "revoked" record
        err = err or perr
        if err:
            self.audit_view["error"] = err
        else:
            self.toast("TOKEN REVOKED")

    def _audit_revoke_grant(self, key: tuple):
        srv = getattr(self, "agent_server", None)
        if srv is None:
            self.audit_view["error"] = "NO LISTENER RUNNING: NO SESSION GRANTS"
            return
        srv.revoke_grant(key)
        self._audit_clamp()
        self.toast("SESSION GRANT REVOKED")

    def handle_audit_input(self, key):
        v = self.audit_view
        if v is None:
            self._open_audit(reset_panel=True)
            return None
        if v["confirm"] is not None:
            what = v["confirm"]
            if key in (ord("y"), ord("Y")):
                v["confirm"] = None
                if what[0] == "rotate":
                    self._audit_rotate()
                elif what[0] == "revoke":
                    self._audit_revoke_token(what[1])
            elif key in (ord("n"), ord("N"), 27):
                v["confirm"] = None
            return None
        if v["entry_edit"] is not None:
            if key == 27:
                v["entry_edit"] = None
            elif key == ord("\n"):
                v["entry"], v["entry_edit"] = v["entry_edit"], None
                v["cursor"] = v["scroll"] = 0
            elif key in (127, curses.KEY_BACKSPACE, 8):
                v["entry_edit"] = v["entry_edit"][:-1]
            elif 32 <= key < 127 and len(v["entry_edit"]) < 64:
                v["entry_edit"] += chr(key)
            return None
        if key in (ord("l"), ord("L")):
            return "lock"
        if key == ord("A") and v["banners"]:
            v["confirm"] = ("rotate",)
            return None
        v["error"] = ""  # any other key dismisses the last error
        panel = v["panel"]
        if panel == "events":
            n = len(self._audit_visible_indexed())
            if key == 27:
                self.mode = "tabs"
            elif key == curses.KEY_UP:
                v["cursor"] = max(0, v["cursor"] - 1)
            elif key == curses.KEY_DOWN:
                v["cursor"] = max(0, min(n - 1, v["cursor"] + 1))
            elif key == curses.KEY_PPAGE:
                v["cursor"] = max(0, v["cursor"] - 10)
            elif key == curses.KEY_NPAGE:
                v["cursor"] = max(0, min(n - 1, v["cursor"] + 10))
            elif key == ord("\n") and n:
                v["panel"], v["detail_scroll"] = "detail", 0
            elif key in (ord("a"), ord("d"), ord("m")):
                name = {ord("a"): "agent", ord("d"): "decision", ord("m"): "mode"}[key]
                v[name] = cycle_choice(self._audit_choices(name), v[name], 1)
                v["cursor"] = v["scroll"] = 0
            elif key == ord("/"):
                v["entry_edit"] = v["entry"]
            elif key in (ord("t"), ord("T")):
                v["panel"] = "tokens"
            elif key in (ord("s"), ord("S")):
                v["panel"] = "sessions"
        elif panel == "detail":
            if key in (27, ord("\n"), 127, curses.KEY_BACKSPACE, 8):
                v["panel"] = "events"
            elif key == curses.KEY_UP:
                v["detail_scroll"] = max(0, v["detail_scroll"] - 1)
            elif key == curses.KEY_DOWN:
                v["detail_scroll"] += 1
        elif panel == "tokens":
            rows = self._audit_token_rows()
            if key == 27:
                v["panel"] = "events"
            elif key in (ord("s"), ord("S")):
                v["panel"] = "sessions"
            elif key == curses.KEY_UP:
                v["tok_cursor"] = max(0, v["tok_cursor"] - 1)
            elif key == curses.KEY_DOWN:
                v["tok_cursor"] = max(0, min(len(rows) - 1, v["tok_cursor"] + 1))
            elif key in (ord("r"), ord("R")) and rows:
                row = rows[min(v["tok_cursor"], len(rows) - 1)]
                if row["status"] == "revoked":
                    self.toast("ALREADY REVOKED")
                else:
                    v["confirm"] = ("revoke", row["id"], row["name"])
        elif panel == "sessions":
            grants = self._audit_grants() or []
            if key == 27:
                v["panel"] = "events"
            elif key in (ord("t"), ord("T")):
                v["panel"] = "tokens"
            elif key == curses.KEY_UP:
                v["sess_cursor"] = max(0, v["sess_cursor"] - 1)
            elif key == curses.KEY_DOWN:
                v["sess_cursor"] = max(0, min(len(grants) - 1, v["sess_cursor"] + 1))
            elif key in (ord("r"), ord("R")) and grants:
                self._audit_revoke_grant(grants[min(v["sess_cursor"], len(grants) - 1)])
        return None

    def _audit_help(self) -> str:
        v = self.audit_view
        if v["confirm"] is not None:
            return " Y:Confirm  N/ESC:Cancel "
        if v["entry_edit"] is not None:
            return " Type entry filter  ENTER:Apply  ESC:Cancel "
        ack = "  A:Acknowledge & new log" if v["banners"] else ""
        return {
            "events": " ↑↓:Move  ENTER:Detail  a:Agent d:Decision m:Mode /:Entry  t:Tokens s:Sessions"
                      + ack + "  ESC:Tab Bar ",
            "detail": " ↑↓:Scroll  ESC/ENTER:Back" + ack + " ",
            "tokens": " ↑↓:Move  r:Revoke  s:Sessions  ESC:Events" + ack + " ",
            "sessions": " ↑↓:Move  r:Revoke grant  t:Tokens  ESC:Events" + ack + " ",
        }.get(v["panel"], "")

    def draw_audit(self, y, x, w):
        v = self.audit_view
        h, _ = self.scr.getmaxyx()
        bottom = h - 3  # last usable row (toast at h-2, help at h-1)
        red_b = curses.color_pair(C_RED) | curses.A_BOLD
        dim, green = curses.color_pair(C_DIM), curses.color_pair(C_GREEN)
        cyan = curses.color_pair(C_CYAN) | curses.A_BOLD
        tw = max(1, w - 2)
        row = y
        title = "🛡 AUDIT TRAIL"
        self.s(row, x + 1, title, curses.color_pair(C_YELLOW) | curses.A_BOLD)
        recs = self._audit_records()
        if v["result"] is not None:
            self.s(row, x + 17, ellipsize(audit_summary(recs, time.time()), max(1, w - 18)), dim)
        row += 1
        for b in v["banners"]:
            self.s(row, x + 1, ellipsize(b, tw), red_b | curses.A_REVERSE)
            row += 1
        if v["banners"]:
            ack = "[A] Acknowledge & start new log (archives the current file)"
            self.s(row, x + 1, ellipsize(ack, tw), red_b)
            self.zone(row, x + 1, 1, min(tw, len(ack)), "audit_ack")
            row += 1
        if v["error"]:
            self.s(row, x + 1, ellipsize(_safe_text(v["error"]), tw), red_b)
            row += 1
        if v["confirm"] is not None:
            c = v["confirm"]
            q = ("Archive the audit log and start a new one? [Y] Yes  [N] No" if c[0] == "rotate"
                 else f"Revoke token '{c[2]}'? Agents using it stop working. [Y] Yes  [N] No")
            self.s(row, x + 1, ellipsize(_safe_text(q), tw), red_b | curses.A_REVERSE)
            row += 1
        # filter row
        def fv(val):
            return "all" if val is None else _safe_text(val)
        ent = v["entry_edit"] if v["entry_edit"] is not None else v["entry"]
        filt = (f"[a] agent: {ellipsize(fv(v['agent']), 16)}   [d] decision: {fv(v['decision'])}   "
                f"[m] mode: {fv(v['mode'])}   [/] entry: {_safe_text(ent) or 'all'}")
        if v["entry_edit"] is not None:
            filt += "█"
        self.s(row, x + 1, ellipsize(filt, tw), green if v["entry_edit"] is not None else dim)
        row += 1
        # panel selector
        px = x + 1
        for name, label in (("events", " EVENTS "), ("tokens", " [t] TOKENS "),
                            ("sessions", " [s] SESSIONS ")):
            active = v["panel"] == name or (name == "events" and v["panel"] == "detail")
            a = curses.color_pair(C_GREEN_INV) | curses.A_BOLD if active else dim
            self.s(row, px, label, a)
            self.zone(row, px, 1, len(label), "audit_panel", name)
            px += len(label) + 1
        row += 1
        self.s(row, x, "─" * max(0, w), dim)
        row += 1
        room = max(0, bottom - row + 1)
        if room <= 0:
            return
        panel = v["panel"]
        if panel == "events":
            self._draw_audit_events(row, x, w, room)
        elif panel == "detail":
            self._draw_audit_detail(row, x, w, room)
        elif panel == "tokens":
            self._draw_audit_tokens(row, x, w, room)
        elif panel == "sessions":
            self._draw_audit_sessions(row, x, w, room)

    def _draw_audit_events(self, row, x, w, room):
        v = self.audit_view
        dim = curses.color_pair(C_DIM)
        tw = max(1, w - 2)
        if v["empty"] or (v["result"] is not None and not v["result"].records):
            self.s(row, x + 1, "No agent activity yet", dim)
            return
        vis = self._audit_visible_indexed()
        if not vis:
            self.s(row, x + 1, "No events match these filters", dim)
            return
        hdr = f"{'TIME':<14}  {'AGENT (unverified)':<18}  {'ENTRY':<28}  {'TOOL':<16}  DECISION"
        self.s(row, x + 1, ellipsize(hdr, tw), dim | curses.A_BOLD)
        row += 1
        room -= 1
        if room <= 0:
            return
        v["cursor"] = max(0, min(v["cursor"], len(vis) - 1))
        if v["cursor"] < v["scroll"]:
            v["scroll"] = v["cursor"]
        elif v["cursor"] >= v["scroll"] + room:
            v["scroll"] = v["cursor"] - room + 1
        colors = {"allowed": curses.color_pair(C_GREEN), "denied": curses.color_pair(C_RED),
                  "dim": dim, "other": curses.color_pair(C_CYAN)}
        for n, (_, rec) in enumerate(vis[v["scroll"]:v["scroll"] + room]):
            idx = v["scroll"] + n
            attr = colors[decision_class(rec.get("decision"))]
            if idx == v["cursor"]:
                attr |= curses.A_REVERSE | curses.A_BOLD
            self.s(row + n, x + 1, ellipsize(audit_row(rec), tw), attr)
            self.zone(row + n, x + 1, 1, tw, "audit_row", idx)

    def _draw_audit_detail(self, row, x, w, room):
        v = self.audit_view
        vis = self._audit_visible_indexed()
        if not vis:
            v["panel"] = "events"
            return
        i, rec = vis[max(0, min(v["cursor"], len(vis) - 1))]
        lines = []
        for ln in audit_detail_lines(rec, lost_race(self._audit_records(), i)):
            lines += wrap_fixed(ln, max(1, w - 4))
        v["detail_scroll"] = max(0, min(v["detail_scroll"], len(lines) - room))
        for n, ln in enumerate(lines[v["detail_scroll"]:v["detail_scroll"] + room]):
            attr = (curses.color_pair(C_YELLOW) if ln.startswith(("Note:", "nothing"))
                    else curses.color_pair(C_GREEN))
            self.s(row + n, x + 2, ln, attr)

    def _draw_audit_tokens(self, row, x, w, room):
        v = self.audit_view
        dim = curses.color_pair(C_DIM)
        tw = max(1, w - 2)
        rows = self._audit_token_rows()
        if not rows:
            self.s(row, x + 1, "No tokens issued", dim)
            return
        hdr = f"{'NAME':<20}  {'STATUS':<8}  {'EXPIRES':<17}  PROGRAMS"
        self.s(row, x + 1, ellipsize(hdr, tw), dim | curses.A_BOLD)
        row += 1
        per = 2  # two lines per token
        fit = max(1, (room - 1) // per)
        cur = max(0, min(v["tok_cursor"], len(rows) - 1))
        start = max(0, cur - fit + 1)
        for n, r in enumerate(rows[start:start + fit]):
            sel = start + n == cur
            st_attr = {"active": curses.color_pair(C_GREEN), "expired": dim,
                       "revoked": curses.color_pair(C_RED)}[r["status"]]
            base = st_attr | (curses.A_REVERSE | curses.A_BOLD if sel else 0)
            line = f"{ellipsize(r['name'], 20):<20}  {r['status']:<8}  {r['expiry']:<17}  "
            self.s(row, x + 1, ellipsize(line, tw), base)
            px = x + 1 + len(line)
            if px < x + w - 1:
                pa = (curses.color_pair(C_RED) | curses.A_BOLD if r["programs"] == "UNRESTRICTED"
                      else curses.color_pair(C_YELLOW) if r["programs"] == ANY_PROGRAM_LABEL
                      else curses.color_pair(C_GREEN))
                self.s(row, px, ellipsize(r["programs"], max(1, x + w - 1 - px)), pa)
            self.s(row + 1, x + 3, ellipsize(f"entries: {r['entries']}", max(1, tw - 2)), dim)
            row += per

    def _draw_audit_sessions(self, row, x, w, room):
        v = self.audit_view
        dim = curses.color_pair(C_DIM)
        tw = max(1, w - 2)
        grants = self._audit_grants()
        if grants is None:
            self.s(row, x + 1, ellipsize("Interactive listener is not running: no session grants.", tw), dim)
            return
        if not grants:
            self.s(row, x + 1, "No session grants", dim)
            return
        hdr = f"{'CONN':<6}  {'ENTRY':<32}  {'TOOL':<16}  PROGRAM"
        self.s(row, x + 1, ellipsize(hdr, tw), dim | curses.A_BOLD)
        row += 1
        fit = max(1, room - 1)
        cur = max(0, min(v["sess_cursor"], len(grants) - 1))
        start = max(0, cur - fit + 1)
        for n, g in enumerate(grants[start:start + fit]):
            cid, system, user, env, tool, program = (list(g) + [None] * 6)[:6]
            ent = f"{system}/{user}" + (f" [{env}]" if env else "")
            line = _safe_text(f"#{cid!s:<5}  {ellipsize(str(ent), 32):<32}  "
                              f"{ellipsize(str(tool), 16):<16}  {program or '-'}")
            attr = curses.color_pair(C_GREEN)
            if start + n == cur:
                attr |= curses.A_REVERSE | curses.A_BOLD
            self.s(row + n, x + 1, ellipsize(line, tw), attr)

    def handle_mouse(self, my, mx):
        for zy, zx, zh, zw, action, data in reversed(self.click_zones):
            if zy <= my < zy+zh and zx <= mx < zx+zw:
                return self._exec_click(action, data)
        return None

    def _exec_click(self, action, data):
        items = self.filtered()
        if action == "tab":
            self._switch_tab(data)
            self._enter_tab()
        elif action == "select_entry":
            if 0 <= data < len(items):
                self.cursor = data; self.mode = "detail"; self.show_pw = False
        elif action == "add_entry":
            self._open_add_form()
        elif action == "lock":
            return "lock"
        elif action == "focus_search":
            self.tab = 0; self.mode = "list"
        elif action == "copy_user":
            if items and self.cursor < len(items):
                oidx, _ = items[self.cursor]
                de = self._decrypt_entry(oidx)
                self.toast("USERNAME COPIED" if copy_to_clipboard(de.get("username","")) else "CLIPBOARD FAILED")
        elif action == "copy_pass":
            if items and self.cursor < len(items):
                oidx, _ = items[self.cursor]
                de = self._decrypt_entry(oidx)
                ok = copy_to_clipboard(de.get("password",""))
                if ok:
                    clear_clipboard_after(15)
                    self.toast("PASSWORD COPIED (15s)")
                else:
                    self.toast("CLIPBOARD FAILED")
        elif action == "toggle_pw":
            self.show_pw = not self.show_pw
        elif action == "copy_url":
            if items and self.cursor < len(items):
                oidx, _ = items[self.cursor]
                de = self._decrypt_entry(oidx)
                url = de.get("url", "")
                self.toast("URL COPIED" if url and copy_to_clipboard(url) else "NO URL SET")
        elif action == "set_tag":
            self.form["tag"] = data
        elif action == "set_tag_custom":
            self.form["tag"] = ""
            self.form_field = self.form_fields.index("tag")
        elif action == "open_notes":
            if items and self.cursor < len(items):
                oidx, _ = items[self.cursor]
                de = self._decrypt_entry(oidx)
                self._open_notes_editor(entry=de, readonly=True, orig_idx=oidx)
        elif action == "edit_entry":
            if items and self.cursor < len(items):
                oidx, _ = items[self.cursor]
                de = self._decrypt_entry(oidx)
                self._open_edit_form(de, oidx)
        elif action == "dup_entry":
            if items and self.cursor < len(items):
                oidx, _ = items[self.cursor]
                de = self._decrypt_entry(oidx)
                self._open_duplicate_form(de)
        elif action == "delete_entry":
            if items and self.cursor < len(items):
                self.confirm_input = ""; self.mode = "confirm_delete"
        elif action == "back":
            self.mode = "list"; self.show_pw = False
        elif action == "form_field":
            self.form_field = data
        elif action == "toggle_agent_access":
            toggle_agent_access(self.form)
            self.form_field = self.form_fields.index("agent_access")
        elif action == "set_env":
            self.form["env"] = data; self.form_field = self.form_fields.index("env")
        elif action == "form_save":
            self._save_form()
        elif action == "form_cancel":
            self._close_form()
        elif action == "change_pw":
            self._open_change_pw()
        elif action == "change_path":
            self._open_change_path()
        elif action == "export":
            self._open_export()
        elif action == "import_file":
            self._open_import_file()
        elif action == "erase_all":
            self._open_erase_all()
        elif action == "auto_lock":
            self._open_auto_lock()
        elif action == "theme":
            self._open_theme()
        elif action == "agent":
            self._open_agent()
        elif action == "agent_row":
            self.agent_cursor = data
            self._activate_agent_row(data, 1)
        elif action == "agent_token":
            self.agent_cursor = len(AGENT_ROWS) + data
            self._open_agent_edit(data)
        elif action == "agent_issue_field":
            self.agent_issue["field"] = data
        elif action == "agent_issue_ttl":
            self.agent_issue["ttl"] = data
            self.agent_issue["field"] = 1
        elif action == "noop":
            pass
        elif action == "agent_issue_cred":
            self.agent_issue["field"] = self._agent_issue_fields(self._agent_cfg()).index("entries")
            if data == "selected" and self.agent_issue.get("cred_mode") == "selected":
                self._open_cred_picker()
            else:
                self._set_cred_mode(data)
        elif action == "agent_issue_pick":
            self._open_cred_picker()
        elif action == "agent_pick_row":
            self._pick_toggle(data)
        elif action == "agent_pick_done":
            self.agent_issue["picker"] = None
        elif action == "agent_info_show":
            self.agent_issue["info"]["show"] = not self.agent_issue["info"]["show"]
        elif action == "agent_info_close":
            self.agent_issue["info"] = None
        elif action == "agent_issue_go":
            self._apply_agent_issue()
        elif action == "agent_back":
            self.cfg_mode = "agent"; self.cfg_error = ""; self.agent_issue = {}
        elif action == "agent_token_copy":
            self._copy_agent_token()
        elif action == "agent_token_copy_setup":
            self._copy_agent_token(setup=True)
        elif action == "agent_token_done":
            self._leave_agent_token()
        elif action == "set_auto_lock":
            self.inactivity_timeout = data
        elif action == "cfg_pw_field":
            self.cfg_pw_field = data
        elif action == "cfg_pw_save":
            self._apply_change_pw()
        elif action == "cfg_path_save":
            self._apply_change_path()
        elif action == "cfg_cancel":
            self.cfg_mode = "menu"; self.cfg_error = ""
        elif action == "export_entry":
            self._export_entry()
        elif action == "do_import":
            self._do_import()
        elif action == "confirm_import":
            self._confirm_import()
        elif action == "cancel_import":
            self.import_preview = None; self.import_error = ""
        elif action == "refresh":
            self._refresh_vault()
        elif action == "audit_panel" and self.audit_view is not None:
            self.mode = "audit"
            self.audit_view.update(panel=data, confirm=None, entry_edit=None)
        elif action == "audit_row" and self.audit_view is not None:
            self.mode = "audit"
            self.audit_view.update(cursor=data, panel="detail", detail_scroll=0,
                                   confirm=None, entry_edit=None)
        elif action == "audit_ack" and self.audit_view is not None:
            self.mode = "audit"
            self.audit_view.update(confirm=("rotate",), entry_edit=None)
        return None

    # ── Main loop ───────────────────────────────────────────────────
    def run(self):
        h, w = self.scr.getmaxyx()
        self.stars = Stars(h, w)
        self.scr.timeout(150)
        curses.mousemask(curses.ALL_MOUSE_EVENTS | curses.REPORT_MOUSE_POSITION)
        curses.mouseinterval(0)

        while True:
            try:
                self._agent_pump()  # agent requests never count as activity
            except Exception:
                self.toast("AGENT REQUEST ERROR")
            # Raw mode + bracketed paste only while the notes editor owns the keyboard
            self._set_editor_terminal(self.mode == "notes_editor" and self.agent_modal is None)
            self.draw()
            try:
                key = self.scr.getch()
            except curses.error:
                continue
            if key == -1:
                if time.time() - self.last_activity >= self.inactivity_timeout:
                    return "lock"
                continue
            self.last_activity = time.time()
            if key == curses.KEY_RESIZE:
                h, w = self.scr.getmaxyx(); self.stars = Stars(h, w); continue
            if self.agent_modal is not None:
                # The modal owns the keyboard: nothing reaches the screen below.
                if key == curses.KEY_MOUSE:
                    try:
                        curses.getmouse()
                    except curses.error:
                        pass
                if key in (ord("l"), ord("L")):
                    return "lock"  # pending requests are answered "locked"
                try:
                    self._agent_modal_key(key)
                except Exception:
                    self.toast("AGENT REQUEST ERROR")
                continue

            result = None
            if key == curses.KEY_MOUSE:
                try:
                    _, mx, my, _, bstate = curses.getmouse()
                    if bstate & curses.BUTTON1_CLICKED or bstate & curses.BUTTON1_PRESSED or bstate & curses.BUTTON1_RELEASED:
                        result = self.handle_mouse(my, mx)
                    elif bstate & curses.BUTTON4_PRESSED:
                        if self.mode == "list":
                            self.cursor = max(0, self.cursor-1)
                    elif bstate & (curses.BUTTON5_PRESSED if hasattr(curses, 'BUTTON5_PRESSED') else 0):
                        if self.mode == "list":
                            its = self.filtered()
                            self.cursor = min(len(its)-1, self.cursor+1) if its else 0
                except curses.error:
                    pass
            elif key == ord("\t") and self._tab_switches_tabs():
                self.tab = (self.tab + 1) % len(TABS)
                self.mode = "tabs"
                self.search = ""
            elif key == curses.KEY_BTAB and self._tab_switches_tabs():
                self.tab = (self.tab - 1) % len(TABS)
                self.mode = "tabs"
                self.search = ""
            elif self.mode == "tabs":
                result = self.handle_tabs_input(key)
            elif self.mode == "list":
                result = self.handle_list_input(key)
            elif self.mode == "detail":
                result = self.handle_detail_input(key)
            elif self.mode == "form":
                result = self.handle_form_input(key)
            elif self.mode == "confirm_delete":
                result = self.handle_confirm_input(key)
            elif self.mode == "config":
                result = self.handle_config_input(key)
            elif self.mode == "import":
                result = self.handle_import_input(key)
            elif self.mode == "audit":
                result = self.handle_audit_input(key)
            elif self.mode == "notes_editor":
                self.handle_notes_editor_input(key)
            elif self.mode == "password_gen":
                self.handle_password_gen_input(key)
            self._enforce_token_screen()

            if result == "quit":
                break
            elif result == "lock":
                return "lock"
        return "quit"


# ═══════════════════════════════════════════════════════════════════════
# Login Screen
# ═══════════════════════════════════════════════════════════════════════
def login_screen(scr) -> tuple:
    init_colors(load_config().get("theme", "green"))
    curses.curs_set(0)
    scr.timeout(150)
    h, w = scr.getmaxyx()
    stars = Stars(h, w)
    vault_exists = get_vault_path().exists()
    password, confirm, field, error = "", "", 0, ""
    reset_mode, reset_input = False, ""
    failed_attempts, lockout_until = load_lockout()

    while True:
        scr.erase()
        stars.draw(scr)

        ly = max(1, h//2 - 12)
        # Draw alien on the left, VAULT text on the right
        alien_w = 24
        logo_w = 41
        gap = 3
        total_w = alien_w + gap + logo_w
        ax = w//2 - total_w//2
        lx = ax + alien_w + gap

        for i, ln in enumerate(ALIEN_LOGO):
            if ax > 0:
                try: scr.addstr(ly+i, ax, ln, curses.color_pair(C_GREEN)|curses.A_BOLD)
                except curses.error: pass

        logo_top = ly + 2
        for i, ln in enumerate(LOGO):
            if lx > 0:
                try: scr.addstr(logo_top+i, lx, ln, curses.color_pair(C_GREEN)|curses.A_BOLD)
                except curses.error: pass

        ty = logo_top + len(LOGO)
        try: scr.addstr(ty, lx, TITLE_LINE, curses.color_pair(C_GREEN))
        except curses.error: pass

        iy = max(ly + len(ALIEN_LOGO), ty) + 2
        enc = "Argon2id+AES-256-GCM+ChaCha20+SHAKE-256"
        try: scr.addstr(iy, w//2-len(enc)//2, enc, curses.color_pair(C_MAGENTA))
        except curses.error: pass

        by = iy + 2
        bw = 50
        bx = w//2 - bw//2
        sub = "ENTER MASTER PASSWORD" if vault_exists else "CREATE MASTER PASSWORD"
        try: scr.addstr(by, w//2-len(sub)//2, sub, curses.color_pair(C_DIM))
        except curses.error: pass

        fy = by + 2
        try:
            scr.addstr(fy, bx+2, "PASSWORD:", curses.color_pair(C_GREEN) if field==0 else curses.color_pair(C_DIM))
            scr.addstr(fy, bx+12, "•"*len(password), curses.color_pair(C_GREEN))
            if field == 0:
                cx = bx+12+len(password)
                if cx < bx+bw-2:
                    scr.addstr(fy, cx, "█", curses.color_pair(C_GREEN)|curses.A_BOLD)
        except curses.error: pass

        if not vault_exists:
            fy2 = fy + 2
            try:
                scr.addstr(fy2, bx+2, "CONFIRM: ", curses.color_pair(C_GREEN) if field==1 else curses.color_pair(C_DIM))
                scr.addstr(fy2, bx+12, "•"*len(confirm), curses.color_pair(C_GREEN))
                if field == 1:
                    cx = bx+12+len(confirm)
                    if cx < bx+bw-2:
                        scr.addstr(fy2, cx, "█", curses.color_pair(C_GREEN)|curses.A_BOLD)
            except curses.error: pass

        if error:
            try: scr.addstr(by+8, w//2-len(error)//2, error, curses.color_pair(C_RED)|curses.A_BOLD)
            except curses.error: pass

        if failed_attempts > 0 and vault_exists:
            now = time.time()
            remaining = max(0, int(lockout_until - now) + 1)
            ay = by + 9
            if remaining > 0:
                # Alien blockade - more aliens appear with more failures
                alien_count = min(failed_attempts, 8)
                alien_row = " ".join(["👾"] * alien_count)
                try: scr.addstr(ay, w//2-len(alien_row)//2, alien_row, curses.color_pair(C_RED)|curses.A_BOLD)
                except curses.error: pass
                taunts = [
                    "INTRUDER DETECTED!",
                    "ACCESS DENIED, HUMAN!",
                    "THE HIVE REJECTS YOU!",
                    "ALIEN FIREWALL ENGAGED!",
                    "RESISTANCE IS FUTILE!",
                    "YOUR SIGNAL IS JAMMED!",
                    "MOTHERSHIP SAYS NO!",
                    "NICE TRY, EARTHLING!",
                ]
                taunt = taunts[min(failed_attempts - 1, len(taunts) - 1)]
                try: scr.addstr(ay+1, w//2-len(taunt)//2, taunt, curses.color_pair(C_RED)|curses.A_BOLD)
                except curses.error: pass
                lock_msg = f"LOCKED {remaining}s  [{failed_attempts} FAILED]"
                try: scr.addstr(ay+2, w//2-len(lock_msg)//2, lock_msg, curses.color_pair(C_RED))
                except curses.error: pass
            else:
                warn = f"👾 {failed_attempts} FAILED ATTEMPTS 👾"
                try: scr.addstr(ay, w//2-len(warn)//2, warn, curses.color_pair(C_RED))
                except curses.error: pass

        try: scr.addstr(h-2, w//2-13, "[ENTER] Submit   [Q] Quit", curses.color_pair(C_DIM))
        except curses.error: pass

        if vault_exists and not reset_mode:
            try: scr.addstr(h-3, w//2-8, "[R] Reset Vault", curses.color_pair(C_RED))
            except curses.error: pass

        if reset_mode:
            ry = by + 6
            try:
                scr.addstr(ry, w//2-18, '⚠ TYPE "RESET" TO DESTROY VAULT ⚠', curses.color_pair(C_RED)|curses.A_BOLD)
                scr.addstr(ry+1, w//2-10, "> " + reset_input, curses.color_pair(C_RED)|curses.A_BOLD)
                cx = w//2-8+len(reset_input)
                if cx < w-2:
                    scr.addstr(ry+1, cx, "█", curses.color_pair(C_RED)|curses.A_BOLD)
                scr.addstr(ry+2, w//2-6, "[ESC] Cancel", curses.color_pair(C_DIM))
            except curses.error: pass

        scr.refresh()
        try: key = scr.getch()
        except curses.error: continue
        if key == -1: continue
        if key == curses.KEY_RESIZE:
            h, w = scr.getmaxyx(); stars = Stars(h, w); continue

        if key in (ord("q"), ord("Q")) and not password and not confirm:
            raise SystemExit(0)
        if key in (ord("\t"), curses.KEY_DOWN, curses.KEY_UP) and not vault_exists:
            field = 1 - field; continue
        if key in (ord("r"), ord("R")) and vault_exists and not password and not reset_mode:
            reset_mode = True; reset_input = ""; continue

        if reset_mode:
            if key == 27:
                reset_mode = False; reset_input = ""; continue
            elif key == ord("\n"):
                if reset_input.strip().upper() == "RESET":
                    get_vault_path().unlink(missing_ok=True); vault_exists = False
                    reset_mode = False; reset_input = ""; error = "VAULT RESET"
                else:
                    reset_input = ""
                continue
            elif key in (127, curses.KEY_BACKSPACE, 8):
                reset_input = reset_input[:-1]; continue
            elif 32 <= key < 127:
                reset_input += chr(key); continue

        if key == ord("\n"):
            error = ""
            if vault_exists:
                now = time.time()
                if now < lockout_until:
                    remaining = int(lockout_until - now) + 1
                    error = f"⚠ LOCKED ({remaining}s)"; continue
                try:
                    entries = load_vault_data(password)
                    clear_lockout()
                    return password, entries
                except Exception:
                    failed_attempts += 1
                    delay = min(2 ** failed_attempts, 30)
                    lockout_until = time.time() + delay
                    save_lockout(failed_attempts, lockout_until)
                    error = f"⚠ WRONG PASSWORD (wait {delay}s)"; password = ""
            else:
                if len(password) < 8: error = "⚠ MIN 8 CHARACTERS"
                elif password != confirm: error = "⚠ PASSWORDS DON'T MATCH"
                else:
                    save_vault([], password)
                    return password, []
            continue

        if key in (127, curses.KEY_BACKSPACE, 8):
            if field == 0: password = password[:-1]
            else: confirm = confirm[:-1]
        elif 32 <= key < 127:
            if field == 0: password += chr(key)
            else: confirm += chr(key)


# ═══════════════════════════════════════════════════════════════════════
# Main
# ═══════════════════════════════════════════════════════════════════════
def main(scr):
    curses.set_escdelay(25)
    curses.curs_set(0)
    while True:
        init_colors(load_config().get("theme", "green"))
        scr.clear()
        scr.refresh()
        try:
            master_pw, entries = login_screen(scr)
        except SystemExit:
            return
        app = VaultApp(scr)
        app._init_secure_storage(entries, master_pw)
        try:
            app.start_agent_listener()  # only if interactive mode is on
            result = app.run()
        finally:
            app._secure_cleanup()  # also stops the listener
        if result == "lock":
            continue
        else:
            break

if __name__ == "__main__":
    try:
        curses.wrapper(main)
    except KeyboardInterrupt:
        pass
    print("\n  👾 Vault locked. Stay safe, space defender.\n")
