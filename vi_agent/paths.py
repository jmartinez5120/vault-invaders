# SPDX-License-Identifier: MIT
# Copyright (c) 2026 John Robert Martinez
"""Filesystem locations and safe-write helpers for agent access.

Everything lives under ``agent_dir()`` (0700). Set ``VAULT_INVADERS_HOME`` to
relocate it (used by tests so they never touch the real vault).
"""
import os
from pathlib import Path


class UnsafePathError(Exception):
    """A path we must own is a symlink or otherwise unsafe."""


def _home_override():
    v = os.environ.get("VAULT_INVADERS_HOME")
    return Path(v) if v else None


def agent_dir() -> Path:
    return _home_override() or Path.home() / ".vault_invaders"


def config_path() -> Path:
    h = _home_override()
    return h / "vault_invaders.conf" if h else Path.home() / ".vault_invaders.conf"


def socket_path() -> Path:
    return agent_dir() / "agent.sock"


def bundles_dir() -> Path:
    return agent_dir() / "agents"


def audit_log_path() -> Path:
    return agent_dir() / "audit.log"


def audit_pub_path() -> Path:
    return agent_dir() / "audit.pub"


def agent_state_path() -> Path:
    return agent_dir() / "agent_state.enc"


def _ensure_private_dir(d: Path) -> None:
    if d.is_symlink():
        raise UnsafePathError(f"refusing symlinked directory: {d}")
    if not d.exists():
        d.mkdir(mode=0o700)
    if not d.is_dir():
        raise UnsafePathError(f"not a directory: {d}")
    d.chmod(0o700)


def ensure_agent_dir() -> Path:
    d = agent_dir()
    d.parent.mkdir(parents=True, exist_ok=True)
    _ensure_private_dir(d)
    _ensure_private_dir(bundles_dir())
    return d


def write_private(path: Path, data: bytes) -> None:
    """Write ``data`` to ``path`` with mode 0600, refusing to follow symlinks."""
    fd = os.open(
        str(path),
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
        0o600,
    )
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            fd = -1
            f.write(data)
    finally:
        if fd != -1:
            os.close(fd)
