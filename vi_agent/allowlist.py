# SPDX-License-Identifier: MIT
# Copyright (c) 2026 John Robert Martinez
"""Command allowlist: resolve programs to real paths and gate them."""
import os
import shutil

INTERPRETERS = frozenset({
    "sh", "bash", "zsh", "fish", "dash", "ksh", "csh", "tcsh", "python", "node",
    "deno", "bun", "perl", "ruby", "php", "osascript", "env", "xargs", "sudo",
    "su", "nohup", "script", "expect", "awk", "gawk", "find",
})


class NotAllowed(Exception):
    pass


def is_interpreter(path: str) -> bool:
    base = os.path.basename(os.path.realpath(path))
    return base in INTERPRETERS or base.startswith("python")


def resolve_program(name: str, path_env: str | None = None) -> str | None:
    if "/" in name:
        real = os.path.realpath(name)
        if os.path.isfile(real) and os.access(real, os.X_OK):
            return real
        return None
    found = shutil.which(name, path=path_env)
    return os.path.realpath(found) if found else None


def check_allowed(argv0: str, allowed: list[str] | None, path_env: str | None = None) -> str:
    """allowed: None = any program; [] = any program except shells/interpreters;
    a list = exactly those resolved paths."""
    resolved = resolve_program(argv0, path_env)
    if resolved is None:
        raise NotAllowed(f"program not found: {argv0}")
    if allowed is not None and not allowed and is_interpreter(resolved):
        raise NotAllowed(f"shells and interpreters are blocked for this token: {argv0}")
    if allowed and resolved not in allowed:
        raise NotAllowed(f"program not allowed: {argv0}")
    return resolved
