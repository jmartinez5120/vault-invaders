# SPDX-License-Identifier: MIT
# Copyright (c) 2026 John Robert Martinez
"""Token registry operations. The registry (inside the agent state, which is
encrypted with the master password) holds each live token's metadata and the
token string itself, so a token can be edited in place; it never holds
credential values, which live only in the token's bundle. Revoking a token
drops its stored string."""
import os
import time

from . import audit
from .allowlist import is_interpreter, resolve_program
from .bundle import (
    BundleHeader, Policy, bundle_path, delete_bundle, make_token, parse_token, replace_bundle,
    write_bundle,
)
from .entries import PUBLIC_KEYS
from .paths import UnsafePathError
from .runner import ALLOWED_FIELDS

# A bundle holds per entry only what lookup/list and injection need: never
# notes, description or any other key.
BUNDLE_KEYS = tuple(dict.fromkeys(PUBLIC_KEYS + ALLOWED_FIELDS))

TTL_CHOICES = {"1h": 3600, "8h": 28800, "24h": 86400, "7d": 604800, "30d": 2592000}


class IssueError(Exception):
    pass


class RevokeError(Exception):
    pass


def resolve_allowlist(programs: "list[str]") -> "tuple[list[str], list[str]]":
    resolved, warnings = [], []
    for name in programs:
        path = resolve_program(name)
        if path is None:
            raise IssueError(f"cannot resolve: {name}")
        if path not in resolved:
            resolved.append(path)
        if is_interpreter(path):
            warnings.append(f"{name} is an interpreter and can run arbitrary code")
    return resolved, warnings


def _audit(decision: str, token_id: str, name: str, note: str = "") -> "OSError | UnsafePathError | None":
    """Attempt an audit append; return (not raise) any audit failure (hostile
    path or I/O error such as ENOSPC) so callers can finish their real work first."""
    try:
        audit.append({"decision": decision, "token_id": token_id,
                      "reason": f"token '{name}'{note}", "mode": "unattended"})
    except (UnsafePathError, OSError) as e:
        return e
    return None


def _validate(name: str, entries: "list[dict]",
              programs: "list[str] | None") -> "list[str] | None":
    """Checks shared by issue and update; returns the resolved allowlist."""
    if not name:
        raise IssueError("name required")
    if not entries:
        raise IssueError("no entries selected")
    if any(e.get("agent_access") is not True for e in entries):
        raise IssueError("entry not flagged for agent access")
    if programs is None:
        return None
    # [] = any program except shells/interpreters (enforced by check_allowed)
    return resolve_allowlist(programs)[0] if programs else []


def _bundle_entries(entries: "list[dict]") -> "list[dict]":
    return [{k: e[k] for k in BUNDLE_KEYS if k in e} for e in entries]


def _record_entries(entries: "list[dict]") -> "list[dict]":
    return [{"system": e.get("system"), "username": e.get("username"),
             "env": e.get("env")} for e in entries]


def _restriction_note(allowed: "list[str] | None") -> str:
    return (" (UNRESTRICTED)" if allowed is None
            else " (ANY PROGRAM EXCEPT SHELLS/INTERPRETERS)" if not allowed else "")


def issue_token(state: dict, name: str, ttl: str, entries: "list[dict]",
                allow_reveal: bool, rate_limit: int,
                programs: "list[str] | None", now: "float | None" = None) -> str:
    if ttl not in TTL_CHOICES:
        raise IssueError(f"unknown ttl: {ttl}")
    allowed = _validate(name, entries, programs)
    created = time.time() if now is None else now
    expires = created + TTL_CHOICES[ttl]
    token, token_id, secret = make_token()
    header = BundleHeader(token_id, name, created, expires,
                          Policy(allow_reveal, rate_limit, allowed))
    write_bundle(header, _bundle_entries(entries), secret)
    state.setdefault("tokens", []).append({
        "id": token_id, "name": name, "created": created, "expires": expires,
        "entries": _record_entries(entries),
        "allowed_programs": allowed, "allow_reveal": allow_reveal,
        "rate_limit": rate_limit, "revoked": False,
        "token": token,  # kept (encrypted with the master password) for editing
    })
    err = _audit(audit.ISSUED, token_id, name, _restriction_note(allowed))
    if err:
        raise err
    return token


def update_token(state: dict, token_id: str, name: str, ttl: "str | None",
                 entries: "list[dict]", allow_reveal: bool, rate_limit: int,
                 programs: "list[str] | None", now: "float | None" = None) -> None:
    """Rewrite an active token's bundle in place: same token string, new
    policy and a fresh copy of its entries. ttl None keeps the expiry; a
    TTL_CHOICES key sets a new one counted from now. All or nothing: if the
    UPDATED audit record cannot be written, neither the bundle nor the
    record changes."""
    rec = next((r for r in state.get("tokens", []) if r.get("id") == token_id), None)
    if rec is None:
        raise IssueError("unknown token")
    now = time.time() if now is None else now
    status = token_status(rec, now)
    if status != "active":
        raise IssueError(f"token is {status}")
    token = rec.get("token")
    if not token:
        raise IssueError("this token was issued before tokens could be edited: "
                         "issue a new one instead and revoke this one")
    if ttl is not None and ttl not in TTL_CHOICES:
        raise IssueError(f"unknown ttl: {ttl}")
    allowed = _validate(name, entries, programs)
    expires = rec["expires"] if ttl is None else now + TTL_CHOICES[ttl]
    _, secret = parse_token(token)
    header = BundleHeader(token_id, name, rec["created"], expires,
                          Policy(allow_reveal, rate_limit, allowed))

    def audit_or_abort():
        err = _audit(audit.UPDATED, token_id, name, _restriction_note(allowed))
        if err:
            raise err

    replace_bundle(header, _bundle_entries(entries), secret, before_commit=audit_or_abort)
    rec.update(name=name, expires=expires, entries=_record_entries(entries),
               allowed_programs=allowed, allow_reveal=allow_reveal, rate_limit=rate_limit)


def _revoke(state: dict, token_id: str) -> "Exception | None":
    """Revoke fully (state + audit) even if deletion or audit fails; return the
    first error, if any, for the caller to raise."""
    path = bundle_path(token_id)
    try:
        delete_bundle(token_id)
    except OSError:
        pass
    undeleted = os.path.lexists(path)
    err: "Exception | None" = None
    if undeleted:
        err = RevokeError(f"bundle could not be deleted: {path}")
    for rec in state.get("tokens", []):
        if rec["id"] == token_id:
            if rec["revoked"] and not undeleted:
                return None
            already = rec["revoked"]
            rec["revoked"] = True
            rec.pop("token", None)  # a revoked token is never edited again
            if not already:
                aerr = _audit(audit.REVOKED, token_id, rec["name"],
                              " (bundle NOT deleted)" if undeleted else "")
                err = err or aerr
            break
    return err


def revoke_token(state: dict, token_id: str) -> None:
    err = _revoke(state, token_id)
    if err:
        raise err


def revoke_all(state: dict) -> int:
    count, first_err = 0, None
    for rec in state.get("tokens", []):
        if rec["revoked"]:
            continue
        count += 1
        err = _revoke(state, rec["id"])
        first_err = first_err or err
    if first_err:
        raise first_err
    return count


def token_status(rec: dict, now: "float | None" = None) -> str:
    if rec.get("revoked"):
        return "revoked"
    if (time.time() if now is None else now) > rec["expires"]:
        return "expired"
    return "active"
