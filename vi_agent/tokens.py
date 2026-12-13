"""Token registry operations. The registry holds metadata only, never secrets."""
import os
import time

from . import audit
from .allowlist import is_interpreter, resolve_program
from .bundle import BundleHeader, Policy, bundle_path, delete_bundle, make_token, write_bundle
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


def issue_token(state: dict, name: str, ttl: str, entries: "list[dict]",
                allow_reveal: bool, rate_limit: int,
                programs: "list[str] | None", now: "float | None" = None) -> str:
    if not name:
        raise IssueError("name required")
    if ttl not in TTL_CHOICES:
        raise IssueError(f"unknown ttl: {ttl}")
    if not entries:
        raise IssueError("no entries selected")
    if any(e.get("agent_access") is not True for e in entries):
        raise IssueError("entry not flagged for agent access")
    allowed = None
    if programs is not None:
        # [] = any program except shells/interpreters (enforced by check_allowed)
        allowed, _ = resolve_allowlist(programs) if programs else ([], [])
    created = time.time() if now is None else now
    expires = created + TTL_CHOICES[ttl]
    token, token_id, secret = make_token()
    header = BundleHeader(token_id, name, created, expires,
                          Policy(allow_reveal, rate_limit, allowed))
    write_bundle(header, [{k: e[k] for k in BUNDLE_KEYS if k in e} for e in entries], secret)
    state.setdefault("tokens", []).append({
        "id": token_id, "name": name, "created": created, "expires": expires,
        "entries": [{"system": e.get("system"), "username": e.get("username"),
                     "env": e.get("env")} for e in entries],
        "allowed_programs": allowed, "allow_reveal": allow_reveal,
        "rate_limit": rate_limit, "revoked": False,
    })
    note = (" (UNRESTRICTED)" if allowed is None
            else " (ANY PROGRAM EXCEPT SHELLS/INTERPRETERS)" if not allowed else "")
    err = _audit(audit.ISSUED, token_id, name, note)
    if err:
        raise err
    return token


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
