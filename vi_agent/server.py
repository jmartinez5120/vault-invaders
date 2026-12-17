# SPDX-License-Identifier: MIT
# Copyright (c) 2026 John Robert Martinez
"""MCP stdio server: what AI agents talk to.

Each tool call picks a backend: the unlocked TUI over the agent socket
(interactive; the user approves each request) or a token-keyed scoped bundle
(unattended). Secrets are injected into a child process's environment and
never returned, except by ``get_secret`` when raw reveal is allowed.

stdout is the MCP channel: nothing in this module may print.
"""
import json
import os
import socket
import threading
from collections.abc import Mapping
from dataclasses import asdict

from . import audit
from .audit import read_public_key
from .allowlist import NotAllowed, check_allowed
from .bundle import BundleExpired, InvalidToken, delete_bundle, open_bundle, parse_token
from .entries import AmbiguousEntry, EntryNotFound, find_entry, list_matching, public_view
from .ipc import connect, recv_msg, send_msg
from .paths import UnsafePathError, config_path, socket_path
from .ratelimit import RateLimiter
from .runner import _ENV_NAME, ALLOWED_FIELDS, DEFAULT_TIMEOUT, VAULT_ENV_PREFIX, run_with_secret

TOKEN_ENV = "VAULT_INVADERS_TOKEN"
NO_VAULT = ("Vault is locked and no VAULT_INVADERS_TOKEN is set. Unlock Vault Invaders "
            "with interactive agent mode on, or issue a token.")
AUDIT_DENIED = "audit log unavailable; request denied"
MAX_TIMEOUT = 600  # s: longer run_with_secret timeouts are clamped to this


class AccessDenied(Exception):
    """Refusal whose message is shown to the agent."""


class VaultUnavailable(AccessDenied):
    pass


# ---- module state ------------------------------------------------------------
# One long-lived TUI connection per process: grants and rate limits on the TUI
# side are per connection. Unattended limiters are per token id.

_sock_lock = threading.Lock()      # held for each whole request/response
_sock: "socket.socket | None" = None
_sock_path: "str | None" = None
_limiters: "dict[str, RateLimiter]" = {}
_limiters_lock = threading.Lock()


def _reset_state() -> None:
    """Drop the cached connection and limiters (tests)."""
    global _sock, _sock_path
    with _sock_lock:
        if _sock is not None:
            _sock.close()
        _sock, _sock_path = None, None
    with _limiters_lock:
        _limiters.clear()


def _alive(s: socket.socket) -> bool:
    # Idle connection: nothing should be readable. EOF, stray bytes or an
    # error all mean it can't be trusted for the next request.
    try:
        s.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT)
    except (BlockingIOError, InterruptedError):
        return True
    except OSError:
        return False
    return False


def _interactive_sock(client: str) -> "socket.socket | None":
    global _sock, _sock_path
    path = str(socket_path())
    if not _sock_lock.acquire(blocking=False):
        cached = _sock
        if cached is not None and _sock_path == path:
            return cached  # another call is mid-request on it, so it is in use
        _sock_lock.acquire()  # another call is connecting (bounded by CONNECT_TIMEOUT)
    try:
        if _sock is not None and _sock_path == path and _alive(_sock):
            return _sock
        if _sock is not None:
            _sock.close()
        _sock, _sock_path = connect(socket_path(), client, os.getpid()), path
        return _sock
    finally:
        _sock_lock.release()


def _drop_sock(s: socket.socket) -> None:
    """Caller holds _sock_lock."""
    global _sock, _sock_path
    s.close()
    if _sock is s:
        _sock, _sock_path = None, None


def _audit_quiet(record: dict) -> None:
    try:
        audit.append(record)
    except UnsafePathError:
        pass


# ---- backends ----------------------------------------------------------------

class InteractiveBackend:
    mode = "interactive"

    def __init__(self, sock: socket.socket):
        self.sock = sock

    def _call(self, msg: dict) -> dict:
        with _sock_lock:
            try:
                send_msg(self.sock, msg)
                resp = recv_msg(self.sock)
            except (OSError, ValueError):
                resp = None
            if not isinstance(resp, dict):
                _drop_sock(self.sock)
                raise AccessDenied("vault connection lost")
        if resp.get("ok") is not True:
            err = resp.get("error")
            raise AccessDenied(err if isinstance(err, str) and err else "denied")
        return resp

    def resolve_program(self, argv0: str, ctx: dict) -> str:
        try:
            return check_allowed(argv0, None)
        except NotAllowed as e:
            # Refused before the TUI sees it, so the TUI cannot audit it.
            _audit_quiet({"decision": audit.DENIED, "mode": self.mode, "pid": os.getpid(),
                          **ctx, "reason": str(e)})
            raise AccessDenied(str(e)) from None

    def list(self, query: str, ctx: "dict | None" = None) -> "list[dict]":
        items = self._call({"op": "list", "query": query}).get("items")
        if not isinstance(items, list):
            raise AccessDenied("vault connection lost")
        return [public_view(i) for i in items if isinstance(i, dict)]

    def fetch(self, entry: dict, fields: "list[str]", tool: str,
              argv: "list[str] | None", program: "str | None",
              ctx: "dict | None" = None) -> "dict[str, str]":
        # ctx is unused: interactive decisions are audited by the TUI.
        msg = {"op": "fetch", "tool": tool, "entry": entry, "fields": fields,
               "argv": argv, "program": program}
        if argv is not None:
            # Lets the TUI re-resolve argv[0] exactly as we did (same PATH and cwd).
            msg["path"] = os.environ.get("PATH", os.defpath)
            try:
                msg["cwd"] = os.getcwd()
            except OSError:
                pass  # cwd deleted: the TUI then refuses relative program paths
        resp = self._call(msg)
        values = resp.get("fields")
        if not isinstance(values, dict):
            raise AccessDenied("vault connection lost")
        return {f: str(values.get(f) or "") for f in fields}


class UnattendedBackend:
    mode = "unattended"

    def __init__(self, token: str):
        self.token = token

    def _base(self, decision: str, ctx: dict, token_id: "str | None") -> dict:
        rec = {"decision": decision, "mode": "unattended", "pid": os.getpid(), **ctx}
        if token_id is not None:
            rec["token_id"] = token_id
        return rec

    def _open(self, ctx: dict):
        try:
            return open_bundle(self.token)
        except BundleExpired:
            token_id, _ = parse_token(self.token)
            try:
                delete_bundle(token_id)
            except OSError:
                pass
            _audit_quiet(self._base(audit.EXPIRED, ctx, token_id))
            raise AccessDenied("token expired") from None
        except InvalidToken:
            try:
                token_id = parse_token(self.token)[0]
            except InvalidToken:
                token_id = None
            _audit_quiet(self._base(audit.INVALID_TOKEN, ctx, token_id))
            raise AccessDenied("invalid or revoked token") from None

    def resolve_program(self, argv0: str, ctx: dict) -> str:
        header, _ = self._open(ctx)
        try:
            return check_allowed(argv0, header.policy.allowed_programs)
        except NotAllowed as e:
            _audit_quiet({**self._base(audit.NOT_ALLOWED, ctx, header.token_id),
                          "reason": str(e)})
            raise AccessDenied(str(e)) from None

    def list(self, query: str, ctx: "dict | None" = None) -> "list[dict]":
        ctx = ctx or {}
        header, entries = self._open(ctx)
        _audit_quiet(self._base(audit.LISTED, ctx, header.token_id))
        return list_matching(entries, query)

    def fetch(self, entry: dict, fields: "list[str]", tool: str,
              argv: "list[str] | None", program: "str | None",
              ctx: "dict | None" = None) -> "dict[str, str]":
        ctx = ctx or {}
        header, entries = self._open(ctx)
        policy, tid = header.policy, header.token_id
        if tool == "get_secret" and not policy.allow_reveal:
            _audit_quiet({**self._base(audit.DENIED, ctx, tid), "reason": "raw reveal not allowed"})
            raise AccessDenied("raw reveal not allowed for this token")
        with _limiters_lock:
            limiter = _limiters.setdefault(tid, RateLimiter(policy.rate_limit))
            limiter.limit = policy.rate_limit  # the bundle may have been edited since
            allowed = limiter.allow(tid)
        if not allowed:
            _audit_quiet(self._base(audit.RATE_LIMITED, ctx, tid))
            raise AccessDenied("rate-limited")
        try:
            i = find_entry(entries, entry["system"], entry["username"], entry.get("env"))
        except EntryNotFound:
            why = f"no matching entry: {entry['system']}/{entry['username']}"
            _audit_quiet({**self._base(audit.DENIED, ctx, tid), "reason": why})
            raise AccessDenied(why) from None
        except AmbiguousEntry as e:
            _audit_quiet({**self._base(audit.DENIED, ctx, tid),
                          "reason": f"several entries match ({len(e.matches)})"})
            raise AccessDenied("several entries match; pass environment: "
                               + json.dumps(e.matches)) from None
        # Fail closed: no unlogged access (Rulings C, G). append() silently
        # skips when the public key is missing, so check for it explicitly.
        pub = read_public_key()
        if pub is None:
            raise AccessDenied(AUDIT_DENIED)
        try:
            audit.append(self._base(audit.ALLOWED_ONCE, ctx, tid), pub)
        except (UnsafePathError, OSError):
            raise AccessDenied(AUDIT_DENIED) from None
        found = entries[i]
        return {f: str(found.get(f) or "") for f in fields}


def choose_backend(client: str, env: Mapping[str, str] = os.environ):
    sock = _interactive_sock(client)
    if sock is not None:
        return InteractiveBackend(sock)
    token = env.get(TOKEN_ENV)
    if token:
        return UnattendedBackend(token)
    raise VaultUnavailable(NO_VAULT)


# ---- tool handlers ---------------------------------------------------------------

def _bad(msg: str) -> AccessDenied:
    return AccessDenied(f"bad request: {msg}")


def _entry_ref(system, username, environment) -> dict:
    if not isinstance(system, str) or not isinstance(username, str):
        raise _bad("system and username must be strings")
    if environment is not None and not isinstance(environment, str):
        raise _bad("environment must be a string")
    ref = {"system": system, "username": username}
    if environment is not None:
        ref["env"] = environment
    return ref


def _ctx(client: str, tool: str, ref: dict, argv=None, program=None) -> dict:
    ctx = {"client": client, "tool": tool, "system": ref["system"],
           "username": ref["username"], "env": ref.get("env")}
    if argv is not None:
        ctx["argv"] = argv
    if program is not None:
        ctx["program"] = program
    return ctx


def tool_list_credentials(client: str, query: str = "") -> "list[dict]":
    if not isinstance(query, str):
        raise _bad("query must be a string")
    return choose_backend(client).list(query, {"client": client, "tool": "list_credentials"})


def tool_run_with_secret(client: str, system: str, username: str, command: "list[str]",
                         env: "dict[str, str]", environment: "str | None" = None,
                         timeout: int = DEFAULT_TIMEOUT) -> dict:
    ref = _entry_ref(system, username, environment)
    if (not isinstance(command, list) or not command
            or not all(isinstance(a, str) for a in command) or not command[0]):
        raise _bad("command must be a non-empty argv list of strings")
    if not isinstance(env, dict) or not env:
        raise _bad("env must map environment variable names to entry fields")
    for name, field in env.items():
        if (not isinstance(name, str) or not _ENV_NAME.match(name)
                or name.startswith(VAULT_ENV_PREFIX)):
            raise _bad(f"invalid environment variable name: {name!r}")
        if field not in ALLOWED_FIELDS:
            raise _bad(f"field not allowed: {field!r} (allowed: {', '.join(ALLOWED_FIELDS)})")
    if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout <= 0:
        raise _bad("timeout must be a positive integer")
    timeout = min(timeout, MAX_TIMEOUT)
    fields = sorted(set(env.values()))

    backend = choose_backend(client)
    ctx = _ctx(client, "run_with_secret", ref, argv=list(command))
    program = backend.resolve_program(command[0], ctx)  # never taken from tool input
    ctx["program"] = program
    values = backend.fetch(ref, fields, "run_with_secret", list(command), program, ctx)
    try:
        token = os.environ.get(TOKEN_ENV)  # second layer: never echo the token
        result = run_with_secret([program] + command[1:], env, values, timeout,
                                 extra_redact=[token] if token else [])
    except ValueError as e:
        _audit_quiet({"decision": audit.DENIED, "mode": backend.mode, "pid": os.getpid(),
                      **ctx, "reason": str(e)})
        raise _bad(str(e)) from None
    except OSError:
        raise AccessDenied(f"failed to start program: {command[0]}") from None
    finally:
        values.clear()
    out = asdict(result)
    try:
        audit.append({"decision": audit.COMPLETED, "mode": backend.mode, "pid": os.getpid(),
                **ctx, "exit_code": result.exit_code, "timed_out": result.timed_out})
    except (UnsafePathError, OSError):
        out["audit"] = "failed"  # the command already ran: report, never crash
    return out


def tool_get_secret(client: str, system: str, username: str, field: str,
                    environment: "str | None" = None) -> str:
    ref = _entry_ref(system, username, environment)
    if field not in ALLOWED_FIELDS:
        raise _bad(f"field not allowed: {field!r} (allowed: {', '.join(ALLOWED_FIELDS)})")
    backend = choose_backend(client)
    ctx = _ctx(client, "get_secret", ref)
    return backend.fetch(ref, [field], "get_secret", None, None, ctx)[field]


def _config_reveal() -> bool:
    try:
        cfg = json.loads(config_path().read_text())
    except (OSError, ValueError):
        return False
    return isinstance(cfg, dict) and cfg.get("agent_allow_reveal") is True


def reveal_enabled(env: Mapping[str, str] = os.environ) -> bool:
    if _config_reveal():
        return True
    token = env.get(TOKEN_ENV)
    if not token:
        return False
    try:
        header, _ = open_bundle(token)
    except (InvalidToken, BundleExpired):
        return False
    return header.policy.allow_reveal is True


# ---- MCP wiring ------------------------------------------------------------------

LIST_DESC = ("List vault credentials this agent may use: system, username, env and tag "
             "only. Never returns secret values. Optional `query` filters by substring.")
RUN_DESC = (
    "Run a command with credentials from the vault injected into its environment. "
    "Secrets are injected into the command's environment only and are never returned; "
    "any secret appearing in stdout/stderr is replaced with [REDACTED]. "
    "`command` is an argv list (e.g. [\"psql\", \"-h\", \"db\", \"-c\", \"select 1\"]), "
    "never a shell string. `env` maps environment variable names to entry fields, e.g. "
    "{\"PGPASSWORD\": \"password\"}; allowed fields: " + ", ".join(ALLOWED_FIELDS) + ". "
    "Identify the entry by `system` + `username` as shown by list_credentials; pass "
    "`environment` if several entries match. `timeout` is in seconds (default "
    + str(DEFAULT_TIMEOUT) + ", at most " + str(MAX_TIMEOUT) + "; larger values are "
    "clamped). Returns exit_code, stdout, stderr, timed_out, truncated.")
GET_DESC = ("Reveal one raw field of a vault entry and return its value to you. "
            "Prefer run_with_secret, which injects secrets into a command's environment "
            "without returning them. Allowed fields: " + ", ".join(ALLOWED_FIELDS) + ".")


def main() -> None:
    from mcp.server.mcpserver import Context, MCPServer
    from mcp.server.mcpserver.exceptions import ToolError

    mcp = MCPServer("vault-invaders", log_level="WARNING")

    def client_name(ctx: Context) -> str:
        try:
            params = ctx.session.client_params
            name = params.client_info.name if params is not None else None
        except Exception:
            name = None
        return name if isinstance(name, str) and name else "unknown"

    def guard(fn, *args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except AccessDenied as e:
            raise ToolError(str(e)) from None

    @mcp.tool(name="list_credentials", description=LIST_DESC)
    def list_credentials(ctx: Context, query: str = "") -> list[dict]:
        return guard(tool_list_credentials, client_name(ctx), query)

    @mcp.tool(name="run_with_secret", description=RUN_DESC)
    def run_with_secret_tool(ctx: Context, system: str, username: str, command: list[str],
                             env: dict[str, str], environment: str | None = None,
                             timeout: int = DEFAULT_TIMEOUT) -> dict:
        return guard(tool_run_with_secret, client_name(ctx), system, username, command,
                     env, environment, timeout)

    if reveal_enabled():
        @mcp.tool(name="get_secret", description=GET_DESC)
        def get_secret(ctx: Context, system: str, username: str, field: str,
                       environment: str | None = None) -> str:
            return guard(tool_get_secret, client_name(ctx), system, username, field,
                         environment)

    mcp.run("stdio")
