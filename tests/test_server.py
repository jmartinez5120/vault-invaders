import json
import os
import socket
import threading
import time

import pytest

from vi_agent import server
from vi_agent.audit import (
    ALLOWED_ONCE, COMPLETED, DENIED, EXPIRED, INVALID_TOKEN, NOT_ALLOWED, RATE_LIMITED,
    generate_keypair, read_all, write_public_key,
)
from vi_agent.bundle import bundle_path, parse_token
from vi_agent.ipc import AgentSocketServer, recv_msg, send_msg
from vi_agent.paths import audit_log_path, config_path, ensure_agent_dir, socket_path
from vi_agent.server import (
    AccessDenied, VaultUnavailable, choose_backend, reveal_enabled, tool_get_secret,
    tool_list_credentials, tool_run_with_secret,
)
from vi_agent.tokens import issue_token

E = [{"system": "pg", "username": "u", "env": "PROD", "password": "pw-123", "agent_access": True}]


@pytest.fixture(autouse=True)
def fresh_server_state():
    server._reset_state()
    yield
    server._reset_state()


@pytest.fixture
def token(vi_home, monkeypatch):
    priv, pub = generate_keypair(); write_public_key(pub)
    st = {"tokens": []}
    tok = issue_token(st, "bot", "1h", E, False, 10, ["printenv"])
    monkeypatch.setenv("VAULT_INVADERS_TOKEN", tok)
    return tok, priv


def _issue(monkeypatch, **kw):
    priv, pub = generate_keypair(); write_public_key(pub)
    args = dict(allow_reveal=False, rate_limit=10, programs=["printenv"])
    args.update(kw)
    tok = issue_token({"tokens": []}, "bot", "1h", E, args["allow_reveal"],
                      args["rate_limit"], args["programs"])
    monkeypatch.setenv("VAULT_INVADERS_TOKEN", tok)
    return tok, priv


def _decisions(priv):
    return [x["decision"] for x in read_all(priv).records]


# ---- unattended ------------------------------------------------------------

def test_unattended_run_redacts_and_audits(token):
    r = tool_run_with_secret("t", "pg", "u", ["printenv", "PGPASSWORD"], {"PGPASSWORD": "password"})
    assert r["exit_code"] == 0 and "pw-123" not in r["stdout"] and "[REDACTED]" in r["stdout"]
    decisions = [x["decision"] for x in read_all(token[1]).records]
    assert decisions[-2:] == [ALLOWED_ONCE, COMPLETED]


def test_unattended_audit_records_carry_no_secret(token):
    tool_run_with_secret("t", "pg", "u", ["printenv", "PGPASSWORD"], {"PGPASSWORD": "password"})
    recs = read_all(token[1]).records
    assert "pw-123" not in json.dumps(recs)
    done = recs[-1]
    assert done["exit_code"] == 0 and done["mode"] == "unattended" and done["client"] == "t"
    assert done["program"] == os.path.realpath(done["program"])
    assert b"pw-123" not in audit_log_path().read_bytes()


def test_unattended_program_not_allowed(token):
    with pytest.raises(AccessDenied, match="not allowed"):
        tool_run_with_secret("t", "pg", "u", ["sh", "-c", "echo $P"], {"P": "password"})
    assert read_all(token[1]).records[-1]["decision"] == NOT_ALLOWED


def test_unattended_reveal_denied_by_policy(token):
    with pytest.raises(AccessDenied, match="raw reveal"): tool_get_secret("t", "pg", "u", "password")
    assert _decisions(token[1])[-1] == DENIED


def test_unattended_reveal_allowed_by_policy(monkeypatch):
    _, priv = _issue(monkeypatch, allow_reveal=True)
    assert tool_get_secret("t", "pg", "u", "password") == "pw-123"
    assert _decisions(priv)[-1] == ALLOWED_ONCE


def test_unattended_expired(token, monkeypatch):
    tid, _ = parse_token(token[0])
    monkeypatch.setattr(time, "time", lambda: 10**12)
    with pytest.raises(AccessDenied, match="expired"): tool_list_credentials("t")
    assert not bundle_path(tid).exists()
    assert _decisions(token[1])[-1] == EXPIRED


def test_unattended_invalid_token(token, monkeypatch):
    tid, _ = parse_token(token[0])
    monkeypatch.setenv("VAULT_INVADERS_TOKEN", f"vit_{tid}_" + "A" * 52)
    with pytest.raises(AccessDenied, match="invalid or revoked token"): tool_list_credentials("t")
    rec = read_all(token[1]).records[-1]
    assert rec["decision"] == INVALID_TOKEN and rec["token_id"] == tid


def test_unattended_malformed_token(token, monkeypatch):
    monkeypatch.setenv("VAULT_INVADERS_TOKEN", "garbage")
    with pytest.raises(AccessDenied, match="invalid or revoked token"): tool_list_credentials("t")
    rec = read_all(token[1]).records[-1]
    assert rec["decision"] == INVALID_TOKEN and "token_id" not in rec


def test_unattended_rate_limited(monkeypatch):
    _, priv = _issue(monkeypatch, rate_limit=1)
    tool_run_with_secret("t", "pg", "u", ["printenv", "X"], {"X": "password"})
    with pytest.raises(AccessDenied, match="rate-limited"):
        tool_run_with_secret("t", "pg", "u", ["printenv", "X"], {"X": "password"})
    assert _decisions(priv)[-1] == RATE_LIMITED


def test_unattended_unlimited_rate(monkeypatch):
    _issue(monkeypatch, rate_limit=0)
    for _ in range(15):
        tool_run_with_secret("t", "pg", "u", ["printenv", "X"], {"X": "password"})


def test_unattended_rate_limit_edit_applies_without_restart(monkeypatch):
    """The server caches a limiter per token: an edited rate limit must still
    take effect on the next request, not only after a server restart."""
    from vi_agent.tokens import update_token
    priv, pub = generate_keypair(); write_public_key(pub)
    st = {"tokens": []}
    tok = issue_token(st, "bot", "1h", E, False, 1, ["printenv"])
    monkeypatch.setenv("VAULT_INVADERS_TOKEN", tok)
    tool_run_with_secret("t", "pg", "u", ["printenv", "X"], {"X": "password"})
    with pytest.raises(AccessDenied, match="rate-limited"):
        tool_run_with_secret("t", "pg", "u", ["printenv", "X"], {"X": "password"})
    update_token(st, st["tokens"][0]["id"], "bot", None, E, False, 0, ["printenv"])
    for _ in range(5):
        tool_run_with_secret("t", "pg", "u", ["printenv", "X"], {"X": "password"})


def test_unattended_unknown_entry(token):
    with pytest.raises(AccessDenied, match="no matching entry"):
        tool_run_with_secret("t", "nope", "u", ["printenv"], {"X": "password"})


def test_pre_run_audit_failure_denies_without_running(token, monkeypatch):
    audit_log_path().unlink()
    audit_log_path().mkdir()  # hostile log: append raises UnsafePathError
    ran = []
    monkeypatch.setattr(server, "run_with_secret", lambda *a, **k: ran.append(a))
    with pytest.raises(AccessDenied, match="audit log unavailable; request denied"):
        tool_run_with_secret("t", "pg", "u", ["printenv", "X"], {"X": "password"})
    assert ran == []


def test_post_run_audit_failure_still_returns_result(token, monkeypatch):
    real = server.audit.append

    def flaky(rec, *a, **k):
        if rec.get("decision") == COMPLETED:
            raise server.UnsafePathError("boom")
        return real(rec, *a, **k)
    monkeypatch.setattr(server.audit, "append", flaky)
    r = tool_run_with_secret("t", "pg", "u", ["printenv", "X"], {"X": "password"})
    assert r["exit_code"] == 0 and r["audit"] == "failed" and "pw-123" not in r["stdout"]


def test_list_never_returns_secrets(token):
    assert tool_list_credentials("t") == [{"system": "pg", "username": "u", "env": "PROD", "tag": ""}]


@pytest.mark.parametrize("command,env", [
    ([], {"X": "password"}),
    ("printenv X", {"X": "password"}),
    (["printenv", 1], {"X": "password"}),
    (["printenv"], {"X": "notes"}),
    (["printenv"], {"X": 1}),
    (["printenv"], ["password"]),
    (["printenv"], {"bad name": "password"}),
])
def test_bad_requests_rejected_before_backend(vi_home, monkeypatch, command, env):
    monkeypatch.delenv("VAULT_INVADERS_TOKEN", raising=False)
    with pytest.raises(AccessDenied, match="bad request"):
        tool_run_with_secret("t", "pg", "u", command, env)


def test_get_secret_bad_field(token):
    with pytest.raises(AccessDenied, match="bad request"): tool_get_secret("t", "pg", "u", "notes")


# ---- backend choice ----------------------------------------------------------

def test_choose_backend_stale_socket_falls_back(token, vi_home):
    ensure_agent_dir(); s = socket.socket(socket.AF_UNIX); s.bind(str(socket_path())); s.close()
    assert choose_backend("t").mode == "unattended"


def test_no_vault_available(vi_home, monkeypatch):
    monkeypatch.delenv("VAULT_INVADERS_TOKEN", raising=False)
    with pytest.raises(VaultUnavailable): choose_backend("t")


def test_reveal_enabled(vi_home, monkeypatch):
    monkeypatch.delenv("VAULT_INVADERS_TOKEN", raising=False)
    assert reveal_enabled() is False
    ensure_agent_dir()
    config_path().write_text(json.dumps({"agent_allow_reveal": True}))
    assert reveal_enabled() is True
    config_path().write_text(json.dumps({"agent_allow_reveal": False}))
    _issue(monkeypatch, allow_reveal=False)
    assert reveal_enabled() is False
    _issue(monkeypatch, allow_reveal=True)
    assert reveal_enabled() is True


# ---- interactive -------------------------------------------------------------

def _answer(srv, resp, seen=None):
    def run():
        req = srv.pending.get(timeout=5)
        if seen is not None:
            seen.append(req)
        req.respond(resp)
    t = threading.Thread(target=run, daemon=True); t.start()
    return t


def test_interactive_denied_surfaces(vi_home):
    ensure_agent_dir()
    srv = AgentSocketServer(socket_path(), lambda q, c, p: [], 5, 10); srv.start()
    threading.Thread(target=lambda: srv.pending.get(timeout=5).respond({"ok": False, "error": "denied"}), daemon=True).start()
    with pytest.raises(AccessDenied, match="denied"):
        tool_run_with_secret("t", "pg", "u", ["true"], {"X": "password"})
    srv.stop()


def test_interactive_run_sends_resolved_program_and_reuses_connection(vi_home):
    ensure_agent_dir()
    srv = AgentSocketServer(socket_path(), lambda q, c, p: [{"system": "pg", "username": "u",
                                                        "env": "", "tag": "", "password": "x"}], 5, 10)
    srv.start()
    try:
        seen = []
        _answer(srv, {"ok": True, "fields": {"password": "s3cret-val"}}, seen)
        r = tool_run_with_secret("claude", "pg", "u", ["printenv", "PGPASSWORD"],
                                 {"PGPASSWORD": "password"}, environment="PROD")
        assert r["exit_code"] == 0 and "s3cret-val" not in r["stdout"] and "[REDACTED]" in r["stdout"]
        req = seen[0]
        assert req.tool == "run_with_secret" and req.client == "claude"
        assert req.argv == ["printenv", "PGPASSWORD"] and req.fields == ["password"]
        assert req.program == os.path.realpath(req.program) and req.program.endswith("printenv")
        assert req.entry == {"system": "pg", "username": "u", "env": "PROD"}
        assert req.path == os.environ.get("PATH", os.defpath) and req.cwd == os.getcwd()
        # list goes over the same connection and only public keys come back
        assert tool_list_credentials("claude") == [{"system": "pg", "username": "u", "env": "", "tag": ""}]
        _answer(srv, {"ok": True, "fields": {"password": "s3cret-val"}}, seen)
        tool_run_with_secret("claude", "pg", "u", ["printenv"], {"P": "password"})
        assert seen[1].conn_id == seen[0].conn_id
    finally:
        srv.stop()


def test_interactive_get_secret_forwarded(vi_home):
    ensure_agent_dir()
    srv = AgentSocketServer(socket_path(), lambda q, c, p: [], 5, 10); srv.start()
    try:
        seen = []
        _answer(srv, {"ok": True, "fields": {"password": "pw"}}, seen)
        assert tool_get_secret("t", "pg", "u", "password") == "pw"
        assert seen[0].tool == "get_secret" and seen[0].argv is None and seen[0].program is None
    finally:
        srv.stop()


def test_interactive_reconnects_after_server_restart(vi_home, monkeypatch):
    monkeypatch.delenv("VAULT_INVADERS_TOKEN", raising=False)
    ensure_agent_dir()
    srv = AgentSocketServer(socket_path(), lambda q, c, p: [], 5, 10); srv.start()
    assert tool_list_credentials("t") == []
    srv.stop()
    srv = AgentSocketServer(socket_path(), lambda q, c, p: [{"system": "a", "username": "b"}], 5, 10)
    srv.start()
    try:
        assert tool_list_credentials("t") == [{"system": "a", "username": "b", "env": "", "tag": ""}]
    finally:
        srv.stop()


def test_interactive_connection_lost(vi_home, monkeypatch):
    monkeypatch.delenv("VAULT_INVADERS_TOKEN", raising=False)
    ensure_agent_dir()
    lst = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    lst.bind(str(socket_path())); lst.listen(1)

    def fake():
        c, _ = lst.accept()
        recv_msg(c); send_msg(c, {"ok": True})  # hello
        recv_msg(c); c.close()                  # die mid-request
    t = threading.Thread(target=fake, daemon=True); t.start()
    try:
        with pytest.raises(AccessDenied, match="vault connection lost"):
            tool_run_with_secret("t", "pg", "u", ["true"], {"X": "password"})
    finally:
        t.join(5); lst.close()


# ---- fix round 1 --------------------------------------------------------------

def test_unattended_token_not_leaked_to_child(token):
    r = tool_run_with_secret("t", "pg", "u", ["printenv", "VAULT_INVADERS_TOKEN"], {"X": "password"})
    assert token[0] not in r["stdout"] + r["stderr"]
    assert "vit_" not in r["stdout"]


def test_token_redacted_even_if_child_obtains_it(monkeypatch):
    # second layer: even if a child gets the token some other way (here: a
    # file it reads), the token string is redacted from the output
    tok, _ = _issue(monkeypatch, programs=["cat"])
    path = audit_log_path().parent / "tok.txt"
    path.write_text(tok)
    r = tool_run_with_secret("t", "pg", "u", ["cat", str(path)], {"X": "password"})
    assert tok not in r["stdout"] and "[REDACTED]" in r["stdout"]


def test_interactive_token_not_leaked_to_child(vi_home, monkeypatch):
    monkeypatch.setenv("VAULT_INVADERS_TOKEN", "vit_0123456789abcdef_SECRETSECRETSECRET")
    ensure_agent_dir()
    srv = AgentSocketServer(socket_path(), lambda q, c, p: [], 5, 10); srv.start()
    try:
        _answer(srv, {"ok": True, "fields": {"password": "pw-123"}})
        r = tool_run_with_secret("t", "pg", "u", ["printenv"], {"X": "password"})
        assert r["exit_code"] == 0 and "SECRETSECRET" not in r["stdout"]
        assert "VAULT_INVADERS_" not in r["stdout"]
    finally:
        srv.stop()


def test_vault_prefixed_env_name_rejected_before_backend(vi_home, monkeypatch):
    monkeypatch.delenv("VAULT_INVADERS_TOKEN", raising=False)
    with pytest.raises(AccessDenied, match="bad request"):
        tool_run_with_secret("t", "pg", "u", ["printenv"], {"VAULT_INVADERS_X": "password"})


def test_post_run_audit_oserror_still_returns_result(token, monkeypatch):
    real = server.audit.append

    def flaky(rec, *a, **k):
        if rec.get("decision") == COMPLETED:
            raise OSError(28, "No space left on device")
        return real(rec, *a, **k)
    monkeypatch.setattr(server.audit, "append", flaky)
    r = tool_run_with_secret("t", "pg", "u", ["printenv", "X"], {"X": "password"})
    assert r["exit_code"] == 0 and r["audit"] == "failed"


def test_pre_run_audit_oserror_denies(token, monkeypatch):
    def boom(rec, *a, **k):
        raise OSError(5, "I/O error")
    monkeypatch.setattr(server.audit, "append", boom)
    ran = []
    monkeypatch.setattr(server, "run_with_secret", lambda *a, **k: ran.append(a))
    with pytest.raises(AccessDenied, match="audit log unavailable; request denied"):
        tool_run_with_secret("t", "pg", "u", ["printenv", "X"], {"X": "password"})
    assert ran == []


def test_unattended_missing_audit_key_denies(token, monkeypatch):
    from vi_agent.paths import audit_pub_path
    audit_pub_path().unlink()
    ran = []
    monkeypatch.setattr(server, "run_with_secret", lambda *a, **k: ran.append(a))
    with pytest.raises(AccessDenied, match="audit log unavailable; request denied"):
        tool_run_with_secret("t", "pg", "u", ["printenv", "X"], {"X": "password"})
    assert ran == []


def test_unattended_missing_audit_key_denies_reveal(monkeypatch):
    from vi_agent.paths import audit_pub_path
    _issue(monkeypatch, allow_reveal=True)
    audit_pub_path().unlink()
    with pytest.raises(AccessDenied, match="audit log unavailable; request denied"):
        tool_get_secret("t", "pg", "u", "password")


def test_unattended_missing_field_errors_without_running(token, monkeypatch):
    monkeypatch.setenv("PGHOST", "inherited-host")  # E has no hostname
    with pytest.raises(AccessDenied, match="entry has no hostname"):
        tool_run_with_secret("t", "pg", "u", ["printenv", "PGHOST"], {"PGHOST": "hostname"})
    recs = read_all(token[1]).records
    assert recs[-1]["decision"] == DENIED and recs[-1]["reason"] == "entry has no hostname"
    assert COMPLETED not in [r["decision"] for r in recs]


# ---- minors: timeout cap, pre-TUI / lookup denials audited -------------------

def test_timeout_clamped_to_600(token, monkeypatch):
    seen = []
    real = server.run_with_secret
    monkeypatch.setattr(server, "run_with_secret",
                        lambda argv, env, entry, timeout, **k: seen.append(timeout)
                        or real(argv, env, entry, 5, **k))
    tool_run_with_secret("t", "pg", "u", ["printenv", "X"], {"X": "password"}, timeout=100000)
    assert seen == [600]
    assert "600" in server.RUN_DESC


def test_unattended_unknown_entry_audited_denied(token):
    with pytest.raises(AccessDenied, match="no matching entry"):
        tool_run_with_secret("t", "nope", "u", ["printenv"], {"X": "password"})
    rec = read_all(token[1]).records[-1]
    assert rec["decision"] == DENIED and "no matching entry" in rec["reason"]
    assert rec["system"] == "nope" and rec["mode"] == "unattended"


def test_unattended_ambiguous_entry_audited_denied(vi_home, monkeypatch):
    priv, pub = generate_keypair(); write_public_key(pub)
    two = [dict(E[0]), dict(E[0], env="DEV", password="pw-dev")]
    monkeypatch.setenv("VAULT_INVADERS_TOKEN",
                       issue_token({"tokens": []}, "bot", "1h", two, False, 10, ["printenv"]))
    with pytest.raises(AccessDenied, match="several entries match"):
        tool_run_with_secret("t", "pg", "u", ["printenv"], {"X": "password"})
    rec = read_all(priv).records[-1]
    assert rec["decision"] == DENIED and "several entries match" in rec["reason"]


def test_interactive_program_not_found_audited_before_tui(vi_home):
    priv, pub = generate_keypair(); write_public_key(pub)
    srv = AgentSocketServer(socket_path(), lambda q, c, p: [], 5, 10); srv.start()
    try:
        with pytest.raises(AccessDenied, match="program not found"):
            tool_run_with_secret("t", "pg", "u", ["no-such-prog-vi-xyz"], {"X": "password"})
        assert srv.pending.empty()
    finally:
        srv.stop()
    rec = read_all(priv).records[-1]
    assert rec["decision"] == DENIED and rec["mode"] == "interactive"
    assert rec["reason"] == "program not found: no-such-prog-vi-xyz" and rec["client"] == "t"
