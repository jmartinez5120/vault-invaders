"""Interactive approval: VaultApp.resolve_agent_request and the main-loop drain
step, headless (no curses)."""
import json
import queue
import time

import pytest

from vi_agent import audit
from vi_agent.allowlist import resolve_program
from vi_agent.ipc import AgentRequest
from vi_agent.paths import UnsafePathError

PRINTENV = resolve_program("printenv")


class FakeServer:
    def __init__(self):
        self.granted = []
        self.pending = queue.Queue()
        self.notices = queue.Queue()
        self.stopped = False

    def grant(self, req):
        self.granted.append(req)

    def stop(self):  # like AgentSocketServer.stop: answers and drops queued requests
        self.stopped = True
        while True:
            try:
                r = self.pending.get_nowait()
            except queue.Empty:
                break
            r._resolve({"ok": False, "error": "locked"}, cancel=True)


def _make_app(vi, vi_home, monkeypatch, entries, cfg=None):
    vi_home.mkdir(mode=0o700, exist_ok=True)
    monkeypatch.setattr(vi, "CONFIG_PATH", vi_home / "vault_invaders.conf")
    vi.save_config(dict(cfg or {}))
    app = vi.VaultApp.__new__(vi.VaultApp)
    app._init_secure_storage(entries, "master-pw-1")
    app.toast_msg, app.toast_time = "", 0
    app.agent_server = FakeServer()
    app.agent_queue = []
    app.agent_modal = None
    app._agent_timeout = 60
    app._agent_modal_since = 0.0
    app.AGENT_MODAL_ARM = 0  # tests press keys immediately
    return app


@pytest.fixture
def audit_priv(vi_home):
    priv, pub = audit.generate_keypair()
    audit.write_public_key(pub)
    return priv


def _records(priv):
    return audit.read_all(priv).records


def _audit_text(vi_home):
    p = vi_home / "audit.log"
    return p.read_text() if p.exists() else ""


@pytest.fixture
def app(vi_home, monkeypatch, audit_priv):
    import vault_invaders as vi
    return _make_app(vi, vi_home, monkeypatch, [
        {"system": "db", "username": "u", "password": "pw", "hostname": "h1",
         "notes": "nb", "env": "PROD"}])


@pytest.fixture
def app_two_envs(vi_home, monkeypatch, audit_priv):
    import vault_invaders as vi
    return _make_app(vi, vi_home, monkeypatch, [
        {"system": "db", "username": "u", "password": "pw1", "env": "DEV"},
        {"system": "db", "username": "u", "password": "pw2", "env": "PROD"}])


def _req(tool="run_with_secret", fields=("password",), entry=None,
         argv=("printenv", "X"), program=PRINTENV, created=None, path=None, cwd=None):
    return AgentRequest(conn_id=1, client="claude-code", pid=4821, tool=tool,
                        entry=dict(entry or {"system": "db", "username": "u"}),
                        fields=list(fields), argv=list(argv) if argv is not None else None,
                        program=program, created=time.time() if created is None else created,
                        path=path, cwd=cwd)


@pytest.fixture
def req():
    return _req()


@pytest.fixture
def req_get_secret():
    return _req(tool="get_secret", argv=None, program=None)


@pytest.fixture
def req_notes_field():
    return _req(fields=("notes",))


@pytest.fixture
def req_no_env():
    return _req()


# ---- resolve_agent_request -------------------------------------------------

def test_allow_once_returns_only_requested_fields(app, req, audit_priv, vi_home):
    from vi_agent.audit import ALLOWED_ONCE
    resp = app.resolve_agent_request(req, ALLOWED_ONCE)
    assert resp == {"ok": True, "fields": {"password": "pw"}}
    assert req.response == resp
    recs = _records(audit_priv)
    assert recs[-1]["decision"] == ALLOWED_ONCE
    assert recs[-1]["mode"] == "interactive" and recs[-1]["client"] == "claude-code"
    assert recs[-1]["pid"] == 4821 and recs[-1]["program"] == PRINTENV
    assert recs[-1]["argv"] == ["printenv", "X"] and recs[-1]["system"] == "db"
    assert "pw" not in json.dumps(recs)
    assert app.agent_server.granted == []


def test_session_grant_recorded(app, req, audit_priv):
    from vi_agent.audit import ALLOWED_SESSION
    resp = app.resolve_agent_request(req, ALLOWED_SESSION)
    assert resp["ok"] is True
    assert app.agent_server.granted == [req]
    assert _records(audit_priv)[-1]["decision"] == ALLOWED_SESSION


def test_get_secret_blocked_when_reveal_off(app, req_get_secret, audit_priv):
    from vi_agent.audit import ALLOWED_ONCE, DENIED
    resp = app.resolve_agent_request(req_get_secret, ALLOWED_ONCE)
    assert resp["ok"] is False and "raw reveal disabled" in resp["error"]
    assert _records(audit_priv)[-1]["decision"] == DENIED


def test_get_secret_allowed_when_reveal_on_never_session(vi_home, monkeypatch, audit_priv, req_get_secret):
    import vault_invaders as vi
    from vi_agent.audit import ALLOWED_ONCE, ALLOWED_SESSION
    app = _make_app(vi, vi_home, monkeypatch,
                    [{"system": "db", "username": "u", "password": "pw"}],
                    cfg={"agent_allow_reveal": True})
    resp = app.resolve_agent_request(req_get_secret, ALLOWED_SESSION)
    assert resp == {"ok": True, "fields": {"password": "pw"}}
    assert app.agent_server.granted == []  # no session grants for raw reveal
    assert _records(audit_priv)[-1]["decision"] == ALLOWED_ONCE


def test_disallowed_field(app, req_notes_field, audit_priv):
    from vi_agent.audit import ALLOWED_ONCE, DENIED
    resp = app.resolve_agent_request(req_notes_field, ALLOWED_ONCE)
    assert resp["ok"] is False and "notes" in resp["error"]
    assert _records(audit_priv)[-1]["decision"] == DENIED


def test_ambiguous_entry_message(app_two_envs, req_no_env, audit_priv):
    from vi_agent.audit import ALLOWED_ONCE
    resp = app_two_envs.resolve_agent_request(req_no_env, ALLOWED_ONCE)
    assert resp["ok"] is False
    assert "DEV" in resp["error"] and "PROD" in resp["error"]
    assert "pw1" not in resp["error"] and "pw2" not in resp["error"]


def test_env_disambiguates(app_two_envs, audit_priv):
    from vi_agent.audit import ALLOWED_ONCE
    r = _req(entry={"system": "db", "username": "u", "env": "PROD"})
    assert app_two_envs.resolve_agent_request(r, ALLOWED_ONCE) == {
        "ok": True, "fields": {"password": "pw2"}}


def test_entry_not_found(app, audit_priv):
    from vi_agent.audit import ALLOWED_ONCE
    r = _req(entry={"system": "nope", "username": "u"})
    resp = app.resolve_agent_request(r, ALLOWED_ONCE)
    assert resp["ok"] is False and "nope/u" in resp["error"]


def test_denied(app, req, audit_priv, vi_home):
    from vi_agent.audit import DENIED
    resp = app.resolve_agent_request(req, DENIED)
    assert resp == {"ok": False, "error": "denied"}
    assert req.response == resp
    assert _records(audit_priv)[-1]["decision"] == DENIED


def test_program_mismatch_denied(app, audit_priv):
    from vi_agent.audit import ALLOWED_ONCE, DENIED
    r = _req(argv=["printenv"], program="/bin/sh")
    resp = app.resolve_agent_request(r, ALLOWED_ONCE)
    assert resp["ok"] is False and "program mismatch" in resp["error"]
    rec = _records(audit_priv)[-1]
    assert rec["decision"] == DENIED and rec["reason"] == "program mismatch"


def test_run_without_argv_denied(app, audit_priv):
    from vi_agent.audit import ALLOWED_ONCE
    r = _req(argv=None, program=PRINTENV)
    assert app.resolve_agent_request(r, ALLOWED_ONCE)["ok"] is False


def test_audit_failure_fails_closed(app, req, monkeypatch, audit_priv):
    from vi_agent.audit import ALLOWED_SESSION
    def boom(record, pub=None):
        raise UnsafePathError("nope")
    monkeypatch.setattr(audit, "append", boom)
    resp = app.resolve_agent_request(req, ALLOWED_SESSION)
    assert resp["ok"] is False and req.response == resp
    assert app.agent_server.granted == []
    assert "AUDIT LOG UNAVAILABLE" in app.toast_msg


def test_audit_missing_public_key_fails_closed(app, req, vi_home):
    from vi_agent.audit import ALLOWED_ONCE
    (vi_home / "audit.pub").unlink()
    resp = app.resolve_agent_request(req, ALLOWED_ONCE)
    assert resp["ok"] is False


def test_lost_race_to_timeout_not_granted(app, req, audit_priv):
    from vi_agent.audit import ALLOWED_SESSION, TIMEOUT
    req._resolve({"ok": False, "error": "timeout"}, cancel=True)
    resp = app.resolve_agent_request(req, ALLOWED_SESSION)
    assert resp == {"ok": False, "error": "timeout"}
    assert app.agent_server.granted == []
    assert [r["decision"] for r in _records(audit_priv)] == [TIMEOUT]


# ---- drain step ------------------------------------------------------------

def test_pump_queues_request_and_opens_modal(app, req):
    app.agent_server.pending.put(req)
    app._agent_pump()
    assert app.agent_modal is req and app.agent_queue == []
    r2 = _req()
    app.agent_server.pending.put(r2)
    app._agent_pump()
    assert app.agent_modal is req and app.agent_queue == [r2]


def test_pump_pre_approved_resolves_and_toasts(app, req, audit_priv):
    from vi_agent.audit import ALLOWED_SESSION
    req.pre_approved = True
    app.agent_server.pending.put(req)
    app._agent_pump()
    assert app.agent_modal is None
    assert req.response == {"ok": True, "fields": {"password": "pw"}}
    assert app.toast_msg == "AI ▸ claude-code ran printenv with db"
    assert _records(audit_priv)[-1]["decision"] == ALLOWED_SESSION


def test_pump_skips_cancelled(app, req):
    req._resolve({"ok": False, "error": "disconnected"}, cancel=True)
    app.agent_server.pending.put(req)
    app._agent_pump()
    assert app.agent_modal is None and app.agent_queue == []


def test_pump_closes_modal_when_request_cancelled(app, req, audit_priv):
    from vi_agent.audit import TIMEOUT
    app.agent_server.pending.put(req)
    app._agent_pump()
    req._resolve({"ok": False, "error": "timeout"}, cancel=True)
    app._agent_pump()
    assert app.agent_modal is None
    assert [r["decision"] for r in _records(audit_priv)] == [TIMEOUT]


def test_pump_countdown_expiry_times_out(app, audit_priv):
    from vi_agent.audit import TIMEOUT
    r = _req(created=time.time() - 61)
    app.agent_server.pending.put(r)
    app._agent_pump()
    assert app.agent_modal is None
    assert r.response == {"ok": False, "error": "timeout"}
    assert [x["decision"] for x in _records(audit_priv)] == [TIMEOUT]


def test_pump_rate_limit_notice(app, audit_priv):
    from vi_agent.audit import RATE_LIMITED
    app.agent_server.notices.put({"kind": "rate-limited", "client": "bot", "pid": 7,
                                  "tool": "get_secret", "entry": {"system": "db", "username": "u"}})
    app._agent_pump()
    assert app.toast_msg == "AI ▸ bot RATE LIMITED"
    rec = _records(audit_priv)[-1]
    assert rec["decision"] == RATE_LIMITED and rec["client"] == "bot"


def test_modal_keys(app, audit_priv):
    from vi_agent.audit import ALLOWED_ONCE, ALLOWED_SESSION, DENIED
    reqs = [_req(), _req(), _req(), _req()]
    for r in reqs:
        app.agent_server.pending.put(r)
    app._agent_pump()
    assert app._agent_modal_key(ord("x")) is True  # consumed, no decision
    assert app.agent_modal is reqs[0]
    app._agent_modal_key(ord("1")); app._agent_pump()
    app._agent_modal_key(ord("2")); app._agent_pump()
    app._agent_modal_key(ord("3")); app._agent_pump()
    app._agent_modal_key(27); app._agent_pump()
    assert app.agent_modal is None
    assert [r["decision"] for r in _records(audit_priv)] == [
        ALLOWED_ONCE, ALLOWED_SESSION, DENIED, DENIED]
    assert app.agent_server.granted == [reqs[1]]


def test_modal_ignores_keys_just_after_it_appears(app, req):
    app.AGENT_MODAL_ARM = 10
    app.agent_server.pending.put(req)
    app._agent_pump()
    assert app._agent_modal_key(ord("1")) is True  # consumed but ignored
    assert app.agent_modal is req and req.response is None


def test_modal_get_secret_has_no_session_option(vi_home, monkeypatch, audit_priv, req_get_secret):
    import vault_invaders as vi
    app = _make_app(vi, vi_home, monkeypatch, [{"system": "db", "username": "u", "password": "pw"}],
                    cfg={"agent_allow_reveal": True})
    app.agent_server.pending.put(req_get_secret)
    app._agent_pump()
    app._agent_modal_key(ord("2"))
    assert app.agent_modal is req_get_secret and req_get_secret.response is None


def test_get_secret_reveal_off_never_shows_modal(app, req_get_secret, audit_priv):
    from vi_agent.audit import DENIED
    app.agent_server.pending.put(req_get_secret)
    app._agent_pump()
    assert app.agent_modal is None
    assert "raw reveal disabled" in req_get_secret.response["error"]
    assert _records(audit_priv)[-1]["decision"] == DENIED


def test_stop_listener_drops_modal_and_queue(app, audit_priv):
    from vi_agent.audit import LOCKED
    srv = app.agent_server
    a, b = _req(), _req()
    srv.pending.put(a); srv.pending.put(b)
    app._agent_pump()
    a._resolve({"ok": False, "error": "locked"}, cancel=True)
    b._resolve({"ok": False, "error": "locked"}, cancel=True)
    app.stop_agent_listener()
    assert srv.stopped and app.agent_server is None
    assert app.agent_modal is None and app.agent_queue == []
    assert [r["decision"] for r in _records(audit_priv)] == [LOCKED, LOCKED]


def test_agent_list_audited(app, audit_priv):
    from vi_agent.audit import LISTED
    assert app._agent_list("d", "claude-code", 4242) == [
        {"system": "db", "username": "u", "env": "PROD", "tag": ""}]
    rec = _records(audit_priv)[-1]
    assert rec["decision"] == LISTED
    assert rec["client"] == "claude-code" and rec["pid"] == 4242


# ---- listener lifecycle (real socket) --------------------------------------

def test_listener_starts_only_when_enabled_and_stops(vi_home, monkeypatch, audit_priv):
    import vault_invaders as vi
    from vi_agent.paths import socket_path
    app = _make_app(vi, vi_home, monkeypatch, [{"system": "db", "username": "u", "password": "pw"}])
    app.agent_server = None
    app.start_agent_listener()
    assert app.agent_server is None and not socket_path().exists()
    vi.save_config({"agent_interactive": True})
    app.start_agent_listener()
    try:
        assert app.agent_server is not None and socket_path().exists()
    finally:
        app._secure_cleanup()
    assert app.agent_server is None and not socket_path().exists()


def test_second_listener_toasts_already_running(vi_home, monkeypatch, audit_priv):
    import vault_invaders as vi
    entries = [{"system": "db", "username": "u", "password": "pw"}]
    a = _make_app(vi, vi_home, monkeypatch, entries, cfg={"agent_interactive": True})
    b = _make_app(vi, vi_home, monkeypatch, entries, cfg={"agent_interactive": True})
    a.agent_server = b.agent_server = None
    a.start_agent_listener()
    try:
        b.start_agent_listener()
        assert b.agent_server is None
        assert b.toast_msg == "AGENT LISTENER ALREADY RUNNING IN ANOTHER WINDOW"
    finally:
        a.stop_agent_listener()


# ---- fix round 1: exact program check (server PATH/cwd) ---------------------

@pytest.fixture
def tooldir(tmp_path):
    d = tmp_path / "bin"
    d.mkdir()
    t = d / "mytool-vi"
    t.write_text("#!/bin/sh\nexit 0\n")
    t.chmod(0o755)
    return d


def test_bare_name_resolved_with_server_path_reaches_modal(app, tooldir):
    import os
    prog = os.path.realpath(tooldir / "mytool-vi")
    r = _req(argv=["mytool-vi"], program=prog, path=str(tooldir))
    app.agent_server.pending.put(r)
    app._agent_pump()
    assert app.agent_modal is r and r.response is None


def test_relative_path_resolved_against_server_cwd(app, tooldir, audit_priv):
    import os
    from vi_agent.audit import ALLOWED_ONCE
    prog = os.path.realpath(tooldir / "mytool-vi")
    r = _req(argv=["./mytool-vi"], program=prog, cwd=str(tooldir))
    assert app.resolve_agent_request(r, ALLOWED_ONCE)["ok"] is True


def test_relative_path_without_cwd_denied(app, tooldir):
    import os
    from vi_agent.audit import ALLOWED_ONCE
    prog = os.path.realpath(tooldir / "mytool-vi")
    r = _req(argv=["./mytool-vi"], program=prog)
    resp = app.resolve_agent_request(r, ALLOWED_ONCE)
    assert resp == {"ok": False, "error": "program mismatch"}


def test_mismatch_denied_with_toast(app, tooldir, audit_priv):
    from vi_agent.audit import DENIED
    r = _req(argv=["printenv"], program=PRINTENV, path=str(tooldir))  # not on that PATH
    app.agent_server.pending.put(r)
    app._agent_pump()
    assert app.agent_modal is None and r.response == {"ok": False, "error": "program mismatch"}
    assert app.toast_msg == "AI ▸ claude-code DENIED: program mismatch"
    assert _records(audit_priv)[-1]["decision"] == DENIED


def test_non_absolute_program_denied(app, tooldir):
    from vi_agent.audit import ALLOWED_ONCE
    r = _req(argv=["mytool-vi"], program="mytool-vi", path=str(tooldir))
    assert app.resolve_agent_request(r, ALLOWED_ONCE)["error"] == "program mismatch"


def test_reveal_disabled_denial_toasts(app, req_get_secret):
    app.agent_server.pending.put(req_get_secret)
    app._agent_pump()
    assert app.toast_msg == "AI ▸ claude-code DENIED: raw reveal disabled"


def test_stop_audits_requests_still_in_pending(app, audit_priv):
    from vi_agent.audit import LOCKED
    srv = app.agent_server
    r = _req()
    srv.pending.put(r)  # arrived after the last pump
    app.stop_agent_listener()
    assert r.response == {"ok": False, "error": "locked"}
    assert [x["decision"] for x in _records(audit_priv)] == [LOCKED]


def test_secure_cleanup_zeroes_even_if_stop_fails(app, monkeypatch):
    key = app._session_key
    pw = app._master_pw_buf
    def boom():
        raise RuntimeError("x")
    monkeypatch.setattr(app, "stop_agent_listener", boom)
    app._secure_cleanup()
    assert bytes(key) == b"\x00" * len(key) and bytes(pw) == b"\x00" * len(pw)
    assert app.master_pw == "" and app._encrypted_entries == []


# ---- long commands: wrap, and [V] before allowing ---------------------------

def test_fit_wrapped_shows_everything_when_it_fits():
    import vault_invaders as vi
    rows, hidden = vi.fit_wrapped([("  $ ", "a" * 25)], 14, 3)
    assert rows == ["  $ " + "a" * 10, "    " + "a" * 10, "    " + "a" * 5] and hidden == 0


def test_fit_wrapped_reports_hidden_chars_and_leaves_a_notice_row():
    import vault_invaders as vi
    rows, hidden = vi.fit_wrapped([("  program: ", "/bin/x"), ("  $ ", "b" * 100)], 24, 4)
    assert len(rows) == 3  # 4th row is for the "+N more chars" notice
    assert rows[0] == "  program: /bin/x"
    assert hidden == 100 - 2 * 20


class _Scr:
    def __init__(self, h, w):
        self.hw = (h, w)

    def getmaxyx(self):
        return self.hw


def vi_layout(app, m):
    import vault_invaders as vi
    h, w = app.scr.getmaxyx()
    return vi.agent_modal_layout(m, 0, True, getattr(app, "_agent_viewed", None) is m, h, w,
                                 app._agent_nudged is m)[1]


LONG = ["printenv", "-c", "select 1; " + "x" * 3000, "-h", "evil.example"]


def test_modal_layout_wraps_whole_command_when_screen_allows():
    import vault_invaders as vi
    m = _req(argv=["psql", "-h", "db", "-c", "select " + "y" * 150])
    _, lines, hidden = vi.agent_modal_layout(m, 0, True, False, 40, 80)
    text = "".join(t.strip() for t, _ in lines)
    assert hidden == 0 and ("y" * 150) in text and "evil" not in text
    assert all(len(t) <= 62 for t, _ in lines)


def test_modal_layout_overflow_notice_and_box_fits_screen():
    import vault_invaders as vi
    m = _req(argv=LONG)
    _, lines, hidden = vi.agent_modal_layout(m, 0, True, False, 20, 80)
    assert hidden > 0 and len(lines) + 2 <= 20
    assert any(f"+{hidden} more chars — press [V] to view all" in t for t, _ in lines)
    assert "[1]" not in lines[-1][0] and "[V]" in lines[-1][0]


def test_allow_keys_ignored_until_full_command_viewed(app, audit_priv):
    from vi_agent.audit import ALLOWED_ONCE
    app.scr = _Scr(20, 80)
    r = _req(argv=LONG)
    app.agent_server.pending.put(r)
    app._agent_pump()
    for k in (ord("1"), ord("2")):
        assert app._agent_modal_key(k) is True
        assert app.agent_modal is r and r.response is None
    assert "[V]" in app.toast_msg
    lines = vi_layout(app, r)
    assert lines[-1] == ("Allow needs [V] first: view it all  [3] Deny  [L] Lock",
                         "warn")
    app._agent_modal_key(ord("v"))             # open the full view
    app._agent_modal_key(ord("1"))             # not a decision inside the view
    assert app.agent_modal is r and r.response is None
    app._agent_modal_key(27)                   # ESC: back to the modal, not a deny
    assert app.agent_modal is r and r.response is None
    app._agent_modal_key(ord("1")); app._agent_pump()
    assert app.agent_modal is None and r.response["ok"] is True
    assert _records(audit_priv)[-1]["decision"] == ALLOWED_ONCE


@pytest.mark.parametrize("key", [ord("3"), 27])
def test_deny_works_without_viewing(app, audit_priv, key):
    from vi_agent.audit import DENIED
    app.scr = _Scr(20, 80)
    r = _req(argv=LONG)
    app.agent_server.pending.put(r)
    app._agent_pump()
    app._agent_modal_key(key); app._agent_pump()
    assert app.agent_modal is None and r.response["ok"] is False
    assert _records(audit_priv)[-1]["decision"] == DENIED


def test_deny_from_full_view(app, audit_priv):
    from vi_agent.audit import DENIED
    app.scr = _Scr(20, 80)
    r = _req(argv=LONG)
    app.agent_server.pending.put(r)
    app._agent_pump()
    app._agent_modal_key(ord("V")); app._agent_modal_key(ord("3")); app._agent_pump()
    assert app.agent_modal is None and r.response["ok"] is False
    assert _records(audit_priv)[-1]["decision"] == DENIED


# ---- wide / non-ASCII characters cannot hide part of the command ------------

def _cols(text):
    import unicodedata
    return sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in text)


def test_modal_layout_wide_chars_never_exceed_box_width():
    """Fullwidth characters take two columns each but count as one in len():
    unescaped, a row could spill past the box and be clipped while
    hidden == 0, letting [1]/[2] allow a command that was never fully shown."""
    import vault_invaders as vi
    m = _req(argv=["printenv", "ｘ" * 70 + "TAIL_evil.example"])
    _, lines, hidden = vi.agent_modal_layout(m, 0, True, False, 60, 80)
    assert all(_cols(t) <= 62 for t, _ in lines)
    text = "".join(t.strip() for t, _ in lines)
    assert hidden > 0 or "TAIL_evil.example" in text


def test_command_blocks_escape_non_ascii_but_keep_ascii():
    import vault_invaders as vi
    m = _req(argv=["psql", "-c", "select 'ｘ'", "café", "́", "\U0001F600"])
    (_, prog), (_, cmd) = vi.agent_command_blocks(m)
    assert cmd.isascii()
    assert "\\uff58" in cmd and "caf\\u00e9" in cmd and "\\u0301" in cmd
    assert "\\U0001f600" in cmd and "psql -c" in cmd


def test_full_view_rows_are_ascii(app, audit_priv):
    import vault_invaders as vi
    m = _req(program="/usr/bin/ｐrintenv", argv=["printenv", "ｘ" * 300])
    rows, _ = vi.fit_wrapped(vi.agent_command_blocks(m), 60, 10**9)
    assert all(r.isascii() and len(r) <= 60 for r in rows)


def test_modal_client_name_escaped():
    import vault_invaders as vi
    m = _req(argv=["printenv"])
    m.client = "ｃｌａｕｄｅ" * 20
    _, lines, _ = vi.agent_modal_layout(m, 0, True, False, 40, 80)
    first = lines[0][0]
    assert first.rstrip("…").isascii() and len(first) <= 62  # … = ellipsize's cut mark


# ---- clipboard clear is bounded ---------------------------------------------

@pytest.mark.parametrize("platform", ["darwin", "linux"])
def test_clear_clipboard_now_uses_timeout_and_never_raises(monkeypatch, platform):
    import subprocess
    import vault_invaders as vi
    calls = []

    def fake_run(cmd, **kw):
        calls.append(kw)
        raise subprocess.TimeoutExpired(cmd, kw.get("timeout"))

    monkeypatch.setattr(vi.sys, "platform", platform)
    monkeypatch.setattr(vi.subprocess, "run", fake_run)
    vi.clear_clipboard_now()  # must not raise
    assert calls and all(0 < (kw.get("timeout") or 0) <= 5 for kw in calls)
