"""AUDIT tab: pure helpers plus the headless (no curses) tab actions."""
import base64
import time

import pytest

from vi_agent import audit
from vi_agent.paths import agent_state_path, audit_log_path

R = [{"ts": 0, "client": "claude-code", "system": "pg", "decision": "denied", "mode": "interactive"},
     {"ts": 0, "client": "bot", "system": "aws", "decision": "allowed-once", "mode": "unattended"}]

def test_filter_audit():
    import vault_invaders as vi
    assert vi.filter_audit(R, None, "PG", None, None) == [R[0]]
    assert vi.filter_audit(R, "bot", None, None, None) == [R[1]]
    assert vi.filter_audit(R, None, None, None, "interactive") == [R[0]]

def test_audit_summary_today():
    import vault_invaders as vi, time
    now = time.time(); recs = [dict(r, ts=now) for r in R] + [dict(R[0], ts=now - 3 * 86400)]
    assert vi.audit_summary(recs, now) == "2 agents · 2 requests today · 1 denied"


def test_token_bookkeeping_not_counted_as_requests():
    import vault_invaders as vi, time
    now = time.time()
    book = [{"ts": now, "decision": d, "mode": "unattended", "token_id": "t"}
            for d in (audit.ISSUED, audit.UPDATED, audit.REVOKED)]
    recs = [dict(r, ts=now) for r in R] + book
    assert "2 requests today" in vi.audit_summary(recs, now)


# ---- more helper tests ------------------------------------------------------

def test_filter_audit_decision_and_combined():
    import vault_invaders as vi
    assert vi.filter_audit(R, None, None, "allowed-once", None) == [R[1]]
    assert vi.filter_audit(R, "bot", "pg", None, None) == []
    assert vi.filter_audit(R, None, "", None, None) == R  # empty entry text = no filter


def test_filter_audit_tolerates_odd_records():
    import vault_invaders as vi
    odd = [{"system": None}, {"system": 5, "client": ["x"]}, {}]
    assert vi.filter_audit(odd, None, "5", None, None) == [odd[1]]
    assert vi.filter_audit(odd, None, None, None, None) == odd


def test_audit_summary_counts_denied_class_and_skips_bookkeeping():
    import vault_invaders as vi
    now = time.time()
    decs = [audit.DENIED, audit.TIMEOUT, audit.RATE_LIMITED, audit.NOT_ALLOWED,
            audit.EXPIRED, audit.INVALID_TOKEN, audit.LOCKED, audit.ALLOWED_ONCE]
    recs = [{"ts": now, "client": "a", "decision": d} for d in decs]
    recs += [{"ts": now, "decision": d} for d in (audit.ISSUED, audit.REVOKED, audit.LOG_ROTATED)]
    recs += [{"ts": now, "client": "a", "decision": audit.COMPLETED}]
    assert vi.audit_summary(recs, now) == "1 agents · 8 requests today · 7 denied"


def test_audit_summary_today_starts_at_local_midnight():
    import vault_invaders as vi
    now = time.time()
    lt = time.localtime(now)
    midnight = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1))
    recs = [{"ts": midnight, "client": "a", "decision": "denied"},
            {"ts": midnight - 1, "client": "b", "decision": "denied"},
            {"ts": "garbage", "client": "c", "decision": "denied"}]
    assert vi.audit_summary(recs, now) == "3 agents · 1 requests today · 1 denied"


def test_decision_class():
    import vault_invaders as vi
    assert vi.decision_class("allowed-once") == "allowed"
    assert vi.decision_class("allowed-session") == "allowed"
    assert vi.decision_class("timeout") == "denied"
    assert vi.decision_class("listed") == "dim"
    assert vi.decision_class("completed") == "dim"
    assert vi.decision_class("issued") == "other"
    assert vi.decision_class(None) == "other"


def test_audit_row_is_single_safe_line():
    import vault_invaders as vi
    rec = {"ts": 0, "client": "evil\x1b[2J\nbot", "system": "pg\r", "username": "u",
           "env": "PROD", "tool": "run_with_secret", "decision": "allowed-once"}
    row = vi.audit_row(rec)
    assert "\x1b" not in row and "\n" not in row and "\r" not in row
    assert "allowed-once" in row and "run_with_secret" in row and "pg?/u" in row
    assert vi.audit_row({}) and vi.audit_row({"ts": "x", "client": None})


def test_lost_race_detection():
    import vault_invaders as vi
    base = {"client": "c", "pid": 1, "tool": "get_secret", "system": "s", "username": "u",
            "env": None, "argv": None}
    recs = [dict(base, decision="allowed-once"), dict(base, decision="timeout"),
            dict(base, decision="allowed-session"), dict(base, decision="denied")]
    assert vi.lost_race(recs, 0) is True
    assert vi.lost_race(recs, 1) is False
    assert vi.lost_race(recs, 2) is False   # followed by a denied, not a timeout
    assert vi.lost_race(recs, 3) is False   # last record
    other = [dict(base, decision="allowed-once"), dict(base, decision="timeout", system="x")]
    assert vi.lost_race(other, 0) is False  # a different request


def test_detail_lines_show_every_field_sanitised():
    import vault_invaders as vi
    rec = {"ts": 0, "client": "bot", "argv": ["psql", "-c", "select\n1"],
           "decision": "allowed-once", "reason": "x\x07y"}
    lines = vi.audit_detail_lines(rec, lost=False)
    text = "\n".join(lines)
    for k in rec:
        assert k in text
    assert "psql -c 'select?1'" in text or "psql -c select?1" in text
    assert all(c.isprintable() for ln in lines for c in ln)
    assert "client (unverified)" in text
    lost = "\n".join(vi.audit_detail_lines(rec, lost=True))
    assert "nothing was sent" in lost


def test_audit_banners():
    import vault_invaders as vi
    ok = audit.AuditReadResult([], 0, audit.GENESIS, None, None)
    assert vi.audit_banners(ok) == []
    both = audit.AuditReadResult([], 0, "", 3, "log truncated or replaced")
    assert vi.audit_banners(both) == ["⚠ AUDIT LOG TAMPERED AT ENTRY 4",
                                      "⚠ AUDIT LOG TRUNCATED OR REPLACED"]
    nreg = audit.AuditReadResult([], 0, "", 0, "log is not a regular file")
    assert vi.audit_banners(nreg) == ["⚠ AUDIT LOG TAMPERED AT ENTRY 1",
                                      "⚠ AUDIT LOG TRUNCATED OR REPLACED (log is not a regular file)"]


def test_token_rows():
    import vault_invaders as vi
    now = 1000.0
    st = {"tokens": [
        {"id": "a", "name": "ci", "expires": now + 3600, "revoked": False,
         "entries": [{"system": "pg", "username": "u", "env": None}], "allowed_programs": None},
        {"id": "b", "name": "old", "expires": now - 1, "revoked": False,
         "entries": [], "allowed_programs": ["/usr/bin/psql"]},
        {"id": "c", "name": "gone", "expires": now + 9, "revoked": True,
         "entries": [], "allowed_programs": ["/usr/bin/psql"]}]}
    rows = vi.audit_token_rows(st, now)
    assert [r["status"] for r in rows] == ["active", "expired", "revoked"]
    assert rows[0]["programs"] == "UNRESTRICTED" and rows[0]["entries"] == "pg/u"
    assert rows[1]["programs"] == "psql"


# ---- headless tab actions -----------------------------------------------------

class FakeServer:
    def __init__(self, grants=()):
        self.grants = list(grants)

    def grants_snapshot(self):
        return list(self.grants)

    def revoke_grant(self, key):
        self.grants = [g for g in self.grants if g != key]


@pytest.fixture
def app(vi_home, monkeypatch):
    import vault_invaders as vi
    vi_home.mkdir(mode=0o700, exist_ok=True)
    monkeypatch.setattr(vi, "CONFIG_PATH", vi_home / "vault_invaders.conf")
    a = vi.VaultApp.__new__(vi.VaultApp)
    a._init_secure_storage([], "master-pw-1")
    a.toast_msg, a.toast_time = "", 0
    a._agent_state_cache = None
    a.agent_server = None
    a.mode, a.tab = "tabs", 4
    return a


@pytest.fixture
def stateful(app):
    """App with an in-memory agent state; persist is recorded, not Argon2'd."""
    priv, pub = audit.generate_keypair()
    audit.write_public_key(pub)
    app._agent_state_cache = {"audit_private_key": base64.b64encode(priv).decode(),
                              "tokens": [], "audit_head": {"count": 0, "hash": ""}}
    app.persisted = []
    app.persist_agent_state = lambda: app.persisted.append(
        dict(app._agent_state_cache["audit_head"]))
    return app


def test_open_without_agent_state_creates_nothing(app, vi_home):
    app._enter_tab()
    assert app.mode == "audit"
    assert app.audit_view["empty"] is True
    assert app._agent_state_cache is None
    assert not agent_state_path().exists() and not (vi_home / "audit.pub").exists()


def test_open_stores_head_when_intact(stateful):
    audit.append({"decision": "denied", "client": "a"})
    h = audit.append({"decision": "allowed-once", "client": "b"})
    stateful._enter_tab()
    v = stateful.audit_view
    assert [r["client"] for r in v["result"].records] == ["a", "b"]
    assert stateful._agent_state_cache["audit_head"] == {"count": 2, "hash": h}
    assert stateful.persisted == [{"count": 2, "hash": h}]
    stateful._open_audit()  # unchanged: nothing to persist
    assert len(stateful.persisted) == 1


def test_tampered_log_keeps_head_and_shows_banner(stateful):
    for i in range(3):
        audit.append({"decision": "denied", "client": str(i)})
    stateful._open_audit()
    head = dict(stateful._agent_state_cache["audit_head"])
    lines = audit_log_path().read_bytes().splitlines(keepends=True)
    audit_log_path().write_bytes(lines[0] + lines[2])  # delete the middle line
    audit.append({"decision": "denied", "client": "later"})
    stateful._open_audit()
    # the chain breaks at line 2, and line 3 is no longer the stored head: both alarms
    assert stateful.audit_view["banners"] == ["⚠ AUDIT LOG TAMPERED AT ENTRY 2",
                                              "⚠ AUDIT LOG TRUNCATED OR REPLACED"]
    assert [r["client"] for r in stateful.audit_view["result"].records] == ["0"]
    assert stateful._agent_state_cache["audit_head"] == head
    assert len(stateful.persisted) == 1


def test_broken_chain_alone(stateful):
    audit.append({"decision": "denied"})
    stateful._open_audit()
    with open(audit_log_path(), "ab") as f:
        f.write(b"forged\n")  # past the stored head: chain alarm only
    stateful._open_audit()
    assert stateful.audit_view["banners"] == ["⚠ AUDIT LOG TAMPERED AT ENTRY 2"]


def test_truncated_log_shows_tripwire(stateful):
    audit.append({"decision": "denied"}); audit.append({"decision": "denied"})
    stateful._open_audit()
    head = dict(stateful._agent_state_cache["audit_head"])
    audit_log_path().write_bytes(b"")
    stateful._open_audit()
    assert stateful.audit_view["banners"] == ["⚠ AUDIT LOG TRUNCATED OR REPLACED"]
    assert stateful._agent_state_cache["audit_head"] == head


def test_acknowledge_rotates_and_restarts_chain(stateful, vi_home):
    audit.append({"decision": "denied"}); audit.append({"decision": "denied"})
    stateful._open_audit()
    audit_log_path().write_bytes(b"garbage\n")
    stateful._open_audit()
    assert stateful.audit_view["banners"]
    stateful._audit_rotate()
    archives = list(vi_home.glob("audit.log.*.broken"))
    assert len(archives) == 1 and archives[0].read_bytes() == b"garbage\n"
    assert stateful.persisted[-2] == {"count": 0, "hash": ""}  # reset persisted first
    v = stateful.audit_view
    assert v["banners"] == []
    recs = v["result"].records
    assert [r["decision"] for r in recs] == [audit.LOG_ROTATED]
    assert archives[0].name in recs[0]["reason"]
    assert stateful._agent_state_cache["audit_head"]["count"] == 1


def test_revoke_token_persists(stateful):
    stateful._agent_state_cache["tokens"].append(
        {"id": "a" * 32, "name": "ci", "created": 0, "expires": time.time() + 99,
         "entries": [], "allowed_programs": None, "revoked": False})
    stateful._open_audit()
    stateful._audit_revoke_token("a" * 32)
    assert stateful._agent_state_cache["tokens"][0]["revoked"] is True
    assert stateful.persisted
    assert stateful.audit_view["error"] == ""


def test_revoke_token_error_shown_and_state_still_persisted(stateful, monkeypatch):
    import vault_invaders as vi

    def boom(state, tid):
        state["tokens"][0]["revoked"] = True
        raise vi.RevokeError("bundle could not be deleted: /x")
    monkeypatch.setattr(vi, "revoke_token", boom)
    stateful._agent_state_cache["tokens"].append(
        {"id": "b" * 32, "name": "ci", "created": 0, "expires": 1, "entries": [],
         "allowed_programs": None, "revoked": False})
    stateful._open_audit()
    n = len(stateful.persisted)
    stateful._audit_revoke_token("b" * 32)
    assert stateful.audit_view["error"].startswith("REVOKE INCOMPLETE")
    assert len(stateful.persisted) == n + 1


def test_sessions_revoke_and_no_listener(stateful):
    stateful._open_audit()
    assert stateful._audit_grants() is None  # no listener running
    key = (1, "pg", "u", None, "run_with_secret", "/usr/bin/psql")
    stateful.agent_server = FakeServer([key])
    assert stateful._audit_grants() == [key]
    stateful._audit_revoke_grant(key)
    assert stateful._audit_grants() == []


def test_keys_cycle_filters_and_edit_entry(stateful):
    import vault_invaders as vi
    audit.append({"decision": "denied", "client": "a", "system": "pg", "mode": "interactive"})
    audit.append({"decision": "listed", "client": "b", "system": "aws", "mode": "unattended"})
    stateful._open_audit()
    stateful.handle_audit_input(ord("a"))
    assert stateful.audit_view["agent"] == "a"
    assert [r["client"] for r in stateful._audit_visible()] == ["a"]
    stateful.handle_audit_input(ord("a")); stateful.handle_audit_input(ord("a"))
    assert stateful.audit_view["agent"] is None
    for ch in "/aw\n":
        stateful.handle_audit_input(ord(ch))
    assert stateful.audit_view["entry"] == "aw"
    assert [r["client"] for r in stateful._audit_visible()] == ["b"]
    stateful.handle_audit_input(ord("\n"))
    assert stateful.audit_view["panel"] == "detail"
    stateful.handle_audit_input(27)
    assert stateful.audit_view["panel"] == "events"
    stateful.handle_audit_input(ord("t"))
    assert stateful.audit_view["panel"] == "tokens"
    stateful.handle_audit_input(ord("s"))
    assert stateful.audit_view["panel"] == "sessions"
    stateful.handle_audit_input(27)
    assert stateful.audit_view["panel"] == "events"
    stateful.handle_audit_input(27)
    assert stateful.mode == "tabs"
    assert stateful.handle_audit_input(ord("L")) == "lock"


def test_acknowledge_writes_rotation_record_before_persisting(stateful):
    """The (slow, Argon2) persist must come after log-rotated is already the
    new log's first record, so no request can slip in ahead of it."""
    priv = base64.b64decode(stateful._agent_state_cache["audit_private_key"])
    audit.append({"decision": "denied"})
    audit_log_path().write_bytes(b"garbage\n")
    stateful._open_audit()
    seen = []
    stateful.persist_agent_state = lambda: seen.append(
        [r["decision"] for r in audit.read_all(priv).records])
    stateful._audit_rotate()
    assert seen and seen[0] == [audit.LOG_ROTATED]
