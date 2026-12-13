import json
import sys
from pathlib import Path

import pytest

from vi_agent.bundle import InvalidToken, bundle_path, open_bundle
from vi_agent.paths import UnsafePathError

ROOT = Path(__file__).resolve().parent.parent


def test_agent_settings_defaults():
    import vault_invaders as vi
    s = vi.agent_settings({})
    assert s["agent_interactive"] is False and s["agent_unattended"] is False
    assert s["agent_restrict_commands"] is True and s["agent_rate_limit"] == 10
    assert vi.agent_settings({"agent_rate_limit": 30})["agent_rate_limit"] == 30


def test_agent_settings_copies_default_list():
    import vault_invaders as vi
    s = vi.agent_settings({"vault_path": "/x"})
    s["agent_default_programs"].append("curl")
    assert vi.AGENT_DEFAULTS["agent_default_programs"] == []
    assert s["vault_path"] == "/x"


def test_parse_programs():
    import vault_invaders as vi
    assert vi.parse_programs(" printenv, curl,,printenv ,") == ["printenv", "curl"]
    assert vi.parse_programs("") == []


def test_flagged_entry_indices():
    import vault_invaders as vi
    idx = [{"agent_access": True}, {"agent_access": False}, {}, {"agent_access": True}]
    assert vi.flagged_entry_indices(idx) == [0, 3]


def test_issue_policy_restricted_and_unrestricted():
    import vault_invaders as vi
    s = vi.agent_settings({"agent_allow_reveal": True, "agent_rate_limit": 30})
    assert vi.issue_policy(s, ["/usr/bin/printenv"]) == {
        "allow_reveal": True, "rate_limit": 30, "programs": ["/usr/bin/printenv"]}
    s["agent_restrict_commands"] = False
    assert vi.issue_policy(s, ["/usr/bin/printenv"])["programs"] is None


def test_agent_setup_line_quotes_paths():
    import vault_invaders as vi
    line = vi.agent_setup_line("vit_a_b", "/opt/my py/bin/python", "/repo/vault_agent.py")
    assert line == ("claude mcp add vault-invaders -e VAULT_INVADERS_TOKEN=vit_a_b -- "
                    "'/opt/my py/bin/python' /repo/vault_agent.py")
    assert vi.AGENT_SCRIPT == str(ROOT / "vault_agent.py")


def test_cycle_choice():
    import vault_invaders as vi
    assert vi.cycle_choice([5, 10, 30, 60], 10, 1) == 30
    assert vi.cycle_choice([5, 10, 30, 60], 60, 1) == 5
    assert vi.cycle_choice([5, 10, 30, 60], 5, -1) == 60
    assert vi.cycle_choice([5, 10, 30, 60], 7, 1) == 5  # unknown value -> first


def test_format_countdown():
    import vault_invaders as vi
    assert vi.format_countdown(59) == "0m"
    assert vi.format_countdown(3599) == "59m"
    assert vi.format_countdown(3600 + 61) == "1h 01m"
    assert vi.format_countdown(86400 * 2 + 3600 * 5) == "2d 05h"
    assert vi.format_countdown(-5) == "0m"


def test_active_token_rows():
    import vault_invaders as vi
    st = {"tokens": [
        {"id": "a", "name": "ci", "expires": 1000 + 3600, "revoked": False, "allowed_programs": ["/x"]},
        {"id": "b", "name": "old", "expires": 900, "revoked": False, "allowed_programs": ["/x"]},
        {"id": "c", "name": "gone", "expires": 9999, "revoked": True, "allowed_programs": ["/x"]},
        {"id": "d", "name": "wild", "expires": 1000 + 60, "revoked": False, "allowed_programs": None},
    ]}
    assert vi.active_token_rows(st, now=1000) == [("ci", "1h 00m", False), ("wild", "1m", True)]


# ---- VaultApp flows (headless: no curses calls) -----------------------------

def _app(vi, vi_home, monkeypatch, entries=None, cfg=None):
    vi_home.mkdir(mode=0o700, exist_ok=True)
    monkeypatch.setattr(vi, "CONFIG_PATH", vi_home / "vault_invaders.conf")
    monkeypatch.setattr(vi, "get_vault_path", lambda: vi_home / "v.enc")
    vi.save_config(dict(cfg or {}))
    app = vi.VaultApp(None)
    if entries is None:
        entries = [{"system": "db", "username": "u", "password": "s3cret-pw", "agent_access": True},
                   {"system": "web", "username": "w", "password": "other", "agent_access": False}]
    app._init_secure_storage(entries, "master-pw-1")
    return app


def test_issue_flow_stores_resolved_programs_and_shows_token(vi_home, monkeypatch):
    import vault_invaders as vi
    app = _app(vi, vi_home, monkeypatch, cfg={"agent_unattended": True})
    app._open_agent_issue()
    assert app.agent_issue["programs"] == ""
    app.agent_issue["name"] = "ci"
    app.agent_issue["programs"] = "printenv"
    app._apply_agent_issue()
    assert app.cfg_error == ""
    assert app.cfg_mode == "agent_token_show"
    token = app._agent_token_buf.decode()
    hdr, ents = open_bundle(token)
    assert [e["system"] for e in ents] == ["db"]  # only flagged entries
    assert hdr.policy.allowed_programs and hdr.policy.allowed_programs[0].startswith("/")
    # state persisted with the record; the token only inside the encrypted state
    st = vi.load_agent_state("master-pw-1")
    assert st["tokens"][0]["name"] == "ci" and st["tokens"][0]["token"] == token
    assert token.encode() not in vi.agent_state_path().read_bytes()
    assert token not in (vi_home / "vault_invaders.conf").read_text()
    # leaving the screen zeroes the token buffer
    buf = app._agent_token_buf
    app.handle_config_input(27)
    assert app.cfg_mode == "agent" and app._agent_token_buf is None
    assert bytes(buf) == b"\x00" * len(buf)


def test_issue_with_empty_programs_is_allowed(vi_home, monkeypatch):
    import vault_invaders as vi
    app = _app(vi, vi_home, monkeypatch, cfg={"agent_unattended": True})
    app._open_agent_issue()
    app.agent_issue["name"] = "ci"
    app.agent_issue["programs"] = ""
    app._apply_agent_issue()
    assert app.cfg_error == "" and app.cfg_mode == "agent_token_show"
    hdr, _ = open_bundle(app._agent_token_buf.decode())
    assert hdr.policy.allowed_programs == []
    rows = vi.audit_token_rows(vi.load_agent_state("master-pw-1"))
    assert rows[0]["programs"] == vi.ANY_PROGRAM_LABEL


def test_issue_interpreter_needs_second_enter(vi_home, monkeypatch):
    import vault_invaders as vi
    app = _app(vi, vi_home, monkeypatch, cfg={"agent_unattended": True})
    app._open_agent_issue()
    app.agent_issue["name"] = "ci"
    app.agent_issue["programs"] = "sh"
    calls = []
    real = vi.issue_token
    monkeypatch.setattr(vi, "issue_token", lambda *a, **k: calls.append(k) or real(*a, **k))
    app._apply_agent_issue()
    assert app.cfg_mode == "agent_issue" and app.agent_issue["warnings"] and not calls
    resolved = list(app.agent_issue["resolved"])
    app._apply_agent_issue()
    assert app.cfg_mode == "agent_token_show"
    assert calls[0]["programs"] == resolved  # exactly the paths the user confirmed


def test_issue_disabled_when_unattended_off_or_no_flagged(vi_home, monkeypatch):
    import vault_invaders as vi
    app = _app(vi, vi_home, monkeypatch, cfg={"agent_unattended": False})
    app._open_agent_issue()
    app.agent_issue["name"] = "ci"; app.agent_issue["programs"] = "printenv"
    app._apply_agent_issue()
    assert app.cfg_mode == "agent_issue" and "UNATTENDED" in app.cfg_error
    app2 = _app(vi, vi_home, monkeypatch, cfg={"agent_unattended": True},
                entries=[{"system": "x", "username": "y", "password": "z"}])
    app2._open_agent_issue()
    app2.agent_issue["name"] = "ci"; app2.agent_issue["programs"] = "printenv"
    app2._apply_agent_issue()
    assert app2.cfg_mode == "agent_issue" and "FLAGGED" in app2.cfg_error


def test_issue_unrestricted_passes_none(vi_home, monkeypatch):
    import vault_invaders as vi
    app = _app(vi, vi_home, monkeypatch,
               cfg={"agent_unattended": True, "agent_restrict_commands": False})
    app._open_agent_issue()
    app.agent_issue["name"] = "wild"
    app._apply_agent_issue()
    hdr, _ = open_bundle(app._agent_token_buf.decode())
    assert hdr.policy.allowed_programs is None


def test_issue_error_shows_red_and_persists_nothing(vi_home, monkeypatch):
    import vault_invaders as vi
    app = _app(vi, vi_home, monkeypatch, cfg={"agent_unattended": True})
    app._open_agent_issue()
    app.agent_issue["programs"] = "printenv"  # no name
    app._apply_agent_issue()
    assert app.cfg_error and app.cfg_mode == "agent_issue"
    assert not vi.agent_state_path().exists()


def test_issue_audit_failure_persists_and_revokes(vi_home, monkeypatch):
    import vault_invaders as vi
    from vi_agent import tokens
    app = _app(vi, vi_home, monkeypatch, cfg={"agent_unattended": True})
    app._open_agent_issue()
    app.agent_issue["name"] = "ci"; app.agent_issue["programs"] = "printenv"

    def boom(*a, **k):
        raise UnsafePathError("hostile audit log")
    monkeypatch.setattr(tokens.audit, "append", boom)
    app._apply_agent_issue()
    assert "AUDIT LOG UNAVAILABLE" in app.cfg_error
    assert app.cfg_mode == "agent_issue" and app._agent_token_buf is None
    st = vi.load_agent_state("master-pw-1")
    rec = st["tokens"][0]
    assert rec["revoked"] is True and not bundle_path(rec["id"]).exists()


def test_unattended_off_revokes_all(vi_home, monkeypatch):
    import vault_invaders as vi
    app = _app(vi, vi_home, monkeypatch, cfg={"agent_unattended": True})
    app._open_agent_issue()
    app.agent_issue["name"] = "ci"; app.agent_issue["programs"] = "printenv"
    app._apply_agent_issue()
    token = app._agent_token_buf.decode()
    app.handle_config_input(27)
    app._toggle_agent_setting("agent_unattended")
    assert app.toast_msg == "1 TOKENS REVOKED"
    assert vi.agent_settings(vi.load_config())["agent_unattended"] is False
    with pytest.raises(InvalidToken):
        open_bundle(token)
    assert vi.load_agent_state("master-pw-1")["tokens"][0]["revoked"] is True


def test_unattended_off_revoke_error_surfaces(vi_home, monkeypatch):
    import vault_invaders as vi
    from vi_agent.tokens import RevokeError
    app = _app(vi, vi_home, monkeypatch, cfg={"agent_unattended": True})
    app.agent_state()  # state loaded (as after an issue), so revoke_all must run
    persisted = []
    monkeypatch.setattr(app, "persist_agent_state", lambda: persisted.append(1))

    def boom(state):
        raise RevokeError("bundle could not be deleted: /x")
    monkeypatch.setattr(vi, "revoke_all", boom)
    app._toggle_agent_setting("agent_unattended")
    assert persisted and "REVOKE INCOMPLETE" in app.cfg_error


def test_unattended_off_without_state_creates_nothing(vi_home, monkeypatch):
    import vault_invaders as vi
    app = _app(vi, vi_home, monkeypatch, cfg={"agent_unattended": True})
    app._open_agent()
    app._toggle_agent_setting("agent_unattended")
    assert app.toast_msg == "0 TOKENS REVOKED"
    assert not vi.agent_state_path().exists()


def test_interactive_toggle_calls_listener_hooks(vi_home, monkeypatch):
    import vault_invaders as vi
    app = _app(vi, vi_home, monkeypatch)
    seen = []
    monkeypatch.setattr(app, "start_agent_listener", lambda: seen.append("start"))
    monkeypatch.setattr(app, "stop_agent_listener", lambda: seen.append("stop"))
    app._toggle_agent_setting("agent_interactive")
    app._toggle_agent_setting("agent_interactive")
    assert seen == ["start", "stop"]


def test_agent_menu_cycles_and_edits_programs(vi_home, monkeypatch):
    import vault_invaders as vi
    import curses
    app = _app(vi, vi_home, monkeypatch)
    app.cfg_mode = "agent"
    app.agent_cursor = vi.AGENT_ROWS.index("agent_rate_limit")
    app.handle_config_input(curses.KEY_RIGHT)
    assert vi.agent_settings(vi.load_config())["agent_rate_limit"] == 30
    app.agent_cursor = vi.AGENT_ROWS.index("agent_default_programs")
    app.handle_config_input(ord("\n"))
    for ch in "printenv, curl":
        app.handle_config_input(ord(ch))
    app.handle_config_input(ord("\n"))
    assert vi.load_config()["agent_default_programs"] == ["printenv", "curl"]
    app._open_agent_issue()
    assert app.agent_issue["programs"] == "printenv, curl"


def test_token_wiped_when_leaving_config_by_other_means(vi_home, monkeypatch):
    import vault_invaders as vi
    app = _app(vi, vi_home, monkeypatch)
    app.mode = "config"
    app._show_agent_token("vit_x_y")
    buf = app._agent_token_buf
    app.mode = "tabs"  # e.g. TAB switched tabs
    app._enforce_token_screen()
    assert app._agent_token_buf is None and bytes(buf) == b"\x00" * len(buf)
    app._show_agent_token("vit_x_y")
    buf = app._agent_token_buf
    app._secure_cleanup()
    assert app._agent_token_buf is None and bytes(buf) == b"\x00" * len(buf)


def test_copy_token_and_setup_line(vi_home, monkeypatch):
    import vault_invaders as vi
    app = _app(vi, vi_home, monkeypatch)
    app.mode = "config"
    app._show_agent_token("vit_x_y")
    copied, timers = [], []
    monkeypatch.setattr(vi, "copy_to_clipboard", lambda t: copied.append(t) or True)
    monkeypatch.setattr(vi, "clear_clipboard_after", lambda s: timers.append(s))
    app.handle_config_input(ord("c"))
    app.handle_config_input(ord("S"))
    assert copied == ["vit_x_y", vi.agent_setup_line("vit_x_y")] and timers == [30, 30]
    assert app.cfg_mode == "agent_token_show"


def test_issue_audit_oserror_revokes_new_token(vi_home, monkeypatch):
    import vault_invaders as vi
    from vi_agent import tokens
    app = _app(vi, vi_home, monkeypatch, cfg={"agent_unattended": True})
    app.agent_state()["tokens"].append(  # pre-existing record: must not be the one revoked
        {"id": "0000000000000000", "name": "old", "created": 0, "expires": 9e12,
         "revoked": False, "allowed_programs": ["/x"]})
    app._open_agent_issue()
    app.agent_issue["name"] = "ci"; app.agent_issue["programs"] = "printenv"

    def full(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(tokens.audit, "append", full)
    app._apply_agent_issue()
    assert app.cfg_error == "AUDIT LOG UNAVAILABLE — TOKEN REVOKED, NOT ISSUED"
    assert app._agent_token_buf is None
    st = vi.load_agent_state("master-pw-1")
    assert st["tokens"][0]["revoked"] is False
    new = st["tokens"][1]
    assert new["revoked"] is True and not bundle_path(new["id"]).exists()


def test_issue_revoke_incomplete_message(vi_home, monkeypatch):
    import vault_invaders as vi
    from vi_agent import tokens
    app = _app(vi, vi_home, monkeypatch, cfg={"agent_unattended": True})
    app._open_agent_issue()
    app.agent_issue["name"] = "ci"; app.agent_issue["programs"] = "printenv"

    def full(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(tokens.audit, "append", full)
    monkeypatch.setattr(vi, "revoke_token", lambda *a: (_ for _ in ()).throw(RuntimeError("x")))
    app._apply_agent_issue()
    assert app.cfg_error == "AUDIT LOG UNAVAILABLE — REVOKE INCOMPLETE, TOKEN ci MAY BE LIVE"


def test_issue_persist_and_audit_failure_shows_both(vi_home, monkeypatch):
    import vault_invaders as vi
    from vi_agent import tokens
    app = _app(vi, vi_home, monkeypatch, cfg={"agent_unattended": True})
    app._open_agent_issue()
    app.agent_issue["name"] = "ci"; app.agent_issue["programs"] = "printenv"

    def full(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(tokens.audit, "append", full)
    monkeypatch.setattr(app, "persist_agent_state",
                        lambda: (_ for _ in ()).throw(OSError("disk gone")))
    app._apply_agent_issue()
    assert app.cfg_error.startswith("AGENT STATE NOT SAVED")
    assert "AUDIT LOG UNAVAILABLE" in app.cfg_error


def test_issue_persist_failure_revokes_returned_token(vi_home, monkeypatch):
    import vault_invaders as vi
    app = _app(vi, vi_home, monkeypatch, cfg={"agent_unattended": True})
    app._open_agent_issue()
    app.agent_issue["name"] = "ci"; app.agent_issue["programs"] = "printenv"
    monkeypatch.setattr(app, "persist_agent_state",
                        lambda: (_ for _ in ()).throw(OSError("disk gone")))
    app._apply_agent_issue()
    assert app.cfg_error == "AGENT STATE NOT SAVED: disk gone — TOKEN REVOKED, NOT ISSUED"
    rec = app.agent_state()["tokens"][0]
    assert rec["revoked"] is True and not bundle_path(rec["id"]).exists()
    assert app._agent_token_buf is None


# ---- minors: menu digits, token wording, clipboard on lock -------------------

@pytest.mark.parametrize("digit,mode", [("1", "change_pw"), ("7", "theme"), ("8", "agent")])
def test_config_menu_digit_selects_and_activates(vi_home, monkeypatch, digit, mode):
    import vault_invaders as vi
    app = _app(vi, vi_home, monkeypatch)
    app.mode, app.cfg_mode, app.cfg_cursor = "config", "menu", 0
    app.handle_config_input(ord(digit))
    assert app.cfg_cursor == int(digit) - 1 and app.cfg_mode == mode


def test_leaving_token_screen_says_cleared_from_screen(vi_home, monkeypatch):
    import vault_invaders as vi
    app = _app(vi, vi_home, monkeypatch)
    app.mode = "config"
    app._show_agent_token("vit_x_y")
    app._leave_agent_token()
    assert app.toast_msg == "token cleared from the screen"


class _NoThread:
    def __init__(self, target=None, daemon=None):
        pass

    def start(self):  # the delayed clear never runs by itself in this test
        pass


def test_secure_cleanup_runs_pending_clipboard_clear(vi_home, monkeypatch):
    import types
    import vault_invaders as vi
    monkeypatch.setattr(vi, "threading", types.SimpleNamespace(Thread=_NoThread,
                                                               Lock=__import__("threading").Lock),
                        raising=False)
    runs = []
    monkeypatch.setattr(vi.subprocess, "run", lambda cmd, **kw: runs.append(kw.get("input")))
    app = _app(vi, vi_home, monkeypatch)
    vi.clear_clipboard_after(1000)
    app._secure_cleanup()
    assert b"" in runs


def test_secure_cleanup_survives_clipboard_failure(vi_home, monkeypatch):
    import types
    import vault_invaders as vi
    monkeypatch.setattr(vi, "threading", types.SimpleNamespace(Thread=_NoThread,
                                                               Lock=__import__("threading").Lock),
                        raising=False)

    def boom(*a, **k):
        raise RuntimeError("no clipboard")
    app = _app(vi, vi_home, monkeypatch)
    vi.clear_clipboard_after(1000)
    monkeypatch.setattr(vi.subprocess, "run", boom)
    app._secure_cleanup()
    assert app.master_pw == ""


# ---- credentials checklist on the issue screen -------------------------------

THREE = [{"system": "db", "username": "u", "password": "pw-db-123", "agent_access": True},
         {"system": "web", "username": "w", "password": "pw-web-123", "agent_access": False},
         {"system": "api", "username": "a", "password": "pw-api-123", "agent_access": True}]


def _on_entries(vi, app):
    app.agent_issue["field"] = app._agent_issue_fields(app._agent_cfg()).index("entries")


def _issued_systems(app):
    assert app.cfg_error == "", app.cfg_error
    return [e["system"] for e in open_bundle(app._agent_token_buf.decode())[1]]


def test_credentials_default_to_all(vi_home, monkeypatch):
    import vault_invaders as vi
    app = _app(vi, vi_home, monkeypatch, entries=THREE, cfg={"agent_unattended": True})
    app._open_agent_issue()
    assert app.agent_issue["cred_mode"] == "all" and app.agent_issue["picker"] is None
    app.agent_issue.update(name="all", programs="printenv")
    app._apply_agent_issue()
    assert _issued_systems(app) == ["db", "api"]  # every AI-enabled entry, never "web"


def test_choosing_selected_opens_picker_and_only_ticked_go_in(vi_home, monkeypatch):
    import vault_invaders as vi
    app = _app(vi, vi_home, monkeypatch, entries=THREE, cfg={"agent_unattended": True})
    app._open_agent_issue()
    app.agent_issue.update(name="one", programs="printenv")
    _on_entries(vi, app)
    app._handle_agent_issue_input(vi.curses.KEY_RIGHT)       # ALL -> SELECTED
    f = app.agent_issue
    assert f["cred_mode"] == "selected" and f["picker"] is not None and f["selected"] == set()
    app._handle_agent_issue_input(vi.curses.KEY_DOWN)        # picker cursor -> api
    app._handle_agent_issue_input(ord(" "))                  # tick api
    app._handle_agent_issue_input(ord("\n"))                 # done
    assert f["picker"] is None and app.cfg_mode == "agent_issue"
    app._apply_agent_issue()
    assert _issued_systems(app) == ["api"]


def test_space_on_all_opens_picker_and_enter_reopens_it(vi_home, monkeypatch):
    import vault_invaders as vi
    app = _app(vi, vi_home, monkeypatch, entries=THREE, cfg={"agent_unattended": True})
    app._open_agent_issue()
    _on_entries(vi, app)
    app._handle_agent_issue_input(ord(" "))
    assert app.agent_issue["cred_mode"] == "selected" and app.agent_issue["picker"] is not None
    app._handle_agent_issue_input(27)                        # ESC closes only the picker
    assert app.agent_issue["picker"] is None and app.cfg_mode == "agent_issue"
    app._handle_agent_issue_input(ord("\n"))                 # ENTER on SELECTED reopens it
    assert app.agent_issue["picker"] is not None and app.cfg_mode == "agent_issue"


def test_selected_with_nothing_ticked_is_refused_and_all_restores(vi_home, monkeypatch):
    import vault_invaders as vi
    app = _app(vi, vi_home, monkeypatch, entries=THREE, cfg={"agent_unattended": True})
    app._open_agent_issue()
    app.agent_issue.update(name="none", programs="printenv")
    _on_entries(vi, app)
    app._handle_agent_issue_input(vi.curses.KEY_RIGHT)
    app._handle_agent_issue_input(27)
    app._apply_agent_issue()
    assert app.cfg_error == "SELECT AT LEAST ONE CREDENTIAL" and app.cfg_mode == "agent_issue"
    app._handle_agent_issue_input(vi.curses.KEY_LEFT)        # back to ALL
    assert app.agent_issue["cred_mode"] == "all" and app.agent_issue["picker"] is None
    app._apply_agent_issue()
    assert _issued_systems(app) == ["db", "api"]


def test_picker_a_ticks_all_then_none(vi_home, monkeypatch):
    import vault_invaders as vi
    app = _app(vi, vi_home, monkeypatch, entries=THREE, cfg={"agent_unattended": True})
    app._open_agent_issue()
    _on_entries(vi, app)
    app._handle_agent_issue_input(vi.curses.KEY_RIGHT)
    flagged = set(vi.flagged_entry_indices(app._entry_index))
    app._handle_agent_issue_input(ord("a"))
    assert app.agent_issue["selected"] == flagged
    app._handle_agent_issue_input(ord("a"))
    assert app.agent_issue["selected"] == set()


def test_picker_i_opens_info_and_esc_returns_to_picker(vi_home, monkeypatch):
    import vault_invaders as vi
    app = _app(vi, vi_home, monkeypatch, entries=THREE, cfg={"agent_unattended": True})
    app._open_agent_issue()
    _on_entries(vi, app)
    app._handle_agent_issue_input(vi.curses.KEY_RIGHT)
    app._handle_agent_issue_input(vi.curses.KEY_DOWN)        # api
    app._handle_agent_issue_input(ord("i"))
    info = app.agent_issue["info"]
    assert info is not None and app._entry_index[info["idx"]]["system"] == "api"
    app._handle_agent_issue_input(ord("s"))                  # show password
    assert app.agent_issue["info"]["show"] is True
    app._handle_agent_issue_input(ord(" "))                  # keys inside info do not tick
    assert app.agent_issue["selected"] == set()
    app._handle_agent_issue_input(27)
    assert app.agent_issue["info"] is None and app.agent_issue["picker"] is not None


def test_entry_info_lines_masks_password_and_marks_unshared():
    import vault_invaders as vi
    e = {"system": "db", "username": "u", "password": "hunter2", "env": "PROD", "tag": "WORK",
         "hostname": "db.internal", "port": "5432", "url": "", "description": "main",
         "notes": "line1\nline2", "agent_access": True, "favorite": False}
    lines = vi.entry_info_lines(e, show_password=False)
    d = {label: (value, shared) for label, value, shared in lines}
    assert d["ENVIRONMENT"] == ("PROD", True) and d["HOSTNAME"] == ("db.internal", True)
    assert "hunter2" not in d["PASSWORD"][0] and d["PASSWORD"][1] is True
    assert d["NOTES"] == ("line1\nline2", False) and d["DESCRIPTION"] == ("main", False)
    assert "URL" not in d  # empty optional fields are left out
    assert dict((l, v) for l, v, _ in vi.entry_info_lines(e, show_password=True))["PASSWORD"] == "hunter2"


def test_up_down_on_credentials_move_between_fields(vi_home, monkeypatch):
    import vault_invaders as vi
    app = _app(vi, vi_home, monkeypatch, entries=THREE, cfg={"agent_unattended": True})
    app._open_agent_issue()
    fields = app._agent_issue_fields(app._agent_cfg())
    ei = fields.index("entries")
    app.agent_issue["field"] = ei
    app._handle_agent_issue_input(vi.curses.KEY_UP)
    assert app.agent_issue["field"] == ei - 1
    app.agent_issue["field"] = ei
    app._handle_agent_issue_input(vi.curses.KEY_DOWN)
    assert app.agent_issue["field"] == ei + 1


def test_edit_prefill_uses_selected_mode_for_a_subset(vi_home, monkeypatch):
    import vault_invaders as vi
    app = _app(vi, vi_home, monkeypatch, entries=THREE, cfg={"agent_unattended": True})
    _issue_via_ui(vi, app, "all")
    app._open_agent_issue()                                  # second token: only api
    app.agent_issue.update(name="sub", programs="printenv", cred_mode="selected",
                           selected={vi.flagged_entry_indices(app._entry_index)[1]})
    app._apply_agent_issue()
    app.handle_config_input(27)
    app.agent_cursor = _token_row(vi, 0); app._handle_agent_input(ord("\n"))
    assert app.agent_issue["cred_mode"] == "all"
    app.handle_config_input(27)
    app.agent_cursor = _token_row(vi, 1); app._handle_agent_input(ord("\n"))
    assert app.agent_issue["cred_mode"] == "selected" and app.agent_issue["picker"] is None
    assert [app._entry_index[i]["system"] for i in app.agent_issue["selected"]] == ["api"]


# ---- editing an existing token ----------------------------------------------

def _issue_via_ui(vi, app, name="ci", programs="printenv"):
    app._open_agent_issue()
    app.agent_issue.update(name=name, programs=programs)
    app._apply_agent_issue()
    assert app.cfg_error == ""
    token = app._agent_token_buf.decode()
    app.handle_config_input(27)  # leave the token screen -> Agent Access
    assert app.cfg_mode == "agent"
    return token


def _token_row(vi, k=0):
    return len(vi.AGENT_ROWS) + k


def test_cursor_moves_onto_active_token_rows(vi_home, monkeypatch):
    import vault_invaders as vi
    app = _app(vi, vi_home, monkeypatch, entries=THREE, cfg={"agent_unattended": True})
    _issue_via_ui(vi, app, "one"); _issue_via_ui(vi, app, "two")
    app.agent_cursor = len(vi.AGENT_ROWS) - 1
    for _ in range(5):
        app._handle_agent_input(vi.curses.KEY_DOWN)
    assert app.agent_cursor == _token_row(vi, 1)  # stops on the last token


def test_enter_on_token_opens_prefilled_edit_form(vi_home, monkeypatch):
    import vault_invaders as vi
    app = _app(vi, vi_home, monkeypatch, entries=THREE, cfg={"agent_unattended": True})
    _issue_via_ui(vi, app, "ci", "printenv")
    app.agent_cursor = _token_row(vi)
    app._handle_agent_input(ord("\n"))
    f = app.agent_issue
    assert app.cfg_mode == "agent_issue" and f["edit_id"]
    assert f["name"] == "ci" and f["ttl"] == "keep"
    assert f["selected"] == set(vi.flagged_entry_indices(app._entry_index))
    assert f["programs"].endswith("printenv")  # resolved absolute path
    assert app._issue_ttl_keys() == ["keep"] + vi.TTL_KEYS


def test_edit_saves_in_place_and_token_keeps_working(vi_home, monkeypatch):
    import vault_invaders as vi
    app = _app(vi, vi_home, monkeypatch, entries=THREE, cfg={"agent_unattended": True})
    token = _issue_via_ui(vi, app, "ci", "printenv")
    before = open_bundle(token)[0]
    app.agent_cursor = _token_row(vi)
    app._handle_agent_input(ord("\n"))
    app.agent_issue["name"] = "ci-renamed"
    _on_entries(vi, app)
    app._handle_agent_issue_input(vi.curses.KEY_RIGHT)  # ALL -> SELECTED (empty picker)
    app._handle_agent_issue_input(vi.curses.KEY_DOWN)   # api
    app._handle_agent_issue_input(ord(" "))             # tick api only
    app._handle_agent_issue_input(27)                   # close picker
    app._apply_agent_issue()
    assert app.cfg_error == "" and app.cfg_mode == "agent" and app.agent_issue == {}
    hdr, ents = open_bundle(token)  # same token string, new contents
    assert hdr.name == "ci-renamed" and [e["system"] for e in ents] == ["api"]
    assert hdr.expires == before.expires  # "keep"
    st = vi.load_agent_state("master-pw-1")
    assert len(st["tokens"]) == 1 and st["tokens"][0]["name"] == "ci-renamed"


def test_edit_new_expiry_and_settings_policy(vi_home, monkeypatch):
    import vault_invaders as vi
    app = _app(vi, vi_home, monkeypatch, entries=THREE, cfg={"agent_unattended": True})
    token = _issue_via_ui(vi, app)
    vi.save_config({"agent_unattended": True, "agent_rate_limit": 30})
    app.agent_cursor = _token_row(vi)
    app._handle_agent_input(ord("\n"))
    fields = app._agent_issue_fields(app._agent_cfg())
    app.agent_issue["field"] = fields.index("ttl")
    app._handle_agent_issue_input(vi.curses.KEY_RIGHT)  # keep -> 1h
    assert app.agent_issue["ttl"] == vi.TTL_KEYS[0]
    t0 = vi.time.time()
    app._apply_agent_issue()
    hdr = open_bundle(token)[0]
    assert abs(hdr.expires - (t0 + vi.TTL_CHOICES[vi.TTL_KEYS[0]])) < 5
    assert hdr.policy.rate_limit == 30  # current settings applied on save


def test_edit_validation_error_keeps_form_and_token(vi_home, monkeypatch):
    import vault_invaders as vi
    app = _app(vi, vi_home, monkeypatch, entries=THREE, cfg={"agent_unattended": True})
    token = _issue_via_ui(vi, app)
    app.agent_cursor = _token_row(vi)
    app._handle_agent_input(ord("\n"))
    app.agent_issue["name"] = "  "
    app._apply_agent_issue()
    assert app.cfg_error.startswith("CANNOT SAVE") and app.cfg_mode == "agent_issue"
    assert open_bundle(token)[0].name == "ci"


def test_edit_token_issued_before_editing_existed(vi_home, monkeypatch):
    import vault_invaders as vi
    app = _app(vi, vi_home, monkeypatch, entries=THREE, cfg={"agent_unattended": True})
    _issue_via_ui(vi, app)
    del app.agent_state()["tokens"][0]["token"]
    app.agent_cursor = _token_row(vi)
    app._handle_agent_input(ord("\n"))
    assert app.cfg_mode == "agent" and "ISSUE A NEW" in app.cfg_error


def test_edit_audit_failure_changes_nothing(vi_home, monkeypatch):
    import vault_invaders as vi
    from vi_agent import audit as agent_audit
    app = _app(vi, vi_home, monkeypatch, entries=THREE, cfg={"agent_unattended": True})
    token = _issue_via_ui(vi, app)
    app.agent_cursor = _token_row(vi)
    app._handle_agent_input(ord("\n"))
    app.agent_issue["name"] = "renamed"

    def full(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(agent_audit, "append", full)
    app._apply_agent_issue()
    assert "CANNOT SAVE" in app.cfg_error and app.cfg_mode == "agent_issue"
    assert open_bundle(token)[0].name == "ci"
    assert app.agent_state()["tokens"][0]["name"] == "ci"


# ---- unlimited rate ----------------------------------------------------------

def test_rate_limit_cycles_to_unlimited_and_policy_carries_zero(vi_home, monkeypatch):
    import vault_invaders as vi
    assert vi.RATE_LIMIT_CHOICES[-1] == 0
    assert vi.rate_limit_label(0) == "unlimited" and vi.rate_limit_label(10) == "10 req/min"
    app = _app(vi, vi_home, monkeypatch, cfg={"agent_unattended": True, "agent_rate_limit": 60})
    ri = vi.AGENT_ROWS.index("agent_rate_limit")
    app._activate_agent_row(ri, 1)          # 60 -> unlimited
    assert app._agent_cfg()["agent_rate_limit"] == 0
    assert vi.issue_policy(app._agent_cfg(), None)["rate_limit"] == 0
    app._activate_agent_row(ri, 1)          # wraps back to 5
    assert app._agent_cfg()["agent_rate_limit"] == 5


def test_rate_limit_setting_rejects_bool():
    import vault_invaders as vi
    # False == 0 in Python: a corrupt config must not read as "unlimited".
    assert vi.issue_policy({"agent_rate_limit": False}, None)["rate_limit"] == vi.AGENT_DEFAULTS["agent_rate_limit"]
