"""Tab switches the top tab only while browsing, never while a screen is being filled in."""
import pytest
import vault_invaders as vi


def app_in(mode, **attrs):
    app = vi.VaultApp.__new__(vi.VaultApp)
    app.mode = mode
    app.cfg_mode = "menu"
    app.import_preview = None
    app.audit_view = None
    for k, v in attrs.items():
        setattr(app, k, v)
    return app


@pytest.mark.parametrize("mode", ["tabs", "list", "detail"])
def test_tab_switches_while_browsing(mode):
    assert app_in(mode)._tab_switches_tabs()


def test_tab_switches_from_config_menu():
    assert app_in("config", cfg_mode="menu")._tab_switches_tabs()


@pytest.mark.parametrize("sub", ["agent", "agent_issue", "agent_token_show", "change_pw",
                                 "export", "import_file", "auto_lock", "theme", "change_path", "erase_all"])
def test_tab_stays_inside_config_screens(sub):
    assert not app_in("config", cfg_mode=sub)._tab_switches_tabs()


@pytest.mark.parametrize("mode", ["form", "notes_editor", "password_gen", "confirm_delete"])
def test_tab_stays_inside_editing_modes(mode):
    assert not app_in(mode)._tab_switches_tabs()


def test_tab_stays_inside_import_preview():
    assert app_in("import")._tab_switches_tabs()
    assert not app_in("import", import_preview=[{"system": "x"}])._tab_switches_tabs()


def test_audit_only_from_event_list_without_confirmation():
    assert app_in("audit", audit_view={"panel": "events", "confirm": None})._tab_switches_tabs()
    assert not app_in("audit", audit_view={"panel": "tokens", "confirm": None})._tab_switches_tabs()
    assert not app_in("audit", audit_view={"panel": "detail", "confirm": None})._tab_switches_tabs()
    assert not app_in("audit", audit_view={"panel": "events", "confirm": ("rotate",)})._tab_switches_tabs()


def test_tab_moves_between_agent_settings_rows(monkeypatch):
    app = app_in("config", cfg_mode="agent", agent_cursor=0, cfg_error="", agent_prog_edit=None,
                 _agent_state_cache=None)
    monkeypatch.setattr(app, "_agent_cfg", lambda: dict(vi.AGENT_DEFAULTS), raising=False)
    app._handle_agent_input(ord("\t"))
    assert app.agent_cursor == 1 and app.cfg_mode == "agent"
    app._handle_agent_input(vi.curses.KEY_BTAB)
    assert app.agent_cursor == 0
