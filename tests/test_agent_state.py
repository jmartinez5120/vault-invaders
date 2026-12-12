import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from vi_agent.audit import read_public_key
from vi_agent.paths import agent_state_path

ROOT = Path(__file__).resolve().parent.parent


def test_agent_state_roundtrip_and_pw_change(vi_home):
    import vault_invaders as vi
    st = vi.load_agent_state("pw-12345678")
    pub = read_public_key()
    assert pub is not None
    st["tokens"].append({"id": "a"})
    vi.save_agent_state(st, "pw-12345678")
    assert stat.S_IMODE(agent_state_path().stat().st_mode) == 0o600
    assert not list(agent_state_path().parent.glob("*.tmp"))
    assert vi.load_agent_state("pw-12345678")["tokens"] == [{"id": "a"}]
    with pytest.raises(Exception):
        vi.load_agent_state("wrong-password")
    assert read_public_key() == pub  # failed load never regenerates keys


def test_load_rejects_legacy_version_without_saving(vi_home):
    import base64
    import vault_invaders as vi
    vi.ensure_agent_dir()
    agent_state_path().write_bytes(base64.b64encode(b"\x01" + os.urandom(64)))
    with pytest.raises(ValueError):
        vi.load_agent_state("pw-12345678")


def test_make_index_includes_agent_access():
    import vault_invaders as vi
    assert vi.VaultApp._make_index({"system": "s", "agent_access": True})["agent_access"] is True
    assert vi.VaultApp._make_index({"system": "s"})["agent_access"] is False


def test_toggle_agent_access():
    import vault_invaders as vi
    f = {}
    assert vi.toggle_agent_access(f) is True and f["agent_access"] is True
    assert vi.toggle_agent_access(f) is False


def test_conftest_sets_home_at_import():
    assert os.environ.get("VAULT_INVADERS_HOME")


def test_symlinked_home_refused(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)
    env = dict(os.environ, VAULT_INVADERS_HOME=str(link))
    r = subprocess.run([sys.executable, "-c", "import vault_invaders"], cwd=ROOT,
                       env=env, capture_output=True, text=True)
    assert r.returncode != 0
    assert "symlink" in r.stderr


def _app(vi, vi_home, monkeypatch, pw="old-password"):
    vi_home.mkdir(mode=0o700, exist_ok=True)
    monkeypatch.setattr(vi, "get_vault_path", lambda: vi_home / "v.enc")
    app = vi.VaultApp.__new__(vi.VaultApp)
    app._agent_state_cache = None
    app.entries = []
    app.cfg_error = ""
    app.toast_msg = ""
    app.cfg_mode = "change_pw"
    app._init_secure_storage([{"system": "s", "username": "u", "password": "p", "agent_access": True}], pw)
    vi.save_vault(app._decrypt_all(), pw)
    app.agent_state()["tokens"].append({"id": "t"})
    app.persist_agent_state()
    return app


def test_apply_change_pw_reencrypts_agent_state(vi_home, monkeypatch):
    import vault_invaders as vi
    app = _app(vi, vi_home, monkeypatch)
    app.cfg_pw_fields = {"current": "old-password", "new": "new-password", "confirm": "new-password"}
    app._apply_change_pw()
    assert app.cfg_error == ""
    assert vi.load_agent_state("new-password")["tokens"] == [{"id": "t"}]
    assert vi.load_vault_data("new-password")[0]["agent_access"] is True
    with pytest.raises(Exception):
        vi.load_agent_state("old-password")
    app._secure_cleanup()
    assert app._agent_state_cache is None


def test_apply_change_pw_aborts_if_agent_state_fails(vi_home, monkeypatch):
    import vault_invaders as vi
    app = _app(vi, vi_home, monkeypatch)
    app.cfg_pw_fields = {"current": "old-password", "new": "new-password", "confirm": "new-password"}

    def boom(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(vi, "save_agent_state", boom)
    app._apply_change_pw()
    assert app.cfg_error
    assert app.master_pw == "old-password"
    assert vi.load_vault_data("old-password")
    assert vi.load_agent_state("old-password")["tokens"] == [{"id": "t"}]


def test_form_space_toggles_agent_access_and_not_text(vi_home):
    import vault_invaders as vi
    app = vi.VaultApp.__new__(vi.VaultApp)
    app.form = {"agent_access": False}
    app.form_fields = ["system", "agent_access"]
    app.form_field = 1
    app._tag_custom_mode = False
    app.handle_form_input(ord(" "))
    assert app.form["agent_access"] is True
    app.handle_form_input(ord("x"))
    assert app.form["agent_access"] is True
    app.handle_form_input(vi.curses.KEY_LEFT)
    assert app.form["agent_access"] is False
    app.handle_form_input(vi.curses.KEY_RIGHT)
    assert app.form["agent_access"] is True


def test_form_enter_on_agent_access_saves_not_toggles(vi_home):
    import vault_invaders as vi
    app = vi.VaultApp.__new__(vi.VaultApp)
    app.form = {"agent_access": True}
    app.form_fields = ["system", "agent_access"]
    app.form_field = 1
    app._tag_custom_mode = False
    saved = []
    app._save_form = lambda: saved.append(dict(app.form))
    app.handle_form_input(ord("\n"))
    assert app.form["agent_access"] is True
    assert saved == [{"agent_access": True}]


def test_change_pw_vault_save_fails_rollback_ok(vi_home, monkeypatch):
    import vault_invaders as vi
    app = _app(vi, vi_home, monkeypatch)
    app.cfg_pw_fields = {"current": "old-password", "new": "new-password", "confirm": "new-password"}

    def boom(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(vi, "save_vault", boom)
    app._apply_change_pw()
    assert app.cfg_error == "VAULT SAVE FAILED"
    assert app.master_pw == "old-password"
    assert vi.load_agent_state("old-password")["tokens"] == [{"id": "t"}]
    assert vi.load_vault_data("old-password")


def test_change_pw_vault_save_and_rollback_fail(vi_home, monkeypatch):
    import vault_invaders as vi
    app = _app(vi, vi_home, monkeypatch)
    app.cfg_pw_fields = {"current": "old-password", "new": "new-password", "confirm": "new-password"}
    real = vi.save_agent_state

    def flaky(state, pw):
        if pw == "old-password":
            raise OSError("rollback fails")
        return real(state, pw)
    monkeypatch.setattr(vi, "save_agent_state", flaky)

    def boom(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(vi, "save_vault", boom)
    app._apply_change_pw()
    assert "AGENT STATE ON NEW PW" in app.cfg_error
    assert app._agent_state_cache is not None
    assert app.master_pw == "old-password"
