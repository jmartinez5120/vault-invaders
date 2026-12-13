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


# ---- upgrading an install's audit key to hybrid X25519 + ML-KEM -----------------

def _legacy_state(vi):
    """Write an agent state + audit.pub as an install from before the hybrid change."""
    import base64
    from cryptography.hazmat.primitives import serialization as s
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from vi_agent import audit
    k = X25519PrivateKey.generate()
    priv = k.private_bytes(s.Encoding.Raw, s.PrivateFormat.Raw, s.NoEncryption())
    audit.write_public_key(k.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw))
    vi.save_agent_state({"audit_private_key": base64.b64encode(priv).decode(), "tokens": [],
                         "audit_head": {"count": 0, "hash": ""}}, "master-pw-1")
    audit.append({"decision": audit.DENIED, "system": "before-upgrade"})
    return priv


def _unlocked(vi, vi_home, monkeypatch):
    vi_home.mkdir(mode=0o700, exist_ok=True)
    monkeypatch.setattr(vi, "CONFIG_PATH", vi_home / "vault_invaders.conf")
    monkeypatch.setattr(vi, "get_vault_path", lambda: vi_home / "v.enc")
    app = vi.VaultApp(None)
    app._init_secure_storage([], "master-pw-1")
    return app


def test_unlock_upgrades_legacy_audit_key_and_keeps_old_records(vi_home, monkeypatch):
    import base64
    import vault_invaders as vi
    from vi_agent import audit
    old = _legacy_state(vi)
    app = _unlocked(vi, vi_home, monkeypatch)
    st = app.agent_state()
    new = base64.b64decode(st["audit_private_key"])
    assert len(new) == 96 and new[:32] == old
    on_disk = base64.b64decode(vi.load_agent_state("master-pw-1")["audit_private_key"])
    assert on_disk == new                                     # persisted
    assert read_public_key() == audit.public_key_for(new)     # agents now seal hybrid
    audit.append({"decision": audit.DENIED, "system": "after-upgrade"})
    r = audit.read_all(new)
    assert [x["system"] for x in r.records] == ["before-upgrade", "after-upgrade"]
    assert r.broken_at is None


def test_upgrade_not_persisted_keeps_legacy_key(vi_home, monkeypatch):
    """If the upgraded key cannot be saved, nothing may be sealed to it:
    the in-memory key and audit.pub stay as they were."""
    import base64
    import vault_invaders as vi
    old = _legacy_state(vi)
    old_pub = read_public_key()
    app = _unlocked(vi, vi_home, monkeypatch)

    def fail(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(vi, "save_agent_state", fail)
    st = app.agent_state()
    assert base64.b64decode(st["audit_private_key"]) == old
    assert read_public_key() == old_pub


def test_missing_audit_pub_is_rewritten_from_the_state(vi_home, monkeypatch):
    import vault_invaders as vi
    from vi_agent import audit
    from vi_agent.paths import audit_pub_path
    app = _unlocked(vi, vi_home, monkeypatch)
    st = app.agent_state(); app.persist_agent_state()
    import base64
    want = audit.public_key_for(base64.b64decode(st["audit_private_key"]))
    audit_pub_path().unlink()
    app2 = _unlocked(vi, vi_home, monkeypatch)
    app2.agent_state()
    assert read_public_key() == want
