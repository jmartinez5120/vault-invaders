import stat

import pytest

from vi_agent.paths import (
    UnsafePathError,
    agent_dir,
    agent_state_path,
    audit_log_path,
    audit_pub_path,
    bundles_dir,
    config_path,
    ensure_agent_dir,
    socket_path,
    write_private,
)


def test_ensure_agent_dir_creates_0700(vi_home):
    d = ensure_agent_dir()
    assert d == vi_home
    assert stat.S_IMODE(d.stat().st_mode) == 0o700
    assert stat.S_IMODE((d / "agents").stat().st_mode) == 0o700


def test_ensure_agent_dir_tightens_existing(vi_home):
    vi_home.mkdir(mode=0o755)
    vi_home.chmod(0o755)
    ensure_agent_dir()
    assert stat.S_IMODE(vi_home.stat().st_mode) == 0o700


def test_ensure_agent_dir_rejects_symlink(vi_home, tmp_path):
    (tmp_path / "real").mkdir()
    vi_home.symlink_to(tmp_path / "real")
    with pytest.raises(UnsafePathError):
        ensure_agent_dir()


def test_ensure_agent_dir_rejects_agents_symlink(vi_home, tmp_path):
    vi_home.mkdir(mode=0o700)
    (tmp_path / "real").mkdir()
    (vi_home / "agents").symlink_to(tmp_path / "real")
    with pytest.raises(UnsafePathError):
        ensure_agent_dir()


def test_write_private_mode_and_no_follow(vi_home, tmp_path):
    ensure_agent_dir()
    p = vi_home / "x"
    write_private(p, b"abc")
    assert p.read_bytes() == b"abc"
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    link = vi_home / "l"
    link.symlink_to(tmp_path / "target")
    with pytest.raises(OSError):
        write_private(link, b"x")


def test_derived_paths(vi_home):
    assert agent_dir() == vi_home
    assert socket_path() == vi_home / "agent.sock"
    assert bundles_dir() == vi_home / "agents"
    assert audit_log_path() == vi_home / "audit.log"
    assert audit_pub_path() == vi_home / "audit.pub"
    assert agent_state_path() == vi_home / "agent_state.enc"
    assert config_path() == vi_home / "vault_invaders.conf"


def test_default_paths_without_env(monkeypatch, tmp_path):
    monkeypatch.delenv("VAULT_INVADERS_HOME")
    monkeypatch.setattr("pathlib.Path.home", classmethod(lambda cls: tmp_path))
    assert agent_dir() == tmp_path / ".vault_invaders"
    assert config_path() == tmp_path / ".vault_invaders.conf"


def test_vault_paths_follow_home(vi_home):
    import importlib

    import vault_invaders

    importlib.reload(vault_invaders)
    assert vault_invaders.CONFIG_PATH == vi_home / "vault_invaders.conf"
    assert vault_invaders.DEFAULT_VAULT == vi_home / "vault_invaders.enc"
    assert vault_invaders.LOCKOUT_PATH == vi_home / "vault_invaders.lock"
    assert stat.S_IMODE(vi_home.stat().st_mode) == 0o700
