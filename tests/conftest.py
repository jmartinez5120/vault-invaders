import shutil
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


@pytest.fixture(autouse=True)
def vi_home(monkeypatch):
    """Point VAULT_INVADERS_HOME at a fresh, not-yet-created dir under a short
    /tmp path (Unix socket paths are limited to 104 bytes on macOS)."""
    base = tempfile.mkdtemp(dir="/tmp", prefix="vi")
    home = Path(base) / "home"
    monkeypatch.setenv("VAULT_INVADERS_HOME", str(home))
    try:
        yield home
    finally:
        shutil.rmtree(base, ignore_errors=True)


@pytest.fixture
def sockdir():
    """A fresh 0700 directory under /tmp, short enough for a Unix socket path."""
    d = Path(tempfile.mkdtemp(dir="/tmp", prefix="vs"))
    d.chmod(0o700)
    try:
        yield d
    finally:
        shutil.rmtree(d, ignore_errors=True)
