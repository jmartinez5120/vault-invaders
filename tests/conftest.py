import atexit
import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest

# Set at import time so importing vault_invaders in any test never computes
# module-level paths from the real home. The vi_home fixture overrides per test.
_IMPORT_BASE = tempfile.mkdtemp(dir="/tmp", prefix="vi")
atexit.register(shutil.rmtree, _IMPORT_BASE, ignore_errors=True)
os.environ["VAULT_INVADERS_HOME"] = str(Path(_IMPORT_BASE) / "home")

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
