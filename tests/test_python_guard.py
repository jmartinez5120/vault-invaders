"""Entry scripts refuse old interpreters with a friendly message, before any
vi_agent import (vi_agent uses 3.10+ syntax at runtime)."""
import ast
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
MSG = "Vault Invaders now needs Python 3.10+. Re-run install.sh to rebuild its virtualenv."

# Run the script with the interpreter reporting 3.9; any vi_agent import is a failure.
_SIM_OLD = r"""
import runpy, sys
sys.version_info = (3, 9, 6, "final", 0)
try:
    runpy.run_path(sys.argv[1], run_name="__main__")
except SystemExit as e:
    print("VI_AGENT_IMPORTED" if any(m.startswith("vi_agent") for m in sys.modules) else "CLEAN",
          file=sys.stderr)
    raise
"""

# Block `cryptography`: the friendly hint must come before vi_agent (which needs it).
_NO_CRYPTO = r"""
import runpy, sys
sys.modules["cryptography"] = None
runpy.run_path(sys.argv[1], run_name="__main__")
"""


@pytest.mark.parametrize("script", ["vault_invaders.py", "vault_agent.py"])
def test_entry_scripts_parse_as_python_39(script):
    ast.parse((ROOT / script).read_text(), feature_version=(3, 9))


@pytest.mark.parametrize("script", ["vault_invaders.py", "vault_agent.py"])
def test_old_python_gets_friendly_message(script, vi_home):
    r = subprocess.run([sys.executable, "-c", _SIM_OLD, str(ROOT / script)], cwd=ROOT,
                       env=dict(os.environ), capture_output=True, text=True, timeout=30)
    assert r.returncode == 1
    assert MSG in r.stderr and "CLEAN" in r.stderr


def test_missing_cryptography_gets_install_hint(vi_home):
    r = subprocess.run([sys.executable, "-c", _NO_CRYPTO, str(ROOT / "vault_invaders.py")],
                       cwd=ROOT, env=dict(os.environ), capture_output=True, text=True,
                       timeout=30)
    assert r.returncode == 1
    assert "pip3 install cryptography" in r.stdout + r.stderr
    assert "Traceback" not in r.stderr


# An install whose virtualenv still has cryptography < 51 (no ML-KEM).
_NO_MLKEM = r"""
import runpy, sys
sys.modules["cryptography.hazmat.primitives.asymmetric.mlkem"] = None
runpy.run_path(sys.argv[1], run_name="__main__")
"""
MLKEM_MSG = "Vault Invaders needs cryptography 51 or newer (for ML-KEM). Re-run install.sh to upgrade its virtualenv."


@pytest.mark.parametrize("script", ["vault_invaders.py", "vault_agent.py"])
def test_old_cryptography_gets_upgrade_hint(script, vi_home):
    r = subprocess.run([sys.executable, "-c", _NO_MLKEM, str(ROOT / script)], cwd=ROOT,
                       env=dict(os.environ), capture_output=True, text=True, timeout=30,
                       stdin=subprocess.DEVNULL)
    assert r.returncode == 1
    assert MLKEM_MSG in r.stderr and "Traceback" not in r.stderr
