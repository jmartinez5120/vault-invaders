#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 John Robert Martinez
"""Vault Invaders MCP server for AI agents (stdio). See README, Agent Access."""
import os
import sys

if sys.version_info < (3, 10):
    print("Vault Invaders now needs Python 3.10+. Re-run install.sh to rebuild its virtualenv.",
          file=sys.stderr)
    sys.exit(1)

try:  # the audit log needs ML-KEM (cryptography 51+); older virtualenvs must upgrade
    import cryptography.hazmat.primitives.asymmetric.mlkem  # noqa: F401
except ImportError:
    print("Vault Invaders needs cryptography 51 or newer (for ML-KEM). Re-run install.sh to upgrade its virtualenv.", file=sys.stderr)
    sys.exit(1)

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

if __name__ == "__main__":
    from vi_agent.server import main
    main()
