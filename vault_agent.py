#!/usr/bin/env python3
"""Vault Invaders MCP server for AI agents (stdio). See README, Agent Access."""
import os
import sys

if sys.version_info < (3, 10):
    print("Vault Invaders now needs Python 3.10+. Re-run install.sh to rebuild its virtualenv.",
          file=sys.stderr)
    sys.exit(1)

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

if __name__ == "__main__":
    from vi_agent.server import main
    main()
