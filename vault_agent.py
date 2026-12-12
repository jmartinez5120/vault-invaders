#!/usr/bin/env python3
"""Vault Invaders MCP server for AI agents (stdio). See README, Agent Access."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

if __name__ == "__main__":
    from vi_agent.server import main
    main()
