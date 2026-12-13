#!/bin/bash
# ────────────────────────────────────────────────────────────
#  Vault Invaders — installer for macOS
#  Adds the `invade` command to your .zshrc
# ────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
VAULT_SCRIPT="$SCRIPT_DIR/vault_invaders.py"
VENV_DIR="$SCRIPT_DIR/.venv"
ZSHRC="$HOME/.zshrc"
ALIAS_MARKER="# vault-invaders"
ALIAS_LINE="alias invade='\"$VENV_DIR/bin/python3\" \"$VAULT_SCRIPT\"'  $ALIAS_MARKER"

# ── Preflight checks ───────────────────────────────────────
if [[ ! -f "$VAULT_SCRIPT" ]]; then
  echo "  ERROR: vault_invaders.py not found at $VAULT_SCRIPT"
  exit 1
fi

PYTHON=""
PY_FOUND=""
for candidate in /opt/homebrew/bin/python3 /usr/local/bin/python3 python3; do
  if command -v "$candidate" &>/dev/null; then
    [[ -z "$PY_FOUND" ]] && PY_FOUND="$("$candidate" -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null || true)"
    if "$candidate" -c 'import sys; sys.exit(sys.version_info < (3,10))' 2>/dev/null; then
      PYTHON="$candidate"
      break
    fi
  fi
done

if [[ -z "$PYTHON" ]]; then
  echo "  ERROR: Python 3.10+ required (found ${PY_FOUND:-none}). Install with: brew install python"
  exit 1
fi
echo "  Using $PYTHON"

# ── Create virtual environment ─────────────────────────────
if [[ -x "$VENV_DIR/bin/python3" ]] && ! "$VENV_DIR/bin/python3" -c 'import sys; sys.exit(sys.version_info < (3,10))' 2>/dev/null; then
  echo "  Existing virtual environment is older than Python 3.10; recreating ..."
  rm -rf "$VENV_DIR"
fi

if [[ ! -d "$VENV_DIR" ]]; then
  echo "  Creating virtual environment at $VENV_DIR ..."
  "$PYTHON" -m venv "$VENV_DIR"
fi

echo "  Installing dependencies ..."
"$VENV_DIR/bin/pip" install "cryptography==51.0.1" "argon2-cffi==25.1.0" "mcp==2.3.0"

# ── Install alias ──────────────────────────────────────────
if [[ ! -f "$ZSHRC" ]]; then
  touch "$ZSHRC"
fi

if grep -qF "$ALIAS_MARKER" "$ZSHRC"; then
  sed -i '' "/$ALIAS_MARKER/d" "$ZSHRC"
fi

echo "" >> "$ZSHRC"
echo "$ALIAS_LINE" >> "$ZSHRC"

echo ""
echo "  Done! Added to $ZSHRC:"
echo "    $ALIAS_LINE"
echo ""

# ── Desktop shortcut ─────────────────────────────────────
read -rp "  Create a Desktop shortcut? [y/N] " create_shortcut
if [[ "$create_shortcut" =~ ^[Yy]$ ]]; then
  DESKTOP="$HOME/Desktop"
  APP_NAME="Vault Invaders.command"
  SHORTCUT="$DESKTOP/$APP_NAME"

  cat > "$SHORTCUT" <<SHORTCUTEOF
#!/bin/bash
"$VENV_DIR/bin/python3" "$VAULT_SCRIPT"
SHORTCUTEOF
  chmod +x "$SHORTCUT"

  # Apply icon if .icns exists
  ICON="$SCRIPT_DIR/vault_invaders.icns"
  if [[ -f "$ICON" ]]; then
    # Set custom icon via AppleScript + Finder
    osascript -e "
      use framework \"AppKit\"
      set iconImage to (current application's NSImage's alloc()'s initWithContentsOfFile:\"$ICON\")
      (current application's NSWorkspace's sharedWorkspace()'s setIcon:iconImage forFile:\"$SHORTCUT\" options:0)
    " 2>/dev/null && echo "  Icon applied."
  fi

  echo "  Created: $SHORTCUT"
  echo "  Double-click it to launch Vault Invaders."
  echo ""
fi

echo "  Run 'source ~/.zshrc' or open a new terminal, then type:"
echo "    invade"
echo ""
