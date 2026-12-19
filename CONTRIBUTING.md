# Contributing to Vault Invaders

Thanks for your interest. Bug reports, fixes, documentation and reviews of the security design are
all welcome.

> **Found a security problem?** Do not open an issue. Follow [SECURITY.md](SECURITY.md).

## Ground rules

- By contributing, you agree that your contribution is licensed under the project's
  [MIT License](LICENSE), and that you have the right to submit it.
- Be respectful: this project follows the [Code of Conduct](CODE_OF_CONDUCT.md).
- For anything larger than a small fix, open an issue first so we can agree on the approach before
  you invest time in it.

## Development setup

Requirements: Python 3.10+, macOS or Linux.

```bash
git clone https://github.com/jmartinez5120/vault-invaders.git
cd vault-invaders
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python3 vault_invaders.py
```

To keep your real vault out of the way while developing, set `VAULT_INVADERS_HOME` to a scratch
directory. The vault, config, lockout file and all agent files then live there instead of in
`~/.vault_invaders*`:

```bash
VAULT_INVADERS_HOME=/tmp/vi-dev .venv/bin/python3 vault_invaders.py
```

The test suite sets the same variable to a fresh temporary directory for every test, so running it
never touches your real vault.

## Running the tests

```bash
.venv/bin/python -m pytest
```

All tests must pass before a pull request is merged. Add tests for every bug fix and every new
behavior, especially anything under `vi_agent/` or anything that touches encryption, file
permissions or the audit log.

## Project layout

| Path | What it is |
|---|---|
| `vault_invaders.py` | The TUI and the vault format (curses, single file). |
| `vault_agent.py` | Entry point of the MCP server used by AI agents. |
| `vi_agent/` | Agent Access: tokens, bundles, allowlist, runner, IPC, audit log, MCP server. |
| `tests/` | pytest suite. |
| `docs/superpowers/` | Design spec and implementation plan for Agent Access. |
| `docs/assets/` | README art and social preview, with the scripts that generate them (`make_readme_art.py`, standard library only; `make_social_preview.py`, needs Pillow). |
| `install.sh`, `build_release.sh` | macOS installer and local release builder. |

## Changes that need extra care

Security-sensitive changes are reviewed more strictly. Please explain the reasoning in the PR
description when you touch any of these:

- **On-disk formats** (vault, agent state, bundles, audit log). Existing vaults must keep opening.
  Describe how old files are migrated or read.
- **Cryptography.** Use primitives from `cryptography` / `argon2-cffi`; never implement your own.
  Do not reuse nonces or lower the KDF parameters.
- **Agent Access controls** (approval, allowlist, redaction, rate limits, tokens). Update the
  README's threat model and limitations if behavior changes.
- **New dependencies.** Keep them few, pinned to exact versions in `requirements.txt`, and
  MIT-compatible. Add them to [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- **Anything network-related.** The app is offline by design; PRs that add network access will
  most likely be declined.

## Commit messages and pull requests

- Use [Conventional Commits](https://www.conventionalcommits.org/) style, as in the existing
  history: `feat(agent): ...`, `fix(ui): ...`, `docs: ...`.
- Keep each PR focused on one change.
- Add a line under **Unreleased** in [CHANGELOG.md](CHANGELOG.md) for user-visible changes.
- Update the README when you change what a user sees or does.

## Releases (maintainers)

1. Update `VERSION` and move the **Unreleased** notes in `CHANGELOG.md` under the new version.
2. Tag `vX.Y.Z` and push the tag. The `Release` workflow builds the zip and its SHA-256 checksum
   and publishes a GitHub release.
