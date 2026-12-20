# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/). Before 1.0, minor versions may change on-disk formats or
behavior, always with migration of existing vaults.

## [Unreleased]

## [0.6.0] - 2026-12-20

### Added
- Recommendation in the README not to share PROD credentials with AI agents; the examples
  now use a staging database.
- **Agent Access** (opt-in, off by default): AI agents use vault credentials through a local MCP
  stdio server (`vault_agent.py`).
  - Interactive mode: per-request approval modal (allow once, allow for session, deny, lock), with
    a full-command view (`[V]`) and escaping of non-ASCII characters.
  - Unattended mode: scoped, expiring tokens with their own policy. You choose the credentials (ALL
    or SELECTED), an optional program allowlist, the rate limit (including unlimited) and raw
    reveal. Tokens can be edited in place without changing the token string.
  - `run_with_secret` injects secrets into a child process's environment and redacts them from its
    output. `get_secret` exists only when raw reveal is on.
  - Encrypted, hash-chained audit log sealed with hybrid **X25519 + ML-KEM-1024**, and an AUDIT tab
    with filters, token revocation and session revocation.
- Notes editor: paste in and copy out.
- Password field show/hide toggle (Ctrl+T).
- Open-source project documents: SECURITY, CONTRIBUTING, CODE_OF_CONDUCT, THIRD_PARTY_NOTICES,
  issue and PR templates, SPDX license headers.
- Animated README hero, badge row, TUI demo and "Built for agents" diagram (SVG), and a social preview image.

### Changed
- Python 3.10 or newer is now required.
- `cryptography` upgraded to 51.0.1; runtime dependencies are now pinned in `requirements.txt`.

### Fixed
- The password field no longer intercepts `g` while typing.
- Tab stays inside the screen being configured.

## [0.5.0] - 2026-04-08
### Added
- Themes, password generator, strength meter, favorites, tags, URL copy.

## [0.4.0] - 2026-04-08
### Added
- Configurable auto-lock.
### Changed
- Memory hardening; entries are decrypted on demand.

## [0.3.0] - 2026-04-07
### Added
- Encrypted export and import, erase all, inactivity timer, desktop icon.

## [0.2.1] - 2026-04-07
### Changed
- Better tab navigation and credential highlighting.

## [0.2.0] - 2026-04-07
### Added
- Notes editor, UX improvements, comprehensive README.
### Fixed
- Search.

## [0.1.0] - 2026-04-07
### Added
- Initial release: encrypted vault, macOS installer, security hardening, release distribution
  with SHA-256 checksums.

[Unreleased]: https://github.com/jmartinez5120/vault-invaders/compare/v0.6.0...HEAD
[0.6.0]: https://github.com/jmartinez5120/vault-invaders/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/jmartinez5120/vault-invaders/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/jmartinez5120/vault-invaders/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/jmartinez5120/vault-invaders/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/jmartinez5120/vault-invaders/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/jmartinez5120/vault-invaders/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/jmartinez5120/vault-invaders/releases/tag/v0.1.0
