# Security Policy

Vault Invaders stores passwords. Security reports are the most valuable contribution you can make,
and they are handled before anything else.

## Reporting a vulnerability

**Do not open a public issue, discussion or pull request for a security problem.**

Report it privately through GitHub's private vulnerability reporting:

1. Go to the repository's **Security** tab.
2. Choose **Report a vulnerability**.
3. Describe the issue, the affected version (`VERSION` file or release name), and steps to
   reproduce. A proof of concept helps, but is not required.

You can expect:

- an acknowledgement within **7 days**;
- an assessment (accepted, needs more information, or not a vulnerability) within **14 days**;
- a fix or mitigation plan for accepted reports, and credit in the advisory and `CHANGELOG.md`
  unless you prefer to stay anonymous.

Please give a reasonable window (normally up to 90 days) to release a fix before disclosing
publicly. This is a volunteer project with no bug bounty.

## Supported versions

Only the latest release and the `main` branch receive security fixes.

| Version | Supported |
|---|---|
| latest release / `main` | yes |
| anything older | no: please upgrade |

## Scope

In scope, for example:

- recovering vault, agent state, token bundle or audit log contents without the master password
  or the token;
- weaknesses in key derivation, encryption, nonce handling or authentication of the vault files;
- secrets leaking to disk, logs, the clipboard after its timeout, child processes, or an AI agent
  in ways the README says cannot happen;
- bypassing Agent Access controls: approval, entry scoping, the program allowlist, rate limits,
  token expiry or revocation, or audit log tamper detection;
- path, symlink or permission problems around `~/.vault_invaders*`.

Out of scope, as described in the README's **Threat model**:

- an attacker who already runs code as your OS user, or has root;
- an AI agent that has its own unsandboxed shell or filesystem access as your user;
- an attacker who holds both a token and its bundle file (documented limitation);
- programs you put on a token's allowlist doing what they are able to do with their arguments;
- brute-forcing a weak master password.

If you are unsure whether something is in scope, report it anyway.

## Security design, briefly

- **Vault:** Argon2id (256 MB) → SHAKE-256 key expansion → AES-256-GCM, then ChaCha20-Poly1305.
- **Audit log:** hybrid X25519 + ML-KEM-1024 sealing, hash-chained.
- **No network access.** The MCP server talks over stdio and a local Unix socket only.

See [README.md](README.md) for the full encryption stack, the post-quantum status of each part,
and the Agent Access threat model.

## No independent audit

Vault Invaders has **not** been independently audited. It is built on well-reviewed primitives
from [`cryptography`](https://cryptography.io) and [`argon2-cffi`](https://argon2-cffi.readthedocs.io),
but the way they are combined has only been reviewed by its authors. Weigh that before you trust
it with high-value secrets.
