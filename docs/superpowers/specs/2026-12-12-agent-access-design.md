# Agent Access for Vault Invaders: Design

Date: 2026-12-12
Status: Approved 2026-12-12

## Intent

Let AI agents (Claude Code, Cursor, Agent SDK apps, anything that speaks MCP) use
credentials stored in Vault Invaders without weakening the vault. The user chooses how
agents get access, and can always see what any agent has accessed.

Two access modes, each enabled independently in settings:

- **Interactive**: the user is at the keyboard. The vault is unlocked in the TUI and
  every agent request needs approval in the TUI.
- **Unattended**: no human is present. The user issues a scoped, expiring token in
  advance. The agent can reach only the entries the user marked for agent access.

Both modes write every request (allowed or denied) to an **audit trail**, viewable
in a new AUDIT tab in the TUI.

## Goals

- Agents reach credentials through a local MCP server over stdio. No network listener.
- By default the model never sees secret values: the main tool injects the secret into a
  child process's environment and redacts it from the output.
- Interactive mode: per-request approval (allow once / allow for session / deny).
- Unattended mode: least privilege. The unattended process never holds the master
  password, the master key, or any entry not marked for agent access.
- Audit trail: append-only, tamper-evident (hash chain), and unreadable by the agent
  process that writes to it.
- The user can revoke any token or session grant from the TUI.

## Threat model (decided by the user)

**In scope:** an agent that uses only the vault's MCP tools but has been manipulated
(prompt injection from a web page, file, issue, etc.) into requesting credentials or
running harmful commands with them. Approval, scoping, the command allowlist, redaction,
rate limits and the audit trail all target this.

**Out of scope, but documented with a mitigation:** an agent that also has its own shell
or filesystem access as the same OS user. It could read the token and bundle directly,
edit the config, or truncate the audit log. The README's Agent Access section gives a
ready-to-paste sandbox config for Claude Code that denies reads and writes to
`~/.vault_invaders/`, `~/.vault_invaders.conf` and `~/.vault_invaders.enc`, says
plainly that the protections above assume such a sandbox (or an agent without shell
access), and recommends running unattended agents under a sandbox or container. Full
OS-level separation (separate user, keychain ACLs) is not part of this project.

## Non-goals

- Remote agents or network access of any kind (the README promises "fully offline").
- Agents creating, editing or deleting entries. Access is read-only.
- Protection from malware running as the same OS user. Out of scope; documented as such.
- Hardware-backed keys (Secure Enclave / Touch ID). Possible later.
- Multi-user or shared vaults.

## Anti-goals (would count as failure even if it works)

- Any path that decrypts the main vault without the master password.
- Secret values written to the audit log, config, or any plaintext file.
- Agent access turned on by default, or turned on without the user doing it explicitly.
- Bulk retrieval: no tool returns many secret values at once.

## Constraints (from the current code)

- Single file `vault_invaders.py` (~2,600 lines), curses. **The minimum Python version
  goes up from 3.8 to 3.10** (decided by the user), because the `mcp` SDK requires it. Dependencies:
  `cryptography`, `argon2-cffi`.
- Main vault: one blob, Argon2id (256 MB) → SHAKE-256 → AES-256-GCM + ChaCha20-Poly1305.
  The plaintext is a JSON **list of entry dicts**. Opening it costs about a second,
  so per-request unlocks aren't practical.
- While the vault is unlocked, `VaultApp` keeps each entry encrypted in memory under a
  session key (`_encrypted_entries`, `_decrypt_entry`), with a plaintext index
  (`_entry_index`: system, username, env, favorite, tag).
- The main loop polls `getch()` with a 150 ms timeout, so a background thread can queue
  requests for the UI to handle.
- Entries have a **single** `tag` field used for display. It must not double as the
  agent-access marker.
- Config is a JSON file at `~/.vault_invaders.conf` (0600) and is not authenticated.
- Auto-lock exists (`auto_lock`, default 120 s).

## Approaches considered

1. **TUI as server.** The TUI listens on a local socket and a thin MCP shim forwards
   requests. Simple, but unattended use means leaving the whole vault unlocked
   indefinitely: anyone who reaches the socket gets every entry.
2. **Separate background service holding the vault.** Cleanest structure, but a large
   rewrite, and an always-unlocked process holds everything.
3. **Hybrid (chosen).** Interactive mode works as in (1) while the TUI is open. Unattended
   mode uses a separate **scoped bundle** that holds only flagged entries and is encrypted
   under a per-token key. The unattended process can open only that bundle.

The user chose 3: it is the only option where an unattended compromise is limited to
the flagged entries until the token expires, and it needs no rewrite.

## Design

### Components

```
 Agent (Claude Code etc.)
     │ stdio (MCP)
     ▼
 vault_agent.py  ──(interactive)──►  Unix socket ──► VaultApp (TUI) ──► approval modal
     │
     └──(unattended)──► ~/.vault_invaders/agents/<token_id>.bundle (scoped, expiring)
     │
     └──► ~/.vault_invaders/audit.log  (append-only, sealed to audit public key)
```

- `vault_invaders.py`: gains a socket listener thread, the approval modal, a per-entry
  agent-access flag, token management in CONFIG, and the AUDIT tab.
- `vault_agent.py` (new): the MCP stdio server, built on the official `mcp` Python SDK.
  The release workflow and `install.sh` must ship `vault_agent.py` alongside
  `vault_invaders.py`.
- Shared crypto/audit helpers sit wherever the builder thinks best (a small shared module
  is fine).

### Settings (CONFIG tab → new "Agent Access" item)

| Setting | Default | Meaning |
|---|---|---|
| Interactive mode | off | TUI listens for agent requests while unlocked |
| Unattended mode | off | Tokens/bundles may be issued and served |
| Allow raw reveal | off | Enables the `get_secret` tool (returns the value to the model) |
| Rate limit | 10 req/min per client | Requests over the limit are auto-denied and shown as a toast |
| Approval timeout | 60 s | An unanswered approval request is denied |
| Restrict commands | on | New unattended tokens must list allowed programs (see below). Off = new tokens may run any command; the issue screen shows a red warning and the token is marked "unrestricted" in the token list and the audit trail |
| Default allowed programs | empty | Pre-fills the allowlist on the issue-token screen |

**Where the rules are enforced (my call):** interactive-mode settings are read only by the
TUI, which does the enforcing, so editing the config cannot get past the approval modal.
For unattended mode, each token's policy (raw reveal allowed, rate limit, entries, expiry)
(raw reveal, rate limit, entries, expiry, and the command allowlist or "unrestricted")
is **frozen into the bundle's authenticated header when the token is issued**.
`vault_agent.py` enforces the header and never the config file. Turning unattended mode
off in the TUI revokes (deletes) every outstanding bundle. Turning raw reveal off later
does not change tokens already issued, and the token list shows each token's policy.

### Per-entry agent flag

New entry field `agent_access: bool` (default false), editable in the entry form and
shown as a marker in the list. Separate from `tag` (my call, because an entry has only
one tag). Only flagged entries can go into unattended bundles. In interactive mode any
entry can be requested, but every request still needs approval.

### MCP tools

| Tool | Returns | Notes |
|---|---|---|
| `list_credentials(query?)` | system, username, env, tag of reachable entries | No secrets. Interactive: all entries, no approval needed, but audited. Unattended: bundle entries only. |
| `run_with_secret(entry, command, env)` | exit code, stdout, stderr (redacted) | `env` maps env-var names to entry fields, e.g. `{"PGPASSWORD": "password"}`. The secret goes into the child process's environment only. Any occurrence of the secret values in the output is replaced with `[REDACTED]`. This catches accidental leaks only; the allowlist is the real control. `command` is an argv list, never a shell string. Unattended: `argv[0]` must pass the token's allowlist. |
| `get_secret(entry, field)` | the field value | Exists only when "Allow raw reveal" is on. Approval modal marks it in red. |

`entry` is identified by the `system` + `username` pair as shown in `list_credentials`.
If several entries match, the tool returns an error listing them, and the agent must
be more specific.

### Interactive mode

- The socket lives in a directory created with mode 0700, `~/.vault_invaders/` (new; the
  existing dotfiles stay where they are). Socket file mode 0600.
- On every connection, check the peer's UID (`SO_PEERCRED` on Linux, `getpeereid`/
  `LOCAL_PEERCRED` on macOS) and reject any other user.
- The listener runs only while the vault is unlocked and interactive mode is on. On lock
  or quit: stop listening, delete the socket file, drop all session grants.
- A request goes onto a queue. The main loop shows a modal over the current screen:

  ```
  ╔═ AGENT REQUEST ═══════════════════════════════════╗
  ║ claude-code (pid 4821) wants:                      ║
  ║   run_with_secret  postgres / admin  [PROD]        ║
  ║   $ psql -h db.local -c "select 1"                 ║
  ║                                                    ║
  ║ [1] Allow once  [2] Allow for session  [3] Deny   ║
  ╚════════════════════════════════════════ 54s ══════╝
  ```

- "Allow for session" covers this entry + this client connection + this tool + the
  **same resolved program** (`argv[0]`) until lock. A different program asks again.
  For `run_with_secret` it still shows a non-blocking toast for every command run.
- After approval, the TUI decrypts the entry and sends only the requested fields over the
  socket. The MCP server (not the TUI) runs the command.
- Agent activity counts as activity for auto-lock? **No.** Only user keystrokes reset the
  timer (my call: an agent must not be able to keep the vault open).

### Unattended mode

- CONFIG → Agent Access → **Issue token**: name (e.g. "trading-bot"), expiry
  (1 h / 8 h / 24 h / 7 d / 30 d), entries = all currently flagged entries (shown for
  confirmation).
- **Allowed programs** (when "Restrict commands" is on): a list of program names or
  absolute paths, e.g. `psql`, `aws`, `/usr/bin/curl`. `vault_agent.py` resolves
  `argv[0]` to an absolute path (PATH lookup + `realpath`) and requires it to match an
  entry, which is itself resolved when the token is issued. Shells and interpreters (`sh`, `bash`, `zsh`,
  `fish`, `python*`, `node`, `perl`, `ruby`, `osascript`, `env`, `xargs`) are refused
  unless the user adds them explicitly, and adding one shows a warning that it removes
  the restriction in practice.
- Issuing does the following:
  1. Generates a 32-byte random token, shown **once** as a string the user pastes into
     the agent's MCP config (env var `VAULT_INVADERS_TOKEN`).
  2. Derives the bundle key from the token with HKDF-SHA256 (the token is already high
     entropy, so no Argon2 is needed).
  3. Writes `~/.vault_invaders/agents/<token_id>.bundle` (0600): version, token_id,
     name, created, expires, entries. Encrypted with AES-256-GCM + ChaCha20-Poly1305
     to match the vault's layering, with the metadata header as AAD.
  4. Records the token metadata (id, name, expiry, entry list; no secret) in a registry
     the AUDIT tab reads.
- The bundle is a **snapshot**: later edits to entries are not reflected until a new token
  is issued (my call: explicit, and it avoids storing bundle keys anywhere).
- `vault_agent.py` in unattended mode refuses to serve once `now > expires`, deletes the
  expired bundle, and logs it.
- **Revoke** (AUDIT tab) deletes the bundle file and marks the token revoked.
- **Stated limitation (goes in the README):** someone who has *both* the token and a
  copy of the bundle can decrypt it offline whatever the expiry. Expiry and revocation
  stop the honest server, not an attacker who already has both. If a token leaks,
  rotate the real credentials it covered. The AUDIT tab shows which entries those are.
- When both modes are on and the TUI is unlocked, `vault_agent.py` prefers the
  interactive socket. Otherwise it uses the token, if one is set.

### Audit trail

- File `~/.vault_invaders/audit.log` (0600), one JSON record per line. Appends are
  serialized with `fcntl.flock`, because the TUI and several MCP processes may write.
- Record contents (encrypted): timestamp, mode (interactive/unattended), client name
  (self-reported by the MCP `initialize` call, labeled as unverified in the UI),
  client pid, token_id, tool, entry system/username/env, command argv (for
  `run_with_secret`), decision (allowed-once / allowed-session / denied /
  timeout / rate-limited / expired / locked), exit code. **Never secret values.**
- **Write-only for agents:** each record is sealed to an X25519 audit public key
  (ephemeral X25519 → HKDF → ChaCha20-Poly1305; all from `cryptography`, no new
  dependency). The public key is in plaintext beside the log. The private key is protected
  by the master password, so only the unlocked TUI can read the log.
- **Tamper-evident:** each line carries `prev = SHA-256(previous line)`. The AUDIT tab
  verifies the chain on load and flags the first broken link. The TUI saves the last
  verified head hash and line count. A shorter or different log on the next open is
  flagged as "log truncated or replaced." (This saved head is in unauthenticated config,
  so it is a tripwire, not a guarantee.)
- **AUDIT tab** (new top-level tab):
  - Event list, newest first: time, agent, entry, tool, decision, colored by decision.
  - Filters: agent, entry, decision, mode.
  - Detail view: full record including the command.
  - "Tokens" panel: active/expired/revoked tokens with their entries; Revoke action.
  - "Sessions" panel: current interactive session grants; Revoke action.
  - Summary line: "3 agents · 41 requests today · 2 denied."

### Install and setup

- New dependency: `mcp`, installed into the existing virtualenv.
- `install.sh` picks a Python that's 3.10 or newer (prefer `/opt/homebrew/bin/python3`, then
  `python3` on PATH) and stops with a clear message if none is found. On a clean Mac,
  `/usr/bin/python3` is 3.9 and must be rejected.
- `.github/workflows/release.yml` ships `vault_agent.py`.
- README: minimum Python goes to 3.10.
- README gains an "Agent Access" section: enabling the modes, the Claude Code command
  (`claude mcp add vault-invaders -- <venv>/bin/python <repo>/vault_agent.py`), how to
  pass the token for unattended use, and the threat model and limitations above.

## Amendments (2026-12-13)

Changes made after the original design, on the same branch:

- **Tokens can be edited in place.** Selecting an active token under ACTIVE TOKENS opens the
  issue form pre-filled; saving rewrites the bundle with the same token id and secret, so the
  agent's config does not change. To allow this, the token registry keeps each live token's
  string inside the agent state, which is encrypted with the master password, and drops it on
  revoke. This replaces "no secret" in the registry (step 4 of issuing above): anyone with the
  master password and the agent state can recover live tokens. The policy is still frozen into
  the bundle's authenticated header; an edit writes a new header. The rewrite is all or nothing:
  the new bundle is written to a temp file, an `updated` audit record is appended, and only then
  is the file swapped in. Tokens issued before this change cannot be edited.
- **Unlimited rate limit.** Rate limit choices are 5, 10, 30, 60 or unlimited, stored as 0. An
  older server reading a bundle with 0 denies every request (fails closed). The unattended
  server refreshes a token's limit from the bundle on every request, so an edit applies at once.
- **Credentials are ALL or SELECTED.** The issue form chooses either every AI-enabled entry or a
  set ticked in a pop-up, with a second pop-up (`I`) showing all fields of an entry, password
  masked, and marking the fields never copied into a bundle.
- **Approval modal escapes non-ASCII.** Client name, program and argv are shown with every
  non-ASCII character as `\uXXXX`, so the "does the whole command fit" check that gates
  [1]/[2] behind the [V] full view measures what the terminal actually draws.

- **Post-quantum audit log.** Records are sealed with a hybrid of X25519 and ML-KEM-1024
  (`cryptography` raised to 51.0.1): both shared secrets feed HKDF, so a record stays secret
  while either algorithm holds. New record version `v: 2`; `v: 1` (X25519 only) stays readable
  because the upgrade keeps the X25519 half and adds an ML-KEM seed (private key 32 → 96 bytes,
  `audit.pub` 32 → 1600 bytes). The TUI saves the upgraded key before switching `audit.pub`,
  so nothing is ever sealed to a key that was not saved.

## Left to the builder

- Module layout (one new file vs. a small package), as long as `vault_invaders.py` still
  runs on its own when agent mode is off.
- Where the audit private key and the token registry are stored, provided the private key
  is only reachable with the master password, never appears in the entry list, search or
  exports, and the main vault format stays backward compatible (old vaults open; old
  builds can still open vaults written by this one, or the version byte is bumped with
  a clear migration).
- Exact socket wire format (length-prefixed JSON is fine).
- Redaction details (e.g. also redacting base64/URL-encoded forms of the secret).
- Modal and tab layout details, keeping to the current theme system and mouse zones.
- Tests: the repo has none today. Add pytest coverage at least for bundle encrypt/decrypt
  and expiry, allowlist resolution (including symlinks and PATH tricks), audit sealing and chain verification, redaction, peer-UID rejection, and
  the rate limiter.
