<p align="center">
  <img src="docs/assets/hero.svg" width="100%" alt="Vault Invaders: an offline password vault for the terminal. Animated pixel padlock and a data-flow graph from the vault to vault.enc, token bundles, run_with_secret and the audit log.">
</p>

<p align="center">
  <img src="docs/assets/badges.svg" alt="Python 3.10+ · macOS and Linux terminal · AES-256 + ChaCha20 · ML-KEM-1024 · no network · MIT license">
</p>

<p align="center">
  <b>Vault Invaders</b> (<code>invade</code>) is a password manager that lives in your terminal:<br>
  <b>fully offline</b>, layered encryption, an arcade-style UI, and <b>built for AI agents</b>: they use your credentials without ever seeing them.
</p>

<p align="center">
  <a href="#built-for-agents">Built for agents</a> ·
  <a href="#encryption-stack">Encryption</a> ·
  <a href="#features">Features</a> ·
  <a href="#install">Install</a> ·
  <a href="#usage">Usage</a> ·
  <a href="#agent-access">Agent Access</a> ·
  <a href="#security">Security</a> ·
  <a href="#contributing">Contributing</a>
</p>

<p align="center">
  <img src="docs/assets/demo.svg" width="100%" alt="Animated demo of the Vault Invaders terminal UI: browsing entries, revealing and copying a password, then approving an AI agent's run_with_secret request.">
</p>

> **Status:** pre-1.0 and **not independently audited**. It is built on well-reviewed primitives
> (`cryptography`, `argon2-cffi`), but weigh that before trusting it with high-value secrets, and
> keep a backup (Config → Export). Found a vulnerability? See [SECURITY.md](SECURITY.md).

## Built for agents

<p align="center">
  <img src="docs/assets/agents.svg" width="100%" alt="Animated diagram: an AI agent calls run_with_secret with only an entry name and a field name; Vault Invaders checks approval, the program allowlist and the rate limit and seals an audit record; the secret goes only into the child process's environment; the output comes back to the agent with the secret replaced by [REDACTED].">
</p>

Giving an AI agent a password usually means pasting it into the chat, where it stays in the model's
context, logs and transcripts. Vault Invaders gives agents a safer path, through a local
[MCP](https://modelcontextprotocol.io) server:

- **The model gets results, never the secret.** The agent calls `run_with_secret` with an entry
  name and a mapping such as `{"PGPASSWORD": "password"}`, which names a *field*, not a value. The
  vault puts the secret only into the environment of the child process it starts. The agent gets
  back the exit code and output, with the secret replaced by `[REDACTED]` (plain, base64 and
  URL-encoded forms).
- **You stay in control.** Every request needs your approval in the TUI. For unattended agents,
  you issue a scoped, expiring token instead, covering only the entries and programs you choose.
- **Bounded and recorded.** Access is read-only and rate-limited. Every request, allowed or
  denied, goes into a hash-chained audit log sealed with X25519 + ML-KEM-1024.
- **Local only.** The server runs over stdio and opens no network port. It is off until you turn it
  on.

```bash
claude mcp add vault-invaders -- /path/to/vault-invaders/.venv/bin/python /path/to/vault-invaders/vault_agent.py
```

Redaction catches accidental leaks. The real controls are your approval and the token's program
allowlist: an allowed program can still send the secret wherever its arguments point. Read
[Agent Access](#agent-access) and its [threat model](#threat-model) before you turn it on.

> [!WARNING]
> **Recommendation: don't share PROD credentials with AI agents.** Leave entries marked `PROD`
> unflagged, and deny agent requests for them. Give agents `DEV` or `TEST` credentials, or a
> dedicated least-privilege account (a read-only database role, a narrowly scoped API key) that
> you can rotate on its own. If you decide an agent truly needs a production secret, use
> interactive mode, read the command, and allow it once: no session grants, and no tokens.
> Use at your own discretion: you know your systems and how much risk you can accept.

## Encryption Stack

- **Argon2id** key derivation (256 MB memory-hard)
- **SHAKE-256** key expansion (SHA-3 sponge)
- **AES-256-GCM** (layer 1)
- **ChaCha20-Poly1305** (layer 2 - defense in depth)
- **X25519 + ML-KEM-1024** hybrid key exchange for the Agent Access audit log

**Post-quantum status.** The vault, the agent state and agent token bundles use only symmetric
cryptography with 256-bit keys. The best known quantum attack on these (Grover's algorithm) about
halves their effective strength, which leaves roughly 128 bits: still out of reach. The audit log
is the one part that uses public-key cryptography, because agent processes must be able to add
records they cannot read back. Each record is encrypted with a key derived from **both** an
X25519 exchange and an ML-KEM-1024 encapsulation (NIST FIPS 203). A record stays confidential as
long as either one holds, so a future quantum computer that breaks X25519 cannot read logs copied
today. Installs created before this change keep their X25519 key and gain an ML-KEM key the first
time the vault is unlocked: older records stay readable, and new ones are hybrid.

## Features

- Fully offline - no network access, no cloud, no telemetry
- Encrypted vault stored locally with `0600` permissions
- Clipboard auto-clear after 15 seconds
- Brute-force protection with exponential backoff
- Symlink attack prevention on vault path
- Password generator built in
- Import/export support
- Agent Access (opt-in): AI agents use credentials through a local MCP server, with per-request approval or scoped expiring tokens, plus an encrypted, tamper-evident audit trail
- Retro arcade-themed TUI (inspired by classic space shooters)

## Requirements

- Python 3.10+
- macOS or Linux. `install.sh` targets macOS with zsh. On Linux, use the manual install below.

## Install

### Option 1: Quick Install (macOS)

```bash
git clone https://github.com/jmartinez5120/vault-invaders.git
cd vault-invaders
bash install.sh
```

This creates a virtual environment, installs dependencies, and adds the `invade` command to your shell. Then run:

```bash
source ~/.zshrc
invade
```

### Option 2: Download Release

Download the latest release from the [Releases page](https://github.com/jmartinez5120/vault-invaders/releases), then verify and install:

```bash
# Verify integrity
shasum -a 256 -c vault-invaders-*.zip.sha256

# Unzip and install
unzip vault-invaders-*.zip
cd vault-invaders-*
bash install.sh
```

### Option 3: Manual

```bash
git clone https://github.com/jmartinez5120/vault-invaders.git
cd vault-invaders
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python3 vault_invaders.py
```

## Usage

Run `invade` (or `python3 vault_invaders.py`) to launch. On first run you'll create a master password (minimum 8 characters), then you can:

- **A** - Add new entry
- **E** - Edit entry
- **C** - Copy username
- **P** - Copy password (auto-clears clipboard after 15s)
- **S** - Show/hide passwords
- **G** - Generate password
- **/** - Search entries
- **D** - Delete entry
- **L** - Lock vault
- **Q** - Quit

While editing the password field in the add/edit form:

- **Ctrl+G** - Open password generator
- **Ctrl+T** - Toggle show/hide the password you're typing

## Agent Access

Vault Invaders can let AI agents (Claude Code, Cursor, Agent SDK apps, anything that speaks
[MCP](https://modelcontextprotocol.io)) use the credentials you choose, without handing them your
vault. Agents talk to `vault_agent.py`, a local MCP server that runs over stdio. It opens no
network port. Access is read-only: no agent tool creates, edits or deletes entries. Everything is
**off by default**.

By default the model never sees a secret. The main tool runs a command with the secret in its
environment and returns the output with every occurrence of the secret replaced by `[REDACTED]`.

### The two modes

Open **Config → [8] Agent Access**. Each mode is turned on separately.

| Mode | Who is present | How access is granted |
|---|---|---|
| **Interactive** | You, at the keyboard | The vault is unlocked in the TUI. Every request for a secret opens an approval modal: **[1] Allow once**, **[2] Allow for session**, **[3] Deny**, **[L] Lock**. Unanswered requests are denied when the approval timeout runs out. Listing entries needs no approval but is audited. |
| **Unattended** | Nobody | You issue a token in advance. It reaches only the entries you flagged for agent access, expires, and carries its own policy, which you can edit later without changing the token. The TUI does not need to be running. |

Other settings on the same screen:

| Setting | Default | Meaning |
|---|---|---|
| Allow raw reveal | off | Enables the `get_secret` tool, which returns a value to the model. Interactive reveal requests are shown in red and can only be allowed once. |
| Rate limit | 10 req/min | Per client connection (interactive) or per token (unattended). Requests over the limit are denied. Choices: 5, 10, 30, 60 or **unlimited** (no cap: a runaway agent can then make requests, and audit records, as fast as it likes). |
| Approval timeout | 60 s | An approval modal left unanswered is denied, and recorded as `timeout`. Choices: 30, 60 or 120 s. |
| Restrict commands | on | Shells and interpreters (`bash`, `python`, `node`, `env`, ...) are blocked unless you list one yourself (you get a warning first). The allowed-programs list is **optional**: fill it in to limit a token to exactly those programs, or leave it empty to allow any other program. Off: new tokens may run any command, shells included; they are marked **UNRESTRICTED** in the token list and in the audit trail. |
| Default programs | none | Pre-fills the allowed-programs field when you issue a token. |

**Flag the entries.** In the add/edit form, move to **AGENT ACCESS** and press SPACE. Flagged
entries show an `AI` marker in the list. Only flagged entries can go into a token. In interactive
mode an agent can ask for any entry, but every request still needs your approval.
We recommend leaving `PROD` entries unflagged (see [the recommendation above](#built-for-agents)).

**"Allow for session"** covers the same entry, the same agent connection, the same tool and the
same resolved program until the vault locks. A different program asks again. Each command run
under a session grant still shows a toast. Agent activity never resets the auto-lock timer.

**Reading the approval modal.** The modal shows the requesting client and pid, the entry, the
fields asked for, the resolved program and the full command, wrapped over as many rows as the
screen allows. When the command is too long to fit, the modal says `… +N more chars — press [V]
to view all`, and **[1]** and **[2]** stay disabled until you have opened the **[V]** full view
(scroll with ↑↓/PgUp/PgDn, ESC returns to the modal). **[3]**/ESC deny and **[L]** lock always work.
Any character outside plain ASCII in the client name, program or command is shown as an escape
such as `\uff58`. Wide, zero-width and look-alike characters cannot then hide part of a command or
make it look like something else.

The interactive **rate limit** and **approval timeout** are read when the listener starts: after
changing them, turn *Interactive mode* off and on, or lock and unlock the vault.

### Setup with Claude Code

**Interactive.** Turn on *Interactive mode*, keep the vault unlocked, and register the server once:

```bash
claude mcp add vault-invaders -- /path/to/vault-invaders/.venv/bin/python /path/to/vault-invaders/vault_agent.py
```

Use the virtualenv's Python (the one `install.sh` created), since it has the `mcp` package.

**Unattended.** Turn on *Unattended mode*, then choose **[ISSUE TOKEN]**:

1. Give the token a name (e.g. `trading-bot`) and an expiry: 1h, 8h, 24h, 7d or 30d.
   Under **CREDENTIALS**, choose **ALL** (the default: every AI-enabled entry) or **SELECTED**
   with ←/→. Choosing SELECTED opens a pop-up listing the AI-enabled entries with their
   environment and tag: SPACE ticks one, `A` ticks all or none, ENTER or ESC closes it (ENTER on
   the field opens it again). In the pop-up, `I` shows every field of the highlighted entry, with
   the password masked (`S` shows it) and the fields that never go into a token (description,
   notes) marked "not shared with agents". Only the chosen entries are copied into the token.
2. Optionally list the allowed programs, comma-separated (e.g. `psql, aws, /usr/bin/curl`). Left
   empty, the token may run any program except shells and interpreters. Each listed name is
   resolved to an absolute path when you issue the token. Shells, interpreters and wrappers
   (`sh`, `bash`, `zsh`, `python*`, `node`, `perl`, `ruby`, `osascript`, `env`, `xargs`, `sudo`,
   `awk`, `find`, ...) trigger a warning that they can run arbitrary code: press ENTER again to
   issue anyway.
3. The token is shown **once**, together with the exact setup command. Press `S` to copy the
   setup command, or `C` to copy the token. Leaving the screen clears it from the screen.

The setup command has this form:

```bash
claude mcp add vault-invaders -e VAULT_INVADERS_TOKEN=<token> -- /path/to/vault-invaders/.venv/bin/python /path/to/vault-invaders/vault_agent.py
```

The token's policy (entries, expiry, allowed programs, raw reveal, rate limit) is frozen into the
token when it is issued. Changing the settings later does not change tokens already issued, until
you edit the token.

**Editing a token.** Under **ACTIVE TOKENS**, move down onto a token and press ENTER (or click
it). The form opens filled in with the token's name, credentials and allowed programs, and
**EXPIRES IN** offers **keep** (the current expiry) or a new expiry counted from now. Saving
rewrites the token's bundle in place: the token string does not change, so the agent's config
needs no update. Saving also takes a fresh copy of the ticked credentials (a rotated password, for
example) and applies the current raw-reveal, rate-limit and restrict-commands settings, exactly as
issuing would. The change is recorded as `updated` in the audit trail; if that record cannot be
written, nothing changes. A running MCP server sees the change on its next request, except whether
the `get_secret` tool exists, which it decides at startup. Tokens issued before this feature
existed cannot be edited: issue a new one and revoke the old one.

When the vault is unlocked with interactive mode on, the server uses the interactive path even if
a token is set. Otherwise it uses the token.

Other MCP clients: run the same command (`<venv>/bin/python <repo>/vault_agent.py`) as a stdio
server, with `VAULT_INVADERS_TOKEN` in its environment for unattended use.

### Tools

| Tool | What it returns |
|---|---|
| `list_credentials(query?)` | system, username, env and tag of the entries the agent can reach. Never secrets. Interactive: all entries. Unattended: the token's entries. |
| `run_with_secret(system, username, command, env, environment?, timeout?)` | exit code, stdout, stderr, `timed_out`, `truncated`. `command` is an argv list, never a shell string. `env` maps environment variable names to entry fields, e.g. `{"PGPASSWORD": "password"}`; fields: `password`, `username`, `hostname`, `port`, `url`. The secret goes only into the child process's environment, and the output is redacted (plain, base64 and URL-encoded forms). Unattended: the program must be on the token's allowlist. Default timeout 120 s; output is capped at 65,536 characters per stream. |
| `get_secret(system, username, field, environment?)` | The raw field value, returned to the model. **This tool exists only when raw reveal is on** (in settings, or in the token's policy). The server decides this at startup, so restart the agent session after changing it. |

An entry is identified by `system` + `username` as shown by `list_credentials`. If several entries
match, the tool returns an error listing them and the agent must pass `environment`.

Redaction catches accidental leaks only. A program on the allowlist can still transform and print
the secret, which is why the allowlist, not redaction, is the real control.

### The AUDIT tab

Every request, allowed or denied, is written to `~/.vault_invaders/audit.log`. Records hold the
time, mode, client name, pid, token, tool, entry, command and decision. **Never a secret value.**
Each record is encrypted to an audit public key (hybrid X25519 + ML-KEM-1024) whose private half is protected by your master
password, so the agent processes that append to the log cannot read it. Each line also carries
the hash of the previous one: the AUDIT tab verifies the chain and warns if the log was tampered
with, truncated or replaced (`A` acknowledges and starts a new log, archiving the old file).

Open the **🛡 Audit** tab and press ENTER:

- **Events**, newest first, colored by decision. `ENTER` shows the full record. Filters: `a` agent,
  `d` decision, `m` mode, `/` entry. The agent name is what the client reported about itself, so it
  is labeled *unverified*.
- **`t` Tokens**: active, expired and revoked tokens with their entries. `r` revokes a token (its
  bundle is deleted and agents using it stop working).
- Token changes are recorded too: `issued`, `updated` (an edit saved from Agent Access) and
  `revoked`. They are bookkeeping, so they do not count toward "requests today".
- **`s` Sessions**: current interactive "allow for session" grants. `r` revokes one.

Turning *Unattended mode* off revokes every outstanding token.

### Threat model

**In scope.** An agent that only uses the vault's MCP tools but has been manipulated (prompt
injection from a web page, file, issue, ...) into asking for credentials or running harmful
commands with them. Approval, entry scoping, the command allowlist, redaction, rate limits and the
audit trail all target this case.

**Out of scope, with a mitigation.** An agent that also has its own shell or filesystem access as
your OS user. It could read the token and bundle directly, edit the config, or truncate the audit
log. The protections above assume the agent is sandboxed as shown below, or has no shell access.
Run unattended agents in a sandbox or container. The TUI and the MCP server run as the same user,
so a fully compromised process running as your user (malware) is out of scope.

**Limitations you should know about:**

- **A token plus its bundle decrypts offline.** Someone holding *both* the token and a copy of its
  bundle file (`~/.vault_invaders/agents/<id>.bundle`) can decrypt the bundle whatever its expiry.
  Expiry and revocation stop the honest server, not an attacker who already has both. **If a token
  leaks, rotate the real credentials it covered.** The Tokens panel of the AUDIT tab lists them.
- **The token sits in the MCP config and the server's environment.** `claude mcp add` stores it in
  Claude Code's config (`~/.claude.json`), and it is in the environment of the `vault_agent.py`
  process, where other processes of the same user can read it (`ps eww <pid>`, or
  `/proc/<pid>/environ` on Linux). Keep that config file private, deny the agent access to it, and
  never allowlist `ps`, shells or interpreters for a token.
- **The allowlist gates the program, not its arguments.** The agent chooses the argv, so an
  allowlisted network client (`psql -h`, `curl`, `aws --endpoint-url`) can send the secret to a
  host the agent picks, and some programs have shell escapes (`psql`'s `\!`,
  `git -c core.sshCommand=...`). Allowlist only programs whose arguments you would accept from an
  untrusted caller.
- **Restricted vs unrestricted tokens.** A token with an allowed-programs list can only run the
  programs resolved when it was issued. A token issued with an empty list can run any program
  except shells and interpreters, which includes programs such as `cat` or `printenv` that print
  their input or environment; redaction catches the secret only when it appears verbatim, so prefer
  a list for long-lived tokens. An unrestricted token (Restrict commands off) can run anything with the
  secrets in its environment, which in practice means the agent can read them.
- **Tokens are snapshots.** A token's bundle holds copies of the entries as they were when it was
  issued or last edited. Later edits to those entries (a rotated password, for example) are not
  seen until you edit the token (ENTER, then save) or issue a new one.
- **Your master password also recovers live tokens.** So that tokens can be edited, the agent
  state (`~/.vault_invaders/agent_state.enc`, encrypted with your master password like the vault)
  keeps every active token's string. Anyone with your master password and that file can recover the
  tokens, and with them the bundles' contents, which they could read from the vault anyway.
  Revoking a token deletes its stored string.
- **"The model never sees a secret" holds only by default.** Once you enable raw reveal, every
  `get_secret` call you approve or allow through a token puts the value into the model's context.
  So does any allowed program that prints its environment or otherwise outputs the secret in a
  form the redaction does not catch. While a child process runs, it carries the secret in its
  environment.
- **Interactive mode trusts your approval.** There is no allowlist in interactive mode: you see
  the resolved program and full command line in the modal and decide.
- **Production credentials raise the stakes of every limitation above.** A leaked token, an
  allowlisted program pointed at the wrong host or a hasty approval costs far more with a PROD
  secret behind it. Keep production credentials out of agent reach, and use DEV, TEST or
  least-privilege accounts instead. Use at your own discretion.

### Sandbox your agent

Deny the agent direct access to the vault's files. For Claude Code, add this to
`~/.claude/settings.json` (or the project's `.claude/settings.json`):

```json
{
  "permissions": {
    "deny": [
      "Read(~/.vault_invaders/**)",
      "Edit(~/.vault_invaders/**)",
      "Read(~/.vault_invaders.conf)",
      "Edit(~/.vault_invaders.conf)",
      "Read(~/.vault_invaders.enc)",
      "Edit(~/.vault_invaders.enc)",
      "Read(~/.claude.json)",
      "Edit(~/.claude.json)"
    ]
  },
  "sandbox": {
    "enabled": true,
    "filesystem": {
      "denyRead": [
        "~/.vault_invaders",
        "~/.vault_invaders.conf",
        "~/.vault_invaders.enc",
        "~/.claude.json"
      ],
      "denyWrite": [
        "~/.vault_invaders",
        "~/.vault_invaders.conf",
        "~/.vault_invaders.enc"
      ]
    }
  }
}
```

The `Read`/`Edit` permission rules cover Claude Code's file tools. The `sandbox` rules cover
Bash: commands run in an OS-level sandbox that cannot read or write those paths. Both deny
`~/.claude.json`, where `claude mcp add` stores a token. If you moved the vault (Config → Change
Vault Location), add that path too.

**Check that the sandbox rules took effect.** `~/` is documented for permission rules. Whether the
`sandbox.filesystem` deny lists expand `~/` can depend on your Claude Code version. Verify with
`/sandbox`, or ask the agent to run `cat ~/.vault_invaders.conf` in Bash and confirm it is denied.
If it is not denied, use absolute paths instead (e.g. `/Users/<you>/.vault_invaders`).

**Make sure your sandbox rules don't apply to the MCP server**, which must read
`~/.vault_invaders`. The rules above are meant for the agent's own Bash commands and file tools;
the `vault_agent.py` process needs the vault's agent files to work.

**The agent socket is reachable by any process of your user.** While interactive mode is on,
`~/.vault_invaders/agent.sock` accepts connections from every process running as you, not only
from the MCP server. An approved `run_with_secret` hands the values to whatever process holds that
connection, and the command shown in the modal is what that client *says* it will run. Approve
only requests you expect, from a client you started.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, running the tests
(`python -m pytest`) and which changes need extra care. Everyone taking part is expected to follow
the [Code of Conduct](CODE_OF_CONDUCT.md). Release notes are in [CHANGELOG.md](CHANGELOG.md).

## Security

Please **do not** report vulnerabilities in public issues. Use GitHub's private vulnerability
reporting, as described in [SECURITY.md](SECURITY.md), which also lists what is in scope.

## License

Vault Invaders is released under the [MIT License](LICENSE). Copyright (c) 2026 John Robert Martinez.

Third-party packages it installs (`cryptography`, `argon2-cffi`, `mcp`) are under their own
permissive licenses; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

"Space Invaders" is a trademark of TAITO Corporation. Vault Invaders is an independent project, not
affiliated with or endorsed by TAITO.
