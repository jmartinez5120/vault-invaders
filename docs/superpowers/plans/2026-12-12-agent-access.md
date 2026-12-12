# Agent Access Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let MCP-speaking AI agents use Vault Invaders credentials through an approve-each-request interactive mode and a scoped, expiring unattended mode, and record every access in a tamper-evident audit trail that the user views in a new AUDIT tab.

**Architecture:** A new `vi_agent/` package holds the curses-free logic: paths, allowlist, runner/redaction, bundles, tokens, audit, rate limiting, entry lookup, socket IPC and the MCP server. `vault_agent.py` is the stdio MCP entrypoint. In interactive mode the MCP server talks to the unlocked TUI over a Unix socket, and the TUI shows an approval modal. In unattended mode it opens a token-encrypted bundle that holds only flagged entries. `vault_invaders.py` gains the per-entry flag, the settings screen, token issuing, the socket listener, the modal and the AUDIT tab.

**Tech Stack:** Python 3.10+, curses, `cryptography` (AES-GCM, ChaCha20-Poly1305, X25519, HKDF), `argon2-cffi`, `mcp` (official Python SDK), pytest.

**Spec:** `docs/superpowers/specs/2026-12-12-agent-access-design.md` (approved). Read it before any task.

## Global Constraints

- Python **>= 3.10**. `install.sh` must reject older interpreters (stock macOS `/usr/bin/python3` is 3.9).
- Runtime deps pinned exactly: `cryptography==46.0.6`, `argon2-cffi==25.1.0`, `mcp==2.3.0`. Dev only: `pytest`.
- `mcp` 2.x: confirm the high-level stdio server API against the installed package source (or the context7 docs) before writing Task 7. Do not assume the 1.x import paths.
- No network listeners. The only IPC is a Unix socket.
- Every new file is mode `0600`; `~/.vault_invaders/` and its subdirectories are `0700`; refuse to use any of them when it's a symlink (same stance as the existing vault-path symlink protection).
- Secret values never go to the audit log, config, token registry, logs, or any plaintext file.
- All agent features default **off**. Agents get read-only access: no tool creates, edits or deletes entries.
- The main vault format and its plaintext (a JSON list of entry dicts) stay unchanged. `agent_access` is just another key on an entry dict.
- Agent activity never updates `VaultApp.last_activity`.
- `vault_invaders.py` must still start and run with agent features off even if `mcp` is not installed (only `vi_agent/server.py` imports `mcp`).
- Tests use `VAULT_INVADERS_HOME` (Task 1) and never touch the real `~/.vault_invaders*` files.

## Review Focus

1. **Vault locks or quits while an agent request is pending.** The request is answered `locked`, the socket file is removed, and no thread hangs. Test: Task 6 `test_stop_resolves_pending_as_locked`.
2. **Stale socket after a crash (`kill -9`).** The next TUI start removes the stale socket and binds. With no live TUI, the MCP server falls back to the token, or returns "vault is locked". Tests: Task 6 `test_start_removes_stale_socket`, Task 7 `test_choose_backend_stale_socket_falls_back`.
3. **Same system + username in two environments.** Lookup without `env` errors and lists the matches; with `env` it resolves. Test: Task 6 `test_find_entry_ambiguous_then_env_resolves`.
4. **Secrets that are very short, contain regex metacharacters, or span lines.** Redaction is a literal replacement and never crashes. Test: Task 2 `test_redact_literal_specials_and_short`.
5. **Command missing, hanging, or flooding output.** The tool returns a clear error, kills the process on timeout, and truncates output with a marker. Tests: Task 2 `test_run_timeout_kills`, `test_run_truncates_output`, Task 2 `test_check_allowed_missing_program`.

---

### Task 1: Foundations (Python floor, test isolation, package skeleton, paths)

**Files:**
- Modify: `install.sh` (preflight + venv creation + pip line)
- Modify: `.github/workflows/release.yml:25`, `build_release.sh:19` (also ship `vault_agent.py` and `vi_agent/`)
- Modify: `vault_invaders.py:102-104` (`CONFIG_PATH`, `DEFAULT_VAULT`, `LOCKOUT_PATH`)
- Modify: `README.md` (Requirements: Python 3.10+)
- Create: `vi_agent/__init__.py`, `vi_agent/paths.py`, `requirements-dev.txt`, `tests/conftest.py`, `tests/test_paths.py`

**Interfaces:**
- Produces (`vi_agent/paths.py`):
  - `agent_dir() -> Path`: `Path(os.environ["VAULT_INVADERS_HOME"])` if set, else `Path.home() / ".vault_invaders"`
  - `ensure_agent_dir() -> Path`: creates `agent_dir()` and `agent_dir()/"agents"` with mode 0700, chmods them to 0700 if they exist, and raises `UnsafePathError` if either is a symlink
  - `socket_path() -> Path` = `agent_dir()/"agent.sock"`; `bundles_dir() -> Path` = `agent_dir()/"agents"`; `audit_log_path()` = `agent_dir()/"audit.log"`; `audit_pub_path()` = `agent_dir()/"audit.pub"`; `agent_state_path()` = `agent_dir()/"agent_state.enc"`
  - `write_private(path: Path, data: bytes) -> None`: writes with `os.open(..., O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW, 0o600)`
  - `class UnsafePathError(Exception)`
- Produces (`vault_invaders.py`): when `VAULT_INVADERS_HOME` is set, `CONFIG_PATH`, `DEFAULT_VAULT` and `LOCKOUT_PATH` are `<home>/vault_invaders.conf`, `<home>/vault_invaders.enc` and `<home>/vault_invaders.lock`. Otherwise they keep their current values.
- Produces (`tests/conftest.py`): an autouse fixture `vi_home(tmp_path, monkeypatch)` that sets `VAULT_INVADERS_HOME` to `tmp_path/"home"` and returns that path.

- [ ] **Step 1: Install pytest and write `requirements-dev.txt`** containing `pytest`. Run `.venv/bin/pip install -r requirements-dev.txt "mcp==2.3.0"`. Expected: success.
- [ ] **Step 2: Write failing tests** in `tests/test_paths.py`:

```python
def test_ensure_agent_dir_creates_0700(vi_home):
    d = ensure_agent_dir()
    assert d == vi_home
    assert stat.S_IMODE(d.stat().st_mode) == 0o700
    assert stat.S_IMODE((d / "agents").stat().st_mode) == 0o700

def test_ensure_agent_dir_tightens_existing(vi_home):
    vi_home.mkdir(mode=0o755)
    ensure_agent_dir()
    assert stat.S_IMODE(vi_home.stat().st_mode) == 0o700

def test_ensure_agent_dir_rejects_symlink(vi_home, tmp_path):
    (tmp_path / "real").mkdir()
    vi_home.symlink_to(tmp_path / "real")
    with pytest.raises(UnsafePathError):
        ensure_agent_dir()

def test_write_private_mode_and_no_follow(vi_home, tmp_path):
    ensure_agent_dir()
    p = vi_home / "x"
    write_private(p, b"abc")
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    link = vi_home / "l"; link.symlink_to(tmp_path / "target")
    with pytest.raises(OSError):
        write_private(link, b"x")

def test_vault_paths_follow_home(vi_home):
    import importlib, vault_invaders
    importlib.reload(vault_invaders)
    assert vault_invaders.CONFIG_PATH == vi_home / "vault_invaders.conf"
    assert vault_invaders.DEFAULT_VAULT == vi_home / "vault_invaders.enc"
```

- [ ] **Step 3: Run** `.venv/bin/python -m pytest tests/test_paths.py -v`. Expected: FAIL (import error).
- [ ] **Step 4: Implement** `vi_agent/paths.py` and the `VAULT_INVADERS_HOME` branch in `vault_invaders.py`. Create the home directory (0700) when it's used by the vault paths.
- [ ] **Step 5: Run** the tests again. Expected: PASS.
- [ ] **Step 6: Update `install.sh`.** Pick the interpreter: `/opt/homebrew/bin/python3`, then `/usr/local/bin/python3`, then `python3` on PATH. Use the first one where `python -c 'import sys; sys.exit(sys.version_info < (3,10))'` succeeds. If none passes, print `ERROR: Python 3.10+ required (found <version>). Install with: brew install python` and exit 1. If an existing `.venv` is older than 3.10, recreate it. Add `"mcp==2.3.0"` to the pip line. Check: `bash -n install.sh` exits 0. Also run `PATH=/usr/bin:/bin bash -c 'source <(sed -n "/Preflight/,/Create virtual/p" install.sh)'` on this machine; Homebrew is present, so it should still select `/opt/homebrew/bin/python3`.
- [ ] **Step 7: Update the release workflow and `build_release.sh`** to copy `vault_agent.py` and `vi_agent/`. Update the README requirement to `Python 3.10+`.
- [ ] **Step 8: Commit** `feat(agent): python 3.10 floor, test isolation, vi_agent paths`.

---

### Task 2: Allowlist, runner, redaction

**Files:**
- Create: `vi_agent/allowlist.py`, `vi_agent/runner.py`, `tests/test_allowlist.py`, `tests/test_runner.py`

**Interfaces:**
- Produces (`vi_agent/allowlist.py`):
  - `INTERPRETERS: frozenset[str]` = `{"sh","bash","zsh","fish","dash","ksh","csh","tcsh","python","node","deno","bun","perl","ruby","php","osascript","env","xargs","sudo","su","nohup","script","expect","awk","gawk","find"}`. Any basename starting with `python` also counts.
  - `is_interpreter(path: str) -> bool` (checks the basename of the realpath)
  - `resolve_program(name: str, path_env: str | None = None) -> str | None`: if `name` contains `/`, returns `os.path.realpath(name)` when it's an executable file; otherwise `shutil.which(name, path=path_env)`, then realpath. Returns None if it can't be resolved.
  - `class NotAllowed(Exception)`
  - `check_allowed(argv0: str, allowed: list[str] | None, path_env: str | None = None) -> str`: returns the resolved absolute path. Raises `NotAllowed("program not found: X")` if it can't be resolved. If `allowed` is not None and the resolved path isn't in it, raises `NotAllowed("program not allowed: X")`. `allowed` entries are already-resolved absolute paths (resolved when the token is issued); `None` means unrestricted.
- Produces (`vi_agent/runner.py`):
  - `ALLOWED_FIELDS = ("password", "username", "hostname", "port", "url")`
  - `MAX_OUTPUT = 65536`; `DEFAULT_TIMEOUT = 120`; `TRUNCATION_MARKER = "\n[OUTPUT TRUNCATED]"`
  - `@dataclass RunResult: exit_code: int | None; stdout: str; stderr: str; timed_out: bool; truncated: bool`
  - `redact(text: str, secrets: list[str]) -> str`: literal replacement with `[REDACTED]` of each non-empty secret plus its standard base64, URL-safe base64 and `urllib.parse.quote(secret, safe="")` forms, longest first
  - `run_with_secret(resolved_argv: list[str], env_map: dict[str, str], entry: dict, timeout: int = DEFAULT_TIMEOUT) -> RunResult`: `env_map` maps an env var name (must match `^[A-Z_][A-Z0-9_]*$`) to a field in `ALLOWED_FIELDS`, otherwise `ValueError`. The child environment is `os.environ` plus the mapped values. Use `subprocess.run(..., shell=False, stdin=DEVNULL, capture_output=True, timeout=timeout)`. On timeout, kill the process and return `timed_out=True, exit_code=None`. Decode output as UTF-8 with `errors="replace"`, truncate each stream to `MAX_OUTPUT` and append the marker, then redact every mapped value.

- [ ] **Step 1: Write failing tests:**

```python
# tests/test_allowlist.py
def test_resolve_follows_symlink(tmp_path):
    real = tmp_path / "realtool"; real.write_text("#!/bin/sh\n"); real.chmod(0o755)
    link = tmp_path / "tool"; link.symlink_to(real)
    assert resolve_program("tool", path_env=str(tmp_path)) == str(real.resolve())

def test_check_allowed_rejects_shadowing(tmp_path):
    good = tmp_path / "a"; good.mkdir(); bad = tmp_path / "b"; bad.mkdir()
    for d in (good, bad):
        p = d / "psql"; p.write_text("#!/bin/sh\n"); p.chmod(0o755)
    allowed = [str((good / "psql").resolve())]
    assert check_allowed("psql", allowed, path_env=str(good)) == allowed[0]
    with pytest.raises(NotAllowed):
        check_allowed("psql", allowed, path_env=str(bad))
    with pytest.raises(NotAllowed):
        check_allowed(str(bad / "psql"), allowed)

def test_check_allowed_missing_program():
    with pytest.raises(NotAllowed, match="not found"):
        check_allowed("definitely-not-a-real-binary-xyz", None)

def test_unrestricted_allows_any_resolvable():
    assert check_allowed("true", None).endswith("/true")

def test_is_interpreter():
    assert is_interpreter("/bin/sh") and is_interpreter("/opt/homebrew/bin/python3.14")
    assert not is_interpreter("/usr/bin/true")

# tests/test_runner.py
ENTRY = {"password": "s3cr3t-P@ss", "username": "admin", "hostname": "db"}

def test_secret_injected_and_redacted():
    r = run_with_secret(["/bin/sh", "-c", 'echo "pw=$PGPASSWORD"'], {"PGPASSWORD": "password"}, ENTRY)
    assert r.exit_code == 0 and "s3cr3t-P@ss" not in r.stdout and "[REDACTED]" in r.stdout

def test_redacts_base64_and_urlencoded():
    import base64, urllib.parse
    t = base64.b64encode(b"s3cr3t-P@ss").decode() + " " + urllib.parse.quote("s3cr3t-P@ss", safe="")
    assert "s3cr3t" not in redact(t, ["s3cr3t-P@ss"]) and redact(t, ["s3cr3t-P@ss"]).count("[REDACTED]") == 2

def test_redact_literal_specials_and_short():
    assert redact("a.*b x a.*b", ["a.*b"]) == "[REDACTED] x [REDACTED]"
    assert redact("line1\nline2 end", ["line1\nline2"]) == "[REDACTED] end"
    assert redact("abc", ["", "b"]) == "a[REDACTED]c"

def test_rejects_bad_field_and_env_name():
    with pytest.raises(ValueError): run_with_secret(["/usr/bin/true"], {"X": "notes"}, ENTRY)
    with pytest.raises(ValueError): run_with_secret(["/usr/bin/true"], {"bad-name": "password"}, ENTRY)

def test_run_timeout_kills():
    r = run_with_secret(["/bin/sleep", "5"], {}, ENTRY, timeout=1)
    assert r.timed_out and r.exit_code is None

def test_run_truncates_output():
    r = run_with_secret(["/bin/sh", "-c", "head -c 200000 /dev/zero | tr '\\0' a"], {}, ENTRY)
    assert r.truncated and r.stdout.endswith(TRUNCATION_MARKER) and len(r.stdout) <= MAX_OUTPUT + len(TRUNCATION_MARKER)
```

- [ ] **Step 2: Run** `.venv/bin/python -m pytest tests/test_allowlist.py tests/test_runner.py -v`. Expected: FAIL (import error).
- [ ] **Step 3: Implement** both modules to the interfaces above.
- [ ] **Step 4: Run** the tests. Expected: PASS.
- [ ] **Step 5: Commit** `feat(agent): command allowlist and secret-injecting runner with redaction`.

---

### Task 3: Bundles and token format

**Files:**
- Create: `vi_agent/bundle.py`, `tests/test_bundle.py`

**Interfaces:**
- Consumes: `bundles_dir`, `ensure_agent_dir`, `write_private` (Task 1).
- Produces (`vi_agent/bundle.py`):
  - `@dataclass Policy: allow_reveal: bool; rate_limit: int; allowed_programs: list[str] | None` (`None` = unrestricted)
  - `@dataclass BundleHeader: token_id: str; name: str; created: float; expires: float; policy: Policy`
  - `class InvalidToken(Exception)`, `class BundleExpired(Exception)`
  - `make_token() -> tuple[str, str, bytes]`: returns `(token_string, token_id, secret)`. `token_id` = `secrets.token_hex(8)`; `secret` = 32 random bytes; `token_string = f"vit_{token_id}_{base32(secret) without '=' padding}"`
  - `parse_token(token: str) -> tuple[str, bytes]`: raises `InvalidToken` on any malformation
  - `bundle_path(token_id: str) -> Path` = `bundles_dir() / f"{token_id}.bundle"`
  - `write_bundle(header: BundleHeader, entries: list[dict], secret: bytes) -> Path`
  - `open_bundle(token: str, now: float | None = None) -> tuple[BundleHeader, list[dict]]`: finds the bundle by the token_id in the token. Raises `InvalidToken` for a missing file, wrong secret, or tampered header/body. Raises `BundleExpired` when `now > header.expires`, checked **after** authentication so the expiry can't be edited.
  - `delete_bundle(token_id: str) -> bool`: overwrites the file with zeros, unlinks it, returns whether it existed
- File format: `b"VIB1"` + 4-byte big-endian header length + header JSON (UTF-8, sorted keys) + nonce1 (12) + nonce2 (12) + ciphertext. Key material: `HKDF(SHA256, length=64, salt=token_id.encode(), info=b"vault-invaders-bundle-v1").derive(secret)`, with `[:32]` for AES-GCM and `[32:]` for ChaCha20-Poly1305, layered like `encrypt_vault`. The full header bytes are the AAD for both layers. Plaintext is `json.dumps(entries)`.

- [ ] **Step 1: Write failing tests:**

```python
def _hdr(tid, expires, programs=None):
    return BundleHeader(tid, "bot", 1000.0, expires, Policy(False, 10, programs))

def test_roundtrip(vi_home):
    tok, tid, sec = make_token()
    write_bundle(_hdr(tid, 2000.0, ["/usr/bin/psql"]), [{"system": "pg", "password": "x"}], sec)
    hdr, entries = open_bundle(tok, now=1500.0)
    assert hdr.policy.allowed_programs == ["/usr/bin/psql"] and entries[0]["password"] == "x"
    assert stat.S_IMODE(bundle_path(tid).stat().st_mode) == 0o600

def test_expired(vi_home):
    tok, tid, sec = make_token(); write_bundle(_hdr(tid, 2000.0), [], sec)
    with pytest.raises(BundleExpired): open_bundle(tok, now=2000.1)

def test_wrong_secret_and_malformed(vi_home):
    tok, tid, sec = make_token(); write_bundle(_hdr(tid, 2000.0), [], sec)
    other, _, _ = make_token()
    forged = f"vit_{tid}_{other.split('_', 2)[2]}"
    for bad in (forged, "garbage", "vit_zz_!!"):
        with pytest.raises(InvalidToken): open_bundle(bad, now=1500.0)

def test_header_tamper_detected(vi_home):
    tok, tid, sec = make_token(); write_bundle(_hdr(tid, 2000.0), [], sec)
    p = bundle_path(tid); raw = p.read_bytes()
    p.write_bytes(raw.replace(b"2000.0", b"9999.0"))
    with pytest.raises(InvalidToken): open_bundle(tok, now=1500.0)

def test_delete(vi_home):
    tok, tid, sec = make_token(); write_bundle(_hdr(tid, 2000.0), [], sec)
    assert delete_bundle(tid) and not bundle_path(tid).exists() and not delete_bundle(tid)
```

- [ ] **Step 2: Run** `.venv/bin/python -m pytest tests/test_bundle.py -v`. Expected: FAIL.
- [ ] **Step 3: Implement** `vi_agent/bundle.py`.
- [ ] **Step 4: Run** the tests. Expected: PASS.
- [ ] **Step 5: Commit** `feat(agent): scoped token bundles`.

---

### Task 4: Audit log

**Files:**
- Create: `vi_agent/audit.py`, `tests/test_audit.py`

**Interfaces:**
- Consumes: `audit_log_path`, `audit_pub_path`, `write_private`, `ensure_agent_dir` (Task 1).
- Produces (`vi_agent/audit.py`):
  - Decision constants: `ALLOWED_ONCE="allowed-once"`, `ALLOWED_SESSION="allowed-session"`, `DENIED="denied"`, `TIMEOUT="timeout"`, `RATE_LIMITED="rate-limited"`, `EXPIRED="expired"`, `LOCKED="locked"`, `NOT_ALLOWED="command-not-allowed"`, `INVALID_TOKEN="invalid-token"`, `COMPLETED="completed"`, `LISTED="listed"`, `REVOKED="revoked"`, `ISSUED="issued"`
  - Record keys (all optional except `decision`): `ts, mode ("interactive"|"unattended"), client, client_pid, token_id, tool, system, username, env, argv, program, decision, exit_code, reason`
  - `generate_keypair() -> tuple[bytes, bytes]`: raw 32-byte X25519 private and public keys
  - `write_public_key(pub: bytes) -> None`; `read_public_key() -> bytes | None`
  - `append(record: dict, pub: bytes | None = None) -> str`: fills in `ts=time.time()` if it's missing, loads the pub key if None (if there's still no key, it's a no-op that returns `""`), seals the record, appends one line under `fcntl.flock(LOCK_EX)` on a file opened `O_APPEND|O_CREAT` with mode 0600, and returns the new line's SHA-256 hex
  - Line format: JSON `{"v":1,"prev":<hex>,"epk":<b64>,"n":<b64>,"ct":<b64>}`. `prev` is the SHA-256 hex of the previous line's bytes (without the newline), or `"0"*64` for the first line. Sealing: ephemeral X25519 key, `exchange(pub)`, then `HKDF(SHA256, 32, salt=epk_bytes, info=b"vault-invaders-audit-v1")`, then ChaCha20-Poly1305 with AAD = `prev.encode()`.
  - `@dataclass AuditReadResult: records: list[dict]; line_count: int; head: str; broken_at: int | None; tripwire: str | None`
  - `read_all(priv: bytes, expected_head: tuple[int, str] | None = None) -> AuditReadResult`: verifies the chain. `broken_at` is the 0-based index of the first line whose `prev` doesn't match or that fails to decrypt; records up to that point are returned. If `expected_head=(count, hash)` is given and the file has fewer than `count` lines, or line `count-1` doesn't hash to `hash`, set `tripwire="log truncated or replaced"`.

- [ ] **Step 1: Write failing tests:**

```python
def test_append_read_roundtrip(vi_home):
    priv, pub = generate_keypair(); write_public_key(pub)
    h1 = append({"decision": DENIED, "system": "pg"})
    h2 = append({"decision": ALLOWED_ONCE, "system": "aws"})
    r = read_all(priv)
    assert [x["system"] for x in r.records] == ["pg", "aws"] and r.head == h2 and r.broken_at is None
    assert stat.S_IMODE(audit_log_path().stat().st_mode) == 0o600

def test_ciphertext_hides_contents(vi_home):
    _, pub = generate_keypair(); write_public_key(pub)
    append({"decision": DENIED, "system": "very-unique-system-name"})
    assert b"very-unique-system-name" not in audit_log_path().read_bytes()

def test_edit_detected(vi_home):
    priv, pub = generate_keypair(); write_public_key(pub)
    for i in range(3): append({"decision": DENIED, "system": str(i)})
    lines = audit_log_path().read_text().splitlines()
    del lines[1]; audit_log_path().write_text("\n".join(lines) + "\n")
    assert read_all(priv).broken_at == 1

def test_truncation_tripwire(vi_home):
    priv, pub = generate_keypair(); write_public_key(pub)
    for i in range(3): head = append({"decision": DENIED})
    lines = audit_log_path().read_text().splitlines()
    audit_log_path().write_text("\n".join(lines[:2]) + "\n")
    assert read_all(priv, expected_head=(3, head)).tripwire == "log truncated or replaced"
    assert read_all(priv, expected_head=(2, read_all(priv).head)).tripwire is None

def test_no_pubkey_is_noop(vi_home):
    assert append({"decision": DENIED}) == "" and not audit_log_path().exists()

def test_concurrent_appends_keep_chain(vi_home):
    priv, pub = generate_keypair(); write_public_key(pub)
    ts = [threading.Thread(target=lambda: [append({"decision": DENIED}) for _ in range(20)]) for _ in range(4)]
    [t.start() for t in ts]; [t.join() for t in ts]
    r = read_all(priv); assert r.line_count == 80 and r.broken_at is None
```

- [ ] **Step 2: Run** `.venv/bin/python -m pytest tests/test_audit.py -v`. Expected: FAIL.
- [ ] **Step 3: Implement** `vi_agent/audit.py`. Read the last line under the same lock that's used for the write.
- [ ] **Step 4: Run** the tests. Expected: PASS.
- [ ] **Step 5: Commit** `feat(agent): sealed, hash-chained audit log`.

---

### Task 5: Token registry operations and rate limiter

**Files:**
- Create: `vi_agent/tokens.py`, `vi_agent/ratelimit.py`, `tests/test_tokens.py`, `tests/test_ratelimit.py`

**Interfaces:**
- Consumes: Task 2 `resolve_program`, `is_interpreter`; Task 3 `Policy`, `BundleHeader`, `make_token`, `write_bundle`, `delete_bundle`; Task 4 `append`, `ISSUED`, `REVOKED`.
- Produces (`vi_agent/tokens.py`). The agent state is a plain dict, encrypted elsewhere (Task 8): `{"audit_private_key": str(b64), "tokens": list[dict], "audit_head": {"count": int, "hash": str}}`.
  - `TTL_CHOICES = {"1h": 3600, "8h": 28800, "24h": 86400, "7d": 604800, "30d": 2592000}`
  - `class IssueError(Exception)`
  - `resolve_allowlist(programs: list[str]) -> tuple[list[str], list[str]]`: returns `(resolved_paths, interpreter_warnings)`. Raises `IssueError("cannot resolve: X")` for any name that doesn't resolve.
  - `issue_token(state: dict, name: str, ttl: str, entries: list[dict], allow_reveal: bool, rate_limit: int, programs: list[str] | None, now: float | None = None) -> str`: `programs=None` means unrestricted. Raises `IssueError` if `entries` is empty, any entry lacks `agent_access: True`, or `name` is empty. Writes the bundle, appends a registry record `{"id","name","created","expires","entries":[{"system","username","env"}],"allowed_programs","allow_reveal","rate_limit","revoked":False}` to `state["tokens"]`, writes an `ISSUED` audit record, and returns the token string.
  - `revoke_token(state: dict, token_id: str) -> None`: deletes the bundle, sets `revoked=True`, writes a `REVOKED` audit record
  - `revoke_all(state: dict) -> int`: revokes every token that isn't already revoked and returns the count
  - `token_status(rec: dict, now: float | None = None) -> str`: one of `"active" | "expired" | "revoked"`
- Produces (`vi_agent/ratelimit.py`): `class RateLimiter(limit_per_min: int, clock: Callable[[], float] = time.monotonic)` with `allow(key: str) -> bool` (60-second sliding window per key).

- [ ] **Step 1: Write failing tests:**

```python
# tests/test_tokens.py
E = [{"system": "pg", "username": "u", "env": "PROD", "password": "x", "agent_access": True}]

def test_issue_and_open(vi_home):
    st = {"tokens": []}
    tok = issue_token(st, "bot", "1h", E, False, 10, ["true"], now=1000.0)
    hdr, entries = open_bundle(tok, now=1001.0)
    assert hdr.expires == 1000.0 + 3600 and hdr.policy.allowed_programs[0].endswith("/true")
    rec = st["tokens"][0]; assert rec["entries"] == [{"system": "pg", "username": "u", "env": "PROD"}]
    assert "x" not in json.dumps(st)

def test_issue_rejects_unflagged_and_empty(vi_home):
    with pytest.raises(IssueError): issue_token({"tokens": []}, "bot", "1h", [], False, 10, None)
    with pytest.raises(IssueError): issue_token({"tokens": []}, "bot", "1h", [dict(E[0], agent_access=False)], False, 10, None)

def test_resolve_allowlist_warns_interpreters():
    paths, warns = resolve_allowlist(["true", "sh"])
    assert len(paths) == 2 and len(warns) == 1
    with pytest.raises(IssueError): resolve_allowlist(["no-such-prog-xyz"])

def test_revoke_all(vi_home):
    st = {"tokens": []}
    t1 = issue_token(st, "a", "1h", E, False, 10, None); issue_token(st, "b", "1h", E, False, 10, None)
    assert revoke_all(st) == 2 and all(t["revoked"] for t in st["tokens"])
    with pytest.raises(InvalidToken): open_bundle(t1)
    assert revoke_all(st) == 0

# tests/test_ratelimit.py
def test_sliding_window():
    t = [0.0]; rl = RateLimiter(2, clock=lambda: t[0])
    assert rl.allow("a") and rl.allow("a") and not rl.allow("a") and rl.allow("b")
    t[0] = 60.1; assert rl.allow("a")
```

- [ ] **Step 2: Run** `.venv/bin/python -m pytest tests/test_tokens.py tests/test_ratelimit.py -v`. Expected: FAIL.
- [ ] **Step 3: Implement** both modules.
- [ ] **Step 4: Run** the tests. Expected: PASS.
- [ ] **Step 5: Commit** `feat(agent): token registry operations and rate limiter`.

---

### Task 6: Entry lookup and socket IPC

**Files:**
- Create: `vi_agent/entries.py`, `vi_agent/ipc.py`, `tests/test_entries.py`, `tests/test_ipc.py`

**Interfaces:**
- Consumes: Task 1 `socket_path`, `ensure_agent_dir`; Task 5 `RateLimiter`.
- Produces (`vi_agent/entries.py`):
  - `class EntryNotFound(Exception)`; `class AmbiguousEntry(Exception)` with `.matches: list[dict]`
  - `public_view(e: dict) -> dict`: only `system, username, env, tag`
  - `find_entry(index: list[dict], system: str, username: str, env: str | None = None) -> int`: exact, case-sensitive match on system and username, filtered by env if given
  - `list_matching(index: list[dict], query: str = "") -> list[dict]`: case-insensitive substring match over system/username/env/tag; returns `public_view`s
- Produces (`vi_agent/ipc.py`):
  - `MAX_MSG = 1 << 20`; `send_msg(sock, obj: dict) -> None`; `recv_msg(sock) -> dict | None` (4-byte big-endian length + UTF-8 JSON; None on EOF; `ValueError` over `MAX_MSG`)
  - `peer_uid(sock) -> int`: Linux `SO_PEERCRED` (`struct ucred`: pid, uid, gid, as 3 ints); macOS `sock.getsockopt(0, 0x001, 256)` (`SOL_LOCAL`, `LOCAL_PEERCRED`) gives an `xucred` with the uid at bytes 4:8 (native-endian unsigned int)
  - `class AlreadyRunning(Exception)`
  - `@dataclass AgentRequest: conn_id: int; client: str; pid: int; tool: str; entry: dict; fields: list[str]; argv: list[str] | None; program: str | None; created: float; pre_approved: bool = False; response: dict | None = None; event: threading.Event = field(default_factory=threading.Event)` with method `respond(resp: dict) -> None` that sets `response` and `event`. The first call wins.
  - `grant_key(req: AgentRequest) -> tuple`: `(conn_id, system, username, env, tool, program)`
  - `class AgentSocketServer(path: Path, list_fn: Callable[[str], list[dict]], approval_timeout: int, rate_limit: int, uid: int | None = None)`:
    - `start() -> None`: if a socket file exists and accepts connections, raises `AlreadyRunning`; if it exists but refuses, unlinks it. Binds, chmods 0600, starts a daemon accept thread with one thread per connection.
    - `pending: queue.Queue[AgentRequest]`
    - `notices: queue.Queue[dict]`: the server puts `{"kind": "rate-limited", "client", "pid", "tool", "entry"}` here whenever it refuses a request for exceeding the rate limit, so the TUI can toast and audit it
    - `grant(req: AgentRequest) -> None`: adds `grant_key(req)` to the session grants
    - `stop() -> None`: closes the listener and all connections, unlinks the socket, answers every outstanding request with `{"ok": False, "error": "locked"}`, clears grants. Safe to call twice.
    - Per-connection protocol. The first message must be `{"op":"hello","client":str,"pid":int}`; reply `{"ok":True}`. A wrong peer uid closes the connection immediately with no reply. Then:
      - `{"op":"list","query":str}` → `{"ok":True,"items":list_fn(query)}`
      - `{"op":"fetch","tool":str,"entry":{"system","username","env"?},"fields":[...],"argv":[...]|None,"program":str|None}` → if the rate limit is exceeded (key = conn_id), `{"ok":False,"error":"rate-limited"}`. Otherwise build an `AgentRequest` (`pre_approved = grant_key in grants`), put it on `pending`, wait on its event for `approval_timeout` s (pre-approved: 5 s), and reply with `req.response`, or `{"ok":False,"error":"timeout"}` with `req.respond(...)` called so a late UI answer is ignored.
  - `connect(path: Path, client: str, pid: int) -> socket.socket | None`: returns a connected socket after a successful hello, or None if the socket is missing, refuses, or is stale

- [ ] **Step 1: Write failing tests:**

```python
# tests/test_entries.py
IDX = [{"system": "pg", "username": "admin", "env": "DEV", "tag": ""},
       {"system": "pg", "username": "admin", "env": "PROD", "tag": "WORK"}]

def test_find_entry_ambiguous_then_env_resolves():
    with pytest.raises(AmbiguousEntry) as ei: find_entry(IDX, "pg", "admin")
    assert len(ei.value.matches) == 2
    assert find_entry(IDX, "pg", "admin", "PROD") == 1
    with pytest.raises(EntryNotFound): find_entry(IDX, "pg", "root")

def test_list_matching():
    assert [e["env"] for e in list_matching(IDX, "work")] == ["PROD"]
    assert set(list_matching(IDX)[0]) == {"system", "username", "env", "tag"}

# tests/test_ipc.py: use a short socket path under /tmp via tempfile.mkdtemp(dir="/tmp") (macOS 104-byte limit)
def test_list_and_approve_roundtrip(sockdir):
    srv = AgentSocketServer(sockdir / "s", lambda q: [{"system": "pg"}], approval_timeout=5, rate_limit=10); srv.start()
    c = connect(sockdir / "s", "test", 1)
    send_msg(c, {"op": "list", "query": ""}); assert recv_msg(c)["items"] == [{"system": "pg"}]
    send_msg(c, {"op": "fetch", "tool": "run_with_secret", "entry": {"system": "pg", "username": "a"}, "fields": ["password"], "argv": ["psql"], "program": "/x/psql"})
    req = srv.pending.get(timeout=2); assert not req.pre_approved
    req.respond({"ok": True, "fields": {"password": "p"}}); srv.grant(req)
    assert recv_msg(c)["fields"] == {"password": "p"}
    send_msg(c, {"op": "fetch", "tool": "run_with_secret", "entry": {"system": "pg", "username": "a"}, "fields": ["password"], "argv": ["psql"], "program": "/x/psql"})
    assert srv.pending.get(timeout=2).pre_approved
    srv.stop()

def test_timeout_reply(sockdir):
    srv = AgentSocketServer(sockdir / "s", lambda q: [], approval_timeout=1, rate_limit=10); srv.start()
    c = connect(sockdir / "s", "t", 1)
    send_msg(c, {"op": "fetch", "tool": "get_secret", "entry": {"system": "x", "username": "y"}, "fields": ["password"], "argv": None, "program": None})
    assert recv_msg(c) == {"ok": False, "error": "timeout"}; srv.stop()

def test_stop_resolves_pending_as_locked(sockdir):
    srv = AgentSocketServer(sockdir / "s", lambda q: [], approval_timeout=30, rate_limit=10); srv.start()
    c = connect(sockdir / "s", "t", 1)
    send_msg(c, {"op": "fetch", "tool": "get_secret", "entry": {"system": "x", "username": "y"}, "fields": ["password"], "argv": None, "program": None})
    srv.pending.get(timeout=2); srv.stop()
    assert recv_msg(c) in ({"ok": False, "error": "locked"}, None)
    assert not (sockdir / "s").exists(); srv.stop()

def test_start_removes_stale_socket(sockdir):
    s = socket.socket(socket.AF_UNIX); s.bind(str(sockdir / "s")); s.close()
    srv = AgentSocketServer(sockdir / "s", lambda q: [], 5, 10); srv.start()
    assert connect(sockdir / "s", "t", 1) is not None; srv.stop()

def test_second_server_refused(sockdir):
    a = AgentSocketServer(sockdir / "s", lambda q: [], 5, 10); a.start()
    with pytest.raises(AlreadyRunning): AgentSocketServer(sockdir / "s", lambda q: [], 5, 10).start()
    a.stop()

def test_wrong_uid_rejected(sockdir):
    srv = AgentSocketServer(sockdir / "s", lambda q: [], 5, 10, uid=os.getuid() + 1); srv.start()
    assert connect(sockdir / "s", "t", 1) is None; srv.stop()

def test_rate_limited(sockdir):
    srv = AgentSocketServer(sockdir / "s", lambda q: [], approval_timeout=1, rate_limit=1); srv.start()
    c = connect(sockdir / "s", "t", 1)
    msg = {"op": "fetch", "tool": "get_secret", "entry": {"system": "x", "username": "y"}, "fields": ["password"], "argv": None, "program": None}
    send_msg(c, msg); srv.pending.get(timeout=2).respond({"ok": False, "error": "denied"}); recv_msg(c)
    send_msg(c, msg); assert recv_msg(c) == {"ok": False, "error": "rate-limited"}
    assert srv.notices.get(timeout=2)["kind"] == "rate-limited"; srv.stop()

def test_socket_mode(sockdir):
    srv = AgentSocketServer(sockdir / "s", lambda q: [], 5, 10); srv.start()
    assert stat.S_IMODE(os.stat(sockdir / "s").st_mode) == 0o600; srv.stop()
```

- [ ] **Step 2: Run** `.venv/bin/python -m pytest tests/test_entries.py tests/test_ipc.py -v`. Expected: FAIL.
- [ ] **Step 3: Implement** both modules. Add a `sockdir` fixture to `tests/conftest.py` that makes a 0700 directory under `/tmp` and removes it afterwards.
- [ ] **Step 4: Run** the tests. Expected: PASS. Run them 5 times (`pytest --count` isn't installed, so use a shell loop) to catch flakiness.
- [ ] **Step 5: Commit** `feat(agent): entry lookup and unix-socket IPC with approval queue`.

---

### Task 7: MCP server (`vault_agent.py`)

**Files:**
- Create: `vi_agent/server.py`, `vault_agent.py`, `tests/test_server.py`

**Interfaces:**
- Consumes: Tasks 2–6 (all names exactly as listed above), plus `load_config` semantics: read `CONFIG_PATH` JSON directly (respecting `VAULT_INVADERS_HOME` as in Task 1). Do not import `vault_invaders` (it imports curses).
- Produces (`vi_agent/server.py`):
  - `class AccessDenied(Exception)` (message shown to the agent), `class VaultUnavailable(AccessDenied)`
  - `class InteractiveBackend(sock)`: `mode = "interactive"`; `list(query) -> list[dict]`; `fetch(entry: dict, fields: list[str], tool: str, argv: list[str] | None, program: str | None) -> dict[str, str]`, which raises `AccessDenied(error)` when `ok` is False
  - `class UnattendedBackend(token: str)`: `mode = "unattended"`. Each call reopens the bundle. On `BundleExpired`: delete the bundle, audit `EXPIRED`, raise `AccessDenied("token expired")`. On `InvalidToken`: audit `INVALID_TOKEN` with a token_id only if it parses, raise `AccessDenied("invalid or revoked token")`. Rate limiting uses `policy.rate_limit` per process. `list` returns `public_view`s of bundle entries; `fetch` uses `find_entry` over the bundle entries.
  - `choose_backend(client: str, env: Mapping[str, str] = os.environ) -> InteractiveBackend | UnattendedBackend`: try `connect(socket_path(), client, os.getpid())`, then `VAULT_INVADERS_TOKEN`, else raise `VaultUnavailable("Vault is locked and no VAULT_INVADERS_TOKEN is set. Unlock Vault Invaders with interactive agent mode on, or issue a token.")`. Called **per tool call**.
  - Tool handler functions (plain functions, which the MCP layer wraps):
    - `tool_list_credentials(client: str, query: str = "") -> list[dict]`
    - `tool_run_with_secret(client: str, system: str, username: str, command: list[str], env: dict[str, str], environment: str | None = None, timeout: int = 120) -> dict`: returns `{"exit_code","stdout","stderr","timed_out","truncated"}`. Order: choose backend; resolve the program (interactive: `check_allowed(argv0, None)`; unattended: `check_allowed(argv0, policy.allowed_programs)`, and on `NotAllowed` audit `NOT_ALLOWED` and raise `AccessDenied`); fetch the mapped fields; run with `resolved_argv = [program] + command[1:]`; audit `COMPLETED` with `exit_code`. Unattended mode also audits the allow decision before running (`ALLOWED_ONCE`, mode unattended). Interactive decisions are audited by the TUI (Task 10).
    - `tool_get_secret(client: str, system: str, username: str, field: str, environment: str | None = None) -> str`: unattended requires `policy.allow_reveal`, otherwise `AccessDenied("raw reveal not allowed for this token")`; interactive is enforced by the TUI. `field` must be in `ALLOWED_FIELDS`.
  - `reveal_enabled(env=os.environ) -> bool`: True if config `agent_allow_reveal` is true **or** the token's policy allows reveal. Decides whether `get_secret` is registered at startup.
  - `main() -> None`: builds the `mcp` server named `"vault-invaders"`, registers `list_credentials` and `run_with_secret` (and `get_secret` when `reveal_enabled()`), passes the client name from the MCP initialize `clientInfo.name` (default `"unknown"`), converts `AccessDenied` into a tool error with its message, and runs over stdio. Tool descriptions must say that secrets are injected into the command's environment and never returned, and that `command` is an argv list.
- `vault_agent.py`: `from vi_agent.server import main; main()` under `if __name__ == "__main__"`. Put the script's own directory on `sys.path` so it runs from any cwd.

- [ ] **Step 1: Write failing tests** (unattended against a real bundle; interactive against an `AgentSocketServer` whose `pending` queue a test thread answers):

```python
@pytest.fixture
def token(vi_home, monkeypatch):
    priv, pub = generate_keypair(); write_public_key(pub)
    st = {"tokens": []}
    E = [{"system": "pg", "username": "u", "env": "PROD", "password": "pw-123", "agent_access": True}]
    tok = issue_token(st, "bot", "1h", E, False, 10, ["printenv"])
    monkeypatch.setenv("VAULT_INVADERS_TOKEN", tok)
    return tok, priv

def test_unattended_run_redacts_and_audits(token):
    r = tool_run_with_secret("t", "pg", "u", ["printenv", "PGPASSWORD"], {"PGPASSWORD": "password"})
    assert r["exit_code"] == 0 and "pw-123" not in r["stdout"] and "[REDACTED]" in r["stdout"]
    decisions = [x["decision"] for x in read_all(token[1]).records]
    assert decisions[-2:] == [ALLOWED_ONCE, COMPLETED]

def test_unattended_program_not_allowed(token):
    with pytest.raises(AccessDenied, match="not allowed"):
        tool_run_with_secret("t", "pg", "u", ["sh", "-c", "echo $P"], {"P": "password"})
    assert read_all(token[1]).records[-1]["decision"] == NOT_ALLOWED

def test_unattended_reveal_denied_by_policy(token):
    with pytest.raises(AccessDenied, match="raw reveal"): tool_get_secret("t", "pg", "u", "password")

def test_unattended_expired(token, monkeypatch):
    monkeypatch.setattr(time, "time", lambda: 10**12)
    with pytest.raises(AccessDenied, match="expired"): tool_list_credentials("t")

def test_list_never_returns_secrets(token):
    assert tool_list_credentials("t") == [{"system": "pg", "username": "u", "env": "PROD", "tag": ""}]

def test_choose_backend_stale_socket_falls_back(token, vi_home):
    ensure_agent_dir(); s = socket.socket(socket.AF_UNIX); s.bind(str(socket_path())); s.close()
    assert choose_backend("t").mode == "unattended"

def test_no_vault_available(vi_home, monkeypatch):
    monkeypatch.delenv("VAULT_INVADERS_TOKEN", raising=False)
    with pytest.raises(VaultUnavailable): choose_backend("t")

def test_interactive_denied_surfaces(vi_home):
    ensure_agent_dir()
    srv = AgentSocketServer(socket_path(), lambda q: [], 5, 10); srv.start()
    threading.Thread(target=lambda: srv.pending.get(timeout=5).respond({"ok": False, "error": "denied"}), daemon=True).start()
    with pytest.raises(AccessDenied, match="denied"):
        tool_run_with_secret("t", "pg", "u", ["true"], {"X": "password"})
    srv.stop()
```

(`vi_home` gives a long tmp path. If `socket_path()` goes over the macOS 104-byte limit in these tests, point `VAULT_INVADERS_HOME` at a `/tmp` mkdtemp for the interactive tests.)

- [ ] **Step 2: Run** `.venv/bin/python -m pytest tests/test_server.py -v`. Expected: FAIL.
- [ ] **Step 3: Implement** `vi_agent/server.py` and `vault_agent.py`. Check the `mcp==2.3.0` server API in `.venv/lib/python*/site-packages/mcp/` first.
- [ ] **Step 4: Run** the tests. Expected: PASS.
- [ ] **Step 5: Protocol smoke test.** Run `printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"smoke","version":"0"}}}' '{"jsonrpc":"2.0","method":"notifications/initialized"}' '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | VAULT_INVADERS_HOME=$(mktemp -d) .venv/bin/python vault_agent.py`. Expected: two JSON responses, the second listing `list_credentials` and `run_with_secret` and **not** `get_secret`. (Use the protocol version the installed SDK reports as latest if it rejects this one.)
- [ ] **Step 6: Commit** `feat(agent): MCP stdio server with interactive and unattended backends`.

---

### Task 8: TUI: agent-access flag and encrypted agent state

**Files:**
- Modify: `vault_invaders.py`: `_make_index` (430), `_encrypt_and_store` else-branch (466-472, use `_make_index`), `form_fields` (387), `draw_form` (793+), `handle_form_input` (1705+), `draw_list` (627+), `_apply_change_pw` (2011+), `_secure_cleanup` (499+)
- Create: `tests/test_agent_state.py`

**Interfaces:**
- Consumes: Task 4 `generate_keypair`, `write_public_key`; existing `encrypt_vault`/`decrypt_vault` (they serialize any JSON value).
- Produces (module-level, `vault_invaders.py`):
  - `load_agent_state(master_pw: str) -> dict`: if `agent_state_path()` is missing, returns a fresh state: it generates an audit keypair, writes the public key, and sets `{"audit_private_key": b64, "tokens": [], "audit_head": {"count": 0, "hash": ""}}`. Doesn't write the state file.
  - `save_agent_state(state: dict, master_pw: str) -> None`: `encrypt_vault(state, pw)` → `write_private(agent_state_path(), ...)`
- Produces (`VaultApp`):
  - `self._agent_state_cache: dict | None`
  - `agent_state() -> dict`: loads lazily on first call and caches until lock (costs one Argon2 derivation, about 1 s, the first time)
  - `persist_agent_state() -> None`
  - `_secure_cleanup` drops the cache. `_apply_change_pw` re-encrypts the agent state (if the file exists) under the new password **before** reporting success.
  - Entry dicts gain `agent_access: bool` (default False). The index includes it. The form gets an `AGENT ACCESS` toggle row (space/enter/click toggles, shown as `[x]`/`[ ]`). The list shows a dim `AI` badge after the env badge for flagged entries.

- [ ] **Step 1: Write failing tests:**

```python
def test_agent_state_roundtrip_and_pw_change(vi_home):
    import vault_invaders as vi
    st = vi.load_agent_state("pw-12345678"); st["tokens"].append({"id": "a"})
    vi.save_agent_state(st, "pw-12345678")
    assert stat.S_IMODE(agent_state_path().stat().st_mode) == 0o600
    assert vi.load_agent_state("pw-12345678")["tokens"] == [{"id": "a"}]
    with pytest.raises(Exception): vi.load_agent_state("wrong-password")
    assert read_public_key() is not None

def test_make_index_includes_agent_access():
    import vault_invaders as vi
    assert vi.VaultApp._make_index({"system": "s", "agent_access": True})["agent_access"] is True
    assert vi.VaultApp._make_index({"system": "s"})["agent_access"] is False
```

- [ ] **Step 2: Run** `.venv/bin/python -m pytest tests/test_agent_state.py -v`. Expected: FAIL.
- [ ] **Step 3: Implement** the helpers, the index field, and the `_encrypt_and_store` fix.
- [ ] **Step 4: Run** the tests. Expected: PASS.
- [ ] **Step 5: Implement the form toggle and list badge.** Manual check: `VAULT_INVADERS_HOME=$(mktemp -d) .venv/bin/python vault_invaders.py`. Create a vault, add an entry with AGENT ACCESS on, save, lock, unlock. Expected: the `AI` badge persists, editing the entry shows `[x]`, and the change-password flow still works.
- [ ] **Step 6: Commit** `feat(agent): per-entry agent access flag and encrypted agent state`.

---

### Task 9: TUI: Agent Access settings and token issuing

**Files:**
- Modify: `vault_invaders.py`: `draw_config` menu (1158-1167, add `("8","Agent Access","agent")`), new `cfg_mode` values `"agent"`, `"agent_issue"`, `"agent_token_show"` in `draw_config`, `handle_config_input`, `_exec_click`
- Create: `tests/test_agent_settings.py`

**Interfaces:**
- Consumes: Task 5 `issue_token`, `revoke_all`, `resolve_allowlist`, `TTL_CHOICES`, `IssueError`; Task 8 `agent_state()`, `persist_agent_state()`.
- Produces: config keys with defaults, in a module-level `AGENT_DEFAULTS` dict:
  `{"agent_interactive": False, "agent_unattended": False, "agent_allow_reveal": False, "agent_rate_limit": 10, "agent_approval_timeout": 60, "agent_restrict_commands": True, "agent_default_programs": []}`
  - `agent_settings(cfg: dict) -> dict`: merges `AGENT_DEFAULTS` with cfg
  - `RATE_LIMIT_CHOICES = [5, 10, 30, 60]`, `TIMEOUT_CHOICES = [30, 60, 120]`
- Screen `"agent"` rows: Interactive mode, Unattended mode, Allow raw reveal (red when on), Rate limit (cycles), Approval timeout (cycles), Restrict commands, Default programs (comma-separated text), `[ISSUE TOKEN]`, plus a footer listing active tokens (name, expiry countdown, unrestricted marker).
  - Turning **Unattended** off runs `revoke_all(self.agent_state())`, persists, and toasts `N TOKENS REVOKED`.
  - Turning **Interactive** on or off calls `start_agent_listener()`/`stop_agent_listener()` (Task 10; until then a no-op stub).
- Screen `"agent_issue"`: name, expiry (one of `TTL_CHOICES` keys), programs (pre-filled from defaults; hidden and replaced by a red `UNRESTRICTED: agent may run ANY command with these secrets` line when Restrict commands is off), the read-only list of flagged entries, and `[ISSUE]`. Disabled with an explanation when unattended mode is off or no entry is flagged. Interpreter warnings from `resolve_allowlist` show in red and need a second ENTER to confirm.
- Screen `"agent_token_show"`: shows the token once, offers `C` to copy (existing `copy_to_clipboard` + `clear_clipboard_after`), and shows the setup line `claude mcp add vault-invaders -e VAULT_INVADERS_TOKEN=<token> -- <sys.executable> <repo>/vault_agent.py` with the real interpreter and path filled in. Leaving the screen erases the token from memory (`secure_zero` on a bytearray copy) and never shows it again.

- [ ] **Step 1: Write failing tests** (pure helpers only):

```python
def test_agent_settings_defaults():
    import vault_invaders as vi
    s = vi.agent_settings({})
    assert s["agent_interactive"] is False and s["agent_unattended"] is False
    assert s["agent_restrict_commands"] is True and s["agent_rate_limit"] == 10
    assert vi.agent_settings({"agent_rate_limit": 30})["agent_rate_limit"] == 30
```

- [ ] **Step 2: Run** `.venv/bin/python -m pytest tests/test_agent_settings.py -v`. Expected: FAIL.
- [ ] **Step 3: Implement** `AGENT_DEFAULTS`, `agent_settings`, and the three screens following the existing `cfg_mode` patterns (keyboard + mouse zones, theme colors).
- [ ] **Step 4: Run** the tests. Expected: PASS.
- [ ] **Step 5: Manual check** in an isolated home. Flag one entry, enable unattended, issue a 1 h token allowing `printenv`, and copy the token. Then run `VAULT_INVADERS_HOME=<home> VAULT_INVADERS_TOKEN=<token> .venv/bin/python -c "from vi_agent.server import tool_run_with_secret as r; print(r('cli','<sys>','<user>',['printenv','P'],{'P':'password'}))"`. Expected: stdout `[REDACTED]`. Turn unattended off: expected toast `1 TOKENS REVOKED`, and rerunning the command raises `invalid or revoked token`.
- [ ] **Step 6: Commit** `feat(agent): agent access settings and token issuing`.

---

### Task 10: TUI: interactive listener and approval modal

**Files:**
- Modify: `vault_invaders.py`: `VaultApp.__init__`, `run` (2293+), `draw` (1543+), `_secure_cleanup`, new methods below
- Create: `tests/test_approval.py`

**Interfaces:**
- Consumes: Task 6 `AgentSocketServer`, `AgentRequest`, `AlreadyRunning`, `find_entry`, `list_matching`, `EntryNotFound`, `AmbiguousEntry`; Task 4 `append` + decision constants; Task 9 `agent_settings`.
- Produces (`VaultApp`):
  - `start_agent_listener() -> None`: only when `agent_interactive` is on and the vault is unlocked. Creates `AgentSocketServer(socket_path(), list_fn=self._agent_list, approval_timeout, rate_limit)`. On `AlreadyRunning`, toasts `AGENT LISTENER ALREADY RUNNING IN ANOTHER WINDOW`.
  - `stop_agent_listener() -> None`, called from `_secure_cleanup` (so lock and quit both stop it) and when the setting is turned off
  - `_agent_list(query: str) -> list[dict]`: `list_matching(self._entry_index, query)`, plus a `LISTED` audit record
  - `resolve_agent_request(req: AgentRequest, decision: str) -> dict`: the single decision point, testable without curses.
    - `decision` is one of `ALLOWED_ONCE`, `ALLOWED_SESSION`, `DENIED`.
    - On allow: looks up the entry (`find_entry` with `env`), decrypts it, and returns `{"ok": True, "fields": {f: entry.get(f, "") for f in req.fields}}`. Lookup failures return `{"ok": False, "error": "<message listing matches>"}`.
    - `tool == "get_secret"` with `agent_allow_reveal` off always returns `{"ok": False, "error": "raw reveal disabled in Vault Invaders settings"}`.
    - Requested fields outside `ALLOWED_FIELDS` → error.
    - `ALLOWED_SESSION` calls `server.grant(req)`.
    - Always writes one audit record (mode interactive, client, pid, tool, system/username/env, argv, program, decision).
  - Main loop: on each iteration, before drawing, drain `notices` (for each: toast `AI ▸ <client> RATE LIMITED` and write a `RATE_LIMITED` audit record), then drain `pending`. Pre-approved requests are resolved straight away as `ALLOWED_SESSION` and toast `AI ▸ <client> ran <program basename> with <system>`. Others go to `self.agent_queue`. If `self.agent_modal` is None, the next request becomes the modal.
  - Modal (drawn last, above every other mode): matches the spec mockup, shows the countdown from `req.created + approval_timeout`, and marks `get_secret` in red as `REVEAL RAW SECRET`. Keys `1` allow once, `2` allow for session (not offered for `get_secret`), `3`/ESC deny. These keys are consumed by the modal and never reach the underlying mode. When the countdown hits 0, the modal closes and the request is answered by the server's timeout. Write a `TIMEOUT` audit record.
  - `last_activity` is updated only by real keystrokes (existing behavior). The listener thread never touches it.

- [ ] **Step 1: Write failing tests.** Build the app with `VaultApp.__new__(VaultApp)`, set only the attributes `resolve_agent_request` uses (`_entry_index`, `_encrypted_entries`, `_session_key` via `_init_secure_storage`'s helpers, `cfg`, a fake server with `grant` recorded), and a real audit keypair in `vi_home`:

```python
def test_allow_once_returns_only_requested_fields(app, req): ...
    # resp == {"ok": True, "fields": {"password": "pw"}}; audit last decision == ALLOWED_ONCE; no "pw" in audit file
def test_session_grant_recorded(app, req): ...
    # ALLOWED_SESSION → fake_server.granted == [req]
def test_get_secret_blocked_when_reveal_off(app, req_get_secret): ...
    # even with ALLOWED_ONCE → ok False, error contains "raw reveal disabled"
def test_disallowed_field(app, req_notes_field): ...
    # fields=["notes"] → ok False
def test_ambiguous_entry_message(app_two_envs, req_no_env): ...
    # ok False and error mentions both envs
def test_denied(app, req): ...
    # resp == {"ok": False, "error": "denied"}; audit decision DENIED
```

Write these as full pytest functions with the shown assertions. The fixtures `app`, `req`, etc. live in the test file.
- [ ] **Step 2: Run** `.venv/bin/python -m pytest tests/test_approval.py -v`. Expected: FAIL.
- [ ] **Step 3: Implement** the methods, the loop integration and the modal drawing.
- [ ] **Step 4: Run** the tests. Expected: PASS.
- [ ] **Step 5: Manual end-to-end check** in an isolated home. Enable interactive mode, then in a second terminal call `tool_run_with_secret` as in Task 9 (no token set). Expected:
  - the modal appears;
  - `1` returns the redacted result;
  - `2`, then the same call again, auto-approves with a toast;
  - a different program asks again;
  - `3` gives `AccessDenied: denied`;
  - waiting 60 s gives `timeout`;
  - locking while the modal is open gives `locked`, and `agent.sock` is gone;
  - `kill -9` on the TUI and restarting it lets the listener bind again;
  - auto-lock still fires on schedule while an agent sends requests every 10 s.
- [ ] **Step 6: Commit** `feat(agent): interactive approval modal and socket listener`.

---

### Task 11: TUI: AUDIT tab

**Files:**
- Modify: `vault_invaders.py`: `TABS` (362, append `"🛡 Audit"` as index 4; do **not** renumber existing tabs), `draw` (1543+), `_enter_tab` (1621+), tab/mouse handlers, new `draw_audit`/`handle_audit_input`
- Create: `tests/test_audit_view.py`

**Interfaces:**
- Consumes: Task 4 `read_all`, `AuditReadResult`; Task 5 `revoke_token`, `token_status`; Task 6 server grants; Task 8 `agent_state()`/`persist_agent_state()`.
- Produces:
  - `filter_audit(records: list[dict], agent: str | None, entry: str | None, decision: str | None, mode: str | None) -> list[dict]` (module-level, pure; `entry` matches `system`, case-insensitive substring)
  - `audit_summary(records: list[dict], now: float) -> str`: `"<n_agents> agents · <n_today> requests today · <n_denied_today> denied"`, where "today" is local midnight onwards, agents counts distinct `client` values, and denied counts `DENIED`, `TIMEOUT`, `RATE_LIMITED`, `NOT_ALLOWED`, `EXPIRED`, `INVALID_TOKEN`, `LOCKED`
  - The tripwire head lives in the encrypted agent state (`audit_head`), not in the plain config as the spec suggested. The spec allows this as a stronger version of the same check.
  - On entering the tab: `read_all(priv, expected_head=(state count, state hash))`. If the chain is intact and there's no tripwire, store the new head in the agent state and persist it. If `broken_at` or `tripwire` is set, show a red banner (`⚠ AUDIT LOG TAMPERED AT ENTRY N` / `⚠ AUDIT LOG TRUNCATED OR REPLACED`) and **don't** update the stored head.
  - Layout: summary line; filter row (cycle agent / decision / mode with `a`/`d`/`m`, `/` for entry text); event list newest first, colored green for allowed, red for denied-class, dim for `listed`/`completed`; ENTER opens a detail view showing every record field; `t` switches to a Tokens panel (name, status, expiry, entries, programs or `UNRESTRICTED`, with `r` to revoke after a confirmation); `s` switches to a Sessions panel (current grants from the listener, with `r` to revoke a grant).
  - Revoking a session grant removes its key from the server's grants. Add `AgentSocketServer.revoke_grant(key: tuple) -> None` and `grants_snapshot() -> list[tuple]` to `vi_agent/ipc.py`, with a test in `tests/test_ipc.py`.

- [ ] **Step 1: Write failing tests:**

```python
R = [{"ts": 0, "client": "claude-code", "system": "pg", "decision": "denied", "mode": "interactive"},
     {"ts": 0, "client": "bot", "system": "aws", "decision": "allowed-once", "mode": "unattended"}]

def test_filter_audit():
    import vault_invaders as vi
    assert vi.filter_audit(R, None, "PG", None, None) == [R[0]]
    assert vi.filter_audit(R, "bot", None, None, None) == [R[1]]
    assert vi.filter_audit(R, None, None, None, "interactive") == [R[0]]

def test_audit_summary_today():
    import vault_invaders as vi, time
    now = time.time(); recs = [dict(r, ts=now) for r in R] + [dict(R[0], ts=now - 3 * 86400)]
    assert vi.audit_summary(recs, now) == "2 agents · 2 requests today · 1 denied"

def test_revoke_grant(sockdir): ...  # grant a request, revoke_grant(key), next fetch is not pre_approved
```

- [ ] **Step 2: Run** `.venv/bin/python -m pytest tests/test_audit_view.py tests/test_ipc.py -v`. Expected: FAIL.
- [ ] **Step 3: Implement** the helpers, `revoke_grant`/`grants_snapshot`, and the tab.
- [ ] **Step 4: Run** the full suite: `.venv/bin/python -m pytest -v`. Expected: all PASS.
- [ ] **Step 5: Manual check** in an isolated home after the Task 10 flows:
  - events appear with the right colors and filters;
  - the detail view shows argv and no secret;
  - revoking a token from the Tokens panel makes the next unattended call fail;
  - deleting a middle line of `audit.log` with an editor shows the tamper banner;
  - truncating the file shows the truncation banner.
- [ ] **Step 6: Commit** `feat(agent): audit tab with filters, token and session revocation`.

---

### Task 12: Documentation and end-to-end verification with Claude Code

**Files:**
- Modify: `README.md` (new "Agent Access" section; update the Features list)

**Interfaces:**
- Consumes: everything above.

- [ ] **Step 1: Write the README "Agent Access" section** covering:
  - the two modes and how to enable them;
  - setup commands: `claude mcp add vault-invaders -- <venv>/bin/python <repo>/vault_agent.py` for interactive, and the `-e VAULT_INVADERS_TOKEN=...` form for unattended;
  - the three tools, and the fact that `get_secret` exists only when raw reveal is on;
  - the AUDIT tab;
  - a **Threat model** subsection copied in substance from the spec: what's in scope, what's out of scope, the token + bundle offline-decrypt limitation, and "rotate the credentials a leaked token covered";
  - a **Sandbox your agent** subsection with a Claude Code settings snippet that denies `Read`/`Edit` on `~/.vault_invaders/**`, `~/.vault_invaders.conf`, `~/.vault_invaders.enc`, plus the bash sandbox filesystem deny for the same paths. Verify the exact current settings keys against the Claude Code docs (e.g. via the `claude-code-guide` agent) before writing them; don't guess the schema.
- [ ] **Step 2: Real end-to-end check with Claude Code** in an isolated home. Register the server with `claude mcp add` (pointing at a launcher that sets `VAULT_INVADERS_HOME`), then in a Claude Code session ask it to "list my vault credentials" and "run `printenv PGPASSWORD` with the pg credential". Expected:
  - the TUI modal appears and the result is `[REDACTED]`;
  - the AUDIT tab shows the client name Claude Code reported;
  - with the TUI closed and a token set, the call succeeds without a modal;
  - with a disallowed program, it's refused.
  Remove the test MCP registration afterwards (`claude mcp remove vault-invaders`).
- [ ] **Step 3: Run** `.venv/bin/python -m pytest -v`. Expected: all PASS.
- [ ] **Step 4: Commit** `docs(agent): agent access guide, threat model, sandbox config`.
