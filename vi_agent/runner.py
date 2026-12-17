# SPDX-License-Identifier: MIT
# Copyright (c) 2026 John Robert Martinez
"""Run a command with vault fields injected into its environment; redact output."""
import base64
import os
import re
import signal
import subprocess
import threading
import urllib.parse
from dataclasses import dataclass

ALLOWED_FIELDS = ("password", "username", "hostname", "port", "url")
MAX_OUTPUT = 65536
DEFAULT_TIMEOUT = 120
TRUNCATION_MARKER = "\n[OUTPUT TRUNCATED]"
_ENV_NAME = re.compile(r"^[A-Z_][A-Z0-9_]*$")
VAULT_ENV_PREFIX = "VAULT_INVADERS_"  # never passed to, or settable for, a child


@dataclass
class RunResult:
    exit_code: int | None
    stdout: str
    stderr: str
    timed_out: bool
    truncated: bool


def redact(text: str, secrets: list[str]) -> str:
    """Single pass: find every form of every secret in the ORIGINAL text, merge
    overlapping/adjacent spans, and emit one marker per merged span."""
    forms = set()
    for s in secrets:
        if not s:
            continue
        raw = s.encode()
        forms.update({
            s,
            base64.b64encode(raw).decode(),
            base64.urlsafe_b64encode(raw).decode(),
            urllib.parse.quote(s, safe=""),
        })
    spans = []
    for form in forms:
        i = text.find(form)
        while i != -1:
            spans.append((i, i + len(form)))
            i = text.find(form, i + 1)
    if not spans:
        return text
    spans.sort()
    out, pos = [], 0
    cur_start, cur_end = spans[0]
    for start, end in spans[1:]:
        if start <= cur_end:
            cur_end = max(cur_end, end)
            continue
        out.append(text[pos:cur_start]); out.append("[REDACTED]")
        pos, (cur_start, cur_end) = cur_end, (start, end)
    out.append(text[pos:cur_start]); out.append("[REDACTED]")
    out.append(text[cur_end:])
    return "".join(out)


MIN_REDACT_LEN = 8  # non-password fields shorter than this are not treated as secrets
READ_CAP = MAX_OUTPUT * 4  # bytes kept per stream; the rest is discarded


def _read_capped(pipe, sink: list) -> None:
    kept = 0
    while True:
        chunk = pipe.read(65536)
        if not chunk:
            break
        if kept < READ_CAP:
            chunk = chunk[:READ_CAP - kept]
            sink.append(chunk)
            kept += len(chunk)


def _decode(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def run_with_secret(resolved_argv: list[str], env_map: dict[str, str], entry: dict,
                    timeout: int = DEFAULT_TIMEOUT, extra_redact: "list[str]" = ()) -> RunResult:
    injected = {}
    secrets = [s for s in extra_redact if s]
    for name, field in env_map.items():
        if not _ENV_NAME.match(name) or name.startswith(VAULT_ENV_PREFIX):
            raise ValueError(f"invalid environment variable name: {name}")
        if field not in ALLOWED_FIELDS:
            raise ValueError(f"field not allowed: {field}")
        value = entry.get(field)
        if value is None or str(value) == "":
            # Never let an inherited variable stand in for a missing vault field.
            raise ValueError(f"entry has no {field}")
        value = str(value)
        injected[name] = value
        if field == "password" or len(value) >= MIN_REDACT_LEN:
            secrets.append(value)
    # The vault's own settings (notably VAULT_INVADERS_TOKEN) must never reach a child.
    base = {k: v for k, v in os.environ.items() if not k.startswith(VAULT_ENV_PREFIX)}
    for name in env_map:
        base.pop(name, None)
    env = {**base, **injected}

    proc = subprocess.Popen(resolved_argv, shell=False, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            env=env, start_new_session=True)
    bufs: list[list] = [[], []]
    threads = [threading.Thread(target=_read_capped, args=(p, b), daemon=True)
               for p, b in ((proc.stdout, bufs[0]), (proc.stderr, bufs[1]))]
    for t in threads:
        t.start()
    timed_out = False
    exit_code: int | None
    try:
        exit_code = proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out, exit_code = True, None
    finally:
        try:  # kill the whole process group, including leftover grandchildren
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        proc.wait()
    for t in threads:
        t.join(timeout=5)
    proc.stdout.close(); proc.stderr.close()

    truncated = False
    streams = []
    for buf in bufs:
        # Redact before truncating so a secret cut at the boundary cannot leak a prefix.
        text = redact(_decode(b"".join(buf)), secrets)
        if len(text) > MAX_OUTPUT:
            text = text[:MAX_OUTPUT] + TRUNCATION_MARKER
            truncated = True
        streams.append(text)
    return RunResult(exit_code, streams[0], streams[1], timed_out, truncated)
