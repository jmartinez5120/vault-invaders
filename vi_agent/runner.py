"""Run a command with vault fields injected into its environment; redact output."""
import base64
import os
import re
import subprocess
import urllib.parse
from dataclasses import dataclass

ALLOWED_FIELDS = ("password", "username", "hostname", "port", "url")
MAX_OUTPUT = 65536
DEFAULT_TIMEOUT = 120
TRUNCATION_MARKER = "\n[OUTPUT TRUNCATED]"
_ENV_NAME = re.compile(r"^[A-Z_][A-Z0-9_]*$")


@dataclass
class RunResult:
    exit_code: int | None
    stdout: str
    stderr: str
    timed_out: bool
    truncated: bool


def redact(text: str, secrets: list[str]) -> str:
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
    for form in sorted(forms, key=len, reverse=True):
        text = text.replace(form, "[REDACTED]")
    return text


def _decode(data: bytes | str | None) -> str:
    if data is None:
        return ""
    if isinstance(data, str):
        return data
    return data.decode("utf-8", errors="replace")


def run_with_secret(resolved_argv: list[str], env_map: dict[str, str], entry: dict,
                    timeout: int = DEFAULT_TIMEOUT) -> RunResult:
    injected = {}
    for name, field in env_map.items():
        if not _ENV_NAME.match(name):
            raise ValueError(f"invalid environment variable name: {name}")
        if field not in ALLOWED_FIELDS:
            raise ValueError(f"field not allowed: {field}")
        value = entry.get(field)
        if value is not None and str(value) != "":
            injected[name] = str(value)
    env = {**os.environ, **injected}
    secrets = list(injected.values())

    timed_out = False
    exit_code: int | None
    try:
        proc = subprocess.run(resolved_argv, shell=False, stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=timeout, env=env)
        exit_code, out, err = proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as e:  # subprocess.run already killed the child
        timed_out, exit_code, out, err = True, None, e.stdout, e.stderr

    truncated = False
    streams = []
    for raw in (out, err):
        # Redact before truncating so a secret cut at the boundary cannot leak a prefix.
        text = redact(_decode(raw), secrets)
        if len(text) > MAX_OUTPUT:
            text = text[:MAX_OUTPUT] + TRUNCATION_MARKER
            truncated = True
        streams.append(text)
    return RunResult(exit_code, streams[0], streams[1], timed_out, truncated)
