import pytest

from vi_agent.runner import MAX_OUTPUT, TRUNCATION_MARKER, redact, run_with_secret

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


def test_redact_short_secret_inside_text_is_single_pass():
    out = redact("pw=s3cr3tLONG user=E", ["s3cr3tLONG", "E"])
    assert out == "pw=[REDACTED] user=[REDACTED]"


def test_redact_overlapping_secrets_merge():
    assert redact("abcdefgh", ["abcdef", "cdefgh"]) == "[REDACTED]"


def test_redact_marker_not_rescanned():
    assert redact("xx secret yy", ["secret", "RED", "[", "ACT"]) == "xx [REDACTED] yy"


def test_only_password_and_long_fields_redacted():
    entry = {"password": "pw", "port": "5432", "hostname": "db.internal.example"}
    r = run_with_secret(["/bin/sh", "-c", 'echo "$P $PW $H"'],
                        {"P": "port", "PW": "password", "H": "hostname"}, entry)
    assert r.stdout.strip() == "5432 [REDACTED] [REDACTED]"


def test_timeout_kills_grandchildren(tmp_path):
    import os, time
    pidfile = tmp_path / "pid"
    script = f"(sleep 30 & echo $! > {pidfile}; wait) & sleep 30"
    r = run_with_secret(["/bin/sh", "-c", script], {"X": "password"}, ENTRY, timeout=1)
    assert r.timed_out
    pid = int(pidfile.read_text())
    for _ in range(20):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.1)
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)


def test_vault_env_not_inherited_by_child(monkeypatch):
    monkeypatch.setenv("VAULT_INVADERS_TOKEN", "vit_leak_token_value")
    monkeypatch.setenv("VAULT_INVADERS_HOME", "/tmp/leak-home")
    r = run_with_secret(["/usr/bin/printenv"], {"PGPASSWORD": "password"}, ENTRY)
    assert r.exit_code == 0 and "PGPASSWORD=" in r.stdout
    assert "VAULT_INVADERS_" not in r.stdout and "vit_leak" not in r.stdout


def test_injected_name_may_not_use_vault_prefix():
    with pytest.raises(ValueError):
        run_with_secret(["/usr/bin/true"], {"VAULT_INVADERS_TOKEN": "password"}, ENTRY)


def test_extra_redact():
    r = run_with_secret(["/bin/sh", "-c", "echo extra-value-123"], {"X": "password"}, ENTRY,
                        extra_redact=["extra-value-123"])
    assert "extra-value-123" not in r.stdout and "[REDACTED]" in r.stdout


def test_missing_field_errors_even_if_inherited(monkeypatch, tmp_path):
    monkeypatch.setenv("PGPASSWORD", "inherited-parent-value")
    marker = tmp_path / "ran"
    with pytest.raises(ValueError, match="entry has no password"):
        run_with_secret(["/usr/bin/touch", str(marker)], {"PGPASSWORD": "password"},
                        {"username": "admin"})
    assert not marker.exists()


def test_empty_field_errors():
    with pytest.raises(ValueError, match="entry has no hostname"):
        run_with_secret(["/usr/bin/true"], {"H": "hostname"}, {"password": "x", "hostname": ""})


def test_inherited_mapped_var_replaced_by_vault_value(monkeypatch):
    monkeypatch.setenv("PGPASSWORD", "inherited-parent-value")
    r = run_with_secret(["/usr/bin/printenv", "PGPASSWORD"], {"PGPASSWORD": "password"}, ENTRY)
    assert "inherited-parent-value" not in r.stdout and r.stdout.strip() == "[REDACTED]"
