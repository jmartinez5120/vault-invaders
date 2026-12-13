import pytest

from vi_agent.allowlist import NotAllowed, check_allowed, is_interpreter, resolve_program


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


def test_empty_list_allows_any_program_except_shells():
    assert check_allowed("true", []).endswith("/true")
    for shell in ("sh", "env"):
        with pytest.raises(NotAllowed, match="shells and interpreters are blocked"):
            check_allowed(shell, [])


def test_listed_programs_still_exact(tmp_path):
    allowed = [resolve_program("true")]
    assert check_allowed("true", allowed) == allowed[0]
    with pytest.raises(NotAllowed, match="program not allowed"):
        check_allowed("false", allowed)
    assert check_allowed("sh", None)  # unrestricted (Restrict commands off) still allows shells
