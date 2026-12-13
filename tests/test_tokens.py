import json
import os

import pytest

from vi_agent import audit
from vi_agent.audit import generate_keypair, read_all, write_public_key
from vi_agent.bundle import InvalidToken, bundle_path, open_bundle
from vi_agent.paths import UnsafePathError, audit_log_path, ensure_agent_dir
from vi_agent.tokens import (
    IssueError, RevokeError, issue_token, resolve_allowlist, revoke_all, revoke_token, token_status,
    update_token,
)

E = [{"system": "pg", "username": "u", "env": "PROD", "password": "x", "agent_access": True}]


def test_issue_and_open(vi_home):
    st = {"tokens": []}
    tok = issue_token(st, "bot", "1h", E, False, 10, ["true"], now=1000.0)
    hdr, entries = open_bundle(tok, now=1001.0)
    assert hdr.expires == 1000.0 + 3600 and hdr.policy.allowed_programs[0].endswith("/true")
    rec = st["tokens"][0]; assert rec["entries"] == [{"system": "pg", "username": "u", "env": "PROD"}]


def test_bundle_holds_only_lookup_and_injectable_fields(vi_home):
    full = dict(E[0], notes="private notes", description="desc", favorite=True,
                hostname="db.example", port="5432", url="https://x", tag="WORK",
                custom_key="nope")
    tok = issue_token({"tokens": []}, "bot", "1h", [full], False, 10, None)
    _, entries = open_bundle(tok)
    assert entries == [{"system": "pg", "username": "u", "env": "PROD", "tag": "WORK",
                        "password": "x", "hostname": "db.example", "port": "5432",
                        "url": "https://x"}]


def test_bundle_omits_missing_fields(vi_home):
    tok = issue_token({"tokens": []}, "bot", "1h", E, False, 10, None)
    _, entries = open_bundle(tok)
    assert entries == [{"system": "pg", "username": "u", "env": "PROD", "password": "x"}]


def test_state_keeps_token_for_editing_but_no_credential_values(vi_home):
    """The (master-password-encrypted) state keeps the token string so the
    token can be edited later; credential values stay only in the bundle."""
    ents = [dict(E[0], password="hunter2-unique")]
    st = {"tokens": []}
    tok = issue_token(st, "bot", "1h", ents, False, 10, None)
    assert st["tokens"][0]["token"] == tok
    assert "hunter2-unique" not in json.dumps(st)


def test_issue_rejects_unflagged_and_empty(vi_home):
    with pytest.raises(IssueError): issue_token({"tokens": []}, "bot", "1h", [], False, 10, None)
    with pytest.raises(IssueError): issue_token({"tokens": []}, "bot", "1h", [dict(E[0], agent_access=False)], False, 10, None)
    with pytest.raises(IssueError): issue_token({"tokens": []}, "", "1h", E, False, 10, None)
    with pytest.raises(IssueError): issue_token({"tokens": []}, "bot", "2h", E, False, 10, None)


def test_issue_empty_program_list_allows_any_but_shells(vi_home):
    from vi_agent.bundle import open_bundle
    priv, pub = generate_keypair(); write_public_key(pub)
    st = {"tokens": []}
    tok = issue_token(st, "bot", "1h", E, False, 10, [])
    hdr, _ = open_bundle(tok)
    assert hdr.policy.allowed_programs == [] and st["tokens"][0]["allowed_programs"] == []
    assert read_all(priv).records[-1]["reason"] == "token 'bot' (ANY PROGRAM EXCEPT SHELLS/INTERPRETERS)"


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


def test_token_status(vi_home):
    st = {"tokens": []}
    issue_token(st, "a", "1h", E, False, 10, None, now=1000.0)
    rec = st["tokens"][0]
    assert token_status(rec, now=1001.0) == "active"
    assert token_status(rec, now=1000.0 + 3601) == "expired"
    revoke_token(st, rec["id"])
    assert token_status(rec, now=1001.0) == "revoked"


def test_audit_records(vi_home):
    priv, pub = generate_keypair(); write_public_key(pub)
    st = {"tokens": []}
    tok = issue_token(st, "bot", "1h", E, False, 10, None)
    revoke_token(st, st["tokens"][0]["id"])
    recs = read_all(priv).records
    assert [r["decision"] for r in recs] == [audit.ISSUED, audit.REVOKED]
    assert all(r["mode"] == "unattended" for r in recs)
    assert [r["reason"] for r in recs] == ["token 'bot' (UNRESTRICTED)", "token 'bot'"]
    assert tok not in json.dumps(recs) and tok.split("_")[2] not in json.dumps(recs)


def test_revoke_survives_hostile_audit_log(vi_home):
    priv, pub = generate_keypair(); write_public_key(pub)
    st = {"tokens": []}
    tok = issue_token(st, "bot", "1h", E, False, 10, None)
    tid = st["tokens"][0]["id"]
    ensure_agent_dir()
    log = audit_log_path()
    if log.exists(): log.unlink()
    os.mkfifo(str(log))
    with pytest.raises(UnsafePathError):
        revoke_token(st, tid)
    assert st["tokens"][0]["revoked"] is True
    assert not bundle_path(tid).exists()
    with pytest.raises(InvalidToken): open_bundle(tok)


def test_revoke_all_continues_then_raises(vi_home):
    priv, pub = generate_keypair(); write_public_key(pub)
    st = {"tokens": []}
    issue_token(st, "a", "1h", E, False, 10, None); issue_token(st, "b", "1h", E, False, 10, None)
    log = audit_log_path(); log.unlink(); os.symlink("/nonexistent-target", str(log))
    with pytest.raises(UnsafePathError):
        revoke_all(st)
    assert all(t["revoked"] for t in st["tokens"])
    assert not any(bundle_path(t["id"]).exists() for t in st["tokens"])


def test_issue_survives_hostile_audit_log(vi_home):
    priv, pub = generate_keypair(); write_public_key(pub)
    ensure_agent_dir(); os.symlink("/nonexistent-target", str(audit_log_path()))
    st = {"tokens": []}
    with pytest.raises(UnsafePathError):
        issue_token(st, "bot", "1h", E, False, 10, None)
    assert len(st["tokens"]) == 1 and bundle_path(st["tokens"][0]["id"]).exists()


def _plant_dir(tid):
    ensure_agent_dir()
    bundle_path(tid).unlink()
    os.mkdir(str(bundle_path(tid)))


def test_revoke_undeletable_bundle_marks_and_raises(vi_home):
    priv, pub = generate_keypair(); write_public_key(pub)
    st = {"tokens": []}
    issue_token(st, "bot", "1h", E, False, 10, None)
    tid = st["tokens"][0]["id"]
    _plant_dir(tid)
    with pytest.raises(RevokeError):
        revoke_token(st, tid)
    assert st["tokens"][0]["revoked"] is True
    rec = read_all(priv).records[-1]
    assert rec["decision"] == audit.REVOKED and "bundle NOT deleted" in rec["reason"]


def test_revoke_all_continues_past_undeletable(vi_home):
    st = {"tokens": []}
    issue_token(st, "a", "1h", E, False, 10, None); issue_token(st, "b", "1h", E, False, 10, None)
    _plant_dir(st["tokens"][0]["id"])
    with pytest.raises(RevokeError):
        revoke_all(st)
    assert all(t["revoked"] for t in st["tokens"])
    assert not bundle_path(st["tokens"][1]["id"]).exists()


def test_issued_audit_marks_unrestricted_only(vi_home):
    priv, pub = generate_keypair(); write_public_key(pub)
    st = {"tokens": []}
    issue_token(st, "wild", "1h", E, False, 10, None)
    issue_token(st, "tame", "1h", E, False, 10, ["true"])
    issued = [r for r in read_all(priv).records if r["decision"] == audit.ISSUED]
    assert "UNRESTRICTED" in issued[0]["reason"]
    assert "UNRESTRICTED" not in issued[1]["reason"]


def test_issue_audit_oserror_returned_after_work(vi_home, monkeypatch):
    priv, pub = generate_keypair(); write_public_key(pub)

    def full(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(audit, "append", full)
    st = {"tokens": []}
    with pytest.raises(OSError):
        issue_token(st, "bot", "1h", E, False, 10, None)
    tid = st["tokens"][0]["id"]
    assert bundle_path(tid).exists()
    with pytest.raises(OSError):
        revoke_token(st, tid)
    assert st["tokens"][0]["revoked"] is True and not bundle_path(tid).exists()


def test_revoke_all_continues_past_audit_oserror(vi_home, monkeypatch):
    priv, pub = generate_keypair(); write_public_key(pub)
    st = {"tokens": []}
    issue_token(st, "a", "1h", E, False, 10, None); issue_token(st, "b", "1h", E, False, 10, None)

    def full(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(audit, "append", full)
    with pytest.raises(OSError):
        revoke_all(st)
    assert all(t["revoked"] for t in st["tokens"])
    assert not any(bundle_path(t["id"]).exists() for t in st["tokens"])


# ---- editing a token in place ------------------------------------------------

E2 = E + [{"system": "api", "username": "a", "env": None, "password": "y", "agent_access": True}]


def _bundle_files():
    from vi_agent.paths import bundles_dir
    return sorted(p.name for p in bundles_dir().iterdir())


def test_update_rewrites_bundle_and_keeps_the_token(vi_home):
    st = {"tokens": []}
    tok = issue_token(st, "bot", "1h", E, False, 10, ["true"], now=1000.0)
    update_token(st, st["tokens"][0]["id"], "bot2", None, E2, True, 30, ["false"], now=1500.0)
    hdr, ents = open_bundle(tok, now=1600.0)
    assert hdr.name == "bot2" and hdr.created == 1000.0 and hdr.expires == 1000.0 + 3600
    assert hdr.policy.allow_reveal is True and hdr.policy.rate_limit == 30
    assert hdr.policy.allowed_programs[0].endswith("/false")
    assert [e["system"] for e in ents] == ["pg", "api"]
    rec = st["tokens"][0]
    assert rec["name"] == "bot2" and rec["token"] == tok and rec["rate_limit"] == 30
    assert rec["entries"][1] == {"system": "api", "username": "a", "env": None}
    assert rec["allowed_programs"][0].endswith("/false") and rec["allow_reveal"] is True
    assert _bundle_files() == [f"{rec['id']}.bundle"]  # no temp files left


def test_update_new_ttl_counts_from_now(vi_home):
    st = {"tokens": []}
    tok = issue_token(st, "bot", "1h", E, False, 10, None, now=1000.0)
    update_token(st, st["tokens"][0]["id"], "bot", "24h", E, False, 10, None, now=2000.0)
    assert open_bundle(tok, now=2001.0)[0].expires == 2000.0 + 86400
    assert st["tokens"][0]["expires"] == 2000.0 + 86400


def test_update_unrestricted_and_any_but_shells(vi_home):
    st = {"tokens": []}
    tok = issue_token(st, "bot", "1h", E, False, 10, ["true"])
    tid = st["tokens"][0]["id"]
    update_token(st, tid, "bot", None, E, False, 10, None)
    assert open_bundle(tok)[0].policy.allowed_programs is None
    update_token(st, tid, "bot", None, E, False, 10, [])
    assert open_bundle(tok)[0].policy.allowed_programs == []


def test_update_audited(vi_home):
    priv, pub = generate_keypair(); write_public_key(pub)
    st = {"tokens": []}
    tok = issue_token(st, "bot", "1h", E, False, 10, ["true"])
    update_token(st, st["tokens"][0]["id"], "renamed", None, E, False, 10, None)
    recs = read_all(priv).records
    assert [r["decision"] for r in recs] == [audit.ISSUED, audit.UPDATED]
    assert recs[1]["reason"] == "token 'renamed' (UNRESTRICTED)"
    assert recs[1]["token_id"] == st["tokens"][0]["id"]
    assert tok not in json.dumps(recs) and tok.split("_")[2] not in json.dumps(recs)


def test_update_audit_failure_changes_nothing(vi_home, monkeypatch):
    priv, pub = generate_keypair(); write_public_key(pub)
    st = {"tokens": []}
    tok = issue_token(st, "bot", "1h", E, False, 10, ["true"])
    before = json.dumps(st, sort_keys=True)

    def full(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(audit, "append", full)
    with pytest.raises(OSError):
        update_token(st, st["tokens"][0]["id"], "bot2", None, E2, True, 30, None)
    hdr, ents = open_bundle(tok)
    assert hdr.name == "bot" and len(ents) == 1 and hdr.policy.allowed_programs
    assert json.dumps(st, sort_keys=True) == before
    assert _bundle_files() == [f"{st['tokens'][0]['id']}.bundle"]


@pytest.mark.parametrize("bad", [
    dict(name=""), dict(ttl="2h"), dict(entries=[]),
    dict(entries=[dict(E[0], agent_access=False)]), dict(programs=["no-such-prog-xyz"]),
])
def test_update_validates_like_issue(vi_home, bad):
    st = {"tokens": []}
    tok = issue_token(st, "bot", "1h", E, False, 10, None)
    args = dict(name="bot", ttl=None, entries=E, allow_reveal=False, rate_limit=10, programs=None)
    args.update(bad)
    with pytest.raises(IssueError):
        update_token(st, st["tokens"][0]["id"], args["name"], args["ttl"], args["entries"],
                     args["allow_reveal"], args["rate_limit"], args["programs"])
    assert open_bundle(tok)[0].name == "bot"


def test_update_refuses_revoked_expired_unknown_and_legacy(vi_home):
    st = {"tokens": []}
    issue_token(st, "a", "1h", E, False, 10, None, now=1000.0)
    issue_token(st, "b", "1h", E, False, 10, None)
    issue_token(st, "c", "1h", E, False, 10, None)
    a, b, c = (r["id"] for r in st["tokens"])
    revoke_token(st, b)
    del st["tokens"][2]["token"]  # issued before tokens were kept for editing
    for tid, why in ((a, "expired"), (b, "revoked"), ("0" * 16, "unknown"), (c, "issue a new")):
        with pytest.raises(IssueError, match=why):
            update_token(st, tid, "x", None, E, False, 10, None)


def test_revoke_forgets_the_stored_token(vi_home):
    st = {"tokens": []}
    issue_token(st, "a", "1h", E, False, 10, None)
    issue_token(st, "b", "1h", E, False, 10, None)
    revoke_token(st, st["tokens"][0]["id"])
    assert "token" not in st["tokens"][0] and "token" in st["tokens"][1]
    revoke_all(st)
    assert all("token" not in r for r in st["tokens"])
