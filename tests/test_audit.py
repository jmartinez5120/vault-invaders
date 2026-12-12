import os
import stat
import threading

from vi_agent.audit import (
    ALLOWED_ONCE, DENIED, append, generate_keypair, read_all,
    read_public_key, write_public_key,
)
from vi_agent.paths import audit_log_path, audit_pub_path, ensure_agent_dir


def test_append_read_roundtrip(vi_home):
    priv, pub = generate_keypair(); write_public_key(pub)
    h1 = append({"decision": DENIED, "system": "pg"})
    h2 = append({"decision": ALLOWED_ONCE, "system": "aws"})
    r = read_all(priv)
    assert [x["system"] for x in r.records] == ["pg", "aws"] and r.head == h2 and r.broken_at is None
    assert stat.S_IMODE(audit_log_path().stat().st_mode) == 0o600
    assert h1 != h2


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


def test_garbage_lines_do_not_crash(vi_home):
    priv, pub = generate_keypair(); write_public_key(pub)
    append({"decision": DENIED})
    with open(audit_log_path(), "ab") as f:
        f.write(b"not json\n")
    r = read_all(priv)
    assert r.broken_at == 1 and len(r.records) == 1
    for bad in (b'{"v":1,"prev":"x","epk":"!!","n":"!!","ct":"!!"}\n', b"[1]\n", b'{"v":1}\n'):
        audit_log_path().write_bytes(bad)
        assert read_all(priv).broken_at == 0


def test_wrong_key_breaks_at_zero(vi_home):
    _, pub = generate_keypair(); write_public_key(pub)
    append({"decision": DENIED})
    other_priv, _ = generate_keypair()
    r = read_all(other_priv)
    assert r.broken_at == 0 and r.records == []


def test_caller_record_not_mutated(vi_home):
    priv, pub = generate_keypair(); write_public_key(pub)
    rec = {"decision": DENIED}
    append(rec)
    assert rec == {"decision": DENIED}
    assert "ts" in read_all(priv).records[0]


def test_explicit_ts_kept(vi_home):
    priv, pub = generate_keypair(); write_public_key(pub)
    append({"decision": DENIED, "ts": 5.0})
    assert read_all(priv).records[0]["ts"] == 5.0


def test_read_public_key_validation(vi_home):
    assert read_public_key() is None
    ensure_agent_dir()
    audit_pub_path().write_bytes(b"short")
    assert read_public_key() is None
    _, pub = generate_keypair(); write_public_key(pub)
    assert read_public_key() == pub
    assert stat.S_IMODE(audit_pub_path().stat().st_mode) == 0o600


def test_symlinked_files_refused(vi_home, tmp_path):
    priv, pub = generate_keypair(); write_public_key(pub)
    target = tmp_path / "t"; target.write_bytes(b"")
    audit_log_path().symlink_to(target)
    try:
        append({"decision": DENIED})
        raised = False
    except OSError:
        raised = True
    assert raised and target.read_bytes() == b""
    audit_pub_path().unlink()
    realpub = tmp_path / "p"; realpub.write_bytes(pub)
    audit_pub_path().symlink_to(realpub)
    assert read_public_key() is None


def test_chain_continues_across_large_lines(vi_home):
    priv, pub = generate_keypair(); write_public_key(pub)
    for i in range(3): append({"decision": DENIED, "argv": ["x" * 20000]})
    r = read_all(priv)
    assert r.line_count == 3 and r.broken_at is None


def test_unterminated_tail_still_chains(vi_home):
    priv, pub = generate_keypair(); write_public_key(pub)
    append({"decision": DENIED})
    p = audit_log_path()
    p.write_bytes(p.read_bytes().rstrip(b"\n"))
    append({"decision": DENIED})
    assert read_all(priv).broken_at is None
