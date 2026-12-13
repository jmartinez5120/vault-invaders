import os
import stat
import threading
import time

import pytest

from vi_agent.audit import (
    ALLOWED_ONCE, DENIED, append, generate_keypair, read_all,
    read_public_key, write_public_key,
)
from vi_agent.paths import UnsafePathError, audit_log_path, audit_pub_path, ensure_agent_dir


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
    except UnsafePathError:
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


# ---- hostile-file robustness (fix round 1) ----
import base64 as _b64
import json as _json

import pytest

from vi_agent import audit as _audit


def _run_guarded(fn, timeout=5):
    out = {}
    def go():
        try:
            out["r"] = fn()
        except BaseException as e:  # noqa: BLE001
            out["e"] = e
    t = threading.Thread(target=go, daemon=True)
    t.start(); t.join(timeout)
    assert not t.is_alive(), "hung"
    if "e" in out:
        raise out["e"]
    return out["r"]


def test_raw_nested_json_line_is_broken_not_crash(vi_home):
    priv, pub = generate_keypair(); write_public_key(pub)
    append({"decision": DENIED})
    with open(audit_log_path(), "ab") as f:
        f.write(b"[" * 200000 + b"\n")
    r = read_all(priv)
    assert r.broken_at == 1 and len(r.records) == 1


def test_sealed_nested_plaintext_is_broken_not_crash(vi_home):
    priv, pub = generate_keypair(); write_public_key(pub)
    append({"decision": DENIED})
    real = _json.dumps
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
    from cryptography.hazmat.primitives import serialization as s
    lines = audit_log_path().read_bytes().split(b"\n")
    prev = _audit._sha(lines[0])
    eph = X25519PrivateKey.generate()
    epk = eph.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)
    key = _audit._derive(eph.exchange(X25519PublicKey.from_public_bytes(pub[:32])), epk)  # v1: X25519 half
    nonce = b"\0" * 12
    ct = ChaCha20Poly1305(key).encrypt(nonce, b"[" * 200000 + b"]" * 200000, prev.encode())
    b = lambda x: _b64.b64encode(x).decode()
    line = real({"v": 1, "prev": prev, "epk": b(epk), "n": b(nonce), "ct": b(ct)})
    with open(audit_log_path(), "ab") as f:
        f.write(line.encode() + b"\n")
    r = read_all(priv)
    assert r.broken_at == 1 and len(r.records) == 1


def _assert_not_regular(r):
    assert r.records == [] and r.line_count == 0 and r.head == ""
    assert r.broken_at == 0 and r.tripwire == "log is not a regular file"


def test_read_all_fifo_does_not_hang(vi_home):
    priv, pub = generate_keypair(); write_public_key(pub)
    os.mkfifo(audit_log_path())
    _assert_not_regular(_run_guarded(lambda: read_all(priv)))


def test_read_all_symlink(vi_home, tmp_path):
    priv, pub = generate_keypair(); write_public_key(pub)
    audit_log_path().symlink_to(tmp_path / "x")
    _assert_not_regular(_run_guarded(lambda: read_all(priv)))


def test_read_all_directory(vi_home):
    priv, pub = generate_keypair(); write_public_key(pub)
    audit_log_path().mkdir()
    _assert_not_regular(_run_guarded(lambda: read_all(priv)))


def test_read_all_missing_is_empty(vi_home):
    priv, _ = generate_keypair()
    r = read_all(priv)
    assert r.records == [] and r.broken_at is None and r.tripwire is None


def test_append_fifo_refused(vi_home):
    _, pub = generate_keypair(); write_public_key(pub)
    os.mkfifo(audit_log_path())
    with pytest.raises(UnsafePathError):
        _run_guarded(lambda: append({"decision": DENIED}))


def test_append_symlink_refused(vi_home, tmp_path):
    _, pub = generate_keypair(); write_public_key(pub)
    audit_log_path().symlink_to(tmp_path / "x")
    with pytest.raises(UnsafePathError):
        _run_guarded(lambda: append({"decision": DENIED}))
    assert not (tmp_path / "x").exists()


# ---- Task 11: rotating a broken log ----------------------------------------

def test_rotate_log_archives_and_starts_fresh(vi_home):
    from vi_agent.audit import rotate_log
    priv, pub = generate_keypair(); write_public_key(pub)
    append({"decision": DENIED}); append({"decision": DENIED})
    name = rotate_log(now=1700000000)
    assert name == "audit.log.1700000000.broken"
    archived = audit_log_path().with_name(name)
    assert len(archived.read_bytes().splitlines()) == 2
    assert stat.S_IMODE(archived.stat().st_mode) == 0o600
    assert stat.S_IMODE(audit_log_path().stat().st_mode) == 0o600
    r = read_all(priv, expected_head=(0, ""))
    assert [x["decision"] for x in r.records] == ["log-rotated"] and r.broken_at is None
    assert name in r.records[0]["reason"]
    append({"decision": DENIED})  # the new chain continues normally
    assert [x["decision"] for x in read_all(priv).records] == ["log-rotated", DENIED]


def test_rotate_log_without_a_log_starts_one(vi_home):
    from vi_agent.audit import rotate_log
    priv, pub = generate_keypair(); write_public_key(pub)
    assert rotate_log(now=1) == ""
    recs = read_all(priv).records
    assert [x["decision"] for x in recs] == ["log-rotated"] and "missing" in recs[0]["reason"]


def test_rotate_log_needs_public_key(vi_home):
    from vi_agent.audit import rotate_log
    priv, pub = generate_keypair(); write_public_key(pub)
    append({"decision": DENIED})
    audit_pub_path().unlink()
    with pytest.raises(OSError):
        rotate_log(now=1)
    assert audit_log_path().exists()  # nothing moved


def test_rotate_log_never_clobbers_an_archive(vi_home):
    from vi_agent.audit import rotate_log
    _, pub = generate_keypair(); write_public_key(pub)
    append({"decision": DENIED})
    assert rotate_log(now=5) == "audit.log.5.broken"
    second = rotate_log(now=5)
    assert second != "audit.log.5.broken" and second.startswith("audit.log.5.")
    assert audit_log_path().with_name("audit.log.5.broken").exists()


def test_rotate_log_symlink_moves_link_not_target(vi_home, tmp_path):
    from vi_agent.audit import rotate_log
    _, pub = generate_keypair(); write_public_key(pub)
    target = tmp_path / "victim"; target.write_text("keep")
    audit_log_path().symlink_to(target)
    name = rotate_log(now=7)
    assert audit_log_path().with_name(name).is_symlink()
    assert not audit_log_path().is_symlink() and audit_log_path().is_file()
    assert target.read_text() == "keep"


def test_rotate_log_directory_is_moved_aside(vi_home):
    from vi_agent.audit import rotate_log
    priv, pub = generate_keypair(); write_public_key(pub)
    audit_log_path().mkdir()
    name = rotate_log(now=8)
    assert audit_log_path().with_name(name).is_dir()
    assert [x["decision"] for x in read_all(priv).records] == ["log-rotated"]


def test_appender_that_opened_before_rotation_lands_in_new_log(vi_home, monkeypatch):
    """An append whose fd was opened on the old inode before rotate_log must
    not write into the archive: it re-opens and writes to the live log."""
    from vi_agent import audit as A
    priv, pub = generate_keypair(); write_public_key(pub)
    append({"decision": DENIED, "n": 0})
    opened, go = threading.Event(), threading.Event()
    real_open = os.open
    paused = {"done": False}

    def slow_open(path, flags, *a, **kw):
        fd = real_open(path, flags, *a, **kw)
        if (threading.current_thread().name == "appender" and not paused["done"]
                and str(path) == str(audit_log_path())):
            paused["done"] = True
            opened.set()
            go.wait(5)
        return fd
    monkeypatch.setattr(A.os, "open", slow_open)
    out = {}
    t = threading.Thread(target=lambda: out.setdefault("h", append({"decision": DENIED, "n": 1})),
                         name="appender", daemon=True)
    t.start()
    assert opened.wait(5)
    name = _run_guarded(lambda: A.rotate_log(now=9))
    go.set(); t.join(5)
    assert not t.is_alive(), "hung"
    archived = audit_log_path().with_name(name)
    assert len(archived.read_bytes().splitlines()) == 1  # nothing written into the archive
    recs = read_all(priv).records
    assert [(x["decision"], x.get("n")) for x in recs] == [("log-rotated", None), (DENIED, 1)]


def test_rotation_under_concurrent_appends_loses_nothing(vi_home):
    from vi_agent.audit import rotate_log
    priv, pub = generate_keypair(); write_public_key(pub)
    append({"decision": DENIED, "n": -1})
    stop = threading.Event()
    written = []

    def writer(k):
        i = 0
        while not stop.is_set() and i < 5000:
            append({"decision": DENIED, "n": f"{k}-{i}"}); written.append(1); i += 1
            time.sleep(0.001)  # flock is not fair: leave rotate_log a chance to get the lock
    ts = [threading.Thread(target=writer, args=(k,), daemon=True) for k in range(4)]
    for t in ts:
        t.start()
    time.sleep(0.05)
    name = _run_guarded(lambda: rotate_log(now=11), timeout=15)
    time.sleep(0.05)  # let writers continue into the new log
    stop.set()
    for t in ts:
        t.join(10)
        assert not t.is_alive(), "hung"
    new = read_all(priv)
    assert new.records[0]["decision"] == "log-rotated" and new.broken_at is None
    assert len(new.records) > 1  # writers really were running across the rotation
    old = audit_log_path().with_name(name).read_bytes().splitlines()
    # every record is in exactly one of the two files, both chains intact
    assert len(old) + len(new.records) == 1 + len(written) + 1
    import hashlib, json
    prev = "0" * 64
    for ln in old:
        assert json.loads(ln)["prev"] == prev
        prev = hashlib.sha256(ln).hexdigest()


def test_read_all_takes_shared_lock(vi_home, monkeypatch):
    import fcntl
    from vi_agent import audit as audit_mod
    _, pub = generate_keypair(); write_public_key(pub)
    append({"decision": "listed"})
    calls = []
    real = fcntl.flock
    monkeypatch.setattr(audit_mod.fcntl, "flock", lambda fd, op: calls.append(op) or real(fd, op))
    r = read_all(b"\1" * 32)  # wrong key: only the locking is checked here
    assert fcntl.LOCK_SH | fcntl.LOCK_NB in calls and fcntl.LOCK_UN in calls
    assert r.line_count == 0


def test_read_all_does_not_block_forever_on_writer_lock(vi_home):
    import fcntl
    priv, pub = generate_keypair(); write_public_key(pub)
    append({"decision": "listed"})
    fd = os.open(str(audit_log_path()), os.O_RDONLY)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        t0 = time.monotonic()
        r = read_all(priv)
        assert time.monotonic() - t0 < 2.0
        assert [x["decision"] for x in r.records] == ["listed"]
    finally:
        os.close(fd)


# ---- hybrid X25519 + ML-KEM-1024 (post-quantum) ---------------------------------

import json as _json_h

from vi_agent.audit import public_key_for, upgrade_private_key


def _legacy_keypair():
    """An X25519-only key pair, as every install created before the hybrid change."""
    from cryptography.hazmat.primitives import serialization as s
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    k = X25519PrivateKey.generate()
    return (k.private_bytes(s.Encoding.Raw, s.PrivateFormat.Raw, s.NoEncryption()),
            k.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw))


def _versions():
    return [_json_h.loads(ln)["v"] for ln in audit_log_path().read_text().splitlines()]


def test_hybrid_keypair_and_v2_records(vi_home):
    priv, pub = generate_keypair()
    assert len(priv) == 32 + 64 and len(pub) == 32 + 1568
    write_public_key(pub)
    append({"decision": DENIED, "system": "pg"})
    line = _json_h.loads(audit_log_path().read_text().splitlines()[0])
    assert line["v"] == 2 and len(_b64.b64decode(line["kem"])) == 1568
    r = read_all(priv)
    assert [x["system"] for x in r.records] == ["pg"] and r.broken_at is None


def test_v2_record_cannot_be_read_with_the_x25519_half_alone(vi_home):
    """The point of the hybrid: breaking X25519 (e.g. by a quantum computer)
    is not enough to read new records."""
    priv, pub = generate_keypair(); write_public_key(pub)
    append({"decision": DENIED})
    assert read_all(priv[:32]).broken_at == 0


def test_tampered_kem_ciphertext_breaks_the_chain(vi_home):
    priv, pub = generate_keypair(); write_public_key(pub)
    append({"decision": DENIED})
    obj = _json_h.loads(audit_log_path().read_text())
    kem = bytearray(_b64.b64decode(obj["kem"])); kem[0] ^= 1
    obj["kem"] = _b64.b64encode(bytes(kem)).decode()
    audit_log_path().write_text(_json_h.dumps(obj) + "\n")
    assert read_all(priv).broken_at == 0


def test_legacy_log_stays_readable_after_upgrade(vi_home):
    old_priv, old_pub = _legacy_keypair(); write_public_key(old_pub)
    append({"decision": DENIED, "system": "a"})
    append({"decision": DENIED, "system": "b"})
    new_priv = upgrade_private_key(old_priv)
    assert new_priv[:32] == old_priv and len(new_priv) == 96
    write_public_key(public_key_for(new_priv))
    append({"decision": DENIED, "system": "c"})
    r = read_all(new_priv)
    assert [x["system"] for x in r.records] == ["a", "b", "c"] and r.broken_at is None
    assert _versions() == [1, 1, 2]
    assert read_all(old_priv).broken_at == 2  # the old key cannot read the new record


def test_upgrade_is_idempotent_and_public_key_for_matches(vi_home):
    priv, pub = generate_keypair()
    assert upgrade_private_key(priv) == priv and public_key_for(priv) == pub
    lp, lpub = _legacy_keypair()
    assert public_key_for(lp) == lpub


def test_read_public_key_accepts_only_legacy_or_hybrid_sizes(vi_home):
    ensure_agent_dir()
    for n, ok in ((32, True), (1600, True), (33, False), (1599, False), (1601, False)):
        audit_pub_path().write_bytes(b"\x01" * n)
        assert (read_public_key() is not None) is ok, n
