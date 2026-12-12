import stat

import pytest

from vi_agent.bundle import (
    BundleExpired, BundleHeader, InvalidToken, Policy, bundle_path,
    delete_bundle, make_token, open_bundle, parse_token, write_bundle,
)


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


def test_missing_bundle_and_truncated(vi_home):
    tok, tid, sec = make_token()
    with pytest.raises(InvalidToken): open_bundle(tok, now=1.0)
    write_bundle(_hdr(tid, 2000.0), [], sec)
    p = bundle_path(tid); p.write_bytes(p.read_bytes()[:10])
    with pytest.raises(InvalidToken): open_bundle(tok, now=1.0)


def test_parse_token_validation(vi_home):
    tok, tid, sec = make_token()
    assert parse_token(tok) == (tid, sec)
    b32 = tok.split("_", 2)[2]
    for bad in (f"vit_{tid}_{b32[:-8]}", "vit_../../etc_" + b32,
                f"vit_{tid.upper()}_{b32}", "", "vit_"):
        with pytest.raises(InvalidToken): parse_token(bad)


def test_delete_never_follows_symlink(vi_home):
    from vi_agent.paths import ensure_agent_dir
    ensure_agent_dir()
    target = vi_home / "precious"
    target.write_bytes(b"PRECIOUS")
    tid = "0123456789abcdef"
    bundle_path(tid).symlink_to(target)
    assert delete_bundle(tid) is True
    assert target.read_bytes() == b"PRECIOUS"
    assert not bundle_path(tid).is_symlink() and not bundle_path(tid).exists()


def test_delete_fifo_does_not_hang(vi_home):
    import os, threading
    from vi_agent.paths import ensure_agent_dir
    ensure_agent_dir()
    tid = "0123456789abcdef"
    os.mkfifo(bundle_path(tid))
    res = []
    t = threading.Thread(target=lambda: res.append(delete_bundle(tid)), daemon=True)
    t.start(); t.join(timeout=5)
    assert not t.is_alive()
    assert res == [True] and not bundle_path(tid).exists()


def test_delete_refuses_directory(vi_home):
    from vi_agent.paths import ensure_agent_dir
    ensure_agent_dir()
    tid = "0123456789abcdef"
    bundle_path(tid).mkdir()
    assert delete_bundle(tid) is False
    assert bundle_path(tid).is_dir()
