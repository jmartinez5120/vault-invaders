import os
import socket
import stat
import struct
import threading
import time

import pytest

from vi_agent.ipc import (MAX_MSG, AgentRequest, AgentSocketServer,
                          AlreadyRunning, grant_key, peer_uid, recv_msg,
                          send_msg)
from vi_agent.ipc import connect as _connect
from vi_agent.paths import UnsafePathError

GUARD = 10  # seconds: no client read in these tests may block longer


def connect(path, client, pid):
    s = _connect(path, client, pid)
    if s is not None:
        s.settimeout(GUARD)
    return s


def raw(path):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(GUARD)
    s.connect(str(path))
    return s


FETCH = {"op": "fetch", "tool": "get_secret", "entry": {"system": "x", "username": "y"},
         "fields": ["password"], "argv": None, "program": None}


# ---- brief tests -----------------------------------------------------------

def test_list_and_approve_roundtrip(sockdir):
    srv = AgentSocketServer(sockdir / "s", lambda q, c, p: [{"system": "pg"}], approval_timeout=5, rate_limit=10); srv.start()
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
    srv = AgentSocketServer(sockdir / "s", lambda q, c, p: [], approval_timeout=1, rate_limit=10); srv.start()
    c = connect(sockdir / "s", "t", 1)
    send_msg(c, {"op": "fetch", "tool": "get_secret", "entry": {"system": "x", "username": "y"}, "fields": ["password"], "argv": None, "program": None})
    assert recv_msg(c) == {"ok": False, "error": "timeout"}; srv.stop()


def test_stop_resolves_pending_as_locked(sockdir):
    srv = AgentSocketServer(sockdir / "s", lambda q, c, p: [], approval_timeout=30, rate_limit=10); srv.start()
    c = connect(sockdir / "s", "t", 1)
    send_msg(c, {"op": "fetch", "tool": "get_secret", "entry": {"system": "x", "username": "y"}, "fields": ["password"], "argv": None, "program": None})
    srv.pending.get(timeout=2); srv.stop()
    assert recv_msg(c) in ({"ok": False, "error": "locked"}, None)
    assert not (sockdir / "s").exists(); srv.stop()


def test_start_removes_stale_socket(sockdir):
    s = socket.socket(socket.AF_UNIX); s.bind(str(sockdir / "s")); s.close()
    srv = AgentSocketServer(sockdir / "s", lambda q, c, p: [], 5, 10); srv.start()
    assert connect(sockdir / "s", "t", 1) is not None; srv.stop()


def test_second_server_refused(sockdir):
    a = AgentSocketServer(sockdir / "s", lambda q, c, p: [], 5, 10); a.start()
    with pytest.raises(AlreadyRunning): AgentSocketServer(sockdir / "s", lambda q, c, p: [], 5, 10).start()
    a.stop()


def test_wrong_uid_rejected(sockdir):
    srv = AgentSocketServer(sockdir / "s", lambda q, c, p: [], 5, 10, uid=os.getuid() + 1); srv.start()
    assert connect(sockdir / "s", "t", 1) is None; srv.stop()


def test_rate_limited(sockdir):
    srv = AgentSocketServer(sockdir / "s", lambda q, c, p: [], approval_timeout=1, rate_limit=1); srv.start()
    c = connect(sockdir / "s", "t", 1)
    msg = {"op": "fetch", "tool": "get_secret", "entry": {"system": "x", "username": "y"}, "fields": ["password"], "argv": None, "program": None}
    send_msg(c, msg); srv.pending.get(timeout=2).respond({"ok": False, "error": "denied"}); recv_msg(c)
    send_msg(c, msg); assert recv_msg(c) == {"ok": False, "error": "rate-limited"}
    assert srv.notices.get(timeout=2)["kind"] == "rate-limited"; srv.stop()


def test_socket_mode(sockdir):
    srv = AgentSocketServer(sockdir / "s", lambda q, c, p: [], 5, 10); srv.start()
    assert stat.S_IMODE(os.stat(sockdir / "s").st_mode) == 0o600; srv.stop()


# ---- additional robustness tests -----------------------------------------

@pytest.fixture
def server(sockdir):
    started = []

    def make(**kw):
        kw.setdefault("approval_timeout", 5)
        kw.setdefault("rate_limit", 100)
        srv = AgentSocketServer(sockdir / "s", kw.pop("list_fn", lambda q, c, p: []), **kw)
        srv.start(); started.append(srv)
        return srv
    yield make
    for s in started:
        s.stop()


def hello(s):
    send_msg(s, {"op": "hello", "client": "t", "pid": 1})
    assert recv_msg(s) == {"ok": True}


def test_recv_msg_rejects_oversized_before_reading_body():
    a, b = socket.socketpair()
    a.settimeout(GUARD); b.settimeout(GUARD)
    b.sendall(struct.pack(">I", MAX_MSG + 1))  # header only: no body follows
    with pytest.raises(ValueError):
        recv_msg(a)
    a.close(); b.close()


def test_recv_msg_rejects_garbage_and_non_dict():
    for payload in (b"\xff\xfe", b"{not json", b"[1, 2]", b"[" * 100000):
        a, b = socket.socketpair()
        a.settimeout(GUARD); b.settimeout(GUARD)
        t = threading.Thread(target=b.sendall,
                             args=(struct.pack(">I", len(payload)) + payload,), daemon=True)
        t.start()
        with pytest.raises(ValueError):
            recv_msg(a)
        t.join(GUARD)
        a.close(); b.close()


def test_recv_msg_eof_returns_none():
    a, b = socket.socketpair()
    b.close()
    assert recv_msg(a) is None
    a.close()


def test_peer_uid_is_ours():
    a, b = socket.socketpair()
    assert peer_uid(a) == os.getuid()
    a.close(); b.close()


def test_oversized_length_prefix_does_not_kill_server(server, sockdir):
    srv = server()
    s = raw(sockdir / "s"); hello(s)
    s.sendall(b"\xff\xff\xff\xff")
    assert recv_msg(s) in ({"ok": False, "error": "bad request"}, None)
    s.close()
    assert connect(sockdir / "s", "t", 1) is not None


def test_garbage_json_gets_bad_request(server, sockdir):
    server()
    s = raw(sockdir / "s"); hello(s)
    s.sendall(struct.pack(">I", 5) + b"{{{{{")
    assert recv_msg(s) in ({"ok": False, "error": "bad request"}, None)
    assert connect(sockdir / "s", "t", 1) is not None


def test_fetch_before_hello_is_refused(server, sockdir):
    srv = server()
    s = raw(sockdir / "s")
    send_msg(s, FETCH)
    assert recv_msg(s) in ({"ok": False, "error": "bad request"}, None)
    assert srv.pending.empty()


@pytest.mark.parametrize("bad", [
    {"op": "nope"},
    {"op": "list", "query": 5},
    {**FETCH, "fields": "password"},
    {**FETCH, "fields": [1]},
    {**FETCH, "entry": "x"},
    {**FETCH, "entry": {"system": 1, "username": "y"}},
    {**FETCH, "entry": {"system": "x", "username": "y", "env": 3}},
    {**FETCH, "argv": "psql"},
    {**FETCH, "program": 7},
    {**FETCH, "tool": None},
    {**FETCH, "path": 5},
    {**FETCH, "path": "x" * 8193},
    {**FETCH, "cwd": 5},
    {**FETCH, "cwd": "relative/dir"},
    {**FETCH, "cwd": "/" + "a" * 4096},
])
def test_wrong_types_get_bad_request(server, sockdir, bad):
    srv = server()
    c = connect(sockdir / "s", "t", 1)
    send_msg(c, bad)
    assert recv_msg(c) == {"ok": False, "error": "bad request"}
    # connection still usable afterwards
    send_msg(c, {"op": "list", "query": ""})
    assert recv_msg(c) == {"ok": True, "items": []}
    assert srv.pending.empty()


def test_bad_hello_refused(server, sockdir):
    server()
    for h in ({"op": "hello", "client": 1, "pid": 1},
              {"op": "hello", "client": "t", "pid": "1"},
              {"op": "hello", "client": "t", "pid": True}):
        s = raw(sockdir / "s")
        send_msg(s, h)
        assert recv_msg(s) in ({"ok": False, "error": "bad request"}, None)
        s.close()


def test_list_fn_receives_client_and_pid(server, sockdir):
    seen = []
    server(list_fn=lambda q, client, pid: seen.append((q, client, pid)) or [])
    c = connect(sockdir / "s", "claude-code", 4242)
    send_msg(c, {"op": "list", "query": "db"})
    assert recv_msg(c) == {"ok": True, "items": []}
    assert seen == [("db", "claude-code", 4242)]


def test_list_fn_exception_does_not_kill_connection(server, sockdir):
    def boom(q, c, p):
        raise RuntimeError("x")
    server(list_fn=boom)
    c = connect(sockdir / "s", "t", 1)
    send_msg(c, {"op": "list", "query": ""})
    r = recv_msg(c)
    assert r["ok"] is False
    send_msg(c, {"op": "list", "query": ""})
    assert recv_msg(c)["ok"] is False


def test_fetch_entry_is_sanitised(server, sockdir):
    srv = server()
    c = connect(sockdir / "s", "t", 1)
    send_msg(c, {**FETCH, "entry": {"system": "x", "username": "y", "env": "P", "junk": "z" * 100}})
    req = srv.pending.get(timeout=2)
    assert req.entry == {"system": "x", "username": "y", "env": "P"}
    assert (req.client, req.pid, req.tool, req.fields) == ("t", 1, "get_secret", ["password"])
    req.respond({"ok": False, "error": "denied"})
    assert recv_msg(c) == {"ok": False, "error": "denied"}


def test_grants_are_per_connection(server, sockdir):
    srv = server()
    a = connect(sockdir / "s", "a", 1); b = connect(sockdir / "s", "b", 2)
    send_msg(a, FETCH); r = srv.pending.get(timeout=2)
    r.respond({"ok": True, "fields": {}}); srv.grant(r); recv_msg(a)
    send_msg(b, FETCH); r2 = srv.pending.get(timeout=2)
    assert not r2.pre_approved
    assert grant_key(r) != grant_key(r2)
    r2.respond({"ok": False, "error": "denied"}); recv_msg(b)


def test_pre_approved_wait_is_short(server, sockdir):
    srv = server(approval_timeout=60)
    c = connect(sockdir / "s", "t", 1)
    send_msg(c, FETCH); r = srv.pending.get(timeout=2)
    r.respond({"ok": True, "fields": {}}); srv.grant(r); recv_msg(c)
    send_msg(c, FETCH); r2 = srv.pending.get(timeout=2)
    assert r2.pre_approved
    t0 = time.monotonic()
    assert recv_msg(c) == {"ok": False, "error": "timeout"}
    assert 4 <= time.monotonic() - t0 < 8
    assert r2.cancelled


def test_late_respond_after_timeout_is_ignored(server, sockdir):
    srv = server(approval_timeout=1)
    c = connect(sockdir / "s", "t", 1)
    send_msg(c, FETCH); req = srv.pending.get(timeout=2)
    assert recv_msg(c) == {"ok": False, "error": "timeout"}
    assert req.cancelled
    req.respond({"ok": True, "fields": {"password": "late"}})
    assert req.response == {"ok": False, "error": "timeout"}


def test_respond_first_call_wins_across_threads():
    req = AgentRequest(conn_id=1, client="c", pid=1, tool="t", entry={}, fields=[],
                       argv=None, program=None, created=0.0)
    barrier = threading.Barrier(8)

    def go(i):
        barrier.wait(); req.respond({"i": i})
    ts = [threading.Thread(target=go, args=(i,)) for i in range(8)]
    for t in ts: t.start()
    for t in ts: t.join(GUARD)
    first = req.response
    assert req.event.is_set() and first is not None
    req.respond({"i": 99}); assert req.response is first
    assert not req.cancelled


def test_client_disconnect_cancels_pending_request(server, sockdir):
    srv = server(approval_timeout=30)
    c = connect(sockdir / "s", "t", 1)
    send_msg(c, FETCH); req = srv.pending.get(timeout=2)
    assert not req.cancelled
    c.close()
    deadline = time.monotonic() + 5
    while not req.cancelled and time.monotonic() < deadline:
        time.sleep(0.05)
    assert req.cancelled
    req.respond({"ok": True, "fields": {}})  # late UI answer: harmless


def test_connection_cap(server, sockdir):
    server()
    conns = [connect(sockdir / "s", "t", i) for i in range(8)]
    assert all(conns)
    assert connect(sockdir / "s", "t", 99) is None
    conns[0].close()
    deadline = time.monotonic() + 5
    ok = None
    while ok is None and time.monotonic() < deadline:
        ok = connect(sockdir / "s", "t", 100)
        if ok is None:
            time.sleep(0.05)
    assert ok is not None


def test_connection_threads_do_not_leak(server, sockdir):
    server()
    before = threading.active_count()
    for i in range(20):
        c = connect(sockdir / "s", "t", i)
        send_msg(c, {"op": "list", "query": ""}); recv_msg(c)
        c.close()
    deadline = time.monotonic() + 5
    while threading.active_count() > before and time.monotonic() < deadline:
        time.sleep(0.05)
    assert threading.active_count() <= before


def test_refuses_non_socket_at_path(sockdir):
    p = sockdir / "s"
    p.write_text("keep me")
    with pytest.raises(UnsafePathError):
        AgentSocketServer(p, lambda q, c, p: [], 5, 10).start()
    assert p.read_text() == "keep me"


def test_refuses_symlink_at_path(sockdir):
    target = sockdir / "t"; target.write_text("x")
    (sockdir / "s").symlink_to(target)
    with pytest.raises(UnsafePathError):
        AgentSocketServer(sockdir / "s", lambda q, c, p: [], 5, 10).start()
    assert (sockdir / "s").is_symlink() and target.read_text() == "x"


def test_refuses_fifo_and_dir_at_path(sockdir):
    os.mkfifo(sockdir / "s")
    with pytest.raises(UnsafePathError):
        AgentSocketServer(sockdir / "s", lambda q, c, p: [], 5, 10).start()
    os.unlink(sockdir / "s"); (sockdir / "s").mkdir()
    with pytest.raises(UnsafePathError):
        AgentSocketServer(sockdir / "s", lambda q, c, p: [], 5, 10).start()


def test_refuses_group_accessible_parent(sockdir):
    d = sockdir / "open"; d.mkdir(); d.chmod(0o755)
    with pytest.raises(UnsafePathError):
        AgentSocketServer(d / "s", lambda q, c, p: [], 5, 10).start()


def test_default_socket_path_creates_private_agent_dir(vi_home):
    from vi_agent.paths import socket_path
    srv = AgentSocketServer(socket_path(), lambda q, c, p: [], 5, 10); srv.start()
    try:
        assert stat.S_IMODE(os.stat(vi_home).st_mode) == 0o700
        assert connect(socket_path(), "t", 1) is not None
    finally:
        srv.stop()
    assert not socket_path().exists()


def test_stop_does_not_unlink_replaced_file(sockdir):
    srv = AgentSocketServer(sockdir / "s", lambda q, c, p: [], 5, 10); srv.start()
    os.unlink(sockdir / "s"); (sockdir / "s").write_text("other")
    srv.stop()
    assert (sockdir / "s").read_text() == "other"


def test_stop_without_start_and_twice(sockdir):
    srv = AgentSocketServer(sockdir / "s", lambda q, c, p: [], 5, 10)
    srv.stop(); srv.stop()


def test_stop_closes_idle_connections_and_clears_grants(server, sockdir):
    srv = server()
    c = connect(sockdir / "s", "t", 1)
    send_msg(c, FETCH); r = srv.pending.get(timeout=2)
    r.respond({"ok": True, "fields": {}}); srv.grant(r); recv_msg(c)
    srv.stop()
    assert recv_msg(c) is None
    assert grant_key(r) not in srv._grants
    assert connect(sockdir / "s", "t", 1) is None


def test_stop_unblocks_accept_thread(sockdir):
    srv = AgentSocketServer(sockdir / "s", lambda q, c, p: [], 5, 10); srv.start()
    t = srv._accept_thread
    srv.stop()
    t.join(GUARD)
    assert not t.is_alive()


def test_connect_missing_socket_returns_none(sockdir):
    assert connect(sockdir / "nope", "t", 1) is None


def test_connect_times_out_on_silent_server(sockdir, monkeypatch):
    import vi_agent.ipc as ipc
    monkeypatch.setattr(ipc, "CONNECT_TIMEOUT", 0.5)
    lst = socket.socket(socket.AF_UNIX); lst.bind(str(sockdir / "s")); lst.listen(1)
    t0 = time.monotonic()
    assert connect(sockdir / "s", "t", 1) is None
    assert time.monotonic() - t0 < 3
    lst.close()


def test_connect_clears_timeout_after_hello(server, sockdir):
    server()
    s = _connect(sockdir / "s", "t", 1)
    assert s.gettimeout() is None
    s.close()


def test_stop_closes_never_reading_client(sockdir, monkeypatch):
    import vi_agent.ipc as ipc
    monkeypatch.setattr(ipc, "SEND_TIMEOUT", 0.5, raising=False)
    big = [{"system": "s" * 1000, "username": str(i)} for i in range(900)]  # ~0.9 MB reply
    srv = AgentSocketServer(sockdir / "s", lambda q, c, p: big, 5, 10); srv.start()
    c = connect(sockdir / "s", "t", 1)
    send_msg(c, {"op": "list", "query": ""})  # ...and never read the reply
    time.sleep(0.3)  # let the server block in sendall
    threads = list(srv._threads.values())
    assert threads
    srv.stop()
    for t in threads:
        t.join(0.5 + 2)
    assert not any(t.is_alive() for t in threads)
    c.close()


def test_fetch_carries_path_and_cwd(server, sockdir):
    srv = server()
    c = connect(sockdir / "s", "t", 1)
    send_msg(c, {**FETCH, "path": "/usr/bin:/bin", "cwd": "/tmp"})
    req = srv.pending.get(timeout=2)
    assert req.path == "/usr/bin:/bin" and req.cwd == "/tmp"
    req.respond({"ok": False, "error": "denied"})
    assert recv_msg(c) == {"ok": False, "error": "denied"}
    send_msg(c, FETCH)  # both optional
    req = srv.pending.get(timeout=2)
    assert req.path is None and req.cwd is None
    req.respond({"ok": False, "error": "denied"})
    recv_msg(c)


# ---- Task 11: session grant revocation ------------------------------------

def test_revoke_grant(sockdir):
    srv = AgentSocketServer(sockdir / "s", lambda q, c, p: [], approval_timeout=5, rate_limit=10); srv.start()
    try:
        c = connect(sockdir / "s", "t", 1)
        send_msg(c, FETCH); r = srv.pending.get(timeout=2)
        r.respond({"ok": True, "fields": {}}); srv.grant(r); recv_msg(c)
        assert srv.grants_snapshot() == [grant_key(r)]
        srv.revoke_grant(grant_key(r))
        assert srv.grants_snapshot() == []
        send_msg(c, FETCH); r2 = srv.pending.get(timeout=2)
        assert not r2.pre_approved
        r2.respond({"ok": False, "error": "denied"}); recv_msg(c)
        srv.revoke_grant(grant_key(r))  # unknown key: no error
    finally:
        srv.stop()


def test_grants_dropped_when_connection_closes(server, sockdir):
    srv = server()
    c = connect(sockdir / "s", "t", 1)
    send_msg(c, FETCH); r = srv.pending.get(timeout=2)
    r.respond({"ok": True, "fields": {}}); srv.grant(r); recv_msg(c)
    assert srv.grants_snapshot() == [grant_key(r)]
    c.close()
    deadline = time.monotonic() + GUARD
    while srv.grants_snapshot() and time.monotonic() < deadline:
        time.sleep(0.05)
    assert srv.grants_snapshot() == []  # a dead connection's grants can never be used
