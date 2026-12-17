# SPDX-License-Identifier: MIT
# Copyright (c) 2026 John Robert Martinez
"""Unix-socket IPC between the unlocked TUI (server) and the MCP process (client).

Framing: 4-byte big-endian length + UTF-8 JSON object. Every client is treated
as untrusted: malformed input gets ``{"ok": False, "error": "bad request"}`` or
a closed connection, never a crashed thread.
"""
import errno
import itertools
import json
import os
import queue
import socket
import stat
import struct
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from .paths import UnsafePathError, ensure_agent_dir, socket_path
from .ratelimit import RateLimiter

MAX_MSG = 1 << 20
MAX_CONNECTIONS = 8
CONNECT_TIMEOUT = 5.0
SEND_TIMEOUT = 5.0  # a client that stops reading is dropped after this
PRE_APPROVED_WAIT = 5
MAX_PATH_ENV = 8192
MAX_CWD = 4096
_POLL = 0.2

_BAD = {"ok": False, "error": "bad request"}
_LOCKED = {"ok": False, "error": "locked"}
_TIMEOUT = {"ok": False, "error": "timeout"}
_RATE = {"ok": False, "error": "rate-limited"}

# macOS <sys/un.h>
_SOL_LOCAL = 0
_LOCAL_PEERCRED = 0x001


# ---- framing ---------------------------------------------------------------

def send_msg(sock: socket.socket, obj: dict) -> None:
    data = json.dumps(obj).encode("utf-8")
    if len(data) > MAX_MSG:
        raise ValueError("message too large")
    sock.sendall(struct.pack(">I", len(data)) + data)


def _recv_exact(sock: socket.socket, n: int) -> "bytes | None":
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(min(n - len(buf), 65536))
        if not chunk:
            return None
        buf += chunk
    return bytes(buf)


def recv_msg(sock: socket.socket) -> "dict | None":
    """Next message, or None on EOF. ValueError on oversize/malformed input."""
    head = _recv_exact(sock, 4)
    if head is None:
        return None
    (n,) = struct.unpack(">I", head)
    if n > MAX_MSG:  # checked before reading (or allocating) the body
        raise ValueError("message too large")
    body = _recv_exact(sock, n)
    if body is None:
        return None
    try:
        obj = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as e:
        raise ValueError("malformed message") from e
    if not isinstance(obj, dict):
        raise ValueError("message is not an object")
    return obj


# ---- peer credentials ------------------------------------------------------

def _set_send_timeout(sock: socket.socket, seconds: float) -> None:
    """SO_SNDTIMEO: a blocked send fails instead of hanging. shutdown() does
    not wake a blocked sendall on Darwin, so this is what bounds stop()."""
    sec = int(seconds)
    usec = int((seconds - sec) * 1_000_000)
    fmt = "qi4x" if sys.platform == "darwin" else "ll"  # struct timeval
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDTIMEO, struct.pack(fmt, sec, usec))


def _peercred_supported() -> bool:
    return sys.platform == "darwin" or hasattr(socket, "SO_PEERCRED")


def peer_uid(sock: socket.socket) -> int:
    if hasattr(socket, "SO_PEERCRED"):
        raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                              struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", raw)
        return uid
    if sys.platform == "darwin":
        raw = sock.getsockopt(_SOL_LOCAL, _LOCAL_PEERCRED, 256)
        if len(raw) < 8:
            raise OSError("short xucred")
        return struct.unpack_from("=I", raw, 4)[0]
    raise OSError("peer credentials unsupported on this platform")


# ---- requests --------------------------------------------------------------

class AlreadyRunning(Exception):
    pass


@dataclass
class AgentRequest:
    conn_id: int
    client: str
    pid: int
    tool: str
    entry: dict
    fields: "list[str]"
    argv: "list[str] | None"
    program: "str | None"
    created: float
    pre_approved: bool = False
    path: "str | None" = None   # the MCP server's PATH (to re-resolve argv[0] exactly)
    cwd: "str | None" = None    # the MCP server's working directory (absolute)
    response: "dict | None" = None
    event: threading.Event = field(default_factory=threading.Event)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)
    _done: bool = field(default=False, repr=False, compare=False)
    _cancelled: bool = field(default=False, repr=False, compare=False)

    def respond(self, resp: dict) -> None:
        """Answer the request. Thread-safe; the first call wins."""
        self._resolve(resp, cancel=False)

    @property
    def cancelled(self) -> bool:
        """True once the request was resolved without the UI (client gone,
        timeout, lock). The TUI should drop its modal."""
        return self._cancelled

    def _resolve(self, resp: dict, cancel: bool) -> bool:
        with self._lock:
            if self._done:
                return False
            self._done = True
            self.response = resp
            if cancel:
                self._cancelled = True
        self.event.set()
        return True


def grant_key(req: AgentRequest) -> tuple:
    e = req.entry
    return (req.conn_id, e.get("system"), e.get("username"), e.get("env"),
            req.tool, req.program)


# ---- validation ------------------------------------------------------------

def _is_str_list(v) -> bool:
    return isinstance(v, list) and all(isinstance(x, str) for x in v)


def _parse_fetch(msg: dict) -> "tuple | None":
    tool, entry = msg.get("tool"), msg.get("entry")
    fields, argv, program = msg.get("fields"), msg.get("argv"), msg.get("program")
    if not isinstance(tool, str) or not isinstance(entry, dict):
        return None
    system, username, env = entry.get("system"), entry.get("username"), entry.get("env")
    if not isinstance(system, str) or not isinstance(username, str):
        return None
    if env is not None and not isinstance(env, str):
        return None
    if not _is_str_list(fields):
        return None
    if argv is not None and not _is_str_list(argv):
        return None
    if program is not None and not isinstance(program, str):
        return None
    path, cwd = msg.get("path"), msg.get("cwd")
    if path is not None and (not isinstance(path, str) or len(path) > MAX_PATH_ENV):
        return None
    if cwd is not None and (not isinstance(cwd, str) or len(cwd) > MAX_CWD
                            or not os.path.isabs(cwd)):
        return None
    clean = {"system": system, "username": username}
    if env is not None:
        clean["env"] = env
    return (tool, clean, list(fields), (list(argv) if argv is not None else None), program,
            path, cwd)


# ---- server ----------------------------------------------------------------

class AgentSocketServer:
    def __init__(self, path: Path, list_fn: Callable[[str, str, int], "list[dict]"],
                 approval_timeout: int, rate_limit: int, uid: "int | None" = None):
        self.path = Path(path)
        self.list_fn = list_fn
        self.approval_timeout = approval_timeout
        self.uid = os.getuid() if uid is None else uid
        self.pending: "queue.Queue[AgentRequest]" = queue.Queue()
        self.notices: "queue.Queue[dict]" = queue.Queue()
        self._limiter = RateLimiter(rate_limit)
        self._lock = threading.Lock()
        self._ids = itertools.count(1)
        self._grants: set = set()
        self._conns: "dict[int, socket.socket]" = {}
        self._threads: "dict[int, threading.Thread]" = {}
        self._outstanding: "list[AgentRequest]" = []
        self._listener: "socket.socket | None" = None
        self._accept_thread: "threading.Thread | None" = None
        self._ino: "int | None" = None
        self._stopped = False

    # -- lifecycle --

    def _check_location(self) -> None:
        if self.path == socket_path():
            ensure_agent_dir()
        parent = self.path.parent
        st = os.lstat(parent)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise UnsafePathError(f"socket directory is not a real directory: {parent}")
        if st.st_uid != os.getuid() or st.st_mode & 0o077:
            raise UnsafePathError(f"socket directory must be ours and 0700: {parent}")
        try:
            st = os.lstat(self.path)
        except FileNotFoundError:
            return
        if not stat.S_ISSOCK(st.st_mode):
            raise UnsafePathError(f"refusing to replace non-socket: {self.path}")
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        probe.settimeout(1.0)
        try:
            probe.connect(str(self.path))
        except (ConnectionRefusedError, FileNotFoundError):
            os.unlink(self.path)  # stale socket from a dead server
            return
        except OSError as e:
            raise AlreadyRunning(f"socket in use: {self.path}") from e
        finally:
            probe.close()
        raise AlreadyRunning(f"another vault is serving {self.path}")

    def start(self) -> None:
        if not _peercred_supported():
            raise OSError("cannot verify peer credentials on this platform")
        with self._lock:
            if self._stopped or self._listener is not None:
                raise RuntimeError("server already started or stopped")
        self._check_location()
        lst = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            # The parent dir is 0700 and ours, so nobody else can reach the
            # socket in the moment before chmod.
            try:
                lst.bind(str(self.path))
            except OSError as e:
                if e.errno == errno.EADDRINUSE:
                    raise AlreadyRunning(str(self.path)) from e
                raise
            os.chmod(self.path, 0o600)
            self._ino = os.lstat(self.path).st_ino
            lst.listen(16)
            lst.settimeout(_POLL)  # lets the accept loop notice stop()
        except BaseException:
            lst.close()
            raise
        self._listener = lst
        self._accept_thread = threading.Thread(
            target=self._accept_loop, name="vi-agent-accept", daemon=True)
        self._accept_thread.start()

    def stop(self) -> None:
        with self._lock:
            if self._stopped:
                return
            self._stopped = True
            outstanding = list(self._outstanding)
            self._outstanding.clear()
            conns = list(self._conns.values())
            threads = list(self._threads.values())
            self._grants.clear()
        for req in outstanding:
            req._resolve(dict(_LOCKED), cancel=True)
        while True:  # drop queued modals; they're all resolved now
            try:
                self.pending.get_nowait()
            except queue.Empty:
                break
        if self._ino is not None:
            try:
                st = os.lstat(self.path)
                if stat.S_ISSOCK(st.st_mode) and st.st_ino == self._ino:
                    os.unlink(self.path)
            except OSError:
                pass
        # SHUT_RD wakes each connection thread's recv; it sends any pending
        # "locked" reply, sees EOF and closes its socket.
        for c in conns:
            try:
                c.shutdown(socket.SHUT_RD)
            except OSError:
                pass
        deadline = time.monotonic() + 1.0
        for t in threads:
            t.join(max(0.0, deadline - time.monotonic()))
        for c in conns:
            try:
                c.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        if self._accept_thread is not None and self._accept_thread is not threading.current_thread():
            self._accept_thread.join(2.0)

    def grant(self, req: AgentRequest) -> None:
        with self._lock:
            if not self._stopped and req.conn_id in self._conns:
                self._grants.add(grant_key(req))

    def revoke_grant(self, key: tuple) -> None:
        """Forget a session grant; the next matching request asks the user again."""
        with self._lock:
            self._grants.discard(key)

    def grants_snapshot(self) -> "list[tuple]":
        with self._lock:
            return sorted(self._grants, key=repr)

    # -- connections --

    def _accept_loop(self) -> None:
        lst = self._listener
        try:
            while not self._stopped:
                try:
                    conn, _ = lst.accept()
                except socket.timeout:
                    continue
                except OSError:
                    if self._stopped:
                        break
                    time.sleep(_POLL)  # e.g. EMFILE: back off, don't spin
                    continue
                conn.settimeout(None)
                try:
                    _set_send_timeout(conn, SEND_TIMEOUT)
                except OSError:
                    conn.close()  # fail closed: no unbounded sends
                    continue
                with self._lock:
                    if self._stopped or len(self._conns) >= MAX_CONNECTIONS:
                        conn.close()
                        continue
                    cid = next(self._ids)
                    self._conns[cid] = conn
                    t = threading.Thread(target=self._serve, args=(cid, conn),
                                         name=f"vi-agent-conn-{cid}", daemon=True)
                    self._threads[cid] = t
                try:
                    t.start()
                except RuntimeError:
                    self._forget(cid)
                    conn.close()
        finally:
            lst.close()

    def _forget(self, cid: int) -> None:
        with self._lock:
            self._conns.pop(cid, None)
            self._threads.pop(cid, None)
            # Grants are per connection: a closed one's can never be used again.
            self._grants = {g for g in self._grants if g[0] != cid}
            mine = [r for r in self._outstanding if r.conn_id == cid]
        for r in mine:
            r._resolve(dict(_LOCKED), cancel=True)

    def _serve(self, cid: int, conn: socket.socket) -> None:
        try:
            try:
                if peer_uid(conn) != self.uid:
                    return  # no reply
            except OSError:
                return
            try:
                msg = recv_msg(conn)
            except ValueError:
                msg = {}
            if msg is None:
                return
            client, pid = msg.get("client"), msg.get("pid")
            if (msg.get("op") != "hello" or not isinstance(client, str)
                    or not isinstance(pid, int) or isinstance(pid, bool)):
                send_msg(conn, _BAD)
                return
            send_msg(conn, {"ok": True})
            while not self._stopped:
                try:
                    msg = recv_msg(conn)
                except ValueError:
                    send_msg(conn, _BAD)  # framing may be lost: reply and close
                    return
                if msg is None:
                    return
                send_msg(conn, self._handle(cid, conn, client, pid, msg))
        except Exception:
            pass  # a misbehaving client must never take anything else down
        finally:
            self._forget(cid)
            try:
                conn.close()
            except OSError:
                pass

    def _handle(self, cid: int, conn: socket.socket, client: str, pid: int, msg: dict) -> dict:
        op = msg.get("op")
        if op == "list":
            q = msg.get("query", "")
            if not isinstance(q, str):
                return dict(_BAD)
            try:
                return {"ok": True, "items": list(self.list_fn(q, client, pid))}
            except Exception:
                return {"ok": False, "error": "internal"}
        if op == "fetch":
            parsed = _parse_fetch(msg)
            if parsed is None:
                return dict(_BAD)
            return self._fetch(cid, conn, client, pid, *parsed)
        return dict(_BAD)

    def _fetch(self, cid, conn, client, pid, tool, entry, fields, argv, program,
               path=None, cwd=None) -> dict:
        with self._lock:
            allowed = self._limiter.allow(cid)
        if not allowed:
            self.notices.put({"kind": "rate-limited", "client": client, "pid": pid,
                              "tool": tool, "entry": dict(entry)})
            return dict(_RATE)
        req = AgentRequest(conn_id=cid, client=client, pid=pid, tool=tool, entry=entry,
                           fields=fields, argv=argv, program=program, created=time.time(),
                           path=path, cwd=cwd)
        with self._lock:
            if self._stopped:
                return dict(_LOCKED)
            req.pre_approved = grant_key(req) in self._grants
            self._outstanding.append(req)
        try:
            self.pending.put(req)
            wait = PRE_APPROVED_WAIT if req.pre_approved else self.approval_timeout
            deadline = time.monotonic() + wait
            while not req.event.is_set():
                left = deadline - time.monotonic()
                if left <= 0:
                    req._resolve(dict(_TIMEOUT), cancel=True)
                    break
                if req.event.wait(min(_POLL, left)):
                    break
                if _peer_gone(conn):
                    req._resolve({"ok": False, "error": "disconnected"}, cancel=True)
                    break
            return req.response
        finally:
            with self._lock:
                self._outstanding = [r for r in self._outstanding if r is not req]


def _peer_gone(conn: socket.socket) -> bool:
    try:
        return conn.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT) == b""
    except (BlockingIOError, InterruptedError):
        return False
    except OSError:
        return True


# ---- client ----------------------------------------------------------------

def connect(path: Path, client: str, pid: int) -> "socket.socket | None":
    """Connected socket after a successful hello, or None on any failure."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.settimeout(CONNECT_TIMEOUT)
        s.connect(str(path))
        if peer_uid(s) != os.getuid():
            raise OSError("socket served by another user")
        send_msg(s, {"op": "hello", "client": client, "pid": pid})
        resp = recv_msg(s)
        if not isinstance(resp, dict) or resp.get("ok") is not True:
            raise OSError("hello refused")
        s.settimeout(None)
        return s
    except (OSError, ValueError):
        s.close()
        return None
