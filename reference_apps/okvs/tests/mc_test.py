#!/usr/bin/env python3
"""okvs correctness client (apps/DESIGN.md section 6, work package W2).

Cases 1-9 against okvs (or, without --start, against a running server such
as real memcached: the differential adjustments of case 10 apply then).
Plain sockets, no dependency beyond Python 3.

Usage:
  python3 mc_test.py --start "./okvs/okvs --backend copy --port 11311 --mem 1073741824" 127.0.0.1 11311
  python3 mc_test.py 127.0.0.1 11211
"""
import argparse
import ipaddress
import os
import random
import shlex
import socket
import subprocess
import sys
import tempfile
import time

TIMEOUT = 60.0
FAILS = []
PASSES = []
RANDOM = random.Random(20261013)		# seeded: reproducible payloads
BIND_IP = None
BIND_DEV = None


def bound_connect(host, port, timeout):
    """Connect only after applying the requested explicit source/device bind."""
    error = None
    for family, socktype, proto, _, addr in socket.getaddrinfo(
            host, port, type=socket.SOCK_STREAM):
        s = socket.socket(family, socktype, proto)
        try:
            s.settimeout(timeout)
            if BIND_DEV:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE,
                             BIND_DEV.encode() + b"\0")
            if BIND_IP:
                s.bind((BIND_IP, 0) if family == socket.AF_INET else (BIND_IP, 0, 0, 0))
            s.connect(addr)
            return s
        except OSError as e:
            error = e
            s.close()
    raise OSError("bound connection failed without fallback: %s" % error)


class Fail(Exception):
    pass


class Conn:
    def __init__(self, host, port, timeout=TIMEOUT):
        self.s = bound_connect(host, port, timeout)
        self.s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.buf = bytearray()

    @classmethod
    def wrap(cls, sock):
        """A Conn over an existing socket (used by --selfcheck)."""
        c = cls.__new__(cls)
        c.s = sock
        c.s.settimeout(10.0)
        c.buf = bytearray()
        return c

    def send(self, data):
        self.s.sendall(data)

    def _fill(self):
        chunk = self.s.recv(65536)
        if not chunk:
            return False
        self.buf.extend(chunk)
        return True

    def read_line(self):
        """One protocol line without its trailing CRLF; b'' on EOF."""
        while b"\n" not in self.buf:
            if not self._fill():
                if self.buf:
                    line = bytes(self.buf)
                    self.buf.clear()
                    return line.rstrip(b"\r")
                return b""
        i = self.buf.index(b"\n")
        line = bytes(self.buf[:i])
        del self.buf[:i + 1]
        if line.endswith(b"\r"):
            line = line[:-1]
        return line

    def read_exact(self, n):
        while len(self.buf) < n:
            if not self._fill():
                raise Fail("EOF with %d of %d bytes" % (len(self.buf), n))
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def expect_line(self, want):
        got = self.read_line()
        if got != want:
            raise Fail("expected %r, got %r" % (want, got))

    def expect_value(self, key, flags, data):
        hdr = self.read_line().decode()
        parts = hdr.split(" ")
        want = ["VALUE", key, str(flags), str(len(data))]
        if parts[:4] != want:
            raise Fail("expected %r, got %r" % (" ".join(want), hdr))
        got = self.read_exact(len(data))
        if got != data:
            raise Fail("value mismatch for %s (%d bytes)" % (key, len(data)))
        self.expect_line(b"")

    def expect_stored(self):
        self.expect_line(b"STORED")

    def expect_eof(self):
        rest = self.buf + b""
        try:
            self.s.settimeout(5.0)
            while True:
                chunk = self.s.recv(65536)
                if not chunk:
                    break
                rest += chunk
        except socket.timeout:
            raise Fail("connection did not close (pending %r)" % rest[:80])
        except ConnectionResetError:
            pass				# a close with data in flight is fine
        if rest:
            raise Fail("expected close, got %r" % rest[:80])

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


class Server:
    """A --start command: launch, wait for the port, stop at the end."""

    def __init__(self, cmd, host, port):
        self.cmd = cmd
        self.host = host
        self.port = port
        self.p = None
        self.log = None

    def start(self):
        if "OKVS_TEST_LOG" in os.environ:
            self.log = open(os.environ["OKVS_TEST_LOG"], "w+b")
        else:
            # Keep diagnostics after shutdown; tempfile honors TMPDIR.
            self.log = tempfile.NamedTemporaryFile(
                prefix="okvs_server_", suffix=".log", mode="w+b", delete=False)
        print("# server log: %s" % self.log.name)
        self.p = subprocess.Popen(shlex.split(self.cmd),
                                  stdout=self.log, stderr=subprocess.STDOUT)
        deadline = time.time() + 15.0
        while time.time() < deadline:
            if self.p.poll() is not None:
                self.log.flush()
                tail = self.dump()
                raise Fail("server exited rc=%s; log tail:\n%s"
                           % (self.p.returncode, tail))
            try:
                c = bound_connect(self.host, self.port, timeout=0.5)
                c.close()
                return
            except OSError:
                time.sleep(0.1)
        raise Fail("server did not listen on %s:%d" % (self.host, self.port))

    def dump(self):
        if not self.log:
            return "(no log)"
        self.log.flush()
        self.log.seek(0, os.SEEK_SET)
        return self.log.read().decode(errors="replace")[-4000:]

    def stop(self):
        if not self.p:
            return
        if self.p.poll() is None:
            self.p.terminate()
            try:
                self.p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.p.kill()
                self.p.wait()
                FAILS.append("single SIGTERM shutdown deadline")
        if self.p.returncode != 0:
            FAILS.append("server exit code %s" % self.p.returncode)
            print("not ok server exit code %s; log tail:\n%s" %
                  (self.p.returncode, self.dump()))
        if self.log:
            self.log.close()


def run_case(name, fn):
    try:
        fn()
    except Fail as e:
        FAILS.append(name)
        print("not ok %s: %s" % (name, e))
    except Exception as e:  # noqa: BLE001 - report and continue
        FAILS.append(name)
        print("not ok %s: exception %r" % (name, e))
    else:
        PASSES.append(name)
        print("ok %s" % name)


def rand_bytes(n):
    if n == 0:
        return b""
    if n <= 1 << 16:
        return RANDOM.getrandbits(n * 8).to_bytes(n, "little")
    out = bytearray()
    while len(out) < n:
        out += RANDOM.getrandbits(8 * (1 << 16)).to_bytes(1 << 16, "little")
    return bytes(out[:n])


def kv_set(c, key, flags, exptime, data, noreply=False):
    line = "set %s %d %d %d%s\r\n" % (key, flags, exptime, len(data),
                                      " noreply" if noreply else "")
    c.send(line.encode() + data + b"\r\n")


def kv_get(c, key, flags, data):
    c.send(("get %s\r\n" % key).encode())
    c.expect_value(key, flags, data)
    c.expect_line(b"END")


# ---- the cases ----

def case1_sizes(ctx):
    """1: set then get, byte-exact, across the collection-batch sizes."""
    c = Conn(ctx.host, ctx.port)
    sizes = [0, 1, 2, 1023, 1024, 1025, 4095, 4096, 4097,
             65535, 65536, 65537, 262143, 262144, 262145]
    if not ctx.diff:
        sizes += [1 << 20, 8 << 20, ctx.max_item]
    for n in sizes:
        data = rand_bytes(n)
        kv_set(c, "sz%d" % n, 42, 0, data)
        c.expect_stored()
        kv_get(c, "sz%d" % n, 42, data)
    c.close()


def case2_multiget(ctx):
    """2: multi-get with hits and misses; END placement."""
    c = Conn(ctx.host, ctx.port)
    for k in ("ma", "mb", "mc"):
        kv_set(c, k, 7, 0, ("value-" + k).encode())
        c.expect_stored()
    c.send(b"get ma miss1 mb miss2 mc\r\n")
    c.expect_value("ma", 7, b"value-ma")
    c.expect_value("mb", 7, b"value-mb")
    c.expect_value("mc", 7, b"value-mc")
    c.expect_line(b"END")
    # All misses: END alone.
    c.send(b"get nope1 nope2\r\n")
    c.expect_line(b"END")
    # gets carries the cas; the value headers keep request order.
    c.send(b"gets mb ma\r\n")
    hdr = c.read_line().decode()
    parts = hdr.split(" ")
    if parts[:2] != ["VALUE", "mb"] or len(parts) != 5:
        raise Fail("bad gets header %r" % hdr)
    c.read_exact(len(b"value-mb"))
    c.expect_line(b"")
    hdr2 = c.read_line().decode()
    if hdr2.split(" ")[:2] != ["VALUE", "ma"]:
        raise Fail("bad second gets header %r" % hdr2)
    c.read_exact(len(b"value-ma"))
    c.expect_line(b"")
    c.expect_line(b"END")
    c.close()


def case3_pipelining(ctx):
    """3: 100 sets then 100 gets written in one send each; replies in order."""
    c = Conn(ctx.host, ctx.port)
    blob = bytearray()
    data = {}
    for i in range(100):
        d = ("pipeline-%03d-" % i).encode() + rand_bytes(64)
        data[i] = d
        blob += b"set p%d 5 0 %d\r\n" % (i, len(d)) + d + b"\r\n"
    c.send(bytes(blob))
    for _ in range(100):
        c.expect_stored()
    blob = bytearray()
    for i in range(100):
        blob += b"get p%d\r\n" % i
    # Header-only pipelines: many commands with no data blocks at all.
    c.send(bytes(blob))
    for i in range(100):
        c.expect_value("p%d" % i, 5, data[i])
        c.expect_line(b"END")
    if not ctx.diff:
        # pipelined replies leave as batches: some were sent holding their bytes
        st = stats_map(c)
        if int(st.get("frames_more", "0")) <= 0:
            raise Fail("100 pipelined gets, no reply batched (frames_more %s)"
                       % st.get("frames_more"))
        if int(st["inspect_bytes"]) <= 0:
            raise Fail("no bytes inspected (inspect_bytes %s)" % st["inspect_bytes"])
    c.close()


def case4_split(ctx):
    """4: split headers and trailers, including inside the CRLF."""
    c = Conn(ctx.host, ctx.port)
    # Split inside the command line's CRLF.
    c.send(b"set sp1 0 0 5\r")
    time.sleep(0.2)
    c.send(b"\nhello")
    time.sleep(0.2)
    c.send(b"\r\n")
    c.expect_stored()
    # A value whose last bytes arrive late, and the trailer split mid-CRLF.
    c.send(b"set sp2 0 0 5\r\nhel")
    time.sleep(0.2)
    c.send(b"lo")
    time.sleep(0.2)
    c.send(b"\r")
    time.sleep(0.2)
    c.send(b"\n")
    c.expect_stored()
    # Zero-length value with the trailer split.
    c.send(b"set sp3 0 0 0\r")
    time.sleep(0.2)
    c.send(b"\n\r")
    time.sleep(0.2)
    c.send(b"\n")
    c.expect_stored()
    kv_get(c, "sp1", 0, b"hello")
    kv_get(c, "sp2", 0, b"hello")
    kv_get(c, "sp3", 0, b"")
    # Byte-at-a-time line.
    for ch in b"get sp1\r\n":
        c.send(bytes([ch]))
        time.sleep(0.02)
    c.expect_value("sp1", 0, b"hello")
    c.expect_line(b"END")
    c.close()


def case5_semantics(ctx):
    """5: noreply, add/replace/cas, touch, expiry."""
    c = Conn(ctx.host, ctx.port)
    c.send(b"set n1 0 0 3 noreply\r\nabc\r\n")
    c.send(b"set n2 0 0 1 noreply\r\nZ\r\ndelete n1 noreply\r\nversion\r\n")
    v = c.read_line().decode()
    if not v.startswith("VERSION "):
        raise Fail("noreply leaked replies: got %r" % v)
    kv_get(c, "n2", 0, b"Z")
    c.send(b"get n1\r\n")
    c.expect_line(b"END")

    c.send(b"add ak 0 0 1\r\nA\r\n")
    c.expect_stored()
    c.send(b"add ak 0 0 1\r\nB\r\n")
    c.expect_line(b"NOT_STORED")
    kv_get(c, "ak", 0, b"A")
    c.send(b"replace miss 0 0 1\r\nA\r\n")
    c.expect_line(b"NOT_STORED")
    c.send(b"replace ak 9 0 1\r\nR\r\n")
    c.expect_stored()
    kv_get(c, "ak", 9, b"R")

    # cas
    c.send(b"gets ak\r\n")
    hdr = c.read_line().decode()
    parts = hdr.split(" ")
    cas = int(parts[4])
    c.read_exact(1)
    c.expect_line(b"")
    c.expect_line(b"END")
    c.send(b"cas ak 0 0 1 %d\r\nX\r\n" % (cas + 1))
    c.expect_line(b"EXISTS")
    c.send(b"cas ak 0 0 1 %d\r\nY\r\n" % cas)
    c.expect_stored()
    kv_get(c, "ak", 0, b"Y")
    c.send(b"cas nokey 0 0 1 5\r\nZ\r\n")
    c.expect_line(b"NOT_FOUND")

    # touch
    c.send(b"touch ak 100\r\n")
    c.expect_line(b"TOUCHED")
    c.send(b"touch nokey 5\r\n")
    c.expect_line(b"NOT_FOUND")

    # expiry
    c.send(b"set ex 0 1 3\r\nabc\r\n")
    c.expect_stored()
    kv_get(c, "ex", 0, b"abc")
    time.sleep(1.5)
    c.send(b"get ex\r\n")
    c.expect_line(b"END")
    c.send(b"set exn 0 -1 3\r\nabc\r\n")
    c.expect_stored()
    c.send(b"get exn\r\n")
    c.expect_line(b"END")
    # touch to expire
    c.send(b"touch ak 1\r\n")
    c.expect_line(b"TOUCHED")
    time.sleep(1.5)
    c.send(b"get ak\r\n")
    c.expect_line(b"END")
    c.close()


def case6_lease(ctx):
    """6: replace while a large get is in flight to another client (lease)."""
    size = 8 << 20 if not ctx.diff else 512 << 10
    old = rand_bytes(size)
    c0 = Conn(ctx.host, ctx.port)
    kv_set(c0, "big", 1, 0, old)
    c0.expect_stored()

    slow = Conn(ctx.host, ctx.port)
    slow.s.settimeout(30.0)
    slow.send(b"get big\r\n")
    hdr = slow.read_line().decode()
    if hdr.split(" ")[:4] != ["VALUE", "big", "1", str(size)]:
        raise Fail("bad header %r" % hdr)
    got = slow.read_exact(min(1 << 20, size // 2))	# read some, then pause
    time.sleep(0.5)

    new = rand_bytes(64)
    kv_set(c0, "big", 1, 0, new)		# replace under the open read
    c0.expect_stored()

    got += slow.read_exact(size - len(got))	# the rest of the OLD value
    if got != old:
        raise Fail("slow reader saw a different value than it was promised")
    slow.expect_line(b"")
    slow.expect_line(b"END")
    slow.close()

    kv_get(c0, "big", 1, new)
    c0.close()


def case7_lifecycle(ctx):
    """7: delete, flush_all, version, quit, malformed, oversized, bad trailer."""
    c = Conn(ctx.host, ctx.port)
    kv_set(c, "dl", 0, 0, b"x")
    c.expect_stored()
    c.send(b"delete dl\r\n")
    c.expect_line(b"DELETED")
    c.send(b"delete dl\r\n")
    c.expect_line(b"NOT_FOUND")
    c.send(b"flush_all\r\n")
    c.expect_line(b"OK")
    c.send(b"get dl\r\n")
    c.expect_line(b"END")
    if not ctx.diff:
        # okvs notes and ignores the delay; memcached really delays it.
        c.send(b"flush_all 5\r\n")
        c.expect_line(b"OK")
    c.send(b"version\r\n")
    v = c.read_line().decode()
    if not v.startswith("VERSION "):
        raise Fail("bad VERSION reply %r" % v)

    # Malformed lines keep the connection.
    for bad, want in [
        (b"set k 0\r\n", b"CLIENT_ERROR bad command line format"),
        (b"bogus\r\n", b"ERROR"),
        (b"get\r\n", b"CLIENT_ERROR bad command line format"),
        (b"\r\n", b"ERROR"),
        (b"set  k 0 0 1\r\n", b"CLIENT_ERROR bad command line format"),
    ]:
        c.send(bad)
        c.expect_line(want)
    c.send(b"version\r\n")
    if not c.read_line().decode().startswith("VERSION "):
        raise Fail("connection lost after errors")

    # Unsupported mutating commands (okvs skips the data block and refuses;
    # real memcached supports them, so these are not checked in diff mode).
    if not ctx.diff:
        c.send(b"append uk 0 0 1\r\nA\r\n")
        c.expect_line(b"SERVER_ERROR unsupported")
        c.send(b"prepend uk 0 0 1\r\nA\r\n")
        c.expect_line(b"SERVER_ERROR unsupported")
        c.send(b"incr uk 1\r\n")
        c.expect_line(b"SERVER_ERROR unsupported")
        c.send(b"decr uk 1\r\n")
        c.expect_line(b"SERVER_ERROR unsupported")

    # Oversized value: skipped, error, connection stays.
    big = ctx.max_item + 1
    c.send(b"set big1 0 0 %d\r\n" % big)
    sent = 0
    blob = rand_bytes(1 << 20)
    while sent < big:
        c.send(blob[: min(len(blob), big - sent)])
        sent += min(len(blob), big - sent)
    c.send(b"\r\n")
    c.expect_line(b"SERVER_ERROR object too large for cache")
    c.send(b"version\r\n")
    if not c.read_line().decode().startswith("VERSION "):
        raise Fail("connection lost after oversized value")

    # Bad trailer: CLIENT_ERROR and close.
    c2 = Conn(ctx.host, ctx.port)
    c2.send(b"set bt 0 0 5\r\nhelloXX")
    c2.expect_line(b"CLIENT_ERROR bad data chunk")
    c2.expect_eof()
    c2.close()

    # Line longer than the parser's cap: send exactly the cap first, read
    # the error, then the trailing bytes (the server closes after replying).
    c3 = Conn(ctx.host, ctx.port)
    longline = b"get " + b"k" * 2100 + b"\r\n"
    c3.send(longline[:2048])
    c3.expect_line(b"CLIENT_ERROR bad command line format")
    try:
        c3.send(longline[2048:])
    except OSError:
        pass				# already reset
    c3.expect_eof()
    c3.close()

    # quit closes the connection.
    c.send(b"quit\r\n")
    c.expect_eof()
    c.close()


def case8_many_slow(ctx):
    """8: 512 connections each doing a set and a get; one reader never reads."""
    nconn = 512
    conns = []
    payload = b"many-" + rand_bytes(32)
    try:
        for i in range(nconn):
            c = Conn(ctx.host, ctx.port)
            conns.append(c)
            kv_set(c, "m%d" % i, 3, 0, payload)
        for c in conns:
            c.expect_stored()
        for i, c in enumerate(conns):
            kv_get(c, "m%d" % i, 3, payload)	# kv_get consumes the END
    except OSError as e:
        raise Fail("only %d of %d connections: %s" % (len(conns), nconn, e))

    # The slow reader asks for a large value and never reads it.
    blob = rand_bytes(4 << 20)
    c0 = Conn(ctx.host, ctx.port)
    kv_set(c0, "slowval", 0, 0, blob)
    c0.expect_stored()
    slow = Conn(ctx.host, ctx.port)
    slow.send(b"get slowval\r\n")

    # Everyone else keeps working while the reply sits in the socket.
    for i in range(8):
        kv_get(conns[i], "m%d" % i, 3, payload)
        time.sleep(0.15)

    slow.close()				# drop it unread
    time.sleep(0.3)
    for i in range(8, 16):
        kv_get(conns[i], "m%d" % i, 3, payload)

    kv_get(c0, "slowval", 0, blob)
    for c in conns:
        c.close()
    c0.close()


def stats_map(c):
    c.send(b"stats\r\n")
    out = {}
    while True:
        line = c.read_line().decode()
        if line == "END":
            break
        parts = line.split(" ", 2)
        if parts[0] != "STAT" or len(parts) != 3:
            raise Fail("bad stats line %r" % line)
        out[parts[1]] = parts[2]
    return out


def case9_memory(ctx):
    """9: fill past --mem, evictions, hits after eviction, budget held."""
    if ctx.diff:
        print(" # skipped: differential run (memcached default budget)")
        return
    c = Conn(ctx.host, ctx.port)
    budget = ctx.mem
    item = 256 << 10
    blob = rand_bytes(item)
    first = b"first-" + rand_bytes(64)
    kv_set(c, "firstkey", 0, 0, first)
    c.expect_stored()

    n = 0
    deadline = time.time() + 180.0
    while time.time() < deadline:
        # Pipelined noreply sets.
        chunk = bytearray()
        for i in range(16):
            chunk += b"set fill%d 0 0 %d noreply\r\n" % (n, item) + blob + b"\r\n"
            n += 1
        c.send(bytes(chunk))
        if n * item > budget + budget // 8:
            st = stats_map(c)
            if int(st.get("evictions", "0")) > 0:
                break

    st = stats_map(c)
    if int(st.get("evictions", "0")) <= 0:
        raise Fail("no evictions after filling past the budget (stats %r)" % st)
    for name in ("bytes", "backing_bytes", "curr_items", "evictions",
                 "cmd_get", "cmd_set", "get_hits", "get_misses",
                 "bytes_read", "bytes_written", "total_items",
                 "bytes_held", "values_created", "values_released",
                 "sqes", "cqes", "enters", "submits"):
        if name not in st:
            raise Fail("stats lacks %s" % name)
    # The ring's own counters: every request this run made went through them.
    for name in ("sqes", "cqes", "enters", "submits", "values_created"):
        if int(st[name]) <= 0:
            raise Fail("stats %s is %s after traffic" % (name, st[name]))
    if int(st["values_released"]) > int(st["values_created"]):
        raise Fail("more values released than created")
    backing = int(st["backing_bytes"])
    if backing > budget + budget // 4:
        raise Fail("backing_bytes %d beyond budget %d" % (backing, budget))

    # A recently written key still hits, byte-exact, after eviction pressure.
    recent = b"recent-" + rand_bytes(64)
    kv_set(c, "recentkey", 0, 0, recent)
    c.expect_stored()
    kv_get(c, "recentkey", 0, recent)

    # Recovery: normal traffic still works after the pressure.
    kv_set(c, "after", 0, 0, b"ok")
    c.expect_stored()
    kv_get(c, "after", 0, b"ok")
    c.close()


class Ctx:
    pass


def _selfcheck_peer(sock, script):
    """Scripted server side of the self-check: answer exact requests with
    replies sent in small pieces (exercising the buffered line reader)."""
    import threading

    def run():
        sock.settimeout(10.0)
        try:
            for req, rep in script:
                got = bytearray()
                while bytes(got) != req:
                    chunk = sock.recv(65536)
                    if not chunk:
                        return
                    got += chunk
                piece = 7 if len(rep) < 4096 else 65536
                for i in range(0, len(rep), piece):
                    sock.sendall(rep[i:i + piece])
                    if piece == 7:
                        time.sleep(0.001)
            sock.close()		# the last scripted request is the marker
        except OSError:
            pass

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t


def selfcheck():
    """Harness self-tests without a network: bytes lines, flags, a single
    END per reply, the clamped lease read, zero-byte values, EOF."""
    import socket as _socket

    body = rand_bytes(512 << 10)
    script = [
        (b"set a 42 0 3\r\nxyz\r\n", b"STORED\r\n"),
        (b"get a\r\n", b"VALUE a 42 3\r\nxyz\r\nEND\r\n"),
        (b"set z 7 0 0\r\n\r\n", b"STORED\r\n"),
        (b"get z\r\n", b"VALUE z 7 0\r\n\r\nEND\r\n"),
        (b"get big\r\n",
         b"VALUE big 1 %d\r\n" % len(body) + body + b"\r\nEND\r\n"),
        (b"quit\r\n", b""),
    ]
    a, b = _socket.socketpair()
    t = _selfcheck_peer(b, script)
    c = Conn.wrap(a)

    c.send(b"set a 42 0 3\r\nxyz\r\n")
    c.expect_line(b"STORED")
    c.send(b"get a\r\n")
    c.expect_value("a", 42, b"xyz")
    c.expect_line(b"END")			# exactly one END

    c.send(b"set z 7 0 0\r\n\r\n")
    c.expect_line(b"STORED")
    c.send(b"get z\r\n")
    c.expect_value("z", 7, b"")		# zero-byte value
    c.expect_line(b"END")

    # The clamped lease read: partial read, then the remainder.
    c.send(b"get big\r\n")
    hdr = c.read_line().decode()
    if hdr.split(" ")[:4] != ["VALUE", "big", "1", str(len(body))]:
        raise Fail("selfcheck: bad header %r" % hdr)
    got = c.read_exact(min(1 << 20, len(body) // 2))
    got += c.read_exact(len(body) - len(got))
    if got != body:
        raise Fail("selfcheck: lease body mismatch")
    c.expect_line(b"")
    c.expect_line(b"END")

    # EOF: the peer closes after quit; read_line returns b"".
    c.send(b"quit\r\n")
    t.join(timeout=10)
    if c.read_line() != b"":
        raise Fail("selfcheck: expected b'' at EOF")
    c.close()
    b.close()
    print("ok selfcheck: bytes lines, flags, END, lease clamp, zero bytes, EOF")


def parse_cmd_int(cmd, flag, default):
    """Best effort: read a numeric option (with K/M/G suffix) from a --start CMD."""
    try:
        argv = shlex.split(cmd)
    except ValueError:
        return default
    for i, a in enumerate(argv):
        if a == flag and i + 1 < len(argv):
            v = argv[i + 1]
            mult = 1
            if v and v[-1] in "KkMmGg":
                mult = {"k": 1 << 10, "m": 1 << 20, "g": 1 << 30}[v[-1].lower()]
                v = v[:-1]
            try:
                return int(v, 0) * mult
            except ValueError:
                return default
    return default


def main():
    global RANDOM, BIND_IP, BIND_DEV
    ap = argparse.ArgumentParser()
    ap.add_argument("--start", help="server command to launch")
    ap.add_argument("--diff", action="store_true",
                    help="differential expectations (against real memcached)")
    ap.add_argument("--selfcheck", action="store_true",
                    help="run the harness self-tests (no network, no server)")
    ap.add_argument("--bind-ip", help="numeric client source address")
    ap.add_argument("--bind-dev", help="client source interface (fail closed)")
    ap.add_argument("host", nargs="?", default="127.0.0.1")
    ap.add_argument("port", type=int, nargs="?", default=11211)
    args = ap.parse_args()
    BIND_IP, BIND_DEV = args.bind_ip, args.bind_dev
    if BIND_IP:
        try:
            ipaddress.ip_address(BIND_IP)
        except ValueError:
            ap.error("--bind-ip must be numeric")
    if BIND_DEV is not None and (not BIND_DEV or len(BIND_DEV.encode()) >= 16):
        ap.error("--bind-dev must be a nonempty interface name shorter than IFNAMSIZ")

    if args.selfcheck:
        try:
            selfcheck()
        except Fail as e:
            print("not ok selfcheck: %s" % e)
            return 1
        return 0

    ctx = Ctx()
    ctx.host = args.host
    ctx.port = args.port
    ctx.diff = args.diff or not args.start
    ctx.mem = parse_cmd_int(args.start, "--mem", 1 << 30)
    ctx.max_item = parse_cmd_int(args.start, "--max-item", 16 << 20)
    if ctx.diff:
        ctx.max_item = 1 << 20		# memcached's default

    srv = Server(args.start, args.host, args.port) if args.start else None
    if srv:
        try:
            srv.start()
            print("# started: %s" % args.start)
        except Fail as e:
            print("not ok server startup: %s" % e)
            srv.stop()
            return 1
    if ctx.diff:
        print("# differential mode: external server, max-item assumed 1 MiB")

    try:
        run_case("01 set/get byte-exact", lambda: case1_sizes(ctx))
        run_case("02 multi-get", lambda: case2_multiget(ctx))
        run_case("03 pipelining", lambda: case3_pipelining(ctx))
        run_case("04 split headers", lambda: case4_split(ctx))
        run_case("05 noreply add replace cas touch expiry",
                 lambda: case5_semantics(ctx))
        run_case("06 lease: replace under an open get", lambda: case6_lease(ctx))
        run_case("07 lifecycle and errors", lambda: case7_lifecycle(ctx))
        run_case("08 many connections, slow reader", lambda: case8_many_slow(ctx))
        run_case("09 memory, eviction, recovery", lambda: case9_memory(ctx))
    finally:
        if srv:
            tail = srv.dump()
            srv.stop()
            if FAILS:
                print("# server log tail:\n%s" % tail)

    print("# Totals: pass:%d fail:%d" % (len(PASSES), len(FAILS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
