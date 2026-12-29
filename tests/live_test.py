#!/usr/bin/env python3
"""
End-to-end tests for netatop-bpf against a real kernel. Run as root.

  live_test.py [--start BIN] [--disruptive] [--heavy] [--no-atop]

Without --start, tests the daemon that is already running (e.g. under
systemd) and leaves it running; --disruptive additionally kills and stops
it through systemctl to check the unit restarts it.

With --start BIN, starts its own 'BIN -f' (nothing else may be running),
and also runs the tests that need to control the daemon: detach when the
last client leaves, SIGTERM/SIGKILL handling, exited-process purge.

--heavy forks a few thousand short-lived processes so the reply no longer
fits in a socket buffer, to check that a client that never reads cannot
hang the daemon.

Only the standard library is used.
"""

import argparse
import errno
import os
import random
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

SOCKET = "/run/netatop-bpf-socket"
REC = struct.Struct("<i4xQ16s8Q")       # struct netpertask: id, pad, btime, command, taskcount
assert REC.size == 96
FIELDS = ("tcpsndpacks", "tcpsndbytes", "tcprcvpacks", "tcprcvbytes",
          "udpsndpacks", "udpsndbytes", "udprcvpacks", "udprcvbytes")
ZERO = (0,) * 8
MAX_CLIENTS = 64
SEND_TIMEOUT = 5

results = []


def report(status, name, detail=""):
    results.append(status)
    print(f"{status:4} {name}" + (f"  [{detail}]" if detail else ""), flush=True)


def check(name, cond, detail=""):
    report("PASS" if cond else "FAIL", name, detail)
    return cond


def skip(name, why):
    report("SKIP", name, why)


def section(title):
    print(f"\n== {title}", flush=True)


# ----------------------------------------------------------------- client

class Client:
    def __init__(self, path=None, timeout=15):
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.s.settimeout(timeout)
        # with a timeout the socket is non-blocking, and connect() on a Unix
        # socket whose listen backlog is full fails with EAGAIN instead of
        # waiting: retry until the timeout
        deadline = time.monotonic() + timeout
        while True:
            try:
                self.s.connect(path or SOCKET)  # SOCKET may be changed by --socket
                return
            except BlockingIOError:
                if time.monotonic() > deadline:
                    self.s.close()
                    raise socket.timeout("connect: listen backlog full")
                time.sleep(0.01)

    def recvn(self, n):
        b = b""
        while len(b) < n:
            c = self.s.recv(n - len(b))
            if not c:
                break
            b += c
        return b

    def dump(self, send=True):
        """one request; returns ({pid: counters}, problems)"""
        if send:
            self.s.sendall(b"\0" * REC.size)
        table, problems = {}, []
        while True:
            raw = self.recvn(REC.size)
            if len(raw) < REC.size:
                raise ConnectionError("connection closed in the middle of a reply")
            pid, btime, cmd, *tc = REC.unpack(raw)
            if raw[4:8] != b"\0\0\0\0":
                problems.append(f"pid {pid}: padding not zero")
            if pid == 0:
                if raw != b"\0" * REC.size:
                    problems.append("terminator not all zero")
                return table, problems
            if pid in table:
                problems.append(f"pid {pid} sent twice")
            table[pid] = tuple(tc)

    def close(self):
        self.s.close()


def counters(pid, client):
    table, _ = client.dump()
    return table.get(pid, ZERO)


def delta(after, before):
    return tuple(a - b for a, b in zip(after, before))


def fmt(tc):
    return " ".join(f"{n}={v}" for n, v in zip(FIELDS, tc) if v) or "all zero"


# ----------------------------------------------------------------- daemon

class Daemon:
    """the daemon under test: started by us (--start) or found running"""

    def __init__(self, binary, start):
        self.binary, self.own, self.proc = binary, start, None

    def start(self):
        if os.path.exists(SOCKET) and not self.own:
            return
        self.proc = subprocess.Popen([self.binary, "-f"], stdout=subprocess.DEVNULL,
                                     stderr=subprocess.PIPE)
        for _ in range(200):
            if os.path.exists(SOCKET) and self._listening():
                return
            if self.proc.poll() is not None:
                raise RuntimeError(f"daemon exited at start: rc={self.proc.returncode} "
                                   f"{self.proc.stderr.read().decode(errors='replace')}")
            time.sleep(0.05)
        raise RuntimeError("daemon did not create its socket")

    def _listening(self):
        try:
            Client(timeout=1).close()
            return True
        except OSError:
            return False

    @property
    def pid(self):
        if self.own:
            return self.proc.pid if self.proc and self.proc.poll() is None else None
        out = subprocess.run(["systemctl", "show", "-p", "MainPID", "--value", "netatop-bpf"],
                             capture_output=True, text=True).stdout.strip()
        if out and out != "0":
            return int(out)
        for d in os.listdir("/proc"):           # not under systemd: find it by name
            if d.isdigit():
                try:
                    if open(f"/proc/{d}/comm").read().strip() == "netatop":
                        return int(d)
                except OSError:
                    pass
        return None

    def alive(self):
        pid = self.pid
        return pid is not None and os.path.exists(f"/proc/{pid}")

    def fds(self):
        """(number of open fds, number of BPF link/perf fds)"""
        pid, n, links = self.pid, 0, 0
        for fd in os.listdir(f"/proc/{pid}/fd"):
            n += 1
            try:
                t = os.readlink(f"/proc/{pid}/fd/{fd}")
            except OSError:
                continue
            if "bpf_link" in t or "perf_event" in t:
                links += 1
        return n, links

    def stop(self):
        if self.own and self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()


# ----------------------------------------------------------------- traffic worker
#
# A forked child that generates known traffic on request. Everything it does
# goes through sendmsg/recvmsg on its own sockets, so its counters in the map
# must match exactly. Commands and replies go through pipes (not sockets).

def tcp_pair(fam, addr):
    srv = socket.socket(fam, socket.SOCK_STREAM)
    srv.bind((addr, 0))
    srv.listen(1)
    c = socket.socket(fam, socket.SOCK_STREAM)
    c.connect(srv.getsockname())
    s, _ = srv.accept()
    srv.close()
    return c, s


def udp_pair(fam, addr):
    a = socket.socket(fam, socket.SOCK_DGRAM)
    b = socket.socket(fam, socket.SOCK_DGRAM)
    b.bind((addr, 0))
    return a, b


def ph_tcp(fam, addr):
    c, s = tcp_pair(fam, addr)
    for _ in range(10):
        assert c.send(b"x" * 1000) == 1000
    for _ in range(10):
        assert len(s.recv(1000, socket.MSG_WAITALL)) == 1000
    c.close(); s.close()


def ph_udp(fam, addr):
    a, b = udp_pair(fam, addr)
    for _ in range(5):
        assert a.sendto(b"y" * 500, b.getsockname()) == 500
    for _ in range(5):
        assert len(b.recvfrom(1000)[0]) == 500
    a.close(); b.close()


def ph_eagain():
    c, s = tcp_pair(socket.AF_INET, "127.0.0.1")
    s.setblocking(False)
    a, b = udp_pair(socket.AF_INET, "127.0.0.1")
    b.setblocking(False)
    for sock in (s, b):
        for _ in range(20):
            try:
                sock.recv(100)
                raise AssertionError("recv on an empty socket returned data")
            except BlockingIOError:
                pass
    for x in (c, s, a, b):
        x.close()


def ph_eof():
    c, s = tcp_pair(socket.AF_INET, "127.0.0.1")
    c.close()
    for _ in range(3):
        assert s.recv(100) == b""
    s.close()


def ph_epipe():
    c, s = tcp_pair(socket.AF_INET, "127.0.0.1")
    c.shutdown(socket.SHUT_WR)
    for _ in range(5):
        try:
            c.send(b"z")
            raise AssertionError("send after shutdown succeeded")
        except BrokenPipeError:
            pass
    c.close(); s.close()


def ph_peek():
    c, s = tcp_pair(socket.AF_INET, "127.0.0.1")
    c.send(b"p" * 100)
    assert len(s.recv(100, socket.MSG_PEEK | socket.MSG_WAITALL)) == 100
    assert len(s.recv(100, socket.MSG_WAITALL)) == 100
    c.close(); s.close()


def ph_threads():
    a, b = udp_pair(socket.AF_INET, "127.0.0.1")
    dest = b.getsockname()

    def sender():
        t = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for _ in range(10):
            t.sendto(b"t" * 100, dest)
        t.close()
    ts = [threading.Thread(target=sender) for _ in range(4)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    for _ in range(40):
        assert len(b.recvfrom(1000)[0]) == 100
    a.close(); b.close()


def ph_unix():
    x, y = socket.socketpair()
    for _ in range(10):
        x.send(b"u" * 100)
        y.recv(100)
    x.close(); y.close()


def ph_bigsend():
    c, s = tcp_pair(socket.AF_INET, "127.0.0.1")
    data = b"B" * (1 << 20)
    got = []
    r = threading.Thread(target=lambda: got.append(len(s.recv(1 << 20, socket.MSG_WAITALL))))
    r.start()
    assert c.send(data) == len(data)        # blocking: one call sends it all
    r.join()
    assert got == [1 << 20]
    c.close(); s.close()


PHASES = {
    "tcp4": lambda: ph_tcp(socket.AF_INET, "127.0.0.1"),
    "udp4": lambda: ph_udp(socket.AF_INET, "127.0.0.1"),
    "tcp6": lambda: ph_tcp(socket.AF_INET6, "::1"),
    "udp6": lambda: ph_udp(socket.AF_INET6, "::1"),
    "eagain": ph_eagain,
    "eof": ph_eof,
    "epipe": ph_epipe,
    "peek": ph_peek,
    "threads": ph_threads,
    "unix": ph_unix,
    "bigsend": ph_bigsend,
}


class Worker:
    def __init__(self):
        r1, w1 = os.pipe()
        r2, w2 = os.pipe()
        self.pid = os.fork()
        if self.pid == 0:
            # drop inherited fds (our client connections) except the pipes
            for fd in range(3, 1024):
                if fd not in (r1, w2):
                    try:
                        os.close(fd)
                    except OSError:
                        pass
            cmds, out = os.fdopen(r1, "r"), os.fdopen(w2, "w")
            for line in cmds:
                try:
                    PHASES[line.strip()]()
                    out.write("ok\n")
                except Exception as e:     # report, keep serving
                    out.write(f"error {type(e).__name__}: {e}\n")
                out.flush()
            os._exit(0)
        os.close(r1); os.close(w2)
        self.cmds, self.out = os.fdopen(w1, "w"), os.fdopen(r2, "r")

    def run(self, phase):
        self.cmds.write(phase + "\n")
        self.cmds.flush()
        return self.out.readline().strip()

    def exit(self):
        self.cmds.close()
        os.waitpid(self.pid, 0)
        self.out.close()


# ----------------------------------------------------------------- tests

def t_layout():
    section("tracepoint layout (kernel ABI the BPF program hard-codes)")
    want = {"sk": (8, 8), "family": (16, 2), "protocol": (18, 2), "ret": (20, 4), "flags": (24, 4)}
    for tp in ("sock_send_length", "sock_recv_length"):
        path = next((p for p in (f"/sys/kernel/tracing/events/sock/{tp}/format",
                                 f"/sys/kernel/debug/tracing/events/sock/{tp}/format")
                     if os.path.exists(p)), None)
        if path is None:
            check(f"{tp} exists", False, "no format file: tracefs not mounted, or kernel < 6.3")
            continue
        got = {m.group(1): (int(m.group(2)), int(m.group(3)))
               for m in re.finditer(r"field:[^;]*?(\w+);\s*offset:(\d+);\s*size:(\d+);",
                                    open(path).read())}
        bad = {k: got.get(k) for k, v in want.items() if got.get(k) != v}
        check(f"{tp} fields at the expected offsets", not bad,
              f"differs: {bad}" if bad else "")


def t_socket(daemon):
    section("socket")
    st = os.stat(SOCKET)
    check("socket is root-owned, mode 0600",
          st.st_uid == 0 and (st.st_mode & 0o777) == 0o600, oct(st.st_mode & 0o777))
    pid = os.fork()
    if pid == 0:
        os.setgid(65534); os.setuid(65534)
        try:
            Client(timeout=2).close()
            os._exit(1)
        except PermissionError:
            os._exit(0)
        except Exception:
            os._exit(2)
    _, status = os.waitpid(pid, 0)
    check("unprivileged user cannot connect", os.waitstatus_to_exitcode(status) == 0,
          {1: "connected!", 2: "other error"}.get(os.waitstatus_to_exitcode(status), ""))


def t_protocol(cl):
    section("protocol")
    # connect() returns once the connection is queued, before the daemon has
    # accepted it and attached BPF: a first reply proves it is attached
    cl.dump()
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.sendto(b"x", ("127.0.0.1", 9))
    u.close()
    table, problems = cl.dump()
    check("reply is well formed", not problems, "; ".join(problems[:3]))
    check("reply lists this process after it sent a packet", os.getpid() in table,
          f"{len(table)} entries")
    # request in two pieces
    cl.s.sendall(b"\0" * 50)
    cl.s.settimeout(0.5)
    try:
        early = cl.s.recv(1)
    except socket.timeout:
        early = None
    cl.s.settimeout(15)
    check("no reply to half a request", early is None)
    cl.s.sendall(b"\0" * (REC.size - 50))
    t2, p2 = cl.dump(send=False)
    check("one reply once the request is complete", not p2)
    # two clients asking at the same time
    a, b = Client(), Client()
    a.s.sendall(b"\0" * REC.size)
    b.s.sendall(b"\0" * REC.size)
    ra, rb = a.dump(send=False), b.dump(send=False)
    check("two simultaneous requests each get a complete reply",
          not ra[1] and not rb[1] and os.getpid() in ra[0] and os.getpid() in rb[0])
    a.close(); b.close()


def t_counting(cl):
    section("counting (BPF program)")
    w = Worker()
    ipv6 = True
    try:
        socket.socket(socket.AF_INET6, socket.SOCK_DGRAM).bind(("::1", 0))
    except OSError:
        ipv6 = False

    T = lambda p, b: (p, b, p, b, 0, 0, 0, 0)          # tcp both ways
    U = lambda p, b: (0, 0, 0, 0, p, b, p, b)          # udp both ways
    cases = [
        ("tcp4", "IPv4 TCP: 10 x 1000 bytes each way", T(10, 10000)),
        ("udp4", "IPv4 UDP: 5 x 500 bytes each way", U(5, 2500)),
        ("tcp6", "IPv6 TCP: 10 x 1000 bytes each way", T(10, 10000)),
        ("udp6", "IPv6 UDP: 5 x 500 bytes each way", U(5, 2500)),
        ("eagain", "recv returning EAGAIN is not counted", ZERO),
        ("eof", "recv returning 0 (EOF) is not counted", ZERO),
        ("epipe", "send failing with EPIPE is not counted", ZERO),
        ("peek", "MSG_PEEK then read counts once", T(1, 100)),
        ("threads", "4 threads x 10 UDP sends add up under the process", U(40, 4000)),
        ("unix", "Unix-socket traffic is not counted", ZERO),
    ]
    for phase, name, want in cases:
        if phase.endswith("6") and not ipv6:
            skip(name, "no IPv6 loopback")
            continue
        before = counters(w.pid, cl)
        res = w.run(phase)
        got = delta(counters(w.pid, cl), before)
        check(name, res == "ok" and got == want,
              res if res != "ok" else ("" if got == want else f"got {fmt(got)}, want {fmt(want)}"))

    before = counters(w.pid, cl)
    res = w.run("bigsend")
    got = delta(counters(w.pid, cl), before)
    check("one 1 MiB send: 1 call, 1 MiB; receive side 1 MiB in >= 1 calls",
          res == "ok" and got[0:2] == (1, 1 << 20) and got[3] == 1 << 20 and got[2] >= 1,
          res if res != "ok" else fmt(got))
    return w


def t_purge(cl, w, own):
    section("exited processes")
    pid = w.pid
    w.exit()
    t1, _ = cl.dump()        # the purge owner notes the pid as gone...
    t2, _ = cl.dump()        # ...and deletes it on its next request
    if pid not in t1:
        skip("exited process purged", "already gone before the first request")
    elif own:
        check("exited process purged on the purge owner's next request", pid not in t2)
    else:
        report("INFO", "exited process still listed" if pid in t2 else "exited process purged",
               "only the first connected client (atop) purges; not deterministic here")


def t_robustness(daemon):
    section("robustness")
    pid0 = daemon.pid
    for _ in range(30):                       # request, then disappear
        c = Client()
        c.s.sendall(b"\0" * REC.size)
        c.close()
    time.sleep(0.3)
    check("clients closing during the reply do not kill it (SIGPIPE)",
          daemon.alive() and daemon.pid == pid0)

    rnd = random.Random(1)
    for _ in range(200):                      # garbage of random sizes
        c = Client()
        c.s.sendall(rnd.randbytes(rnd.choice([1, 7, 95, 96, 97, 191, 300, 1000])))
        if rnd.random() < 0.5:
            c.s.shutdown(socket.SHUT_WR)
        c.close()
    time.sleep(0.3)
    check("random request sizes and early closes", daemon.alive() and daemon.pid == pid0)

    conns, refused = [], 0
    for _ in range(MAX_CLIENTS + 40):
        try:
            conns.append(Client(timeout=0.3))
        except OSError:
            refused += 1
    time.sleep(0.3)
    for c in conns:
        try:
            if c.s.recv(1) == b"":
                refused += 1
        except (socket.timeout, OSError):
            pass
    check(f"more than {MAX_CLIENTS} connections: extra ones refused, daemon alive",
          refused >= 40 and daemon.alive(), f"refused {refused} of {len(conns) + refused}")
    for c in conns:
        c.close()
    time.sleep(0.3)
    c = Client()
    check("still serving afterwards", not c.dump()[1])
    c.close()

    fds0 = daemon.fds()
    for _ in range(300):
        c = Client()
        c.dump()
        c.close()
    time.sleep(0.3)
    fds1 = daemon.fds()
    check("300 connect/request/close cycles leak no fds or BPF links", fds1 == fds0,
          f"(fds, links) before {fds0} after {fds1}")


def t_heavy(daemon, cl):
    section("client that never reads")
    n = 4000
    for _ in range(n):                        # short-lived processes, one UDP send each
        p = os.fork()
        if p == 0:
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.sendto(b"h", ("127.0.0.1", 9))
            finally:
                os._exit(0)
        os.waitpid(p, 0)
    stuck = Client()
    stuck.s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    stuck.s.sendall(b"\0" * REC.size)         # reply ~400 KB, never read
    time.sleep(0.5)
    t = time.time()
    good = Client(timeout=SEND_TIMEOUT * 4)
    table, problems = good.dump()
    took = time.time() - t
    good.close()
    check("another client is served while one never reads",
          not problems and took < SEND_TIMEOUT + 5, f"{took:.1f}s, reply {len(table) * REC.size // 1024} KB")
    stuck.s.settimeout(3)
    try:
        while stuck.s.recv(65536):
            pass
        dropped = True
    except (socket.timeout, OSError):
        dropped = False
    check("the non-reading client was disconnected", dropped)
    stuck.close()
    cl.dump(); cl.dump()                      # let the purge owner clean up


def t_single_instance(daemon):
    section("single instance")
    pid0 = daemon.pid
    try:
        r = subprocess.run([daemon.binary, "-f"], capture_output=True, text=True, timeout=10)
        check("a second instance refuses to start",
              r.returncode == 3 and "already running" in r.stderr,
              f"rc={r.returncode} {r.stderr.strip()[:80]}")
    except subprocess.TimeoutExpired:
        check("a second instance refuses to start", False, "it kept running")
    check("the running daemon is untouched", daemon.alive() and daemon.pid == pid0)


def t_atop():
    section("atop")
    atop = shutil.which("atop")
    if not atop:
        skip("atop shows the counters", "atop not installed")
        return
    w = Worker()
    w.run("tcp4")
    w.run("udp4")
    c = Client()
    want = counters(w.pid, c)
    c.close()
    # -K: atop only connects to netatop(-bpf) when asked to
    r = subprocess.run([atop, "-K", "-P", "PRN", "1", "1"], capture_output=True, text=True, timeout=60)
    line = next((l for l in r.stdout.splitlines()
                 if l.startswith("PRN ") and l.split()[6] == str(w.pid)), None)
    w.exit()
    if not check("atop -P PRN lists the test process", line is not None, r.stderr.strip()[:100]):
        return
    f = line.split()
    # PRN host epoch date time interval pid (name) state netatop tcpsnd tcpssz tcprcv tcprsz udpsnd ...
    name_end = next(i for i in range(7, len(f)) if f[i].endswith(")"))
    # f[name_end + 2] is atop's netatop flag: it only reflects the old kernel
    # module (NETATOP), so it stays 'n' with netatop-bpf; not checked
    nums = tuple(int(x) for x in f[name_end + 3:name_end + 11])
    check("atop -K shows the daemon's counters for it", nums == want,
          f"atop {fmt(nums)} / daemon {fmt(want)}")


def t_atop_logging():
    """atop's logging daemon (atop -w) only collects netatop-bpf data with -K"""
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            argv = open(f"/proc/{d}/cmdline", "rb").read().split(b"\0")
        except OSError:
            continue
        if argv and os.path.basename(argv[0]) == b"atop" and b"-w" in argv:
            has_k = any(a.startswith(b"-") and not a.startswith(b"--") and b"K" in a
                        or a == b"--netatop" for a in argv[1:])
            cmd = " ".join(a.decode(errors="replace") for a in argv if a)
            if has_k:
                report("INFO", "atop logging daemon connects to netatop-bpf (-K)", cmd)
            else:
                report("WARN", "atop logging daemon runs without -K: it does not record "
                       "netatop-bpf counters (add -K to LOGOPTS in /etc/default/atop)", cmd)


def t_detach(daemon, cl):
    section("attach / detach")
    cl.close()
    time.sleep(0.3)
    n0 = daemon.fds()[1]
    check("BPF detached when the last client leaves", n0 == 0, f"{n0} link fds")
    c = Client()
    c.dump()
    n1 = daemon.fds()[1]
    check("attached again by the next client", n1 > 0, f"{n1} link fds")
    return c


def t_signals_own(daemon):
    section("signals (own daemon)")
    daemon.proc.send_signal(signal.SIGTERM)
    rc = daemon.proc.wait(10)
    check("SIGTERM: exits 0 and removes the socket", rc == 0 and not os.path.exists(SOCKET),
          f"rc={rc} socket={'left' if os.path.exists(SOCKET) else 'removed'}")
    daemon.start()
    daemon.proc.send_signal(signal.SIGKILL)
    daemon.proc.wait(10)
    try:
        daemon.start()
        c = Client()
        ok = not c.dump()[1]
        c.close()
    except Exception as e:
        ok = False
        print("   ", e)
    check("after SIGKILL, a new daemon starts (semaphore released, stale socket replaced)", ok)


def t_signals_systemd(daemon):
    section("systemd unit (disruptive)")
    pid0 = daemon.pid
    subprocess.run(["systemctl", "kill", "-s", "KILL", "netatop-bpf"], check=True)
    for _ in range(100):
        time.sleep(0.1)
        if daemon.pid not in (None, pid0) and daemon._listening():
            break
    check("killed with SIGKILL: systemd restarts it", daemon.pid not in (None, pid0) and daemon._listening(),
          f"old {pid0} new {daemon.pid}")
    subprocess.run(["systemctl", "stop", "netatop-bpf"], check=True)
    check("systemctl stop: socket removed", not os.path.exists(SOCKET))
    subprocess.run(["systemctl", "start", "netatop-bpf"], check=True)
    for _ in range(100):
        time.sleep(0.1)
        if daemon._listening():
            break
    check("systemctl start: serving again", daemon._listening())


# ----------------------------------------------------------------- main

def main():
    global SOCKET
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--start", metavar="BIN", help="start BIN -f and test it (nothing else may be running)")
    ap.add_argument("--binary", default="/usr/sbin/netatop", help="installed binary (single-instance test)")
    ap.add_argument("--socket", default=SOCKET)
    ap.add_argument("--disruptive", action="store_true", help="kill/stop/start the systemd unit")
    ap.add_argument("--heavy", action="store_true", help="fork ~4000 processes for the non-reading client test")
    ap.add_argument("--no-atop", action="store_true")
    a = ap.parse_args()
    SOCKET = a.socket
    if os.geteuid() != 0:
        sys.exit("run as root: the socket is root-only and the checks read /proc and tracefs")

    own = a.start is not None
    daemon = Daemon(a.start or a.binary, own)
    if own and os.path.exists(SOCKET):
        sys.exit(f"{SOCKET} exists: another daemon is running")
    if not own and not os.path.exists(SOCKET):
        sys.exit(f"{SOCKET} not found: is netatop-bpf running? (or use --start BIN)")
    daemon.start()
    print(f"daemon pid {daemon.pid} ({'started by this script' if own else 'already running'}), "
          f"kernel {os.uname().release} {os.uname().machine}")

    try:
        t_layout()
        t_socket(daemon)
        owner = Client()                  # first client: attaches BPF, owns the purge (with --start)
        t_protocol(owner)
        worker = t_counting(owner)
        t_purge(owner, worker, own)
        t_robustness(daemon)
        if a.heavy:
            t_heavy(daemon, owner)
        t_single_instance(daemon)
        if not a.no_atop:
            t_atop()
            if not own:
                t_atop_logging()
        if own:
            owner = t_detach(daemon, owner)
            owner.close()
            t_signals_own(daemon)
        else:
            owner.close()
            if a.disruptive:
                t_signals_systemd(daemon)
    finally:
        daemon.stop()

    n = {s: results.count(s) for s in ("PASS", "FAIL", "SKIP", "INFO", "WARN")}
    print(f"\n{n['PASS']} passed, {n['FAIL']} failed, {n['SKIP']} skipped" +
          (f", {n['WARN']} warning(s)" if n["WARN"] else "") +
          (f", {n['INFO']} info" if n["INFO"] else ""))
    sys.exit(1 if n["FAIL"] else 0)


if __name__ == "__main__":
    main()
