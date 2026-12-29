"""The HTTP supervisor must not wait on a peer, and a peer's error or a
shortage must not end the listener. Loopback only.

Each attack sits next to an ordinary request that has to succeed. Set
VELA_COMPILER to run the same cases against another compiler build."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import multiprocessing
import os
from pathlib import Path
import re
import resource
import runpy
import select
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import unittest

# This directory also contains a script called http.py.
if Path(sys.path[0]).resolve() == Path(__file__).resolve().parent:
    sys.path.pop(0)
import http.client

ROOT = Path(__file__).resolve().parents[3]
COMPILER = os.environ.get("VELA_COMPILER", str(ROOT / "vela"))
LOCAL = "127.0.0.1"
TOOLS = runpy.run_path(str(Path(__file__).with_name("modern.py")))
# Every stall this file covers lasts at least nine seconds. The bound leaves
# room for a busy machine without hiding one of them.
PROMPT = 5
PAGE = 300_000
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
PROGRAM = r'''
import http

fn handle(req: string) -> Result {
    target = http.target(req)?
    if target == "/stats" { return http.respond(req, 200, "", http.metrics(req)?) }
    if target == "/cert" {
        leaf = http.clientCertificate(req)?
        return http.respondBytes(req, 200, "", leaf)
    }
    if target == "/big" || target == "/page" {
        size = 300000
        // More than a kernel buffers for a peer that does not read.
        if target == "/big" { size = 16000000 }
        data = heap(size)
        for i in 0..size { data[i] = i % 251 }
        return http.respondBytes(req, 200, "", data)
    }
    if target == "/hold" {
        // Reading the named pipe waits until the test writes to it.
        return http.respond(req, 200, "", readFile(arg(3) + ".release")?)
    }
    if target == "/fail" {
        http.start(req, 200, "")?
        http.chunk(req, "partial")?
        return failure("expected by this test")
    }
    if target == "/count" {
        total = 0
        reading = true
        while reading {
            part = http.bodyChunk(req)?
            total = total + part.len
            reading = part.len != 0
        }
        return http.respond(req, 200, "", text(total))
    }
    return http.respond(req, 200, "", http.protocol(req)?)
}

fn main() {
    if arg(1) == "h3" {
        q = http.request("GET", "https://127.0.0.1:" + arg(2) + "/")
        q.options = http.version(http.options(4000, 20000, 0, 0, 0), "HTTP/3")?
        q.options = http.trust(q.options, arg(3))?
        reply = http.response(http.send(q)?)
        print(text(reply.status) + " " + reply.body)
        return
    }
    server = ""
    if arg(1) == "tls" { server = http.listenTls("", 0, arg(4), arg(5))? }
    else if arg(1) == "direct" { server = http.listen("", 0)? }
    else { server = http.listenConcurrent("", 0)? }
    i = 6
    while arg(i) != "" {
        if arg(i) == "retry" { http.quicRetry(server, true)? }
        else { http.configure(server, arg(i), arg(i + 1))? }
        i = i + 2
    }
    writeFile(arg(3), http.port(server)?)?
    if arg(1) == "direct" {
        while true {
            req = http.accept(server)?
            handle(req)?
        }
    }
    http.run(server, 4, 0, handle)?
}
'''
SCANNER = r'''
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
// SIGUSR1 counts copies of the needles in this process. Both the file and
// this code keep them masked, so the search cannot find itself.
static unsigned char needle[8][32];
static void scan(int s) {
    char path[600]; const char *dir = getenv("VSCAN"); int count = 0, hits = 0;
    snprintf(path, 600, "%s/needles", dir);
    FILE *f = fopen(path, "rb");
    while (f && count < 8 && fread(needle[count], 32, 1, f) == 1) count++;
    if (f) fclose(f);
    mach_vm_address_t a = 0; mach_vm_size_t n = 0; natural_t depth = 0;
    for (;; a += n) {
        struct vm_region_submap_info_64 in; mach_msg_type_number_t k = VM_REGION_SUBMAP_INFO_COUNT_64;
        if (mach_vm_region_recurse(mach_task_self(), &a, &n, &depth, (vm_region_recurse_info_t)&in, &k)) break;
        if (in.is_submap) { depth++; n = 0; continue; }
        if ((in.protection & 3) != 3 || n > 1ull << 30 || in.pages_resident + in.pages_swapped_out == 0) continue;
        const unsigned char *q = (const void *)a;
        for (mach_vm_size_t i = 0; i + 32 <= n; i++) for (int j = 0; j < count; j++) {
            int z = 0; while (z < 32 && (q[i + z] ^ 0x5a) == needle[j][z]) z++;
            hits += z == 32;
        }
    }
    snprintf(path, 600, "%s/hits.part", dir);
    f = fopen(path, "w"); fprintf(f, "%d %d\n", count, hits); fclose(f);
    char done[600]; snprintf(done, 600, "%s/hits", dir); rename(path, done);
}
__attribute__((constructor)) static void setup(void) { signal(SIGUSR1, scan); }
'''


def frame(kind, flags, stream, payload=b""):
    return len(payload).to_bytes(3, "big") + bytes((kind, flags)) + stream.to_bytes(4, "big") + payload


def post(stream, path=b"/", scheme=b"\x86"):
    # Indexed :method POST and :scheme, then literal authority and path.
    return frame(1, 4, stream, b"\x83" + scheme + b"\x01\x01a\x04" + bytes([len(path)]) + path)


def reset(port):
    s = socket.socket()
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        s.connect((LOCAL, port))
    finally:
        s.close()


def flood(port, stop):
    # Each of these passes the cheap checks and costs the listener a Retry.
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect((LOCAL, port))
    data = b"\xc0\x00\x00\x00\x01\x08" + b"d" * 8 + b"\x08" + b"s" * 8 + b"\x00\x44\x00" + bytes(1200)
    while not stop.is_set():
        for _ in range(200):
            try:
                s.send(data)
            except OSError:
                pass
    s.close()


class Supervisor(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = Path(temp.name)
        cls.openssl = next(TOOLS["tools"]("openssl"), None)
        if cls.openssl:
            TOOLS["certificates"](cls.openssl, cls.work)
        source = cls.work / "main.vel"
        source.write_text(PROGRAM)
        cls.binary = cls.work / "server"
        subprocess.run([COMPILER, "build", source, "-o", cls.binary],
                       check=True, stdout=subprocess.PIPE, timeout=300)

    @contextmanager
    def server(self, mode="tls", files=0, env=None, stops=False, keep=(), **settings):
        if mode == "tls" and not self.openssl:
            self.skipTest("OpenSSL unavailable")
        def limit():
            hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
            soft = files if hard == resource.RLIM_INFINITY else min(files, hard)
            resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
        with tempfile.TemporaryDirectory(dir=self.work) as name:
            self.port_file = Path(name) / "port"
            args = [self.binary, mode, "-", self.port_file, self.work / "server.pem", self.work / "server.key"]
            for key, value in settings.items():
                args += [key, str(value)]
            with open(Path(name) / "log", "w+b") as log:
                proc = subprocess.Popen(args, stdout=log, stderr=log, env=env, pass_fds=keep,
                                        preexec_fn=limit if files else None)
                try:
                    until = time.monotonic() + 20
                    while not (self.port_file.exists() and self.port_file.read_text()):
                        self.assertIsNone(proc.poll(), "server did not start")
                        self.assertLess(time.monotonic(), until, "server did not start")
                        time.sleep(0.01)
                    self.port = int(self.port_file.read_text())
                    self.log = log
                    try:
                        yield proc
                    except Exception:
                        # Report a dead server instead of its symptom.
                        try:
                            proc.wait(1)
                        except subprocess.TimeoutExpired:
                            pass
                        self.alive(proc)
                        raise
                    if not stops:
                        self.alive(proc)
                finally:
                    proc.kill()
                    proc.wait()

    def alive(self, proc):
        if proc.poll() is not None:
            self.log.seek(0)
            self.fail(f"server exited with {proc.returncode}: {self.log.read()!r}")

    def context(self, version=None, alpn="http/1.1", ca="ca.pem"):
        ctx = ssl.create_default_context(cafile=str(self.work / ca))
        ctx.set_alpn_protocols([alpn])
        if version:
            ctx.minimum_version = ctx.maximum_version = version
        return ctx

    def tls(self, buffer=0, ctx=None):
        raw = socket.socket()
        if buffer:
            raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, buffer)
        raw.settimeout(40)
        raw.connect((LOCAL, self.port))
        conn = (ctx or self.context()).wrap_socket(raw, server_hostname="localhost",
                                                   suppress_ragged_eofs=False)
        self.addCleanup(conn.close)
        return conn

    def silent(self, data=b""):
        s = socket.create_connection((LOCAL, self.port), timeout=40)
        self.addCleanup(s.close)
        if data:
            s.sendall(data)
        return s

    def get(self, path="/", mode="tls", ctx=None, timeout=40):
        """One request on a new connection. Return its body and duration."""
        start = time.monotonic()
        if mode == "tls":
            conn = http.client.HTTPSConnection(LOCAL, self.port, context=ctx or self.context(), timeout=timeout)
            conn._context.check_hostname = True
        else:
            conn = http.client.HTTPConnection(LOCAL, self.port, timeout=timeout)
        try:
            conn.request("GET", path, headers={"Connection": "close"})
            reply = conn.getresponse()
            body = reply.read()
            self.assertEqual(reply.status, 200, body)
            return body, time.monotonic() - start
        finally:
            conn.close()

    def prompt(self, path="/", mode="tls"):
        body, took = self.get(path, mode)
        self.assertLess(took, PROMPT, "another client waited for a peer")
        return body

    def stats(self, mode="tls"):
        return json.loads(self.prompt("/stats", mode))

    def until(self, check, seconds, message):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if check():
                return
            time.sleep(0.1)
        self.fail(message)

    def h3(self):
        start = time.monotonic()
        out = subprocess.run([self.binary, "h3", str(self.port), self.work / "ca.pem"],
                             capture_output=True, text=True, timeout=60)
        self.assertEqual((out.returncode, out.stdout), (0, "200 HTTP/3\n"), out.stderr)
        self.assertLess(time.monotonic() - start, PROMPT, "HTTP/3 waited for a TCP peer")

    # A connection reset before accept used to end http.run.
    def test_reset_before_accept(self):
        for mode in ("tls", "plain", "direct"):
            with self.subTest(mode=mode), self.server(mode) as proc:
                self.prompt(mode=mode)
                # While the process is stopped the resets reach the backlog
                # first, whatever else the machine is doing.
                for _ in range(3):
                    proc.send_signal(signal.SIGSTOP)
                    try:
                        for _ in range(20):
                            reset(self.port)
                    finally:
                        proc.send_signal(signal.SIGCONT)
                    self.assertEqual(self.prompt(mode=mode), b"HTTP/1.1")
                for _ in range(100):
                    reset(self.port)
                    self.alive(proc)
                counts = self.stats(mode)
                self.assertGreaterEqual(counts["rejected"], 1)
                self.assertEqual(counts["connections"], 1)

    # The handshake used to run in the supervisor.
    def test_unfinished_handshakes(self):
        with self.server(maxConnections=16, idleTimeout=30000, readTimeout=30000):
            kept = http.client.HTTPSConnection(LOCAL, self.port, context=self.context(), timeout=40)
            self.addCleanup(kept.close)
            kept.request("GET", "/")
            self.assertEqual(kept.getresponse().read(), b"HTTP/1.1")
            peers = [self.silent() for _ in range(2)] + [self.silent(b"\x16\x03\x01\x02\x00\x01\x00")]
            for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                # Stop after the server's flight has arrived.
                held, wire = ssl.MemoryBIO(), ssl.MemoryBIO()
                hello = self.context(version).wrap_bio(held, wire, server_hostname="localhost")
                with self.assertRaises(ssl.SSLWantReadError):
                    hello.do_handshake()
                peer = self.silent(wire.read())
                self.assertEqual(peer.recv(1), b"\x16")
                peers.append(peer)
            start = time.monotonic()
            kept.request("GET", "/")
            self.assertEqual(kept.getresponse().read(), b"HTTP/1.1")
            self.assertLess(time.monotonic() - start, PROMPT, "an established connection waited")
            self.assertEqual(self.prompt(), b"HTTP/1.1")
            self.h3()
            counts = self.stats()
            # All five wait in the table, with the kept and the current peer.
            self.assertEqual(counts["connections"], 7)
            self.assertEqual(select.select(peers[:3], [], [], 0)[0], [])

    def test_oldest_handshake_gives_way(self):
        with self.server(maxConnections=4, idleTimeout=30000, readTimeout=30000):
            kept = http.client.HTTPSConnection(LOCAL, self.port, context=self.context(), timeout=40)
            self.addCleanup(kept.close)
            kept.request("GET", "/")
            self.assertEqual(kept.getresponse().read(), b"HTTP/1.1")
            # Three places are left after the established connection. The
            # listener has taken a new peer once an old one is closed.
            peers = [self.silent() for _ in range(3)]
            for i in range(6):
                peers.append(self.silent())
                peers[i].settimeout(PROMPT)
                try:
                    self.assertEqual(peers[i].recv(1), b"")
                except ConnectionResetError:
                    pass
            self.assertEqual(select.select(peers[6:], [], [], 0)[0], [])
            self.assertEqual(self.prompt(), b"HTTP/1.1")
            self.h3()
            kept.request("GET", "/stats")
            counts = json.loads(kept.getresponse().read())
            self.assertGreaterEqual(counts["rejected"], 6)
            self.assertLessEqual(counts["connections"], 4)

    def unread(self, version, close=False):
        """Ask for a large reply and never read it."""
        conn = self.tls(4096, self.context(version))
        conn.sendall(b"GET /big HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        if close:
            # The relay passes this on as EOF while it is still blocked.
            conn.settimeout(0.05)
            try:
                conn.unwrap()
            except (OSError, ssl.SSLError):
                pass
        return conn

    # Closing a TLS connection used to wait for its relay.
    def test_unread_reply(self):
        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            with self.subTest(version=version.name), self.server(writeTimeout=2000):
                self.prompt()
                self.unread(version)
                self.unread(version, True)
                end = time.monotonic() + 4
                while time.monotonic() < end:
                    self.assertEqual(self.prompt(), b"HTTP/1.1")
                    time.sleep(0.05)

    def test_deadlines_release_every_peer(self):
        # A silent peer has 15 seconds and a closing relay 10, however slowly
        # its client reads. Nobody else notices either of them.
        with self.server(writeTimeout=2000, maxConnections=12):
            start = time.monotonic()
            quiet = [self.silent(), self.silent(b"\x16\x03\x01")]
            self.prompt()
            self.unread(ssl.TLSVersion.TLSv1_2)
            self.unread(ssl.TLSVersion.TLSv1_3, True)
            trickle = self.unread(ssl.TLSVersion.TLSv1_3)
            raw = socket.socket(fileno=os.dup(trickle.fileno()))
            self.addCleanup(raw.close)
            raw.setblocking(False)
            seen = 0
            while time.monotonic() < start + 45:
                try:
                    raw.recv(512)
                except OSError:
                    pass
                counts = self.stats()
                seen = max(seen, counts["connections"])
                if counts["connections"] == 1:
                    break
                time.sleep(0.3)
            self.assertGreaterEqual(seen, 5)
            self.assertEqual(counts["connections"], 1, "peers outlived their deadlines")
            self.assertGreater(time.monotonic() - start, 12)
            self.assertGreaterEqual(counts["timeouts"], 2)
            for peer in quiet:
                peer.settimeout(1)
                try:
                    self.assertEqual(peer.recv(1), b"")
                except ConnectionResetError:
                    pass

    def test_slow_reader_gets_everything(self):
        # The relay finishes after the supervisor has dropped the connection.
        # The reply and its authenticated end must both still arrive.
        with self.server():
            for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                with self.subTest(version=version.name):
                    conn = self.tls(4096, self.context(version))
                    conn.sendall(b"GET /page HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    time.sleep(0.5)
                    data = b""
                    while True:
                        # suppress_ragged_eofs is off, so a missing
                        # close_notify raises here.
                        part = conn.recv(8192)
                        if not part:
                            break
                        data += part
                        if len(data) % 5 == 0:
                            time.sleep(0.01)
                    body = data.split(b"\r\n\r\n", 1)[1]
                    self.assertEqual(body, bytes(i % 251 for i in range(PAGE)))
            self.until(lambda: self.stats()["connections"] == 1, 10, "relay stayed in the table")

    # Relays used to keep the descriptors of every earlier connection.
    def test_relays_hold_only_their_own_socket(self):
        # This pipe stands for any other descriptor of the application.
        out, extra = os.pipe()
        self.addCleanup(os.close, out)
        self.addCleanup(os.close, extra)
        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            with self.subTest(version=version.name), \
                    self.server(readTimeout=60000, idleTimeout=60000, keep=(extra,)) as proc:
                first = self.tls(ctx=self.context(version))
                later = [self.tls(ctx=self.context(version)) for _ in range(2)]
                for conn in later:
                    conn.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    self.assertIn(b"200", conn.recv(4096))
                if shutil.which("lsof") and shutil.which("pgrep"):
                    relays = subprocess.run(["pgrep", "-P", str(proc.pid)], capture_output=True,
                                            text=True).stdout.split()
                    self.assertEqual(len(relays), 3)
                    for pid in relays:
                        listed = subprocess.run(["lsof", "-nP", "-a", "-p", pid, "-d", "3-9999"],
                                                capture_output=True, text=True).stdout
                        held = [line.split()[4] for line in listed.splitlines()[1:]]
                        # The local pair and the one that reports the exit.
                        self.assertEqual(sorted(held), ["IPv4", "unix", "unix"], listed)
                        self.assertIn("ESTABLISHED", listed)
                raw = socket.socket(fileno=first.detach())
                self.addCleanup(raw.close)
                raw.settimeout(PROMPT)
                raw.sendall(b"\x17\x03\x03\x00\x20" + bytes(32))
                # The alert, then EOF. A later relay with a copy of this
                # socket would keep it open until its own peer leaves.
                while raw.recv(4096):
                    pass
                self.assertEqual(self.prompt(), b"HTTP/1.1")

    def test_failed_stream_is_reset(self):
        # The supervisor learns that a worker failed from EOF on its local
        # socket. A relay forked during the upload used to hold a copy.
        with self.server(readTimeout=30000, idleTimeout=30000):
            conn = self.tls(ctx=self.context(alpn="h2"))
            conn.settimeout(PROMPT)
            conn.sendall(PREFACE + frame(4, 0, 0) + post(1, b"/fail", b"\x87") +
                         post(3, b"/", b"\x87") + frame(6, 0, 0, b"finished"))
            reader = conn.makefile("rb")
            self.addCleanup(reader.close)
            ended = {}
            while len(ended) < 2:
                head = reader.read(9)
                self.assertEqual(len(head), 9)
                payload = reader.read(int.from_bytes(head[:3], "big"))
                stream = int.from_bytes(head[5:], "big")
                if head[3] == 6:
                    later = self.tls()
                    later.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    self.assertIn(b"200", later.recv(4096))
                    conn.sendall(frame(0, 1, 1, b"end") + frame(0, 1, 3, b"end"))
                elif head[3] == 3:
                    ended[stream] = payload
                elif head[3] == 0 and head[4] & 1:
                    ended[stream] = "complete"
            self.assertEqual(ended, {1: b"\0\0\0\2", 3: "complete"})

    # Two descriptors per unfinished stream used to exhaust the process.
    def test_unfinished_uploads_hold_no_descriptors(self):
        for mode, files in (("plain", 256), ("plain", 255), ("tls", 256), ("tls", 255)):
            with self.subTest(mode=mode, files=files), \
                    self.server(mode, files=files, readTimeout=30000, idleTimeout=30000) as proc:
                ctx = self.context(alpn="h2") if mode == "tls" else None
                conns = []
                for _ in range(8):
                    conn = self.tls(ctx=ctx) if mode == "tls" else self.silent()
                    scheme = b"\x87" if mode == "tls" else b"\x86"
                    block = b"".join(post(2 * i + 1, scheme=scheme) for i in range(32))
                    # A PING answer proves that every stream was opened.
                    conn.sendall(PREFACE + frame(4, 0, 0) + block + frame(6, 0, 0, b"finished"))
                    conns.append(conn)
                for conn in conns:
                    data = b""
                    while frame(6, 1, 0, b"finished") not in data:
                        part = conn.recv(4096)
                        self.assertTrue(part)
                        data += part
                self.assertEqual(self.prompt(mode=mode), b"HTTP/1.1")
                if shutil.which("lsof"):
                    held = subprocess.run(["lsof", "-nP", "-p", str(proc.pid)], capture_output=True, text=True)
                    count = len(re.findall(r"^\S+\s+\d+\s+\S+\s+\d+u", held.stdout, re.M))
                    self.assertLess(count, 40, "unfinished streams hold descriptors")

    def test_descriptor_exhaustion(self):
        # A TLS connection costs two descriptors, so try both parities.
        for mode, files in (("plain", 40), ("tls", 40), ("tls", 41), ("direct", 40)):
            with self.subTest(mode=mode, files=files), \
                    self.server(mode, files=files, readTimeout=30000, idleTimeout=30000) as proc:
                peers = []
                if mode == "tls":
                    # Hold as many finished handshakes as there is room for.
                    try:
                        for _ in range(30):
                            raw = socket.create_connection((LOCAL, self.port), timeout=3)
                            peers.append(raw)
                            peers.append(self.context().wrap_socket(raw, server_hostname="localhost"))
                    except OSError:
                        pass
                    self.assertGreater(len(peers), 12)
                else:
                    peers = [self.silent() for _ in range(60)]
                time.sleep(0.5)
                self.alive(proc)
                before = self.cpu(proc)
                time.sleep(1.5)
                self.alive(proc)
                self.assertLess(self.cpu(proc) - before, 0.5, "the full listener spins")
                for peer in peers:
                    peer.close()
                self.until(lambda: self.recovered(mode), 20, "the listener did not recover")

    def cpu(self, proc):
        used = subprocess.check_output(["ps", "-o", "time=", "-p", str(proc.pid)], text=True)
        total = 0.0
        for part in re.split("[:-]", used.strip()):
            total = total * 60 + float(part)
        return total

    def recovered(self, mode):
        try:
            return self.get(mode=mode, timeout=5)[0] == b"HTTP/1.1"
        except (OSError, http.client.HTTPException):
            return False

    # Connections and streams share 4096 slots. A full table was fatal.
    def test_full_slot_table(self):
        with self.server("plain", files=9500, maxConnections=256,
                         readTimeout=60000, idleTimeout=60000) as proc:
            block = PREFACE + frame(4, 0, 0) + b"".join(post(2 * i + 1) for i in range(32))
            conns = []
            for _ in range(132):
                conns.append(self.silent(block + frame(6, 0, 0, b"finished")))
                self.alive(proc)
            answered = 0
            for conn in conns:
                data = b""
                while frame(6, 1, 0, b"finished") not in data:
                    part = conn.recv(8192)
                    self.assertTrue(part)
                    data += part
                answered += 1
            self.assertEqual(answered, len(conns))
            self.assertGreaterEqual(self.stats("plain")["rejected"], 100)

    # Any readable datagram used to go ahead of all TCP work.
    def test_datagrams_do_not_starve_tcp(self):
        with self.server(retry=1):
            self.prompt()
            self.h3()
            kind = multiprocessing.get_context("fork")
            stop = kind.Event()
            senders = [kind.Process(target=flood, args=(self.port, stop), daemon=True) for _ in range(3)]
            for sender in senders:
                sender.start()
            try:
                time.sleep(0.5)
                for _ in range(5):
                    self.assertEqual(self.prompt(), b"HTTP/1.1")
            finally:
                stop.set()
                for sender in senders:
                    sender.join(10)
                    sender.kill()
            self.h3()

    def test_drain_has_a_deadline(self):
        for attack in ("none", "silent", "unread", "idle"):
            with self.subTest(attack=attack), \
                    self.server(stops=True, drainTimeout=1000, drainOnSignal=1, idleTimeout=30000) as proc:
                self.prompt()
                if attack == "silent":
                    self.silent()
                elif attack == "unread":
                    self.unread(ssl.TLSVersion.TLSv1_3)
                    # Let every buffer on the way to the client fill up.
                    time.sleep(1.5)
                elif attack == "idle":
                    conn = self.tls()
                    conn.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    # Header and body can arrive in separate TLS records.
                    # Consume the entire fixed-length response before
                    # expecting close_notify on the idle connection.
                    reply = http.client.HTTPResponse(conn)
                    reply.begin()
                    self.assertEqual((reply.status, reply.read()), (200, b"HTTP/1.1"))
                time.sleep(0.2)
                start = time.monotonic()
                proc.send_signal(signal.SIGTERM)
                status = proc.wait(timeout=40)
                self.assertLess(time.monotonic() - start, PROMPT, "shutdown waited for a peer")
                # The unread reply was still being written at the deadline.
                self.assertEqual(status, 1 if attack == "unread" else 0)
                if attack == "idle":
                    # An authenticated end, not a truncated stream.
                    self.assertEqual(conn.recv(1), b"")

    # The supervisor used to run the handshake and keep its keys.
    def test_supervisor_has_no_traffic_secrets(self):
        env = dict(os.environ)
        if sys.platform == "darwin":
            library = self.work / "scan.dylib"
            source = self.work / "scan.c"
            source.write_text(SCANNER)
            subprocess.run(["/usr/bin/clang", "-O2", "-dynamiclib", source, "-o", library],
                           check=True, timeout=60)
            env.update(DYLD_INSERT_LIBRARIES=str(library), VSCAN=str(self.work))
        elif not Path("/proc/self/mem").exists():
            self.skipTest("no way to read another process")
        with self.server(env=env, idleTimeout=30000) as proc:
            keys = self.work / "keys"
            ctx = self.context(ssl.TLSVersion.TLSv1_3)
            ctx.keylog_filename = str(keys)
            conn = self.tls(ctx=ctx)
            conn.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            self.assertIn(b"200", conn.recv(4096))
            secrets = [bytes.fromhex(line.split()[2]) for line in keys.read_text().splitlines()
                       if "TRAFFIC_SECRET" in line]
            self.assertEqual(len(secrets), 4)
            # Traffic secrets here are SHA-256 sized. The count of copies
            # must be zero while the key that signs handshakes is present.
            seed = subprocess.check_output([self.openssl, "pkey", "-in", self.work / "server.key",
                                            "-text", "-noout"], text=True)
            digits = re.search(r"priv:\s*((?:[0-9a-f]{2}[:\s]*)+)", seed).group(1)
            private = bytes.fromhex(re.sub(r"[^0-9a-f]", "", digits))[-32:]
            self.assertEqual(self.copies(proc, secrets), 0, "traffic secrets in the supervisor")
            self.assertGreater(self.copies(proc, [private]), 0, "the memory search found nothing at all")

    def copies(self, proc, needles):
        if sys.platform != "darwin":
            hits = 0
            with open(f"/proc/{proc.pid}/maps") as maps, open(f"/proc/{proc.pid}/mem", "rb", 0) as memory:
                for line in maps:
                    first, last = (int(n, 16) for n in line.split()[0].split("-"))
                    if line.split()[1].startswith("rw"):
                        try:
                            memory.seek(first)
                            data = memory.read(last - first)
                        except (OSError, ValueError):
                            continue
                        hits += sum(data.count(needle) for needle in needles)
            return hits
        found = self.work / "hits"
        found.unlink(missing_ok=True)
        (self.work / "needles").write_bytes(b"".join(bytes(b ^ 0x5a for b in n) for n in needles))
        proc.send_signal(signal.SIGUSR1)
        self.until(found.exists, 30, "the memory search did not finish")
        count, hits = map(int, found.read_text().split())
        self.assertEqual(count, len(needles))
        return hits

    # Ordinary work that crosses the same code.
    def test_queued_upload_reaches_its_worker(self):
        # All four workers are busy, so this upload completes in the
        # supervisor before it has a worker or a local socket.
        with self.server("plain", streaming=1, readTimeout=30000, idleTimeout=30000):
            os.mkfifo(str(self.port_file) + ".release")
            held = [self.silent(b"GET /hold HTTP/1.1\r\nHost: localhost\r\n\r\n") for _ in range(4)]
            conn = self.silent(PREFACE + frame(4, 0, 0) + post(1, b"/count") +
                               b"".join(frame(0, 0, 1, bytes(10000)) for _ in range(4)) +
                               frame(0, 1, 1, b"end") + frame(6, 0, 0, b"finished"))
            reader = conn.makefile("rb")
            self.addCleanup(reader.close)
            body = b""
            released = False
            while True:
                head = reader.read(9)
                self.assertEqual(len(head), 9)
                payload = reader.read(int.from_bytes(head[:3], "big"))
                self.assertNotIn(head[3], (3, 7), payload)
                if head[3] == 6 and not released:
                    released = True
                    for _ in held:
                        with open(str(self.port_file) + ".release", "w") as pipe:
                            pipe.write("go")
                        # One writer can satisfy several waiting readers.
                        if not any(not select.select([s], [], [], 0.5)[0] for s in held):
                            break
                if head[3] == 0:
                    body += payload
                    if head[4] & 1:
                        break
            self.assertEqual(body, b"40003")

    def test_large_client_certificate(self):
        # The report is larger than the local socket's buffer on macOS.
        if not self.openssl:
            self.skipTest("OpenSSL unavailable")
        names = ",".join(f"DNS:{'n' * 40}{i}.example.invalid" for i in range(150))
        config = self.work / "client.cnf"
        config.write_text("[req]\nprompt=no\ndistinguished_name=dn\n[dn]\nCN=client\n[client]\n"
                          "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
                          f"extendedKeyUsage=clientAuth\nsubjectAltName={names}\n")
        for args in (["req", "-config", config, "-new", "-newkey", "ec", "-pkeyopt",
                      "ec_paramgen_curve:prime256v1", "-nodes", "-sha256", "-keyout", "client.key",
                      "-out", "client.csr"],
                     ["x509", "-req", "-in", "client.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                      "-set_serial", "7", "-days", "1", "-sha256", "-extfile", config,
                      "-extensions", "client", "-out", "client.pem"]):
            subprocess.run([self.openssl, *args], cwd=self.work, check=True, capture_output=True, timeout=20)
        leaf = ssl.PEM_cert_to_DER_cert((self.work / "client.pem").read_text())
        self.assertGreater(len(leaf), 9000)
        with self.server(clientCA=self.work / "ca.pem"):
            for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                with self.subTest(version=version.name):
                    ctx = self.context(version)
                    ctx.load_cert_chain(self.work / "client.pem", self.work / "client.key")
                    self.assertEqual(self.get("/cert", ctx=ctx)[0], leaf)
                    # Without a certificate the handshake fails.
                    with self.assertRaises((OSError, http.client.HTTPException)):
                        self.get("/cert", ctx=self.context(version))

    @unittest.skipUnless(sys.platform == "darwin", "Linux runs this through pure.py")
    def test_pure_relay(self):
        source = ROOT / "packages/vela-http/pure/test_tlsio.vel"
        runtime = ROOT / "packages/vela/src"
        subprocess.run([COMPILER, "asm", source, "-o", self.work / "relay.s"],
                       check=True, stdout=subprocess.PIPE, timeout=120)
        subprocess.run(["/usr/bin/clang", "-I", runtime, self.work / "relay.s", runtime / "hostsys_darwin.s",
                        "-o", self.work / "relay"], check=True, timeout=120)
        result = subprocess.run([self.work / "relay"], capture_output=True, timeout=60)
        self.assertEqual((result.returncode, result.stdout), (0, b""), result.stderr)

    def test_many_ordinary_clients(self):
        # Eight requests fit the admission budget of four workers.
        with self.server(), ThreadPoolExecutor(8) as pool:
            replies = list(pool.map(lambda i: self.get("/page" if i % 3 == 0 else "/"), range(48)))
            page = bytes(i % 251 for i in range(PAGE))
            self.assertEqual([body for body, _ in replies],
                             [page if i % 3 == 0 else b"HTTP/1.1" for i in range(48)])
            counts = self.stats()
            self.assertEqual((counts["accepted"], counts["errors"], counts["rejected"]), (49, 0, 0))


if __name__ == "__main__":
    unittest.main(verbosity=2)
