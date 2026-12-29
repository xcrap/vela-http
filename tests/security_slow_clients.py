"""A client that reads slowly must cost nobody else anything, and an honest one
must still get its whole reply. Loopback only.

Each hostile client here sits next to ordinary ones that have to succeed. Set
VELA_COMPILER to run the same cases against another compiler build."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import select
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import unittest

import security_supervisor as harness
from security_supervisor import PREFACE, PROMPT, frame, post

SLOW = 2_000_000
PROGRAM = r'''
import http

fn pattern(size: u64) -> Result<Blob> {
    data = heap(size)
    for i in 0..size { data[i] = i % 251 }
    return success(freeze(data))
}

fn handle(req: string) -> Result {
    target = http.target(req)?
    if target == "/stats" { return http.respond(req, 200, "", http.metrics(req)?) }
    // More than the kernel buffers for a peer that does not read.
    if target == "/big" || target == "/slow" {
        size = 2000000
        if target == "/big" { size = 4000000 }
        data = pattern(size)?
        return http.respondBytes(req, 200, "", data)
    }
    if target == "/stream" {
        part = pattern(50200)?
        http.start(req, 200, "")?
        for i in 0..40 { http.chunkBytes(req, part)? }
        return http.finish(req)
    }
    return http.respond(req, 200, "", http.protocol(req)?)
}

fn main() {
    server = ""
    if arg(1) == "tls" { server = http.listenTls("", 0, arg(4), arg(5))? }
    else if arg(1) == "direct" { server = http.listen("", 0)? }
    else { server = http.listenConcurrent("", 0)? }
    i = 6
    while arg(i) != "" {
        http.configure(server, arg(i), arg(i + 1))?
        i = i + 2
    }
    writeFile(arg(3), http.port(server)?)?
    if arg(1) == "direct" {
        while true {
            req = http.accept(server)?
            sent = handle(req)
        }
    }
    http.run(server, 4, 0, handle)?
}
'''
TLS12, TLS13 = ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3
KINDS = (("plain", None), ("tls", TLS12), ("tls", TLS13))


def opening(window):
    """The preface, a stream window and the largest connection window."""
    return (PREFACE + frame(4, 0, 0, b"\x00\x04" + window.to_bytes(4, "big")) +
            frame(8, 0, 0, (2**31 - 65536).to_bytes(4, "big")))


def fetch(stream, path, mode):
    head = bytearray(post(stream, path, b"\x87" if mode == "tls" else b"\x86"))
    head[4] = 5  # END_HEADERS and END_STREAM
    return bytes(head)


class SlowClients(unittest.TestCase):
    base = harness.Supervisor
    server, alive, context, tls, silent = base.server, base.alive, base.context, base.tls, base.silent
    get, prompt, stats, until = base.get, base.prompt, base.stats, base.until
    del base

    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = Path(temp.name)
        cls.openssl = next(harness.TOOLS["tools"]("openssl"), None)
        if cls.openssl:
            harness.TOOLS["certificates"](cls.openssl, cls.work)
        (cls.work / "main.vel").write_text(PROGRAM)
        cls.binary = cls.work / "server"
        subprocess.run([harness.COMPILER, "build", cls.work / "main.vel", "-o", cls.binary],
                       check=True, stdout=subprocess.PIPE, timeout=300)

    def connect(self, mode, version=None, alpn="http/1.1", buffer=0):
        if mode == "tls":
            return self.tls(buffer, self.context(version, alpn))
        raw = socket.socket()
        self.addCleanup(raw.close)
        if buffer:
            raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, buffer)
        raw.settimeout(40)
        raw.connect((harness.LOCAL, self.port))
        return raw

    def ask(self, path, mode, version=None, buffer=4096):
        conn = self.connect(mode, version, buffer=buffer)
        conn.sendall(b"GET " + path + b" HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        return conn

    def begun(self, conn):
        """The reply has started, so this request did not wait for the others."""
        conn.settimeout(PROMPT)
        self.assertEqual(conn.recv(15), b"HTTP/1.1 200 OK", "this client waited for the others")

    # Four workers used to serve four of these and nobody else for the whole
    # write timeout. With eight, every other client got a 503.
    def test_unread_replies_hold_no_worker(self):
        for mode, version in KINDS:
            with self.subTest(mode=mode, version=version), \
                    self.server(mode, writeTimeout=30000):
                for path in (b"/big", b"/stream"):
                    held = []
                    for _ in range(12):
                        conn = self.ask(path, mode, version)
                        self.begun(conn)
                        held.append(conn)
                        self.assertEqual(self.prompt(mode=mode), b"HTTP/1.1")
                    if path == b"/big":
                        self.assertGreaterEqual(self.stats(mode)["active"], 13)
                    for conn in held:
                        conn.close()

    # One HTTP/2 connection is enough for the same attack.
    def test_unread_streams_hold_no_worker(self):
        for mode in ("plain", "tls"):
            for window in (2**31 - 1, 0):
                with self.subTest(mode=mode, window=window), \
                        self.server(mode, writeTimeout=30000):
                    conn = self.connect(mode, alpn="h2", buffer=4096)
                    conn.sendall(opening(window))
                    for i in range(24):
                        conn.sendall(fetch(2 * i + 1, b"/big", mode))
                        self.assertEqual(self.prompt(mode=mode), b"HTTP/1.1")
                    self.assertGreaterEqual(self.stats(mode)["active"], 13)
                    # The same connection is still in order.
                    other = self.connect(mode, alpn="h2")
                    other.sendall(opening(65535) + fetch(1, b"/", mode))
                    self.assertEqual(self.streams(other, 1)[1], b"HTTP/2")

    # Every waiting handler is a process, so their number has a limit.
    def test_waiting_handlers_have_a_limit(self):
        if not shutil.which("pgrep"):
            self.skipTest("no way to count processes")
        with self.server("plain", writeTimeout=60000, maxConnections=100) as proc:
            held = []
            # Linux can buffer a full 2 MB response in the sending socket,
            # even with a small receive window. Keep the handlers blocked.
            for _ in range(80):
                conn = self.ask(b"/big", "plain")
                self.begun(conn)
                held.append(conn)
            def handlers():
                out = subprocess.run(["pgrep", "-P", str(proc.pid)], capture_output=True, text=True).stdout
                return len(out.split())
            self.until(lambda: handlers() <= 68, 10, "too many handlers wait")
            self.assertGreaterEqual(handlers(), 32)
            self.assertEqual(self.prompt(mode="plain"), b"HTTP/1.1")
            self.assertGreater(self.stats("plain")["timeouts"], 0)

    def streams(self, conn, count):
        """Read an HTTP/2 connection until this many streams have ended."""
        reader = conn.makefile("rb")
        self.addCleanup(reader.close)
        bodies, ended = {}, 0
        while ended < count:
            head = reader.read(9)
            self.assertEqual(len(head), 9, "the connection ended early")
            payload = reader.read(int.from_bytes(head[:3], "big"))
            stream = int.from_bytes(head[5:], "big")
            self.assertNotIn(head[3], (3, 7), payload)
            if head[3] == 0:
                bodies[stream] = bodies.get(stream, b"") + payload
            if head[3] < 2 and head[4] & 1:
                ended += 1
        return bodies

    def paced(self, conn, size, seconds):
        """Read to the end, evenly over at least this time."""
        start, data = time.monotonic(), bytearray()
        while True:
            due = int((time.monotonic() - start) / seconds * size)
            if len(data) <= due or len(data) >= size:
                part = conn.recv(16384)
                if not part:
                    return bytes(data)
                data += part
            else:
                time.sleep(0.01)

    # The write timeout used to cover the whole reply, however steadily its
    # client was reading. Now it only ends a client that has stopped.
    def test_slow_downloads_complete(self):
        body = bytes(i % 251 for i in range(SLOW))
        for mode, version in KINDS:
            with self.subTest(mode=mode, version=version), \
                    self.server(mode, writeTimeout=2000), ThreadPoolExecutor(3) as pool:
                fixed = self.ask(b"/slow", mode, version, 65536)
                parts = self.ask(b"/stream", mode, version, 65536)
                two = self.connect(mode, version, "h2", 65536)
                two.sendall(opening(2**31 - 1) + fetch(1, b"/slow", mode))
                jobs = [pool.submit(self.paced, conn, SLOW, 7) for conn in (fixed, parts)]
                reply = pool.submit(self.paced_stream, two, 7)
                head, data = jobs[0].result().split(b"\r\n\r\n", 1)
                self.assertTrue(head.startswith(b"HTTP/1.1 200 "))
                self.assertTrue(data == body, f"{len(data)} bytes of {SLOW}")
                data = jobs[1].result()
                self.assertTrue(data.endswith(b"\r\n0\r\n\r\n"), f"{len(data)} bytes of the stream")
                self.assertGreater(len(data), 40 * 50200)
                self.assertTrue(reply.result() == body, "incomplete HTTP/2 reply")
                # The ordinary case, a client that reads at once.
                self.assertEqual(self.get("/slow", mode)[0], body)

    def paced_stream(self, conn, seconds):
        start, wire, body, at = time.monotonic(), bytearray(), bytearray(), 0
        while True:
            while len(wire) - at >= 9 and len(wire) - at >= 9 + int.from_bytes(wire[at:at + 3], "big"):
                size, kind, flags = int.from_bytes(wire[at:at + 3], "big"), wire[at + 3], wire[at + 4]
                if kind == 0:
                    body += wire[at + 9:at + 9 + size]
                if kind in (3, 7) or (kind == 0 and flags & 1):
                    return bytes(body)
                at += 9 + size
            if len(wire) <= (time.monotonic() - start) / seconds * SLOW or len(wire) > SLOW:
                part = conn.recv(16384)
                if not part:
                    return bytes(body)
                wire += part
            else:
                time.sleep(0.01)

    # Reading a few bytes now and then is not progress.
    def test_trickling_readers_are_ended(self):
        for mode, version in KINDS:
            with self.subTest(mode=mode, version=version), self.server(mode, writeTimeout=1000):
                conns = [self.ask(b"/big", mode, version), self.ask(b"/stream", mode, version)]
                two = self.connect(mode, version, "h2", 4096)
                two.sendall(opening(2**31 - 1) + fetch(1, b"/big", mode))
                conns.append(two)
                raw = [socket.socket(fileno=os.dup(conn.fileno())) for conn in conns]
                for conn in raw:
                    self.addCleanup(conn.close)
                    conn.setblocking(False)
                end = time.monotonic() + 40
                while True:
                    for conn in raw:
                        try:
                            conn.recv(200)
                        except OSError:
                            pass
                    counts = self.stats(mode)
                    if counts["active"] == 1 and counts["connections"] == 1:
                        break
                    self.assertLess(time.monotonic(), end, f"a trickling reader is still served: {counts}")
                    time.sleep(0.2)
                self.assertEqual(self.prompt(mode=mode), b"HTTP/1.1")

    def refused(self, conn, declared, sent):
        """Upload first and only then read the reply, which came early."""
        conn.settimeout(PROMPT)
        start = time.monotonic()
        conn.sendall(b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: %d\r\n\r\n" % declared)
        try:
            conn.sendall(bytes(sent))
        except OSError:
            # The reply can still be there. Losing it is the failure.
            pass
        data = b""
        while True:
            try:
                part = conn.recv(4096)
            except OSError:
                # The server stops waiting after a second without input. A
                # busy machine can pause this client for longer than that, and
                # what it sends next is answered with a reset.
                if b"\r\n\r\n" in data and time.monotonic() - start > 1:
                    return data
                raise
            if not part:
                return data
            data += part

    # The listener used to close the socket behind such a reply. The unread
    # upload turned that into a reset, which discarded the reply.
    def test_early_reply_survives_the_upload(self):
        for mode, version in KINDS + (("direct", None),):
            for streaming in (0, 1):
                with self.subTest(mode=mode, version=version, streaming=streaming), \
                        self.server(mode, maxBody=2_000_000, streaming=streaming):
                    for declared, sent in ((3_000_000, 0), (3_000_000, 1_000_000), (2_000_000, 1_000_000)):
                        if declared <= 2_000_000 and not streaming:
                            continue  # Its handler would wait for the rest.
                        status = b"HTTP/1.1 413 " if declared > 2_000_000 else b"HTTP/1.1 200 "
                        for _ in range(4):
                            reply = self.refused(self.connect(mode, version), declared, sent)
                            self.assertTrue(reply.startswith(status), reply[:80])
                            self.assertIn(b"\r\n\r\n", reply)
                    self.assertEqual(self.prompt(mode=mode), b"HTTP/1.1")

    # Discarding the rest of an upload has its own limits.
    def test_refused_uploads_do_not_stay(self):
        for mode in ("plain", "tls"):
            with self.subTest(mode=mode), \
                    self.server(mode, maxBody=1000, readTimeout=60000, idleTimeout=60000):
                head = b"POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 3000000000\r\n\r\n"
                quiet, busy = self.connect(mode), self.connect(mode)
                for conn in (quiet, busy):
                    conn.sendall(head)
                raw = socket.socket(fileno=os.dup(busy.fileno()))
                self.addCleanup(raw.close)
                raw.setblocking(False)
                end = time.monotonic() + 25
                while self.stats(mode)["connections"] != 1:
                    self.assertLess(time.monotonic(), end, "a refused upload is still read")
                    if select.select([], [raw], [], 0.05)[1]:
                        try:
                            raw.send(bytes(1000))
                        except OSError:
                            pass
                self.assertEqual(self.prompt(mode=mode), b"HTTP/1.1")


if __name__ == "__main__":
    unittest.main()
