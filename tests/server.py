"""Loopback HTTP/1 integration with a compiled Vela handler."""
from contextlib import ExitStack
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[3]
PROGRAM = r'''
import http

fn holdServers(left: u64) -> Result {
    if left == 0 {
        extra = http.listen("", 0)
        if extra.ok { fail("listener limit") }
        return success("")
    }
    server = http.listen("", 0)?
    if http.acceptFor(server, 0)? != "" { fail("unexpected poll result") }
    if http.acceptFor(server, 5)? != "" { fail("unexpected timeout result") }
    oversized = http.acceptFor(server, 2147483648)
    if oversized.ok { fail("duration overflow") }
    holdServers(left - 1)?
    return http.shutdown(server)
}

fn holdRequests(server: string, left: u64) -> Result {
    if left == 0 {
        extra = http.accept(server)
        if extra.ok { fail("outstanding request limit") }
        return success("")
    }
    req = http.accept(server)?
    holdRequests(server, left - 1)?
    return http.respond(req, 204, "", "")
}

fn main() {
    invalid = http.listen("", 65536)
    unknown = http.listen("not an ip", 8080)
    if invalid.ok || unknown.ok { fail("unexpected listener") }
    server = http.listen("", 0)?
    writeFile(arg(1), http.port(server)?)?
    running = true
    while running {
        req = http.accept(server)?
        target = http.target(req)?
        if target == "/stop" {
            http.respond(req, 204, "", "")?
            running = false
        } else if target == "/stream" {
            http.start(req, 200, "Content-Type: text/plain\r\n")?
            http.chunk(req, "A")?
            http.chunk(req, "")?
            http.chunk(req, "ç")?
            http.chunk64(req, "AP8=")?
            http.finish(req)?
        } else if target == "/empty" {
            http.respond(req, 205, "", "")?
        } else if target == "/length" {
            http.headLength(req, 200, "X-Length: full", 18_446_744_073_709_551_615)?
        } else if target == "/wire" {
            http.start(req, 201, "X-Mode: raw\r\n")?
            http.chunk(req, "abcdefghijklmnopqrstuvwxyz")?
            http.finish(req)?
        } else if target == "/trailers" {
            if http.header(req, "X-End")? != "" { fail("trailer in headers") }
            http.respond(req, 200, "", http.body(req)? + "-" + http.trailers(req)?)?
        } else if target == "/binary" {
            invalidText = http.body(req)
            if invalidText.ok { fail("expected binary") }
            http.respond64(req, 200, "", http.body64(req)?)?
        } else if target == "/wait" {
            writeFile(arg(1) + ".pending", "ok")?
            second = http.acceptFor(server, 4000)?
            if second == "" { fail("second request timed out") }
            http.respond(second, 201, "", http.target(second)?)?
            http.respond(req, 200, "", http.target(req)?)?
        } else if target == "/hold" {
            holdServers(7)?
            holdRequests(server, 63)?
            http.respond(req, 204, "", "")?
        } else if target == "/abort" {
            http.shutdown(server)?
            expired = http.target(req)
            if expired.ok { fail("shutdown left request alive") }
            return
        } else if target == "/invalid" {
            bad = http.respond(req, 200, "Content-Length: 42", "")
            split = http.respond(req, 200, "X-A: 1\r\n\r\nBody", "")
            badStatus = http.respond(req, 999, "", "")
            badBody = http.respond(req, 204, "", "wrong")
            badChunk = http.chunk(req, "wrong")
            if bad.ok || split.ok || badStatus.ok || badBody.ok || badChunk.ok { fail("invalid output") }
            transfer = http.respond(req, 200, "X: a\r\ntRaNsFeR-eNcOdInG: chunked", "")
            reserved = http.respond(req, 200, "Proxy-Connection: keep-alive", "")
            trailers = http.start(req, 200, "Trailer: X-Reply")
            reset = http.respond(req, 205, "", "wrong")
            cached = http.start(req, 304, "")
            if transfer.ok || reserved.ok || trailers.ok || reset.ok || cached.ok { fail("framing") }
            if http.protocol(req)? == "HTTP/1.0" || http.method(req)? == "HEAD" {
                noStream = http.start(req, 200, "")
                if noStream.ok { fail("stream not allowed") }
            }
            http.respond(req, 422, "", "corrected")?
        } else {
            if http.header(req, "missing")? != "" { fail("unexpected field") }
            if target == "/headers" {
                print(http.headers(req)?)
            }
            data = http.method(req)? + " " + target + " " + http.header(req, "X-test")? + " " + http.body(req)?
            http.respond(req, 200, "Content-Type: text/plain\r\nX-Reply: yes", data)?
        }
        stale = http.method(req)
        duplicate = http.respond(req, 200, "", "")
        if stale.ok || duplicate.ok { fail("expired request") }
    }
    http.shutdown(server)?
    again = http.shutdown(server)
    if again.ok { fail("expired server") }
}
'''


def reply(stream, head=False):
    first = stream.readline()
    if not first.startswith(b"HTTP/1."):
        raise AssertionError(f"missing status line {first!r}")
    fields = {}
    while True:
        line = stream.readline()
        if line == b"\r\n":
            break
        name, value = line.split(b":", 1)
        fields[name.lower()] = value.strip()
    if fields.get(b"transfer-encoding") == b"chunked":
        body = b""
        while True:
            size = int(stream.readline(), 16)
            body += stream.read(size)
            if stream.read(2) != b"\r\n":
                raise AssertionError("invalid chunk terminator")
            if not size:
                break
    else:
        body = b"" if head else stream.read(int(fields.get(b"content-length", b"0")))
    return int(first.split()[1]), fields, body


class Server(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = Path(temp.name)
        src = cls.work / "main.vel"
        src.write_text(PROGRAM)
        cls.binary = cls.work / "server"
        subprocess.run([ROOT / "vela", "build", src, "-o", cls.binary],
                       check=True, stdout=subprocess.PIPE, timeout=90)

    def setUp(self):
        marker = self.work / self._testMethodName
        self.pending = marker.with_suffix(".pending")
        self.proc = subprocess.Popen([self.binary, marker], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.addCleanup(self.stop)
        deadline = time.monotonic() + 5
        while not marker.exists() or not marker.stat().st_size:
            if self.proc.poll() is not None or time.monotonic() > deadline:
                self.fail("could not start Vela listener")
            time.sleep(.01)
        self.port = int(marker.read_text())
        self.host = b"Host: localhost:" + str(self.port).encode() + b"\r\n"

    def connect(self):
        return socket.create_connection(("127.0.0.1", self.port), timeout=5)

    def fetch(self, data):
        with self.connect() as conn, conn.makefile("rb") as stream:
            conn.sendall(data)
            return reply(stream)

    def stop(self):
        try:
            if self.proc.poll() is None and hasattr(self, "port"):
                status, fields, body = self.fetch(b"GET /stop HTTP/1.1\r\n" + self.host + b"\r\n")
                self.assertEqual((status, body), (204, b""))
                self.assertNotIn(b"content-length", fields)
                self.proc.wait(timeout=5)
        finally:
            if self.proc.poll() is None:
                self.proc.kill()
            out, err = self.proc.communicate(timeout=5)
            self.assertEqual((self.proc.returncode, err), (0, b""), out)
            if self._testMethodName == "test_pipelining":
                self.assertIn(b"X-Test: Pico", out)

    def test_pipelining(self):
        with self.connect() as conn, conn.makefile("rb") as s:
            conn.sendall(b"HEAD / HTTP/1.1\r\n" + self.host + b"\r\n"
                         b"PATCH /headers HTTP/1.1\r\n" + self.host +
                         b"X-Test: Pico\r\nContent-Length: 3\r\n\r\nabc"
                         b"OPTIONS * HTTP/1.1\r\n" + self.host + b"Connection: close\r\n\r\n")
            status, fields, body = reply(s, head=True)
            self.assertEqual((status, fields[b"content-length"], body), (200, b"8", b""))
            status, fields, body = reply(s)
            self.assertEqual((status, fields[b"x-reply"], body), (200, b"yes", b"PATCH /headers Pico abc"))
            self.assertEqual(reply(s)[2], b"OPTIONS *  ")
            self.assertEqual(s.read(), b"")

    def test_concurrent(self):
        with self.connect() as slow, self.connect() as first, first.makefile("rb") as stream:
            slow.sendall(b"GET /slow HTTP/1.1\r\n")
            first.sendall(b"GET /wait HTTP/1.1\r\n" + self.host + b"\r\n")
            deadline = time.monotonic() + 4
            while not self.pending.exists():
                if time.monotonic() > deadline:
                    self.fail("incomplete peer blocked a complete request")
                time.sleep(.01)
            code, _, body = self.fetch(b"GET /fast HTTP/1.1\r\n" + self.host + b"\r\n")
            self.assertEqual((code, body), (201, b"/fast"))
            self.assertEqual(reply(stream)[2], b"/wait")
            slow.sendall(self.host + b"\r\n")
            with slow.makefile("rb") as s:
                self.assertEqual(reply(s)[2], b"GET /slow  ")

    def test_capacity_and_reuse(self):
        for _ in range(2):
            with ExitStack() as stack:
                peers = []
                for i in range(64):
                    conn = stack.enter_context(self.connect())
                    conn.sendall(b"GET /hold HTTP/1.1\r\n" + self.host + b"Connection: close\r\n\r\n")
                    peers.append(stack.enter_context(conn.makefile("rb")))
                for peer in peers:
                    self.assertEqual(reply(peer)[0], 204)
                    self.assertEqual(peer.read(), b"")

    def test_disconnect_and_shutdown(self):
        partial = b"POST / HTTP/1.1\r\n" + self.host + b"Content-Length: 42\r\n\r\npending"
        for _ in range(70):
            with self.connect() as conn:
                conn.sendall(partial)
        with self.connect() as slow, self.connect() as active:
            slow.sendall(b"POST / HTTP/1.1\r\n" + self.host +
                         b"Expect: 100-continue\r\nContent-Length: 42\r\n\r\n")
            with slow.makefile("rb") as stream:
                self.assertEqual(reply(stream)[0], 100)
            active.sendall(b"GET /abort HTTP/1.1\r\n" + self.host + b"\r\n")
            self.proc.wait(timeout=5)
            self.assertEqual(active.recv(1), b"")
            self.assertEqual(slow.recv(1), b"")
        with self.assertRaises(ConnectionRefusedError):
            self.connect()

    def test_chunked_and_binary(self):
        with self.connect() as conn, conn.makefile("rb") as stream:
            conn.sendall(b"POST /notes?q=1 HTTP/1.1\r\n" + self.host +
                         b"Transfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n")
            self.assertEqual(reply(stream)[0], 100)
            for part in (b"3\r", b"\none\r", b"\n3\r\ntwo\r\n", b"0\r\n\r\n"):
                conn.sendall(part)
            self.assertEqual(reply(stream)[2], b"POST /notes?q=1  onetwo")
            conn.sendall(b"GET /stream HTTP/1.1\r\n" + self.host + b"\r\n")
            self.assertEqual(reply(stream)[2], "Aç".encode() + b"\x00\xff")
            conn.sendall(b"GET /empty HTTP/1.1\r\n" + self.host + b"\r\n")
            status, fields, body = reply(stream)
            self.assertEqual((status, fields[b"content-length"], body), (205, b"0", b""))
            conn.sendall(b"POST /trailers HTTP/1.1\r\n" + self.host +
                         b"Transfer-Encoding: chunked\r\nTrailer: X-End, X-Next\r\n\r\n"
                         b'2;name="a;\\"";other=yes\r\nhi\r\n0;last\r\nX-End: yes\r\nX-Next: 42\r\n\r\n')
            self.assertEqual(reply(stream)[2], b"hi-X-End: yes\r\nX-Next: 42")
            data = bytes(range(256)) * 300
            conn.sendall(b"PUT /binary HTTP/1.1\r\n" + self.host +
                         b"Content-Length: 76800\r\n\r\n" + data)
            self.assertEqual(reply(stream)[2], data)

    def test_exact_response_frames(self):
        for request, expected in [
            (b"GET /invalid HTTP/1.0\r\n\r\n",
             b"HTTP/1.0 422 Unprocessable Content\r\nContent-Length: 9\r\n"
             b"Connection: close\r\n\r\ncorrected"),
            (b"HEAD /length HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
             b"HTTP/1.1 200 OK\r\nX-Length: full\r\nContent-Length: 18446744073709551615\r\n"
             b"Connection: close\r\n\r\n"),
            (b"POST /wire HTTP/1.1\r\nHost: x\r\nConnection: close\r\n"
             b"Content-Length: 1\r\nExpect: 100-continue\r\n\r\nx",
             b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\nX-Mode: raw\r\n"
             b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
             b"1a\r\nabcdefghijklmnopqrstuvwxyz\r\n0\r\n\r\n"),
            (b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 16777217\r\n\r\n",
             b"HTTP/1.1 413 Content Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"),
        ]:
            with self.subTest(request=request), self.connect() as conn, conn.makefile("rb") as stream:
                conn.sendall(request)
                self.assertEqual(stream.read(), expected)

    def test_wire_sections(self):
        # Opaque field octets are legal on the wire, including inside quoted
        # extensions. Reading an unrelated field must still return its text.
        with self.connect() as conn, conn.makefile("rb") as stream:
            conn.sendall(b"POST / HTTP/1.1\r\nhOsT: [2001:db8::1]:65535\r\n"
                         b"X-Ignored: \xff\r\nX-Test:\t  \tvalue \t\r\n"
                         b"Transfer-Encoding: CHUNKED\r\n\r\n"
                         b'000000000000000A ;quoted = "a;\x80" ;flag; id=42\r\n'
                         b"0123456789\r\n0\r\nX-Trail: \xfe\r\n\r\n"
                         b"HEAD /invalid HTTP/1.1\r\nHost: x\r\n\r\n"
                         b"GET /invalid HTTP/1.1\r\nHost: x\r\n"
                         b"Connection: other,\tClOsE \t,keep-alive\r\n\r\n")
            self.assertEqual(reply(stream)[2], b"POST / value 0123456789")
            status, headers, body = reply(stream, head=True)
            self.assertEqual((status, headers[b"content-length"], body), (422, b"9", b""))
            status, headers, body = reply(stream)
            self.assertEqual((status, headers[b"connection"], body), (422, b"close", b"corrected"))
            self.assertEqual(stream.read(), b"")

    def test_request_line_and_authority(self):
        for line, code in [
            (b"GET * HTTP/1.1", 400),
            (b"GET /#fragment HTTP/1.1", 400),
            (b"GET /\xff HTTP/1.1", 400),
            (b"GET / HTTP/2", 400),
            (b"G(ET / HTTP/1.1", 400),
            (b"CONNECT local:80 HTTP/1.1", 501),
        ]:
            with self.subTest(line=line):
                self.assertEqual(self.fetch(line + b"\r\n" + self.host + b"\r\n")[0], code)
        for host in (b"", b"[]", b"[::g]", b"[::1]port", b"[::1]:", b"a:65536",
                     b"invalid:name", b"a@b", b"a" * 255):
            with self.subTest(host=host):
                self.assertEqual(self.fetch(b"GET / HTTP/1.1\r\nHost: " + host + b"\r\n\r\n")[0], 400)
        self.assertEqual(self.fetch(b"GET / HTTP/1.1\r\n\r\n")[0], 400)

    def test_field_and_keepalive_limits(self):
        head = b"POST / HTTP/1.1\r\n" + self.host + b"Transfer-Encoding: chunked\r\n"
        tail = b"\r\n0\r\nX: ok\r\n\r\n"
        self.assertEqual(self.fetch(head + b"F:\r\n" * 97 + tail)[0], 200)
        self.assertEqual(self.fetch(head + b"F:\r\n" * 98 + tail)[0], 431)
        self.assertEqual(self.fetch(head + b"F:\r\n" * 99 + b"\r\n")[0], 431)
        with self.connect() as conn, conn.makefile("rb") as stream:
            conn.sendall((b"GET / HTTP/1.1\r\n" + self.host + b"\r\n") * 100)
            for _ in range(99):
                self.assertEqual(reply(stream)[1][b"connection"], b"keep-alive")
            self.assertEqual(reply(stream)[1][b"connection"], b"close")
            self.assertEqual(stream.read(), b"")

    def test_buffered_fragment_limits(self):
        start = b"POST / HTTP/1.1\r\n" + self.host + b"Transfer-Encoding: chunked\r\n\r\n"
        # A bad terminator or an unfinished size line at capacity cannot be
        # repaired by waiting for the next byte. Reject before the client closes.
        for data, code in [(b"1\r\naX", 400), (b'1;v=' + b'a' * 8188, 431)]:
            with self.subTest(code=code):
                self.assertEqual(self.fetch(start + data)[0], code)
        with self.connect() as c, c.makefile("rb") as stream:
            payload = b"a" * 32769
            c.sendall(start + b"8001\r\n" + payload + b"\r\n0\r\n\r\n"
                      b"GET / HTTP/1.1\r\n" + self.host + b"Connection: close\r\n\r\n")
            self.assertEqual(reply(stream)[2], b"POST /  " + payload)
            self.assertEqual(reply(stream)[2], b"GET /  ")
            self.assertEqual(stream.read(), b"")

    def test_early_line_errors_and_opaque_payload(self):
        # Keep the sending side open. A malformed line already determines
        # the answer, even when no blank line has arrived yet.
        for raw in (b"GET / HTTP/1.1\n", b"GET / HTTP/1.1\rX",
                    b"GET / HTTP/1.1\r\nHost: x\n", b"GET / HTTP/1.1\r\nHost: x\r\r"):
            with self.subTest(raw=raw):
                self.assertEqual(self.fetch(raw)[0], 400)
        start = b"POST / HTTP/1.1\r\n" + self.host
        payload = b"\rX\n\r"
        for framed in (b"Content-Length: 4\r\n\r\n" + payload,
                       b"Transfer-Encoding: chunked\r\n\r\n4\r\n" + payload + b"\r\n0\r\n\r\n"):
            with self.subTest(framed=framed):
                self.assertEqual(self.fetch(start + framed)[2], b"POST /  " + payload)

    def test_http10_expectation(self):
        start = b"POST / HTTP/1.0\r\nContent-Length: 3\r\n"
        with self.connect() as conn, conn.makefile("rb") as stream:
            conn.sendall(start + b"Expect: 100-CoNtInUe\r\n\r\nabc")
            # The first response must be final and include the uploaded body.
            status, _, body = reply(stream)
            self.assertEqual((status, body), (200, b"POST /  abc"))
            self.assertEqual(stream.read(), b"")
        for expect in (b"Expect: other", b"Expect: 100-continue\r\nExpect: 100-continue"):
            with self.subTest(expect=expect):
                self.assertEqual(self.fetch(start + expect + b"\r\n\r\n")[0], 417)

    def test_invalid_framing(self):
        start = b"POST / HTTP/1.1\r\n" + self.host
        for fields, code in [
            (b"Host: localhost\r\n", 400),
            (b"Content-Length: 1\r\nContent-Length: 1\r\n", 400),
            (b"Content-Length: 0\r\nTransfer-Encoding: chunked\r\n", 400),
            (b"Transfer-Encoding: chunked\r\n\r\nxyz", 400),
            (b"Transfer-Encoding: chunked\r\n\r\n2;bad=\"unterminated", 400),
            (b"Transfer-Encoding: chunked\r\n\r\n0\r\nContent-Length: 42\r\n", 400),
            (b"Content-Length: -1\r\n", 400),
            (b"Content-Length: 16777217\r\n", 413),
            (b"Transfer-Encoding: chunked\r\n\r\n1000001", 413),
            (b"Expect: other\r\n", 417),
            (b"Expect: 100-continue\r\nExpect: 100-continue\r\n", 417),
            (b"Transfer-Encoding: chunked\r\n\r\n0\r\nCoNtEnT-Encoding: gzip\r\n", 400),
            (b"Transfer-Encoding: chunked\r\n\r\n0\r\nCookie: x\r\n", 400),
            (b"Transfer-Encoding: chunked\r\n\r\n1\r\naX\r\n", 400),
            (b"Transfer-Encoding: chunked\r\n\r\n00000000000000000", 400),
            (b"Transfer-Encoding: chunked\r\n\r\nFFFFFFFFFFFFFFFF", 413),
            (b"Transfer-Encoding: chunked\r\n\r\n1;bad=", 400),
            (b'Transfer-Encoding: chunked\r\n\r\n1;bad="\\\x7f"', 400),
            (b"Transfer-Encoding: chunked\r\n\r\n1;bad ", 400),
            (b"X-Test: a\nb\r\n", 400),
            (b"X-Test: \0\r\n", 400),
            (b"X-Test: " + b"a" * 8200 + b"\r\n", 431),
        ]:
            with self.subTest(fields=fields[:60]):
                status, headers, body = self.fetch(start + fields + b"\r\n")
                self.assertEqual((status, headers[b"connection"], body), (code, b"close", b""))
        status, _, body = self.fetch(b"GET /invalid HTTP/1.0\r\n\r\n")
        self.assertEqual((status, body), (422, b"corrected"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
