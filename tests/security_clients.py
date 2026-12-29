"""Hostile and careless loopback peers of the HTTP, TLS and WebSocket clients.

Every phase of a client operation has to end by its own deadline, a polled
transfer may never block its caller, and a response counts as complete only
once its boundary is proven. Each attack has an ordinary exchange beside it.
"""
import base64
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import runpy
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest

modern = runpy.run_path(str(Path(__file__).with_name("modern.py")))
ROOT = modern["ROOT"]
LOCAL = "127.0.0.1"
# Without a bound these operations take six seconds or more. With one they
# end two seconds after they start, so a busy machine has two to spare.
LATE = 4000

PROGRAM = r'''
import http
import net

fn number(raw: string) -> u64 {
    n = 0
    for c in raw { n = n * 10 + c - '0' }
    return n
}

fn show(result: Result) {
    if result.ok { print("ok " + result.value) } else { print("error " + result.error) }
}

fn upload(size: u64, ms: u64) -> Result {
    q = http.request("POST", arg(2))
    q.options = http.options(1000, ms, 0, 0, 0)
    data = heap(size)
    return http.submitBytes(q, data)
}

// Send exactly the HTTP/3 frames that the request asks for.
fn frames(request: string) -> Result {
    wanted = http.findHeader(http.headers(request)?, "x-frames")?
    data = heap(1024)
    count = number(http.decodeInto(wanted, mut data)?)
    id = http.hsRequest(request)
    http.slotSet(id, 9, 1)
    return http.hqWrite(id, data, count, true)
}

fn main() {
    mode = arg(1)
    if mode == "serve" {
        server = http.listenTls("", 0, "server.pem", "server.key")?
        writeFile("port", http.port(server)?)?
        http.run(server, 2, 0, frames)?
        return
    }
    http.defaultTrust("ca.pem")?
    if mode == "get" { show(http.get(arg(2))) }
    if mode == "post" { show(http.post(arg(2), "note")) }
    if mode == "send" || mode == "poll" {
        q = http.request("GET", arg(2))
        q.options = http.version(http.options(2000, 4000, 0, 0, 0), arg(3))?
        if arg(4) != "" { q.headers = "X-Frames: " + arg(4) }
        id = http.submit(q)?
        if mode == "poll" { while http.poll(id, 1000)? != "1" { } }
        r = http.wait(id)
        if r.ok { print("ok " + http.responseBody(r.value)) } else { show(r) }
    }
    if mode == "upload" {
        start = net.now()
        r = http.wait(upload(number(arg(3)), 2000)?)
        spent = net.now() - start
        if r.ok { print("ok " + http.responseBody(r.value)) } else { show(r) }
        print(spent)
    }
    // Leave a stream while its relay can make no progress at all.
    if mode == "finish" || mode == "abandon" {
        q = http.request("GET", arg(2))
        q.options = http.options(1000, 2000, 0, 0, 0)
        id = http.stream(q)?
        http.streamHead(id)?
        writeFile("waiting", "")?
        seen = readFile("stopped")
        while !seen.ok {
            http.hcDelay(5)
            seen = readFile("stopped")
        }
        if mode == "finish" {
            print(http.readChunk(id)?)
            http.wait(id)?
        } else { http.cancel(id)? }
        writeFile("cancelled", "")?
    }
    // End a plain connection while the relay of another one is running.
    if mode == "beside" {
        q = http.request("GET", arg(2))
        q.options = http.options(1000, 20000, 0, 0, 0)
        id = ""
        ws = ""
        if arg(4) == "http" {
            id = http.stream(q)?
            http.streamHead(id)?
        } else { ws = http.wsOpen(arg(2), "", 1000, "", false)? }
        q.url = arg(3)
        other = http.stream(q)?
        http.streamHead(other)?
        if id != "" { http.cancel(id)? } else { http.wsAbort(ws)? }
        writeFile("cancelled", "")?
        http.hcDelay(20000)
    }
    // The peer does nothing before the file "waiting" exists.
    if mode == "patient" || mode == "cancel" {
        id = upload(number(arg(3)), 6000)?
        start = net.now()
        r = http.poll(id, 0)?
        if r != "0" { fail("poll reported a finished transfer") }
        writeFile("waiting", text(net.now() - start))?
        if mode == "cancel" {
            // Cancel an open connection, whichever process holds it.
            seen = readFile("accepted")
            while !seen.ok {
                if http.poll(id, 20)? != "0" { fail("poll reported a finished transfer") }
                seen = readFile("accepted")
            }
            start = net.now()
            http.cancel(id)?
            writeFile("cancelled", text(net.now() - start))?
            // Only the cancellation may close the connection, not the exit.
            http.hcDelay(20000)
            return
        }
        while http.poll(id, 1000)? != "1" { }
        print("ok " + http.responseBody(http.wait(id)?))
    }
    if mode == "keep" {
        q = http.request("GET", arg(2))
        q.session = http.session()?
        for i in 0..3 {
            id = http.submit(q)?
            while http.poll(id, 1000)? != "1" { }
            print(http.responseBody(http.wait(id)?))
        }
    }
    if mode == "socket" {
        ws = http.wsOpen(arg(2), "", 1000, "", false)?
        data = heap(number(arg(3)))
        http.wsQueueBytes(ws, data)?
        // Let the peer answer once the output stopped moving.
        if data.len > 65536 {
            id = http.slotID(ws, "W", 5)
            seen = ~0
            while seen != http.slotGet(id, 17) {
                seen = http.slotGet(id, 17)
                http.wsFlush(ws, 500)?
            }
            writeFile("stuck", "")?
        }
        start = net.now()
        r = http.wsPoll(ws, 1000)
        while r.ok && r.value == "0" { r = http.wsPoll(ws, 1000) }
        show(r)
        if r.ok { show(http.wsClose(ws, 1000, "")) }
        print(net.now() - start)
    }
}
'''

HEAD = b"HTTP/1.1 200 OK\r\n"
LENGTH = HEAD + b"Content-Length: 4\r\n\r\ndone"
CHUNKED = HEAD + b"Transfer-Encoding: chunked\r\n\r\n4\r\ndone\r\n0\r\n\r\n"


def request(read):
    """Read one request with its body. Return the head."""
    data = b""
    while b"\r\n\r\n" not in data:
        part = read(4096)
        if not part:
            raise EOFError("incomplete request")
        data += part
    head, body = data.split(b"\r\n\r\n", 1)
    for line in head.lower().split(b"\r\n"):
        if line.startswith(b"content-length:"):
            left = int(line.split(b":")[1]) - len(body)
            while left > 0:
                left -= len(read(min(left, 65536)) or b"x" * left)
    return head


def h2(kind, flags, stream, data):
    return len(data).to_bytes(3, "big") + bytes([kind, flags]) + stream.to_bytes(4, "big") + data


def h3(kind, data):
    size = bytes([len(data)]) if len(data) < 64 else (0x4000 | len(data)).to_bytes(2, "big")
    return bytes([kind]) + size + data


def literal(prefix, *fields):
    """HPACK (0) and QPACK (0x20) literals with literal names."""
    out = b""
    for name, value in fields:
        if prefix:
            out += bytes([0x20 | min(len(name), 7)])
            if len(name) >= 7:
                out += bytes([len(name) - 7])
        else:
            out += bytes([0, len(name)])
        out += name + bytes([len(value)]) + value
    return out


class Clients(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        openssl = next(modern["tools"]("openssl"), None)
        if not openssl or not ssl.HAS_TLSv1_3 or "LibreSSL" in ssl.OPENSSL_VERSION:
            raise unittest.SkipTest("requires OpenSSL and a Python that uses it")
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = Path(temp.name)
        modern["certificates"](openssl, cls.work)
        cls.binary = cls.work / "client"
        (cls.work / "client.vel").write_text(PROGRAM)
        subprocess.run([ROOT / "vela", "build", cls.work / "client.vel", "-o", cls.binary],
                       check=True, stdout=subprocess.PIPE, timeout=300)

    def secure(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.work / "server.pem", self.work / "server.key")
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        return context

    @contextmanager
    def peer(self, handle, context=None, window=4096):
        """Run handle on every accepted connection until the block ends."""
        errors, open_sockets, done = [], [], threading.Event()
        with socket.socket() as listener:
            # A small window keeps an unread upload in the client.
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, window)
            listener.bind((LOCAL, 0))
            listener.listen(16)
            listener.settimeout(0.1)

            def one(conn):
                try:
                    if context:
                        conn = context.wrap_socket(conn, server_side=True, suppress_ragged_eofs=False)
                        open_sockets.append(conn)
                    handle(conn)
                except Exception as error:
                    errors.append(error)

            def accept():
                while not done.is_set():
                    try:
                        conn, _ = listener.accept()
                    except socket.timeout:
                        continue
                    conn.settimeout(20)
                    open_sockets.append(conn)
                    threading.Thread(target=one, args=(conn,), daemon=True).start()

            loop = threading.Thread(target=accept, daemon=True)
            loop.start()
            try:
                yield listener.getsockname()[1], errors
            finally:
                done.set()
                loop.join()
                for conn in open_sockets:
                    conn.close()

    def client(self, *args, timeout=40):
        done = subprocess.run([self.binary, *map(str, args)], cwd=self.work, capture_output=True,
                              text=True, timeout=timeout)
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout.splitlines()

    # tls13-x4 and its limits
    def test_response_boundaries(self):
        """A proven boundary suffices. Without one only close_notify does."""
        cases = [  # reply, whole without close_notify, whole with it
            (LENGTH, True, True),
            (CHUNKED, True, True),
            (b"HTTP/1.1 204 No Content\r\n\r\n", True, True),
            (HEAD + b"\r\ndone", False, True),
            (HEAD + b"Content-Length: 5\r\n\r\ndone", False, False),
            (CHUNKED[:-2], False, False),
            (HEAD + b"Content-Le", False, False),
        ]
        for polite in False, True:
            def answer(conn):
                head = request(conn.recv)
                conn.sendall(cases[int(head.split()[1][1:])][0])
                if polite:
                    conn.unwrap()
                conn.close()
            with self.peer(answer, self.secure()) as (port, _):
                for i, (reply, *whole) in enumerate(cases):
                    for mode in ("get",), ("post",), ("poll", "HTTP/1.1"):
                        with self.subTest(polite=polite, reply=reply, mode=mode[0]):
                            out, = self.client(mode[0], f"https://localhost:{port}/{i}", *mode[1:])
                            if whole[polite]:
                                self.assertEqual(out, "ok " + ("" if b"204" in reply else "done"))
                            else:
                                self.assertTrue(out.startswith("error "), out)

    def test_client_closes_politely(self):
        """The bounded close still delivers close_notify to a peer that reads."""
        ended = []
        def answer(conn):
            first = b"/first" in request(conn.recv)
            conn.sendall(LENGTH)
            # Both raise when the client's alert is missing.
            if first:
                conn.unwrap()
            else:
                self.assertEqual(conn.recv(1), b"")
            ended.append(True)
        with self.peer(answer, self.secure()) as (port, errors):
            for mode in ("get",), ("send", "HTTP/1.1"), ("poll", "HTTP/1.1"):
                for path in "first", "last":
                    out = self.client(mode[0], f"https://localhost:{port}/{path}", *mode[1:])
                    self.assertEqual(out, ["ok done"])
            self.settle(lambda: len(ended) + len(errors) == 6)
            self.assertEqual((ended, errors), ([True] * 6, []))

    def settle(self, ready):
        until = time.monotonic() + 15
        while not ready() and time.monotonic() < until:
            time.sleep(0.01)

    # integration-7
    def test_upload_to_a_peer_that_does_not_read(self):
        def silent(conn):
            pass
        def echo(conn):
            request(conn.recv)
            conn.sendall(LENGTH)
        with self.peer(silent, self.secure()) as (port, _):
            out, spent = self.client("upload", f"https://localhost:{port}/", 4 << 20)
            self.assertTrue(out.startswith("error "), out)
            self.assertLess(int(spent), LATE)
        with self.peer(echo, self.secure(), 1 << 18) as (port, _):
            self.assertEqual(self.client("upload", f"https://localhost:{port}/", 1 << 18)[0], "ok done")

    def test_relay_that_makes_no_progress(self):
        """A complete or abandoned response must not wait for a stuck relay."""
        def answer(conn):
            request(conn.recv)
            conn.sendall(LENGTH)
        for mode, body in ("finish", b"done"), ("abandon", b""):
            relay = []
            waiting, stopped, finished = marks = [self.work / name for name in ("waiting", "stopped", "cancelled")]
            for mark in marks:
                mark.unlink(missing_ok=True)
            with self.subTest(mode=mode), self.peer(answer, self.secure()) as (port, _):
                with subprocess.Popen([self.binary, mode, f"https://localhost:{port}/"], cwd=self.work,
                                      stdout=subprocess.PIPE, text=True) as client:
                    try:
                        self.settle(waiting.exists)
                        relay = subprocess.check_output(["pgrep", "-P", str(client.pid)], text=True).split()
                        self.assertEqual(len(relay), 1)
                        os.kill(int(relay[0]), signal.SIGSTOP)
                        start = time.monotonic()
                        stopped.touch()
                        self.settle(finished.exists)
                        self.assertTrue(finished.exists(), "the client waits for its relay")
                        self.assertLess(time.monotonic() - start, LATE / 1000)
                        self.assertEqual(base64.b64decode(client.communicate(timeout=10)[0]), body)
                    finally:
                        # A relay that finished is reaped and its ID is free again.
                        if relay and not finished.exists():
                            os.kill(int(relay[0]), signal.SIGKILL)
                        client.kill()

    # clients-1
    def test_cancelling_beside_another_connection(self):
        """A relay that inherited a plain socket must not keep it open."""
        for kind in "http", "ws":
            ended = threading.Event()
            def plain(conn):
                if kind == "ws":
                    self.websocket(conn, b"")
                else:
                    request(conn.recv)
                    conn.sendall(LENGTH[:-1])
                if conn.recv(1) == b"":
                    ended.set()
            def secure(conn):
                request(conn.recv)
                conn.sendall(LENGTH[:-1])
            cancelled = self.work / "cancelled"
            cancelled.unlink(missing_ok=True)
            with self.subTest(kind=kind), self.peer(plain) as (port, _), self.peer(secure, self.secure()) as (other, _):
                with subprocess.Popen([self.binary, "beside", f"{kind}://localhost:{port}/",
                                       f"https://localhost:{other}/", kind], cwd=self.work) as client:
                    try:
                        self.settle(cancelled.exists)
                        self.assertTrue(cancelled.exists())
                        self.assertTrue(ended.wait(5), "the connection outlived its cancellation")
                    finally:
                        client.kill()

    def websocket(self, conn, frames):
        head = request(conn.recv)
        key = next(line.split(b": ")[1] for line in head.split(b"\r\n")
                   if line.lower().startswith(b"sec-websocket-key:"))
        proof = hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest()
        conn.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                     b"Sec-WebSocket-Accept: " + base64.b64encode(proof) + b"\r\n\r\n" + frames)

    def test_websocket_peer_that_stops_reading(self):
        for frames, error in ((b"\xf1\x00", "invalid WebSocket frame"),
                              (b"\x88\x02\x03\xe8", "WebSocket peer closed (1000)")):
            with self.subTest(error=error):
                stuck = self.work / "stuck"
                stuck.unlink(missing_ok=True)
                def talk(conn):
                    self.websocket(conn, b"")
                    self.settle(stuck.exists)
                    conn.sendall(frames)
                with self.peer(talk, self.secure()) as (port, _):
                    out, spent = self.client("socket", f"wss://localhost:{port}/", 4 << 20)
                    self.assertEqual(out, "error " + error)
                    self.assertLess(int(spent), LATE)

    def test_websocket_closing_handshake(self):
        ended = []
        def talk(conn):
            self.websocket(conn, b"\x81\x02hi")
            data = b""
            while len(data) < 6 + 5 + 6 + 2:  # both frames of the client
                data += conn.recv(4096)
            self.assertEqual((data[0], data[11]), (0x82, 0x88))
            conn.sendall(b"\x88\x02\x03\xe8")
            self.assertEqual(conn.recv(1), b"")
            ended.append(True)
        with self.peer(talk, self.secure()) as (port, errors):
            out = self.client("socket", f"wss://localhost:{port}/", 5)
            self.assertEqual(out[:2], ["ok 1", "ok "])
            self.settle(lambda: ended or errors)
            self.assertEqual((ended, errors), ([True], []))

    # integration-x6
    def polled(self, scheme, cancel, size):
        """The peer does nothing at all until the client got its first answer."""
        turn, ended = threading.Event(), threading.Event()
        def later(conn):
            accepted.touch()
            turn.wait(20)
            if cancel:
                try:
                    while conn.recv(65536):
                        pass
                except OSError:
                    pass
                ended.set()
                return
            if scheme == "https":
                conn = self.secure().wrap_socket(conn, server_side=True)
            request(conn.recv)
            conn.sendall(LENGTH)
            conn.recv(1)
            conn.close()
        accepted, waiting, cancelled = marks = [self.work / name for name in ("accepted", "waiting", "cancelled")]
        for mark in marks:
            mark.unlink(missing_ok=True)
        # What the kernel has already taken drains quickly after the end.
        with self.peer(later, window=1 << 18) as (port, _):
            args = [self.binary, "cancel" if cancel else "patient", f"{scheme}://localhost:{port}/", str(size)]
            with subprocess.Popen(args, cwd=self.work, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  text=True) as client:
                try:
                    self.settle(lambda: waiting.exists() or client.poll() is not None)
                    self.assertTrue(waiting.exists(), "the client was stuck in http.poll(id, 0)")
                    if cancel:
                        self.settle(cancelled.exists)
                        self.assertTrue(cancelled.exists(), "http.cancel did not return")
                        turn.set()
                        self.assertTrue(ended.wait(10), "the connection outlived its cancellation")
                        self.assertIsNone(client.poll())
                    else:
                        turn.set()
                        self.assertEqual(client.communicate(timeout=20)[0], "ok done\n")
                finally:
                    turn.set()
                    client.kill()

    def test_poll_returns_during_every_phase(self):
        for scheme in "https", "http":
            for cancel, size in (False, 0), (False, 1 << 18), (True, 0), (True, 4 << 20):
                with self.subTest(scheme=scheme, cancel=cancel, size=size):
                    self.polled(scheme, cancel, size)

    def test_polled_requests_reuse_a_connection(self):
        count = []
        def keep(conn):
            count.append(conn)
            while True:
                request(conn.recv)
                conn.sendall(LENGTH)
        # A connection that takes long to open goes to a process of its own
        # and is not kept. That can only happen here on a very busy machine.
        for attempt in range(5):
            count.clear()
            with self.peer(keep) as (port, _):
                self.assertEqual(self.client("keep", f"http://127.0.0.1:{port}/"), ["done"] * 3)
            if len(count) == 1:
                return
        self.fail("no connection was reused")

    # http3-x5
    def trailers(self, prefix, status, data, section):
        """Frame sequences for both protocols. section(fields, last) and data() build one."""
        head = section(status)
        sized = section(status + literal(prefix, (b"content-length", b"5")))
        check = literal(prefix, (b"x-check", b"1"))
        return [
            ("plain", [head, data(b"early")], "ok early"),
            ("trailers", [head, data(b"early"), section(check)], "ok early"),
            ("sized", [sized, data(b"ear"), data(b"ly"), section(check)], "ok early"),
            ("without body", [head, section(check)], "ok "),
            ("wrong size", [sized, data(b"earl"), section(check)], "error "),
            ("data after them", [head, data(b"early"), section(check), data(b"!")], "error "),
            ("twice", [head, data(b"early"), section(check), section(check)], "error "),
            ("status", [head, data(b"early"), section(status)], "error "),
            ("length", [head, data(b"early"), section(literal(prefix, (b"content-length", b"5")))], "error "),
            ("uppercase", [head, data(b"early"), section(literal(prefix, (b"X-Check", b"1")))], "error "),
        ]

    def test_http2_trailers(self):
        cases = self.trailers(0, b"\x88", lambda part: [0, 0, 1, part], lambda block: [1, 4, 1, block])
        # END_STREAM on the first of several closing frames is no end.
        wire = [(name, b"".join(h2(k, f | (i == len(parts) - 1), n, d)
                                for i, (k, f, n, d) in enumerate(parts)), want)
                for name, parts, want in cases]
        check = literal(0, (b"x-check", b"1"))
        start = h2(1, 4, 1, b"\x88") + h2(0, 0, 1, b"early")
        wire += [
            ("open stream", start + h2(1, 4, 1, check), "error "),
            ("continued", start + h2(1, 1, 1, check[:4]) + h2(9, 4, 1, check[4:]), "ok early"),
            ("empty", start + h2(1, 5, 1, b""), "ok early"),
            ("cut short", start + h2(1, 5, 1, check)[:-1], "error "),
        ]
        def answer(conn):
            conn.recv(65536)
            conn.sendall(h2(4, 0, 0, b"") + reply)
            conn.shutdown(socket.SHUT_WR)
            while conn.recv(4096):
                pass
        with self.peer(answer) as (port, _):
            for name, reply, want in wire:
                for mode in "send", "poll":
                    with self.subTest(name=name, mode=mode):
                        out, = self.client(mode, f"http://localhost:{port}/", "HTTP/2")
                        self.assertTrue(out == want or want == "error " and out.startswith(want), out)

    def test_http3_trailers(self):
        cases = self.trailers(0x20, b"\xd9", lambda part: h3(0, part), lambda block: h3(1, b"\0\0" + block))
        wire = [(name, b"".join(parts), want) for name, parts, want in cases]
        plain = b"".join(cases[1][1])
        wire += [
            ("unknown frame", plain + h3(0x21, b"grease"), "ok early"),
            ("empty", b"".join(cases[0][1]) + h3(1, b"\0\0"), "ok early"),
            ("cut short", plain[:-1], "error "),
            ("settings", plain + h3(4, b""), "error "),
        ]
        with subprocess.Popen([self.binary, "serve"], cwd=self.work) as server:
            try:
                self.settle((self.work / "port").exists)
                port = int((self.work / "port").read_text())
                for name, reply, want in wire:
                    with self.subTest(name=name):
                        out, = self.client("send", f"https://localhost:{port}/", "HTTP/3",
                                           base64.b64encode(reply).decode())
                        self.assertTrue(out == want or want == "error " and out.startswith(want), out)
            finally:
                server.kill()


if __name__ == "__main__":
    unittest.main(verbosity=2)
