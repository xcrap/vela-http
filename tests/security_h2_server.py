"""HTTP/2 peers that do not read, grant no credit or send cheap frames.

One client must never hold up another. Every attack here runs next to an
ordinary request on the same listener, and every limit has a test for the
client that stays within it.
"""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import runpy
import select
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest

if Path(sys.path[0]).resolve() == Path(__file__).resolve().parent:
    sys.path.pop(0)

PACKAGE = Path(__file__).resolve().parents[1]
ROOT = PACKAGE.parents[1]
LOCAL = "127.0.0.1"
TOOLS = runpy.run_path(str(Path(__file__).with_name("modern.py")))
# The supervisor used to wait 5 s per frame, whatever the write timeout. A
# request that finds a free worker needs a few milliseconds.
PROMPT = 3.0

PROGRAM = r'''
import http

fn pattern(size: u64, from: u64) -> u8[] {
    data = heap(size)
    for i in 0..size { data[i] = (from + i) * 7 % 251 }
    return move data
}

fn send(req: string, status: u64, size: u64) -> Result {
    data = pattern(size, 0)
    return http.respondBytes(req, status, "", data)
}

fn parts(req: string) -> Result {
    http.start(req, 200, "")?
    for i in 0..40 {
        part = pattern(16384, i * 16384)
        http.chunkBytes(req, part)?
    }
    return http.finish(req)
}

fn size(req: string) -> Result {
    count = 0
    reading = true
    while reading {
        part = http.bodyChunk(req)?
        reading = part.len != 0
        count = count + part.len
    }
    return http.respond(req, 200, "", text(count))
}

fn handle(req: string) -> Result {
    path = http.target(req)?
    if path == "/small" { return send(req, 200, 5000) }
    if path == "/medium" { return send(req, 200, 200000) }
    if path == "/big" { return send(req, 200, 8000000) }
    if path == "/parts" { return parts(req) }
    if path == "/size" { return size(req) }
    if path == "/deny" { return send(req, 403, 5000) }
    if path == "/name" { return http.respond(req, 200, "", http.header(req, "x-name")?) }
    if path == "/stats" { return http.respond(req, 200, "", http.metrics(req)?) }
    return http.respond(req, 200, "", "ok")
}

fn number(value: string) -> u64 {
    n = 0
    for c in value { n = n * 10 + c - '0' }
    return n
}

fn main() {
    server = ""
    if arg(5) == "" { server = http.listenConcurrent("", 0)? }
    else { server = http.listenTls("", 0, arg(5), arg(6))? }
    http.writeTimeout(server, number(arg(2)))?
    http.idleTimeout(server, 30000)?
    http.readTimeout(server, 30000)?
    http.drainTimeout(server, 20000)?
    if arg(3) == "stream" { http.streaming(server, true)? }
    http.drainOnSignal(server, true)?
    writeFile(arg(1), http.port(server)?)?
    http.run(server, 4, number(arg(4)), handle)?
}
'''

HEADERS, PRIORITY, RESET, SETTINGS, PING, GOAWAY, WINDOW, CONTINUATION = 1, 2, 3, 4, 6, 7, 8, 9
CALM, CANCEL = 11, 8
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def frame(kind, flags=0, stream=0, payload=b""):
    return len(payload).to_bytes(3, "big") + bytes((kind, flags)) + stream.to_bytes(4, "big") + payload


def pattern(size):
    unit = bytes(i * 7 % 251 for i in range(251))
    return (unit * (size // 251 + 1))[:size]


def text(value):
    # An HPACK string without Huffman coding.
    if len(value) < 127:
        return bytes([len(value)]) + value
    rest, out = len(value) - 127, b"\x7f"
    while rest >= 128:
        out, rest = out + bytes([rest % 128 + 128]), rest // 128
    return out + bytes([rest]) + value


def field(name, value):
    return b"\0" + text(name) + text(value)


class Closed(Exception):
    pass


class Peer:
    """A raw HTTP/2 client that keeps full control of credit and reads."""

    def __init__(self, server, window=None, small=False):
        sock = socket.socket()
        if small:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        sock.settimeout(20)
        sock.connect((LOCAL, server.port))
        self.tls = server.context is not None
        if self.tls:
            context = ssl.create_default_context(cafile=str(server.ca))
            context.set_alpn_protocols(["h2"])
            sock = context.wrap_socket(sock, server_hostname="localhost")
        self.sock = sock
        self.buffer = bytearray()
        self.goaway = None
        self.seen = []
        self.before_read = lambda: 65536
        settings = b"" if window is None else b"\x00\x04" + window.to_bytes(4, "big")
        self.send(PREFACE + frame(SETTINGS, payload=settings))

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.sock.close()

    def send(self, data):
        self.sock.sendall(data)

    def get(self, stream, path=b"/", method=b"\x82", extra=b"", end=True):
        scheme = b"\x87" if self.tls else b"\x86"
        block = method + scheme + b"\x04" + text(path) + b"\x01" + text(b"localhost") + extra
        self.send(frame(HEADERS, 5 if end else 4, stream, block))

    def fill(self, count):
        while len(self.buffer) < count:
            try:
                data = self.sock.recv(self.before_read())
            except (ConnectionError, ssl.SSLError):
                data = b""
            if not data:
                raise Closed(self.goaway)
            self.buffer += data

    def read(self):
        self.fill(9)
        size = int.from_bytes(self.buffer[:3], "big")
        self.fill(9 + size)
        kind, flags = self.buffer[3], self.buffer[4]
        stream = int.from_bytes(self.buffer[5:9], "big")
        payload = bytes(self.buffer[9:9 + size])
        del self.buffer[:9 + size]
        if kind == GOAWAY:
            self.goaway = int.from_bytes(payload[4:8], "big")
        return kind, flags, stream, payload

    def until_closed(self):
        """Read to the end and return the GOAWAY code, if one arrived."""
        try:
            while True:
                self.read()
        except Closed:
            return self.goaway

    def response(self, stream, credit=True):
        """Return the header block and body of one stream."""
        head, body = None, bytearray()
        while True:
            kind, flags, number, payload = self.read()
            if number == stream and kind == RESET:
                raise AssertionError(f"stream {stream} reset with {payload!r}")
            if kind == 0 and payload and credit:
                more = len(payload).to_bytes(4, "big")
                self.send(frame(WINDOW, 0, 0, more) + frame(WINDOW, 0, number, more))
            if number != stream:
                continue
            if kind == HEADERS and head is None:
                head = payload
            if kind == 0:
                body += payload
            if kind in (0, HEADERS) and flags & 1:
                return head, bytes(body)

    def bodies(self, *streams):
        """Collect complete bodies, starting with frames ping() put aside."""
        found, open_streams = {stream: bytearray() for stream in streams}, set(streams)
        while open_streams:
            kind, flags, stream, payload = self.seen.pop(0) if self.seen else self.read()
            if kind == RESET:
                raise AssertionError(f"stream {stream} reset with {payload!r}")
            if kind == 0:
                found[stream] += payload
                if flags & 1:
                    open_streams.remove(stream)
        return {stream: bytes(body) for stream, body in found.items()}

    def ping(self, mark=b"are-you?"):
        """Wait for the reply and keep the other frames in self.seen."""
        self.send(frame(PING, payload=mark))
        while True:
            got = self.read()
            if got == (PING, 1, 0, mark):
                return
            self.seen.append(got)


class Server:
    def __init__(self, process, port, ca):
        self.process, self.port, self.ca, self.context = process, port, ca, None
        if ca:
            self.context = ssl.create_default_context(cafile=str(ca))
            self.context.set_alpn_protocols(["http/1.1"])

    def get(self, path="/", timeout=20):
        """One HTTP/1.1 request on a fresh connection, with its duration."""
        started = time.monotonic()
        with socket.create_connection((LOCAL, self.port), timeout=timeout) as sock:
            if self.context:
                sock = self.context.wrap_socket(sock, server_hostname="localhost")
            with sock:
                sock.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode())
                reply = b""
                while True:
                    part = sock.recv(65536)
                    if not part:
                        break
                    reply += part
        head, _, body = reply.partition(b"\r\n\r\n")
        return time.monotonic() - started, head.split(b"\r\n")[0], body

    def active(self):
        return json.loads(self.get("/stats")[2])["active"]

    def cpu(self):
        """CPU seconds used by the supervisor alone."""
        if sys.platform == "linux":
            fields = Path(f"/proc/{self.process.pid}/stat").read_text().rsplit(")", 1)[1].split()
            return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")
        clock = subprocess.check_output(["ps", "-o", "time=", "-p", str(self.process.pid)], text=True)
        minutes, seconds = clock.strip().rsplit(":", 1)
        return int(minutes.rsplit(":", 1)[-1]) * 60 + float(seconds)


class SecurityH2Server(unittest.TestCase):
    marker = TOOLS["Modern"].marker

    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = Path(temp.name)
        source = cls.work / "main.vel"
        source.write_text(PROGRAM)
        cls.binary = cls.work / "server"
        subprocess.run([ROOT / "vela", "build", source, "-o", cls.binary], check=True,
                       stdout=subprocess.PIPE, timeout=600)
        cls.openssl = next(TOOLS["tools"]("openssl"), None)
        if cls.openssl:
            TOOLS["certificates"](cls.openssl, cls.work)

    @contextmanager
    def server(self, tls=False, write=1000, mode="buffer", limit=0, status=0):
        if tls and not self.openssl:
            self.skipTest("OpenSSL unavailable")
        if tls and not ssl.HAS_TLSv1_3:
            self.skipTest("this Python has no TLS 1.3")
        with tempfile.TemporaryDirectory(dir=self.work) as name:
            port = Path(name) / "port"
            args = [self.binary, port, str(write), mode, str(limit)]
            if tls:
                args += [self.work / "server.pem", self.work / "server.key"]
            process = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                number = self.marker(port, process)
                yield Server(process, int(number), self.work / "ca.pem" if tls else None)
                if process.poll() is None:
                    process.send_signal(signal.SIGTERM)
                _, errors = process.communicate(timeout=30)
                self.assertEqual(process.returncode, status, errors)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate()

    def prompt(self, server, busy, seconds=25):
        """Ordinary requests must stay quick until busy() turns false."""
        until = time.monotonic() + seconds
        worst = 0
        while True:
            going = busy()
            took, status, body = server.get()
            worst = max(worst, took)
            self.assertEqual((status, body), (b"HTTP/1.1 200 OK", b"ok"))
            self.assertLess(took, PROMPT, "another client had to wait")
            if not going:
                return worst
            self.assertLess(time.monotonic(), until, "the peer is still connected")

    # Peers that never read.

    def unread_flood(self, tls, data):
        with self.server(tls) as server, Peer(server, small=True) as peer:
            closed = threading.Event()

            def flood():
                try:
                    for _ in range(4000):
                        peer.send(data)
                except OSError:
                    closed.set()

            thread = threading.Thread(target=flood, daemon=True)
            thread.start()

            def pending():
                if closed.is_set():
                    return False
                if thread.is_alive():
                    return True
                # Linux can buffer all writes and queue the server's FIN
                # behind unread TLS records. Keep the peer unread until
                # the listener reports only the metrics connection.
                return json.loads(server.get("/stats")[2])["connections"] != 1

            self.prompt(server, pending)
            if not closed.is_set():
                self.assertIn(peer.until_closed(), (None, CALM))
            thread.join(10)

    def test_unread_ping_flood(self):
        self.unread_flood(False, frame(PING, payload=b"pingpong") * 100)

    def test_unread_settings_flood(self):
        self.unread_flood(False, frame(SETTINGS) * 200)

    def test_unread_ping_flood_over_tls(self):
        self.unread_flood(True, frame(PING, payload=b"pingpong") * 100)

    def test_unread_responses_hold_up_nobody(self):
        for tls in (False, True):
            # Over TLS the relay can take the last bytes, which leaves an idle
            # connection. So this peer leaves by itself, before any timeout.
            with self.subTest(tls=tls), self.server(tls, write=6000 if tls else 1000) as server, \
                    Peer(server, window=2**31 - 1, small=True) as peer:
                peer.send(frame(WINDOW, payload=(2**31 - 1 - 65535).to_bytes(4, "big")))
                for stream in (1, 3, 5):
                    peer.get(stream, b"/big")
                started = time.monotonic()

                def busy():
                    if tls:
                        return time.monotonic() - started < 3
                    try:
                        peer.send(frame(PING, payload=b"stillup?"))
                    except OSError:
                        return False
                    return True

                self.prompt(server, busy)

    def test_slow_reader_gets_the_whole_body(self):
        for tls in (False, True):
            with self.subTest(tls=tls), self.server(tls, write=5000) as server, Peer(server, window=2**30, small=True) as peer:
                reads, waits = [], []

                def slowly():
                    time.sleep(0.02)
                    reads.append(1)
                    if len(reads) % 20 == 0:
                        waits.append(server.get()[0])
                    return 16384

                peer.before_read = slowly
                peer.send(frame(WINDOW, payload=(2**30).to_bytes(4, "big")))
                peer.get(1, b"/parts")
                _, body = peer.response(1, credit=False)
                self.assertTrue(body == pattern(40 * 16384))
                self.assertLess(max(waits), PROMPT)

    # Peers that read but grant no flow-control credit.

    def test_zero_window_releases_every_worker(self):
        for tls in (False, True):
            with self.subTest(tls=tls), self.server(tls) as server, Peer(server, window=0) as peer:
                streams = [1, 3, 5, 7, 9]
                for stream in streams:
                    peer.get(stream, b"/small")
                started, reset = time.monotonic(), {}
                self.prompt(server, lambda: time.monotonic() - started < 2)
                while len(reset) < len(streams):
                    kind, _, stream, payload = peer.read()
                    if kind == RESET:
                        reset[stream] = int.from_bytes(payload, "big")
                self.assertEqual(reset, dict.fromkeys(streams, CANCEL))
                self.assertGreaterEqual(json.loads(server.get("/stats")[2])["timeouts"], len(streams))
                # Only the streams end. The connection still works.
                peer.ping()
                peer.get(11)
                peer.send(frame(WINDOW, 0, 11, (10).to_bytes(4, "big")))
                self.assertEqual(peer.response(11, credit=False)[1], b"ok")

    def test_paused_downloads_release_every_worker(self):
        # An ordinary client does this by pausing four downloads.
        for tls in (False, True):
            with self.subTest(tls=tls), self.server(tls) as server, Peer(server) as peer:
                streams = {1, 3, 5, 7}
                for stream in sorted(streams):
                    peer.get(stream, b"/big")
                reset = set()
                while reset != streams:
                    kind, _, stream, _ = peer.read()
                    if kind == RESET:
                        reset.add(stream)
                self.prompt(server, lambda: False)
                peer.ping()

    def test_credit_granted_in_time_completes_the_body(self):
        # The worker of the small reply has exited by the time credit arrives.
        for tls in (False, True):
            with self.subTest(tls=tls), self.server(tls, write=20000) as server, Peer(server, window=0) as peer:
                peer.get(1, b"/small")
                peer.get(3, b"/medium")
                until = time.monotonic() + 15
                # This request and the medium download are in a handler.
                while server.active() > 2:
                    self.assertLess(time.monotonic(), until, "a finished worker was never collected")
                for credit in (1, 1000, 2**20):
                    peer.send(frame(WINDOW, 0, 1, credit.to_bytes(4, "big")))
                    peer.ping()
                peer.send(frame(WINDOW, 0, 3, (2**20).to_bytes(4, "big")))
                peer.send(frame(WINDOW, 0, 0, (2**20).to_bytes(4, "big")))
                self.assertTrue(peer.bodies(1, 3) == {1: pattern(5000), 3: pattern(200000)})

    def test_settings_can_grant_the_credit(self):
        with self.server(write=20000) as server, Peer(server, window=0) as peer:
            for stream in (1, 3, 5):
                peer.get(stream, b"/small")
            until = time.monotonic() + 15
            while server.active() > 1:
                self.assertLess(time.monotonic(), until, "a finished worker was never collected")
            peer.send(frame(SETTINGS, payload=b"\x00\x04" + (65535).to_bytes(4, "big")))
            self.assertTrue(peer.bodies(1, 3, 5) == dict.fromkeys((1, 3, 5), pattern(5000)))

    def test_shutdown_waits_for_a_reply_without_a_worker(self):
        # The listener stops after one request, whose worker exits at once.
        with self.server(write=15000, limit=1) as server, Peer(server, window=0) as peer:
            peer.get(1, b"/small")
            peer.ping()
            # The ping was answered after the request was accepted, so the
            # listener refuses new connections from here on.
            try:
                self.assertNotIn(b"200", server.get()[1])
            except OSError:
                pass
            for _ in range(20):
                peer.ping()
            peer.send(frame(WINDOW, 0, 1, (5000).to_bytes(4, "big")))
            self.assertTrue(peer.bodies(1) == {1: pattern(5000)})
            server.process.wait(timeout=10)

    # Cheap frames.

    def test_control_frame_floods_end_the_connection(self):
        opened = b"\x83\x86\x84\x01" + text(b"localhost")
        floods = {
            "ping": frame(PING, payload=b"pingpong"),
            "settings": frame(SETTINGS),
            "priority": frame(PRIORITY, 0, 1, bytes(5)),
            "unknown": frame(200),
            "credit": frame(WINDOW, payload=(1).to_bytes(4, "big")),
            "empty data": frame(0, 0, 1),
            "continuation": frame(CONTINUATION, 0, 3),
        }
        with self.server() as server:
            for name, data in floods.items():
                with self.subTest(name), Peer(server) as peer:
                    peer.send(frame(HEADERS, 4, 1, opened))
                    if name == "continuation":
                        peer.send(frame(HEADERS, 0, 3, opened))
                    marker = b"" if name == "continuation" else frame(PING, payload=b"finished")

                    def flood():
                        try:
                            peer.send(data * 5000 + marker)
                        except OSError:
                            pass

                    thread = threading.Thread(target=flood, daemon=True)
                    thread.start()
                    code = None
                    try:
                        while code is None:
                            kind, flags, _, payload = peer.read()
                            self.assertNotEqual((kind, payload), (PING, b"finished"), "5000 frames were served")
                            if kind == GOAWAY:
                                code = peer.goaway
                    except Closed:
                        pass  # a reset can overtake the GOAWAY
                    self.assertIn(code, (None, CALM))
                    thread.join(10)
            self.prompt(server, lambda: False)

    def test_repeated_resets_end_the_connection(self):
        with self.server() as server, Peer(server) as peer:
            block = b"\x83\x86\x84\x01" + text(b"localhost")

            def flood():
                try:
                    for i in range(4000):
                        peer.send(frame(HEADERS, 4, 2 * i + 1, block) +
                                  frame(RESET, 0, 2 * i + 1, CANCEL.to_bytes(4, "big")))
                    peer.send(frame(PING, payload=b"finished"))
                except OSError:
                    pass

            thread = threading.Thread(target=flood, daemon=True)
            thread.start()
            try:
                while True:
                    self.assertNotEqual(peer.read()[3], b"finished", "4000 resets were served")
            except Closed:
                self.assertIn(peer.goaway, (None, CALM))
            thread.join(10)
            self.prompt(server, lambda: False)

    def test_ordinary_control_frames_are_answered(self):
        with self.server() as server, Peer(server) as peer:
            for i in range(400):
                peer.ping(i.to_bytes(8, "big"))
            for i in range(100):
                peer.get(2 * i + 1)
                peer.send(frame(RESET, 0, 2 * i + 1, CANCEL.to_bytes(4, "big")))
            peer.send(frame(200) + frame(PRIORITY, 0, 1, bytes(5)) + frame(SETTINGS))
            peer.ping()
            peer.get(1001)
            self.assertEqual(peer.response(1001)[1], b"ok")

    def test_large_download_with_many_window_updates(self):
        # Credit for every 2 KiB, on the stream and the connection: 8000 frames.
        with self.server(write=30000) as server, Peer(server) as peer:
            peer.get(1, b"/big")
            body, owed = bytearray(), 0
            while True:
                kind, flags, _, payload = peer.read()
                self.assertNotIn(kind, (RESET, GOAWAY))
                if kind != 0:
                    continue
                body += payload
                if flags & 1:
                    break
                owed += len(payload)
                credit = (2048).to_bytes(4, "big")
                peer.send((frame(WINDOW, 0, 0, credit) + frame(WINDOW, 0, 1, credit)) * (owed // 2048))
                owed %= 2048
            self.assertTrue(body == pattern(8000000))

    # Uploads.

    def upload(self, peer, stream, path, body, piece=16384):
        """Send a body within the credit the server grants."""
        peer.get(stream, path, method=b"\x83", end=False)
        credit = [self.credit, 65535]
        sent = 0
        status = None
        reply = b""
        while True:
            while sent < len(body) and status is None and min(credit) > 0:
                n = min(piece, len(body) - sent, *credit)
                last = sent + n == len(body)
                peer.send(frame(0, 1 if last else 0, stream, body[sent:sent + n]))
                sent += n
                credit = [value - n for value in credit]
                if select.select([peer.sock], [], [], 0)[0]:
                    break
            kind, flags, number, payload = peer.read()
            if kind == WINDOW:
                credit[1 if number else 0] += int.from_bytes(payload, "big") if number in (0, stream) else 0
            if kind == RESET and number == stream:
                self.fail(f"upload reset with {payload!r}")
            if number == stream and kind == HEADERS:
                status = payload
            if number == stream and kind == 0:
                reply += payload
            if number == stream and kind in (0, HEADERS) and flags & 1:
                self.credit = credit[0]
                return reply

    def test_uploads_keep_their_credit(self):
        # A handler that answers without reading must not use up the
        # connection's credit, and its reply must survive the late input.
        with self.server(mode="stream", write=10000) as server, Peer(server) as peer:
            self.credit = 65535
            for i in range(8):
                self.assertTrue(self.upload(peer, 2 * i + 1, b"/deny", bytes(60000)) == pattern(5000))
            self.assertEqual(self.upload(peer, 101, b"/size", bytes(300000)), b"300000")

    def test_small_upload_frames(self):
        for mode in ("stream", "buffer"):
            path = b"/size" if mode == "stream" else b"/"
            with self.subTest(mode), self.server(mode=mode, write=10000) as server, Peer(server) as peer:
                self.credit = 65535
                reply = self.upload(peer, 1, path, bytes(90000), piece=20)
                self.assertEqual(reply, b"90000" if mode == "stream" else b"ok")

    # Header compression.

    def test_header_block_with_thousands_of_insertions(self):
        # Two bytes per field: an indexed name, no value, added to the table.
        block = b"\x40\x01a\x00" + b"\x7e\x00" * 16000
        with self.server() as server:
            before = server.cpu()
            for _ in range(20):
                with Peer(server) as peer:
                    parts = [block[i:i + 16384] for i in range(0, len(block), 16384)]
                    try:
                        peer.send(frame(HEADERS, 1, 1, parts[0]) +
                                  frame(CONTINUATION, 4, 1, parts[1]) + frame(PING, payload=b"finished"))
                        while True:
                            self.assertNotEqual(peer.read()[3], b"finished", "the connection continued")
                    except (Closed, ConnectionError):
                        self.assertIn(peer.goaway, (None, CALM))
            # The old decoder took 12 ms or more for each block.
            self.assertLess(server.cpu() - before, 0.15)
            self.prompt(server, lambda: False)

    def test_long_huffman_strings_are_cheap(self):
        # 14 KiB of eight-bit codes in a header that is refused with 431.
        block = b"\x82\x86\x84\x01" + text(b"localhost") + b"\0" + text(b"x-long")
        coded = b"\xfc" * 14000
        size, n = b"\xff", len(coded) - 127
        while n >= 128:
            size, n = size + bytes([n % 128 + 128]), n // 128
        block += size + bytes([n]) + coded
        with self.server() as server, Peer(server) as peer:
            before = server.cpu()
            for i in range(500):
                peer.send(frame(HEADERS, 5, 2 * i + 1, block))
                head, _ = peer.response(2 * i + 1)
                self.assertIn(b"431", head)
            used = server.cpu() - before
            self.assertLess(used, 0.35)

    def test_header_list_over_the_limit_keeps_the_connection(self):
        with self.server() as server, Peer(server) as peer:
            peer.get(1, extra=field(b"x-large", b"a" * 9000))
            self.assertIn(b"431", peer.response(1)[0])
            peer.get(3, extra=b"".join(field(b"x-%d" % i, b"") for i in range(150)))
            self.assertIn(b"431", peer.response(3)[0])
            peer.get(5, b"/name", extra=field(b"x-name", b"Pico"))
            self.assertEqual(peer.response(5)[1], b"Pico")
            # Far beyond the limit there is no reply, only the end.
            peer.get(7, extra=b"".join(field(b"x-%d" % i, b"") for i in range(1000)))
            self.assertIn(peer.until_closed(), (None, CALM))
            self.prompt(server, lambda: False)

    def test_dynamic_table_across_requests(self):
        with self.server() as server, Peer(server) as peer:
            # Insert the authority and two names, then use only their indexes.
            start = b"\x82\x86\x04\x05/name"
            first = start + b"\x41" + text(b"localhost") + b"\x40" + text(b"x-name") + text(b"Pico")
            peer.send(frame(HEADERS, 5, 1, first))
            self.assertEqual(peer.response(1)[1], b"Pico")
            peer.send(frame(HEADERS, 5, 3, start + b"\xbf\xbe"))
            self.assertEqual(peer.response(3)[1], b"Pico")
            # An indexed name with a new value becomes the newest entry.
            peer.send(frame(HEADERS, 5, 5, start + b"\xbf\x7e" + text(b"Lemur")))
            self.assertEqual(peer.response(5)[1], b"Lemur")
            peer.send(frame(HEADERS, 5, 7, start + b"\xc0\xbf"))
            self.assertEqual(peer.response(7)[1], b"Pico")
            # Filling the table evicts them. Their indexes then name others.
            fill = b"".join(b"\x40" + text(b"x-%02d" % i) + text(b"v" * 60) for i in range(45))
            peer.send(frame(HEADERS, 5, 9, start + b"\x01" + text(b"localhost") + fill))
            self.assertEqual(peer.response(9)[1], b"")
            peer.send(frame(HEADERS, 5, 11, start + b"\x01" + text(b"localhost") + b"\x40" +
                            text(b"x-name") + text(b"again")))
            self.assertEqual(peer.response(11)[1], b"again")
            # Shrinking to zero empties the table, so index 62 is invalid.
            peer.send(frame(HEADERS, 5, 13, b"\x20" + start + b"\x01" + text(b"localhost") + b"\xbe"))
            self.assertIn(peer.until_closed(), (None, 9))


if __name__ == "__main__":
    unittest.main(verbosity=2)
