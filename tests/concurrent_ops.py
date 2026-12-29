"""Loopback tests for Vela's server controls and streaming request API."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import errno
import json
import os
from pathlib import Path
import runpy
import shutil
import signal
import select
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest

# This directory also contains a script called http.py.
if Path(sys.path[0]).resolve() == Path(__file__).resolve().parent:
    sys.path.pop(0)
import http.client

ROOT = Path(__file__).resolve().parents[3]
LOCAL = "127.0.0.1"
H2 = runpy.run_path(str(Path(__file__).with_name("h2_pure.py")))
TOOLS = runpy.run_path(str(Path(__file__).with_name("modern.py")))
PROGRAM = r'''
import http

fn upload(req: string, path: string) -> Result {
    bad = http.bodyBytes(req)
    if bad.ok { return failure("body mode changed") }
    if path == "/duplex" { http.start(req, 200, "")? }
    count = 0
    reading = true
    while reading {
        part = http.bodyChunk(req)?
        if part.len > 65536 { return failure("oversized chunk") }
        if part.len == 0 {
            reading = false
        } else {
            if path == "/duplex" { http.chunkBytes(req, part)? }
            if path == "/marked" && count == 0 { writeFile(arg(1) + ".part", text(part.len))? }
            count = count + part.len
        }
    }
    if path == "/duplex" { return http.finish(req) }
    if path == "/trailers" {
        return http.respond(req, 200, "", http.findHeader(http.trailers(req)?, "X-End")?)
    }
    return http.respond(req, 200, "", text(count))
}

fn onMessage(ws: string) -> Result {
    nested = http.listenConcurrent("", 0)
    if nested.ok { return failure("listener escaped the callback") }
    data = http.wsRead(ws)?
    return http.wsQueue(ws, data)
}

fn handle(req: string) -> Result {
    target = http.target(req)?
    if target == "/chat" {
        socket = http.wsUpgrade(req, 5000)?
        return http.wsHandoff(socket, onMessage)
    }
    if target == "/worker" {
        socket = http.wsUpgrade(req, 5000)?
        message = http.wsReadBlob(socket)?
        if message.len != 0 { http.wsSendBytes(socket, message)? }
        return http.wsAbort(socket)
    }
    if target == "/stop" {
        http.shutdown(req)?
        return http.respond(req, 200, "", "bye")
    }
    if target == "/reload" {
        update = http.reloadTLS(req)
        if !update.ok { return http.respond(req, 409, "", "rejected") }
        return http.respond(req, 200, "", "reloaded")
    }
    if target == "/cert" {
        leaf = http.clientCertificate(req)?
        return http.respondBytes(req, 200, "", leaf)
    }
    if target == "/returned" {
        http.respond(req, 200, "", "first")?
        readFile(arg(1) + ".gate")?
        return success("")
    }
    if target == "/stats" {
        fields = http.addHeader("", "X-Peer", http.peer(req)?)?
        headers = http.addHeader(fields, "X-Trace", http.trace(req)?)?
        return http.respond(req, 200, headers, http.metrics(req)?)
    }
    if target == "/asset" { return http.headLength(req, 200, "", 1099511627776) }
    if target == "/deny" { return http.respond(req, 403, "", "denied") }
    if target == "/fail" { return failure("private") }
    if target == "/buffer" {
        unavailable = http.bodyChunk(req)
        if unavailable.ok { return failure("body mode changed") }
        body = http.bodyBytes(req)?
        return http.respondBytes(req, 200, "", body)
    }
    return upload(req, target)
}

fn listen() -> Result {
    if arg(2) == "tls" { return http.listenTls("", 0, arg(3), arg(4)) }
    return http.listenConcurrent("", 0)
}

fn main() {
    server = listen()?
    small = http.maxHeaders(server, 511)
    timeout = http.readTimeout(server, 0)
    tooMany = http.maxConnections(server, 4097)
    invalid = http.maxBody(server, 16777217)
    if small.ok || timeout.ok || tooMany.ok || invalid.ok { fail("ignored invalid limits") }
    if arg(2) == "streams" { http.maxStreams(server, 1)? }
    if arg(2) == "decimal" { http.configure(server, "maxStreams", "00032")? }
    noStreams = http.maxStreams(server, 0)
    tooManyStreams = http.maxStreams(server, 33)
    malformed = http.configure(server, "maxStreams", "+1")
    overflow = http.configure(server, "readTimeout", "18446744073709551617")
    if noStreams.ok || tooManyStreams.ok || malformed.ok || overflow.ok { fail("listener settings") }
    if arg(2) == "tls" {
        http.maxStreams(server, 1)?
        http.clientCA(server, arg(5))?
    }
    http.drainOnSignal(server, true)?
    http.drainTimeout(server, 10000)?
    http.writeTimeout(server, 5000)?
    http.idleTimeout(server, 15000)?
    http.maxHeaders(server, 4096)?
    if arg(2) == "churn" {
        writeFile(arg(1), http.port(server)?)?
        http.run(server, 32, 0, handle)?
        return
    }
    http.maxConnections(server, 12)?
    if arg(2) != "buffer" {
        http.streaming(server, true)?
        http.maxBody(server, 33554432)?
        disabled = http.streaming(server, false)
        if disabled.ok { fail("unsafe buffer limit") }
    }
    if arg(2) == "limits" {
        http.readTimeout(server, 500)?
        http.maxBody(server, 6)?
    }
    if arg(2) == "slow" { http.readTimeout(server, 400)? }
    if arg(2) == "single" { http.maxConnections(server, 1)? }
    if arg(2) == "relay" { http.drainTimeout(server, 1000)? }
    if arg(2) == "deadline" {
        http.readTimeout(server, 60000)?
        http.drainTimeout(server, 200)?
    }
    writeFile(arg(1), http.port(server)?)?
    if arg(2) == "deadline" {
        result = http.run(server, 4, 0, handle)
        if result.ok || !contains(result.error, "shutdown deadline") { fail("missing drain deadline") }
        return
    }
    http.run(server, 4, 0, handle)?
    if arg(2) == "restart" {
        other = listen()?
        http.drainOnSignal(other, true)?
        writeFile(arg(1) + ".next", http.port(other)?)?
        http.run(other, 1, 0, handle)?
    }
}
'''


class ServerOps(unittest.TestCase):
    marker = TOOLS["Modern"].marker

    @classmethod
    def setUpClass(cls):
        cls.curl, cls.http3 = TOOLS["find_curl"]()
        cls.openssl = next(TOOLS["tools"]("openssl"), None)
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = Path(temp.name)
        source = cls.work / "main.vel"
        source.write_text(PROGRAM)
        cls.binary = cls.work / "ops"
        subprocess.run([ROOT / "vela", "build", source, "-o", cls.binary],
                       check=True, stdout=subprocess.PIPE, timeout=300)

    @contextmanager
    def server(self, mode="stream"):
        with tempfile.TemporaryDirectory(dir=self.work) as name:
            path = Path(name) / "port"
            self.chunk_marker = path.with_name("port.part")
            self.next_port = path.with_name("port.next")
            args = [self.binary, path, mode]
            if mode == "tls":
                args.extend(self.work / name for name in ("server.pem", "server.key", "ca.pem"))
            with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
                try:
                    self.port = int(self.marker(path, process))
                    yield process
                    if process.poll() is None:
                        process.send_signal(signal.SIGTERM)
                    output, err = process.communicate(timeout=14)
                    self.assertEqual((process.returncode, output), (0, b""), err)
                finally:
                    if process.poll() is None:
                        process.kill()

    def request(self, path, data=None, expected=200, context=None):
        if context:
            conn = http.client.HTTPSConnection(LOCAL, self.port, context=context, timeout=8)
        else:
            conn = http.client.HTTPConnection(LOCAL, self.port, timeout=8)
        try:
            conn.request("GET" if data is None else "POST", path, data)
            reply = conn.getresponse()
            body = reply.read()
            self.assertEqual(reply.status, expected, body[:100])
            return reply.headers, body
        finally:
            conn.close()

    def raw(self, request):
        sock = socket.create_connection((LOCAL, self.port), timeout=5)
        self.addCleanup(sock.close)
        sock.sendall(request)
        return sock

    def test_streaming_keepalive_and_asset_head(self):
        with self.server():
            conn = http.client.HTTPConnection(LOCAL, self.port, timeout=5)
            self.addCleanup(conn.close)
            conn.request("HEAD", "/asset")
            reply = conn.getresponse()
            self.assertEqual((reply.status, reply.read()), (200, b""))
            self.assertEqual(reply.getheader("Content-Length"), "1099511627776")
            self.assertFalse(reply.will_close)
            conn.request("GET", "/stats")
            self.assertEqual(json.loads(conn.getresponse().read())["accepted"], 1)
            conn.close()

    def test_drain_keeps_early_reply_linger_bounded(self):
        # The handler initiates shutdown before consuming this upload. A
        # peer may read the entire response without closing its write half.
        # Its one-second idle linger must not become the server's 10s drain.
        with self.server() as proc:
            with self.raw(b"POST /stop HTTP/1.1\r\nHost: localhost\r\n"
                          b"Content-Length: 9\r\n\r\na") as sock:
                with http.client.HTTPResponse(sock) as reply:
                    reply.begin()
                    self.assertEqual((reply.status, reply.read()), (200, b"bye"))
                self.assertEqual(sock.recv(1), b"")
                self.assertEqual(proc.wait(timeout=4), 0)

    def test_drain_cancels_waiting_input(self):
        with self.server("deadline") as proc:
            sock = self.raw(b"POST /duplex HTTP/1.1\r\nHost: localhost\r\n"
                            b"Content-Length: 3\r\n\r\na")
            reply = http.client.HTTPResponse(sock)
            reply.begin()
            self.assertEqual(reply.read(1), b"a")
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=8)
            reply.close()
            sock.close()

    def test_stream_before_eof_and_sigint_drains_active_worker(self):
        with self.server() as proc:
            sock = self.raw(b"POST /duplex HTTP/1.1\r\nHost: localhost\r\n"
                            b"Content-Length: 7\r\n\r\n\x00\xffA")
            reply = http.client.HTTPResponse(sock)
            reply.begin()
            self.assertEqual(reply.status, 200)
            # The suffix is withheld until the handler echoes the prefix.
            self.assertEqual(reply.read(3), b"\x00\xffA")
            proc.send_signal(signal.SIGINT)
            sock.sendall(b"tail")
            self.assertEqual(reply.read(), b"tail")
            sock.close()
            proc.wait(timeout=12)

    def test_backpressure_and_admission_budget(self):
        with self.server():
            held = []
            for _ in range(4):
                sock = self.raw(b"POST /duplex HTTP/1.1\r\nHost: localhost\r\n"
                                b"Content-Length: 2\r\n\r\na")
                reply = http.client.HTTPResponse(sock)
                reply.begin()
                self.assertEqual(reply.read(1), b"a")
                held.append((sock, reply))
            pending = [self.raw(b"GET /stats HTTP/1.1\r\nHost: localhost\r\n\r\n")
                       for _ in range(5)]
            # With all four workers held, four more slots can queue. The one
            # extra request must get an immediate refusal in any arrival order.
            ready, _, _ = select.select(pending, [], [], 4)
            self.assertEqual(len(ready), 1)
            pending.remove(ready[0])
            refused = http.client.HTTPResponse(ready[0])
            refused.begin()
            self.assertEqual((refused.status, refused.read()), (503, b""))
            ready[0].close()
            for sock, reply in held:
                sock.sendall(b"b")
                self.assertEqual(reply.read(), b"b")
                sock.close()
            for sock in pending:
                reply = http.client.HTTPResponse(sock)
                reply.begin()
                self.assertEqual(reply.status, 200)
                self.assertGreaterEqual(json.loads(reply.read())["rejected"], 1)
                sock.close()

    def test_early_reply_and_abort_release_slots(self):
        with self.server():
            for _ in range(10):
                sock = self.raw(b"POST /deny HTTP/1.1\r\nHost: localhost\r\nContent-Length: 99\r\n\r\n")
                reply = http.client.HTTPResponse(sock)
                reply.begin()
                self.assertEqual((reply.status, reply.read()), (403, b"denied"))
                self.assertTrue(reply.will_close)
                sock.close()
            sock = self.raw(b"POST /size HTTP/1.1\r\nHost: localhost\r\nContent-Length: 99\r\n\r\nA")
            sock.close()
            self.assertEqual(self.request("/size", b"42")[1], b"2")

    def test_buffered_binary_and_metrics(self):
        with self.server("buffer"):
            data = b"\xff\x00binary" * 10000
            self.assertEqual(self.request("/buffer", data)[1], data)
            self.assertEqual(self.request("/fail", expected=500)[1], b"")
            self.request("/reload", expected=409)
            headers, metrics = self.request("/stats")
            self.assertEqual(headers["X-Peer"], LOCAL)
            self.assertTrue(headers["X-Trace"])
            counts = json.loads(metrics)
            self.assertEqual(counts["errors"], 1)
            self.assertEqual(counts["requests"], 4)
            self.assertGreaterEqual(counts["active"], 1)
            self.assertNotEqual(headers["X-Trace"], self.request("/stats")[0]["X-Trace"])
            self.assertEqual(self.request("/cert")[1], b"")

    def test_completed_fixed_replies_do_not_count_as_disconnects(self):
        # Hyper can release the body receiver as soon as Content-Length is
        # satisfied. Exercise zero, exact and split final frames under pressure.
        with self.server("buffer"):
            conn = http.client.HTTPConnection(LOCAL, self.port, timeout=8)
            try:
                for size in (0, 1, 65536, 65537, 196608, 196609) * 12:
                    data = b"x" * size
                    conn.request("POST", "/buffer", data)
                    reply = conn.getresponse()
                    self.assertEqual(reply.status, 200)
                    self.assertTrue(reply.read() == data)
                conn.request("GET", "/stats")
                counts = json.loads(conn.getresponse().read())
                self.assertEqual(counts["errors"], 0, counts)
                self.assertEqual(counts["requests"], 73, counts)
            finally:
                conn.close()

    def test_worker_websocket_eof(self):
        wire = runpy.run_path(str(Path(__file__).with_name("websocket.py")))
        for half_close in (False, True):
            with self.subTest(peer_half_close=half_close), self.server("relay") as proc:
                sock = self.raw(b"GET /worker HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
                                b"Connection: Upgrade\r\nSec-WebSocket-Key: " + wire["KEY"] +
                                b"\r\nSec-WebSocket-Version: 13\r\n\r\n")
                with sock.makefile("rb") as stream:
                    status, headers = wire["headers"](stream)
                    self.assertEqual(status.split()[1], b"101")
                    self.assertEqual(headers[b"sec-websocket-accept"], wire["ACCEPT"])
                    payload = bytes(range(256)) * 1025 if half_close else b""
                    sock.sendall(wire["frame"](2, payload, masked=True))
                    if half_close:
                        # The peer still expects every byte of the final reply.
                        sock.shutdown(socket.SHUT_WR)
                        self.assertTrue(wire["receive"](stream, masked=False) == (2, payload))
                    self.assertEqual(stream.read(1), b"")
                    # Keep the peer open. A local abort must release the relay
                    # without depending on the peer closing its writing half.
                    self.assertEqual(self.request("/stop")[1], b"bye")
                    proc.wait(timeout=5)

    def test_callback_shutdown_and_new_run(self):
        wire = runpy.run_path(str(Path(__file__).with_name("websocket.py")))
        with self.server("restart") as proc:
            for stage in range(2):
                sock = self.raw(b"GET /chat HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
                                b"Connection: Upgrade\r\nSec-WebSocket-Key: " + wire["KEY"] +
                                b"\r\nSec-WebSocket-Version: 13\r\n\r\n")
                with sock.makefile("rb") as stream:
                    status, headers = wire["headers"](stream)
                    self.assertEqual(status.split()[1], b"101")
                    self.assertEqual(headers[b"sec-websocket-accept"], wire["ACCEPT"])
                    sock.sendall(wire["frame"](1, b"still running", masked=True))
                    self.assertEqual(wire["receive"](stream, masked=False), (1, b"still running"))
                    # Leave the peer open. The callback loop must shut down
                    # independently and cannot outlive this server run.
                    self.assertEqual(self.request("/stop")[1], b"bye")
                    if stage == 0:
                        self.port = int(self.marker(self.next_port, proc))
                    else:
                        proc.wait(timeout=8)
                    self.assertEqual(stream.read(1), b"")
                sock.close()

    def test_whole_upload_deadline(self):
        with self.server("slow"):
            sock = self.raw(b"POST /size HTTP/1.1\r\nHost: localhost\r\n"
                            b"Content-Length: 100\r\n\r\nx")
            # Each individual gap is well below the configured read limit.
            for _ in range(30):
                if select.select([sock], [], [], 0.05)[0]:
                    break
                sock.sendall(b"x")
            else:
                self.fail("body progress incorrectly reset the deadline")
            reply = http.client.HTTPResponse(sock)
            reply.begin()
            self.assertEqual((reply.status, reply.read()), (408, b""))
            sock.close()

    def test_closed_keepalive_releases_slot_before_accept(self):
        # The worker can finish while the supervisor is asleep. On wakeup
        # its report, the client's EOF and a replacement connection are all
        # waiting. A single slot must suffice for these sequential requests.
        with self.server("single") as proc:
            first = self.raw(b"POST /duplex HTTP/1.1\r\nHost: localhost\r\n"
                             b"Content-Length: 2\r\n\r\na")
            reply = http.client.HTTPResponse(first)
            reply.begin()
            self.assertEqual((reply.status, reply.read(1)), (200, b"a"))
            proc.send_signal(signal.SIGSTOP)
            try:
                first.sendall(b"b")
                self.assertEqual(reply.read(), b"b")
                first.close()
                second = self.raw(b"GET /stats HTTP/1.1\r\nHost: localhost\r\n\r\n")
            finally:
                proc.send_signal(signal.SIGCONT)
            reply = http.client.HTTPResponse(second)
            reply.begin()
            self.assertEqual(reply.status, 200)
            stats = json.loads(reply.read())
            self.assertEqual((stats["connections"], stats["accepted"], stats["rejected"]), (1, 2, 0))

    def test_short_lived_keepalive_clients(self):
        # Reconnect after every reply without sending Connection: close.
        # Completed sockets awaiting EOF are not live demand for a slot.
        start = threading.Barrier(32, timeout=10)

        def client(index):
            start.wait()
            for step in range(16):
                body = f"{index}/{step}".encode()
                self.assertEqual(self.request("/buffer", body)[1], body)

        with self.server("churn"), ThreadPoolExecutor(32) as clients:
            list(clients.map(client, range(32)))
            stats = json.loads(self.request("/stats")[1])
            self.assertEqual((stats["accepted"], stats["rejected"], stats["errors"]), (513, 0, 0))

    def test_connection_and_header_limits(self):
        with self.server("single"):
            persistent = http.client.HTTPConnection(LOCAL, self.port, timeout=5)
            self.addCleanup(persistent.close)
            persistent.request("GET", "/stats")
            self.assertEqual(json.loads(persistent.getresponse().read())["connections"], 1)
            blocked = self.raw(b"GET /stats HTTP/1.1\r\nHost: localhost\r\n\r\n")
            try:
                self.assertEqual(blocked.recv(1), b"")
            except ConnectionResetError:
                pass
            blocked.close()
            persistent.request("GET", "/stats")
            self.assertGreaterEqual(json.loads(persistent.getresponse().read())["rejected"], 1)
            persistent.request("GET", "/stats", headers={"X-Large": "H" * 5000})
            response = persistent.getresponse()
            self.assertEqual(response.status, 431)
            response.read()
            persistent.close()

    def test_limits_and_timeout(self):
        with self.server("limits"):
            fields, _ = self.request("/size", b"1234567", expected=413)
            self.assertEqual(fields["Content-Length"], "0")
            self.assertEqual(self.request("/size", b"123456")[1], b"6")
            sock = self.raw(b"POST /size HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\nX")
            reply = http.client.HTTPResponse(sock)
            reply.begin()
            self.assertEqual((reply.status, reply.read()), (408, b""))
            sock.close()
            # A 408 reaches the peer before the worker returns its
            # counters. A new handler inherits a snapshot at dispatch.
            deadline = time.monotonic() + 1
            while True:
                stats = json.loads(self.request("/stats")[1])
                if stats["rejected"] >= 2 and stats["timeouts"] >= 1:
                    break
                if time.monotonic() >= deadline:
                    break
                time.sleep(.01)
            self.assertGreaterEqual(stats["rejected"], 2)
            self.assertGreaterEqual(stats["timeouts"], 1)

    def test_stream_trailers_and_oversize_after_headers(self):
        with self.server("limits"):
            headers = b" HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n"
            sock = self.raw(b"POST /trailers" + headers + b"2\r\nok\r\n0\r\nX-End: done\r\n\r\n")
            reply = http.client.HTTPResponse(sock)
            reply.begin()
            self.assertEqual((reply.status, reply.read()), (200, b"done"))
            sock.close()
            sock = self.raw(b"POST /duplex" + headers + b"3\r\nabc\r\n")
            reply = http.client.HTTPResponse(sock)
            reply.begin()
            self.assertEqual(reply.read(3), b"abc")
            sock.sendall(b"4\r\ndefg\r\n0\r\n\r\n")
            with self.assertRaises(http.client.IncompleteRead):
                reply.read()
            sock.close()

    def test_http2_stream_limit_is_independent_of_worker_lifetime(self):
        frame = H2["frame"]

        def response(sock, stream, status):
            body = bytearray()
            while True:
                kind, flags, sid, data = H2["receive"](sock)
                if kind == 4:
                    if not flags & 1:
                        sock.sendall(frame(4, 1))
                    continue
                if kind == 8:
                    continue
                self.assertEqual(sid, stream)
                if kind == 1:
                    self.assertEqual(TOOLS["h2_status"](data), status)
                else:
                    self.assertEqual(kind, 0)
                    body.extend(data)
                if flags & 1:
                    return body

        # The first callback blocks on a FIFO after handing off its reply.
        # It still counts as a worker. It occupies the one stream slot only
        # while the peer has not finished sending the request.
        for early in (False, True):
            with self.subTest(early=early), self.server("streams"):
                gate = self.chunk_marker.with_suffix(".gate")
                os.mkfifo(gate, 0o600)
                first = frame(1, 4 if early else 5, 1, H2["request"](path=b"/returned"))
                stats = H2["request"](path=b"/stats")
                with self.raw(H2["PREFACE"] + frame(4) + first) as sock:
                    self.assertEqual(response(sock, 1, 200), b"first")
                    deadline = time.monotonic() + 3
                    while True:
                        try:
                            fd = os.open(gate, os.O_NONBLOCK | os.O_WRONLY)
                            break
                        except OSError as exc:
                            if exc.errno != errno.ENXIO or time.monotonic() >= deadline:
                                raise
                            time.sleep(.005)
                    with os.fdopen(fd, "wb") as release:
                        if early:
                            sock.sendall(frame(1, 5, 3, stats))
                            self.assertEqual(response(sock, 3, 503), b"")
                            sock.sendall(frame(0, 1, 1))
                        sock.sendall(frame(1, 5, 5, stats))
                        counts = json.loads(response(sock, 5, 200))
                        self.assertEqual((counts["active"], counts["rejected"]), (2, int(early)))
                        release.write(b"done")

    def test_http2_advertised_stream_limit(self):
        # The first SETTINGS frame on the network must advertise the actual
        # per-connection limit, including after rejected configuration calls.
        preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + b"\x00\x00\x00\x04" + bytes(5)
        for mode, expected in (("stream", 32), ("streams", 1), ("decimal", 32)):
            with self.subTest(mode=mode), self.server(mode), self.raw(preface) as sock:
                with sock.makefile("rb") as reader:
                    header = reader.read(9)
                    self.assertEqual(header[3:], b"\x04" + bytes(5))
                    size = int.from_bytes(header[:3], "big")
                    payload = reader.read(size)
                    self.assertEqual(len(payload), size)
                    self.assertEqual(size % 6, 0)
                    settings = {int.from_bytes(payload[i:i+2], "big"):
                                int.from_bytes(payload[i+2:i+6], "big")
                                for i in range(0, size, 6)}
                    self.assertEqual(settings[3], expected)
                    sock.sendall(b"\x00\x00\x00\x04\x01" + bytes(4))

    def test_streaming_http2_before_eof(self):
        # A minimal, uncompressed HPACK block uses indexed :method POST and
        # :scheme http, then literal :authority and :path values.
        def frame(kind, flags, stream, payload):
            return (len(payload).to_bytes(3, "big") + bytes((kind, flags))
                    + stream.to_bytes(4, "big") + payload)

        block = b"\x83\x86\x01\x09localhost\x04\x07/duplex"
        with self.server():
            sock = self.raw(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0, b"")
                            + frame(1, 4, 1, block) + frame(0, 0, 1, b"prefix"))
            with sock.makefile("rb") as reader:
                body = bytearray()
                while True:
                    head = reader.read(9)
                    self.assertEqual(len(head), 9)
                    incoming = reader.read(int.from_bytes(head[:3], "big"))
                    kind, flags = head[3:5]
                    if kind == 4 and flags == 0:
                        sock.sendall(frame(4, 1, 0, b""))
                    if kind == 0:
                        body.extend(incoming)
                        if incoming and body == b"prefix":
                            sock.sendall(frame(0, 1, 1, b"suffix"))
                        if flags & 1:
                            break
                    self.assertNotIn(kind, (3, 7), incoming)
                self.assertEqual(body, b"prefixsuffix")
            sock.close()

    def test_large_http2_upload(self):
        if not self.curl:
            self.skipTest("curl with HTTP/2 unavailable")
        with self.server():
            payload = b"\0" * (16 * 1024 * 1024 + 1)
            cmd = [self.curl, "--disable", "--noproxy", "*", "--silent", "--show-error",
                   "--max-time", "12", "--http2-prior-knowledge", "--data-binary", "@-",
                   "--write-out", " %{http_version} %{http_code}", f"http://{LOCAL}:{self.port}/size"]
            self.assertEqual(subprocess.check_output(cmd, input=payload, timeout=14), b"16777217 2 200")

    def credentials(self):
        TOOLS["certificates"](self.openssl, self.work)
        with (self.work / "tls.cnf").open("a") as out:
            out.write("\n[client]\nbasicConstraints=critical,CA:FALSE\n"
                      "keyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n")

        def openssl(*args):
            subprocess.run([self.openssl, *args], cwd=self.work, check=True,
                           capture_output=True, timeout=10)

        openssl("req", "-config", "tls.cnf", "-new", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-sha256",
                "-subj", "/CN=client", "-keyout", "client.key", "-out", "client.csr")
        openssl("x509", "-req", "-in", "client.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                "-set_serial", "3", "-days", "1", "-sha256", "-extfile", "tls.cnf",
                "-extensions", "client", "-out", "client.pem")

    def test_mutual_tls_rotation_and_quic(self):
        if not self.openssl:
            self.skipTest("OpenSSL unavailable")
        self.credentials()
        ctx = ssl.create_default_context(cafile=str(self.work / "ca.pem"))
        with self.server("tls"):
            with self.assertRaises((OSError, http.client.RemoteDisconnected)):
                self.request("/stats", context=ctx)
            ctx.load_cert_chain(self.work / "client.pem", self.work / "client.key")
            leaf = ssl.PEM_cert_to_DER_cert((self.work / "client.pem").read_text())
            self.assertEqual(self.request("/cert", context=ctx)[1], leaf)
            renewal = self.work / "renewal"
            renewal.mkdir()
            TOOLS["certificates"](self.openssl, renewal)
            shutil.copyfile(renewal / "server.key", self.work / "server.key")
            # A mismatched pair cannot replace either live configuration.
            self.request("/reload", context=ctx, expected=409)
            shutil.copyfile(renewal / "server.pem", self.work / "server.pem")
            self.request("/reload", context=ctx)
            # reloadTLS validates the pair in the handler. The supervisor
            # installs it from the completion report, after the 200 can be
            # on the wire. Require the exact new CA before testing removal
            # of the old one. Never disable peer or hostname verification.
            fresh = ssl.create_default_context(cafile=str(renewal / "ca.pem"))
            fresh.load_cert_chain(self.work / "client.pem", self.work / "client.key")
            deadline = time.monotonic() + 2
            while True:
                try:
                    self.request("/stats", context=fresh)
                    break
                except ssl.SSLCertVerificationError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(.01)
            with self.assertRaises(ssl.SSLCertVerificationError):
                self.request("/stats", context=ctx)
            if self.http3:
                cmd = [self.curl, "--disable", "--noproxy", "*", "--silent", "--show-error",
                       "--max-time", "8", "--http3-only", "--cacert", renewal / "ca.pem",
                       "--cert", self.work / "client.pem", "--key", self.work / "client.key",
                       "--data-binary", "@-", "--write-out", " %{http_version} %{http_code}",
                       f"https://{LOCAL}:{self.port}/size"]
                self.assertEqual(subprocess.check_output(cmd, input=b"\xff\0" * 80000, timeout=10),
                                 b"160000 3 200")
                cert = cmd[:cmd.index("--data-binary")] + [f"https://{LOCAL}:{self.port}/cert"]
                self.assertEqual(subprocess.check_output(cert, timeout=10), leaf)
                # curl's "." input reads stdin without requiring EOF, which
                # lets the server acknowledge a prefix before the suffix exists.
                upload = cmd[:cmd.index("--data-binary")] + [
                    "--upload-file", ".", f"https://{LOCAL}:{self.port}/marked"]
                with subprocess.Popen(upload, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE) as proc:
                    try:
                        proc.stdin.write(b"z" * 80000)
                        proc.stdin.flush()
                        self.assertGreater(int(self.marker(self.chunk_marker, proc)), 0)
                        out, err = proc.communicate(input=b"end", timeout=10)
                        self.assertEqual((proc.returncode, out), (0, b"80003"), err)
                    finally:
                        if proc.poll() is None:
                            proc.kill()


if __name__ == "__main__":
    unittest.main(verbosity=2)
