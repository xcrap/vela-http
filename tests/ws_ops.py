"""Loopback interoperability for negotiated and multiplexed WebSockets."""
import base64
from contextlib import contextmanager, ExitStack
import hashlib
import os
from pathlib import Path
import runpy
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import unittest
import zlib

ROOT = Path(__file__).resolve().parents[3]
WIRE = runpy.run_path(str(Path(__file__).with_name("websocket.py")))
frame, receive, headers = (WIRE[key] for key in ("frame", "receive", "headers"))
EXTENSION = b"permessage-deflate; server_no_context_takeover; client_no_context_takeover"
SELECT = b"Sec-WebSocket-Protocol: chat.v2\r\n"
OFFER = (b"Sec-WebSocket-Protocol: chat.v1\r\nSec-WebSocket-Protocol: chat.v2\r\n"
         b"Sec-WebSocket-Extensions: unknown, permessage-deflate; client_max_window_bits\r\n")
TLS = r'''
    if arg(1) == "tls" || arg(1) == "hub" {
        listener = http.listenTls("", 0, arg(3), arg(4))?
        writeFile(arg(2), http.port(listener)?)?
        if arg(1) == "hub" {
            http.run(listener, 1, 0, handler)?
        } else {
            http.run(listener, 2, 1, handler)?
        }
        return
    }
'''
PROGRAM = r'''
import http

fn message(id: string) -> Result {
    if http.wsProtocol(id)? != "chat.v2" { return failure("protocol lost") }
    if http.wsPoll(id, 0)? != "1" { return failure("missing message") }
    early = http.wsClose(id, 1000, "unread")
    if early.ok || !contains(early.error, "read the WebSocket") { return failure("closed before read") }
    incoming = http.wsReadBlob(id)?
    extra = http.wsReadBlob(id)
    if extra.ok { return failure("read two messages") }
    invalid = http.wsSend(id, "blocking")
    if invalid.ok { return failure("synchronous send in callback") }
    if incoming.len == 0 { return failure("private callback error") }
    http.wsQueueBytes(id, incoming)?
    if http.wsBinary(id)? == "0" {
        http.wsClose(id, 1000, "done")?
        late = http.wsQueue(id, "late")
        if late.ok || late.error != "WebSocket closing" { return failure("queued after close") }
    }
    return success("")
}

fn echo(id: string) -> Result {
    if http.wsProtocol(id)? != "chat.v2" { return failure("wrong protocol") }
    if (http.wsCompressed(id)? == "1") != http.hasCodec("gzip") {
        return failure("unexpected compression")
    }
    if http.wsPoll(id, 4000)? != "1" { return failure("missing message") }
    first = http.wsReadBlob(id)?
    if http.wsBinary(id)? != "1" { return failure("expected binary") }
    http.wsQueueBytes(id, first)?
    again = http.wsQueue(id, "full")
    if again.ok { return failure("queue grew") }
    if http.wsFlush(id, 0)? == "0" { http.wsFlush(id, 4000)? }
    text = http.wsRead(id)?
    if http.wsBinary(id)? != "0" { return failure("expected text") }
    http.wsQueue(id, text)?
    http.wsSendBytes(id, first)?
    return http.wsClose(id, 1000, "ok")
}

fn handler(request: string) -> Result {
    if arg(1) == "hub" {
        target = http.target(request)?
        if target == "/stop" { http.shutdown(request)? }
        if target != "/ws" { return http.respond(request, 200, "", "ok") }
        socket = http.wsAccept(request, 4000, "chat.v2", false)?
        http.wsQueue(socket, "ready")?
        pending = http.wsHandoff(socket, message)
        if pending.ok { return failure("moved a pending frame") }
        http.wsFlush(socket, 4000)?
        http.wsHandoff(socket, message)?
        stale = http.wsAbort(socket)
        if stale.ok { return failure("old id survived") }
        return success("")
    }
    opts = http.wsOptions()
    opts.protocols = "chat.v2, chat.v1"
    opts.deflate = http.hasCodec("gzip")
    attempt = http.wsHandshake(request, opts)
    if !attempt.ok { return http.respond(request, 400, "", attempt.error) }
    id = attempt.value
    if arg(1) == "sizes" {
        for i in 0..4 {
            msg = http.wsReadBlob(id)?
            http.wsSend(id, text(msg.len))?
        }
        return http.wsAbort(id)
    }
    if arg(1) == "invalid" {
        if http.wsWaitAny(3000)? != id { return failure("wrong socket") }
        error = http.wsReadBlob(id)
        stale = http.wsAbort(id)
        if error.ok || stale.ok { return failure("expected terminal error") }
        return success("")
    }
    if arg(1) == "fallback" {
        if http.wsCompressed(id)? != "0" { return failure("unexpected extension") }
        if http.wsProtocol(id)? != "chat.v1" { return failure("wrong subprotocol") }
        return http.wsAbort(id)
    }
    return echo(id)
}

fn many(server: string) -> Result {
    slow = http.wsUpgrade(http.accept(server)?, 4000)?
    for i in 0..38 { http.wsUpgrade(http.accept(server)?, 4000)? }
    fast = http.wsUpgrade(http.accept(server)?, 4000)?
    http.shutdown(server)?
    if http.wsPoll(slow, 0)? != "0" { return failure("partial message") }
    if http.wsWaitAny(4000)? != fast { return failure("wrong socket") }
    http.wsSend(fast, http.wsRead(fast)?)?
    if http.wsWaitAny(4000)? != slow { return failure("lost partial message") }
    data = http.wsReadBlob(slow)?
    http.wsSendBytes(slow, data)?
    http.wsAbort(slow)?
    stale = http.wsRead(slow)
    if stale.ok { return failure("socket still active") }
    return http.wsAbort(fast)
}

fn main() {
    if arg(1) == "probe" {
        print(http.hasCodec("gzip"))
        return
    }
    if arg(1) == "client" || arg(1) == "reject" {
        opts = http.wsOptions()
        opts.protocols = "chat.v1, chat.v2"
        opts.deflate = http.hasCodec("gzip")
        if arg(1) == "reject" {
            invalid = http.wsDial(arg(2), opts)
            if invalid.ok { fail("unexpected handshake") }
            print(invalid.error)
            return
        }
        echo(http.wsDial(arg(2), opts)?)?
        return
    }
    if arg(1) == "bad-args" {
        bad = http.wsOpen(arg(2), "", 3000, arg(3), false)
        if bad.ok || !contains(bad.error, "protocols") { fail("invalid protocol") }
        if http.wsWaitAny(0)? != "" { fail("unexpected socket") }
        return
    }
    // TLS
    server = http.listen("", 0)?
    writeFile(arg(2), http.port(server)?)?
    if arg(1) == "many" {
        many(server)?
    } else if arg(1) == "queued" {
        id = http.wsUpgrade(http.accept(server)?, 4000)?
        direct = http.wsHandoff(id, message)
        if direct.ok { fail("unexpected handoff") }
        input = heap(262144)
        for mut byte in input { byte = 255 }
        http.wsQueueBytes(id, input)?
        input[0] = 0
        if http.wsFlush(id, 0)? != "0" { fail("unexpectedly flushed large message") }
        full = http.wsQueue(id, "full")
        if full.ok { fail("lost pending write") }
        if http.wsFlush(id, 4000)? != "1" { fail("failed to drain") }
        empty = heap(0)
        http.wsSendBytes(id, empty)?
        http.wsQueue(id, "sent")?
        if http.wsWaitAny(4000)? != id { fail("wrong socket") }
        if http.wsRead(id)? != "ack" { fail("bad ack") }
        http.wsAbort(id)?
        http.shutdown(server)?
    } else {
        handler(http.accept(server)?)?
        http.shutdown(server)?
    }
}
'''


def compressed(data):
    codec = zlib.compressobj(wbits=-15)
    return (codec.compress(data) + codec.flush(zlib.Z_SYNC_FLUSH))[:-4]


def decompressed(data):
    return zlib.decompressobj(wbits=-15).decompress(data + b"\x00\x00\xff\xff")


class WebSocketOperations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        (ROOT / ".build").mkdir(exist_ok=True)
        temp = tempfile.TemporaryDirectory(dir=ROOT / ".build")
        cls.addClassCleanup(temp.cleanup)
        cls.work = Path(temp.name)
        source = cls.work / "main.vel"
        cls.transport = bool(shutil.which("cargo") or os.access(Path.home() / ".cargo/bin/cargo", os.X_OK)
                             or (os.uname().sysname == "Linux" and "VELA_LINUX_HTTP_ARCHIVE" in os.environ))
        source.write_text(PROGRAM.replace("    // TLS", TLS if cls.transport else ""))
        cls.exe = cls.work / "ws_ops"
        subprocess.run([ROOT / "vela", "build", source, "-o", cls.exe],
                       stdout=subprocess.PIPE, check=True, timeout=300)
        cls.compression = subprocess.check_output([cls.exe, "probe"], timeout=5).strip() == b"true"

    program = WIRE["WebSocket"].program

    @contextmanager
    def listener(self, mode):
        marker = self.work / "port"
        marker.unlink(missing_ok=True)
        args = []
        if mode in ("tls", "hub"):
            helpers = runpy.run_path(str(Path(__file__).with_name("modern.py")))
            openssl = next(helpers["tools"]("openssl"), None)
            if not self.transport or not openssl:
                self.skipTest("TLS test needs the optional transport and openssl")
            if not (self.work / "server.pem").exists():
                helpers["certificates"](openssl, self.work)
            args = [self.work / "server.pem", self.work / "server.key"]
        with self.program(mode, marker, *args) as proc:
            deadline = time.monotonic() + 5
            while not marker.exists() or not marker.stat().st_size:
                if proc.poll() is not None or time.monotonic() > deadline:
                    self.fail("could not start Vela listener")
                time.sleep(.01)
            self.port = int(marker.read_bytes())
            self.tls = mode in ("tls", "hub")
            yield

    @contextmanager
    def connection(self, offer=OFFER, status=101, replace=None):
        with ExitStack() as stack:
            sock = stack.enter_context(socket.create_connection(("127.0.0.1", self.port), timeout=5))
            if self.tls:
                context = ssl.create_default_context(cafile=self.work / "ca.pem")
                context.set_alpn_protocols(["http/1.1"])
                sock = stack.enter_context(context.wrap_socket(sock, server_hostname="localhost"))
            stream = stack.enter_context(sock.makefile("rb"))
            request = (b"GET /ws HTTP/1.1\r\nHost: localhost:" + str(self.port).encode() +
                       b"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: "
                       + WIRE["KEY"] + b"\r\nSec-WebSocket-Version: 13\r\n" + offer + b"\r\n")
            if replace is not None:
                self.assertIn(replace[0], request)
                request = request.replace(*replace, 1)
            sock.sendall(request)
            first, fields = headers(stream)
            self.assertEqual(first.split()[1], str(status).encode())
            if status == 101:
                self.assertEqual(fields[b"sec-websocket-accept"], WIRE["ACCEPT"])
            yield sock, stream, fields

    @contextmanager
    def client(self, mode):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(4)
            port = listener.getsockname()[1]
            with self.program(mode, f"ws://127.0.0.1:{port}/"):
                sock, _ = listener.accept()
                with sock, sock.makefile("rb") as stream:
                    sock.settimeout(5)
                    _, fields = headers(stream)
                    self.assertEqual(fields[b"sec-websocket-protocol"], b"chat.v1, chat.v2")
                    self.assertEqual(fields.get(b"sec-websocket-extensions"), EXTENSION if self.compression else None)
                    nonce = fields[b"sec-websocket-key"]
                    digest = base64.b64encode(hashlib.sha1(nonce + WIRE["GUID"]).digest())
                    yield sock, stream, digest

    def exchange(self, sock, stream, masked):
        data = bytes(range(256)) * 300
        encode = compressed if self.compression else bytes
        flag = 0x40 if self.compression else 0
        payload = encode(data)
        text = "São Miguel 🌊".encode()
        sock.sendall(frame(2 | flag, payload[:4], final=False, masked=masked)
                     + frame(9, b"\x00", masked=masked)
                     + frame(0, payload[4:], masked=masked)
                     + frame(1 | flag, encode(text), masked=masked))
        self.assertEqual(receive(stream, masked=not masked), (10, b"\x00"))
        for opcode, expected in [(2, data), (1, text), (2, data)]:
            op, payload = receive(stream, masked=not masked)
            self.assertEqual(op, opcode | flag)
            self.assertEqual(decompressed(payload) if self.compression else payload, expected)
        self.assertEqual(receive(stream, masked=not masked), (8, b"\x03\xe8ok"))
        sock.sendall(frame(8, b"\x03\xe8", masked=masked))

    def test_servers(self):
        for mode in ("direct", "tls"):
            offer = b"X-Opaque: \x80\xff\r\n" + OFFER
            with self.subTest(mode=mode), self.listener(mode), self.connection(offer) as (sock, stream, fields):
                self.assertEqual(fields[b"sec-websocket-protocol"], b"chat.v2")
                self.assertEqual(fields.get(b"sec-websocket-extensions"), EXTENSION if self.compression else None)
                self.exchange(sock, stream, True)

    def request(self, target):
        context = ssl.create_default_context(cafile=self.work / "ca.pem")
        context.set_alpn_protocols(["http/1.1"])
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as conn:
            with context.wrap_socket(conn, server_hostname="localhost") as tls, tls.makefile("rb") as stream:
                tls.sendall(b"GET " + target + b" HTTP/1.1\r\nHost: localhost:" + str(self.port).encode()
                            + b"\r\nConnection: close\r\n\r\n")
                self.assertEqual(headers(stream)[0].split()[1], b"200")
                self.assertEqual(stream.read(2), b"ok")

    def test_handoff_frees_the_only_worker(self):
        with self.listener("hub"), ExitStack() as stack:
            slow, first, _ = stack.enter_context(self.connection())
            self.assertEqual(receive(first, masked=False), (1, b"ready"))
            packet = frame(2, b"\x00\xff", masked=True)
            slow.sendall(packet[:-1])
            fast, second, _ = stack.enter_context(self.connection())
            self.assertEqual(receive(second, masked=False), (1, b"ready"))
            self.request(b"/alive")
            fast.sendall(frame(2, b"x", masked=True) + frame(1, b"end", masked=True))
            self.assertEqual(receive(second, masked=False), (2, b"x"))
            self.assertEqual(receive(second, masked=False), (2, b"end"))
            self.assertEqual(receive(second, masked=False), (8, b"\x03\xe8done"))
            fast.sendall(frame(8, b"\x03\xe8", masked=True))
            slow.sendall(packet[-1:])
            self.assertEqual(receive(first, masked=False), (2, b"\x00\xff"))
            slow.sendall(frame(2, b"", masked=True))
            self.assertEqual(first.read(1), b"")  # Callback failure affects this socket only.
            idle, third, _ = stack.enter_context(self.connection())
            self.assertEqual(receive(third, masked=False), (1, b"ready"))
            idle.sendall(frame(9, b"live", masked=True))
            self.assertEqual(receive(third, masked=False), (10, b"live"))
            self.request(b"/stop")
            self.assertEqual(third.read(1), b"")

    def test_client(self):
        with self.client("client") as (sock, stream, digest):
            ext = b"Sec-WebSocket-Extensions: " + EXTENSION + b"\r\n" if self.compression else b""
            sock.sendall(WIRE["switch"](digest, SELECT + ext))
            self.exchange(sock, stream, False)

    def test_upgrade_guards(self):
        # A failed takeover must leave the HTTP request available for a 400.
        cases = [
            (b"GET ", b"POST "),
            (b"HTTP/1.1", b"HTTP/1.0"),
            (b"Upgrade: websocket", b"Upgrade: web\xffsocket"),
            (b"Connection: Upgrade", b"Connection: close, Upgrade"),
            (b"Sec-WebSocket-Version: 13\r\n", b""),
            (WIRE["KEY"], WIRE["KEY"][:-3] + b"R=="),
            (WIRE["KEY"], WIRE["KEY"] + b"\r\nSec-WebSocket-Key: " + WIRE["KEY"]),
            (b"\r\n\r\n", b"\r\nContent-Length: 1\r\n\r\nx"),
        ]
        for mode in ("direct", "tls"):
            for before, after in cases:
                with self.subTest(mode=mode, header=before, value=after):
                    with self.listener(mode), self.connection(status=400, replace=(before, after)):
                        pass

    def test_bad_negotiation(self):
        for selection in (b"", b"Sec-WebSocket-Protocol: Chat.v2\r\n", SELECT + SELECT,
                          SELECT + b"Sec-WebSocket-Extensions: permessage-deflate\r\n",
                          SELECT + b"Sec-WebSocket-Extensions: " + EXTENSION + b"; unknown\r\n"):
            with self.subTest(selection=selection), self.client("reject") as (sock, _, digest):
                sock.sendall(WIRE["switch"](digest, selection))
            self.assertIn(b"invalid WebSocket handshake", self.output)
        for offer in (b"", b"Sec-WebSocket-Protocol: other\r\n", SELECT + SELECT):
            with self.subTest(offer=offer), self.listener("direct"), self.connection(offer, 400):
                pass
        for protocols in ("chat, chat", "a,,b", "a\r\nInjected: x", "x" * 128):
            with self.subTest(protocols=protocols), self.program("bad-args", "ws://127.0.0.1:1/", protocols):
                pass

    def test_optional_extension(self):
        offer = (b"Sec-WebSocket-Protocol: chat.v1\r\n"
                 b"Sec-WebSocket-Extensions: permessage-deflate; server_max_window_bits=8\r\n")
        with self.listener("fallback"), self.connection(offer) as (_, _, fields):
            self.assertEqual(fields[b"sec-websocket-protocol"], b"chat.v1")
            self.assertNotIn(b"sec-websocket-extensions", fields)

    def test_bad_compressed_frames(self):
        cases = [
            (frame(0x49, b"", masked=True), 1002),  # compressed ping
            (frame(1, b"", masked=True, final=False) + frame(0x40, b"", masked=True), 1002),
            (frame(0x42, b"\xff", masked=True), 1007 if self.compression else 1002),
        ]
        if self.compression:
            cases.append((frame(0x42, compressed(b"x" * (16 * 1024 * 1024 + 1)), masked=True), 1009))
        for data, code in cases:
            with self.subTest(code=code), self.listener("invalid"), self.connection() as (sock, stream, _):
                sock.sendall(data)
                self.assertEqual(receive(stream, masked=False), (8, code.to_bytes(2, "big")))

    def test_compressed_boundaries(self):
        if not self.compression:
            self.skipTest("zlib unavailable")
        with self.listener("sizes"), self.connection() as (sock, stream, _):
            for n in (0, 4096, 65536, 16 * 1024 * 1024):
                sock.sendall(frame(0x42, compressed(b"x" * n), masked=True))
                op, data = receive(stream, masked=False)
                self.assertEqual((op, decompressed(data)), (0x41, str(n).encode()))

    def test_queue_snapshot_and_partial_flush(self):
        with self.listener("queued"), self.connection(b"") as (sock, stream, _):
            self.assertEqual(receive(stream, masked=False), (2, b"\xff" * 262144))
            self.assertEqual(receive(stream, masked=False), (2, b""))
            self.assertEqual(receive(stream, masked=False), (1, b"sent"))
            sock.sendall(frame(1, b"ack", masked=True))

    def test_partial_frame_does_not_block_others(self):
        with self.listener("many"), ExitStack() as stack:
            slow, stream, _ = stack.enter_context(self.connection(b""))
            body = bytes(range(256)) * 300
            packet = frame(2, body, masked=True)
            slow.sendall(packet[:7])  # pause in the middle of the extended length
            for _ in range(39):
                fast, other, _ = stack.enter_context(self.connection(b""))
            fast.sendall(frame(1, b"hello", masked=True))
            self.assertEqual(receive(other, masked=False), (1, b"hello"))
            slow.sendall(packet[7:])
            self.assertEqual(receive(stream, masked=False), (2, body))


if __name__ == "__main__":
    unittest.main(verbosity=2)
