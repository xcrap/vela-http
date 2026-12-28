"""Loopback interoperability with a Python peer implementing the wire format."""
import base64
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import runpy
import socket
import ssl
import struct
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[3]
KEY = b"dGhlIHNhbXBsZSBub25jZQ=="
ACCEPT = b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
PROGRAM = r'''
import http

fn main() {
    if arg(1) == "server" {
        server = http.listen("", 0)?
        writeFile(arg(2), http.port(server)?)?
        req = http.accept(server)?
        upgrade = http.wsUpgrade(req, 3000)
        if upgrade.ok {
            id = upgrade.value
            stale = http.method(req)
            if stale.ok { fail("request still active") }
            http.shutdown(server)?
            running = true
            while running {
                msg = http.wsRead(id)
                if !msg.ok {
                    print(msg.error)
                    running = false
                } else if http.wsBinary(id)? == "1" {
                    http.wsSendBinary(id, msg.value)?
                } else {
                    http.wsSend(id, msg.value)?
                }
            }
            again = http.wsRead(id)
            if again.ok { fail("socket still active") }
        } else {
            http.respond(req, 400, "", "rejected")?
            http.shutdown(server)?
        }
    } else if arg(1) == "client" {
        for i in 0..40 {
            reject = http.wsConnect(arg(2), "Host: bad", 3000)
            if reject.ok || !contains(reject.error, "reserved") { fail("slot leak") }
        }
        id = http.wsConnect(arg(2), "X-Example: test", 3000)?
        before = http.wsBinary(id)
        invalid = http.wsSendBinary(id, "AB==")
        reserved = http.wsClose(id, 1005, "invalid")
        if before.ok || invalid.ok || reserved.ok { fail("invalid call accepted") }
        http.wsPing(id, "hi")?
        a = http.wsRead(id)?
        if http.wsBinary(id)? != "0" { fail("expected text") }
        http.wsSend(id, a)?
        b = http.wsRead(id)?
        if http.wsBinary(id)? != "1" { fail("expected bytes") }
        http.wsSendBinary(id, b)?
        http.wsClose(id, 1000, "bye")?
        stale = http.wsSend(id, "")
        if stale.ok { fail("socket still active") }
    } else if arg(1) == "limits" {
        wait = http.wsWaitAny(300001)
        dial = http.wsOpen(arg(2), "", 0, "", false)
        upgrade = http.wsAccept("", 300001, "", false)
        if wait.ok || dial.ok || upgrade.ok || !contains(upgrade.error, "timeout") {
            fail("invalid deadline")
        }
        id = http.wsConnect(arg(2), "", 3000)?
        reason = "12345678901234567890123456789012345678901"
        reason = reason + reason + reason
        poll = http.wsPoll(id, 18446744073709551615)
        flush = http.wsFlush(id, 300001)
        ping = http.wsPing(id, reason + "123")
        close = http.wsClose(id, 1000, reason + "1")
        large = heap(16777217)
        queued = http.wsQueueBytes(id, large)
        if poll.ok || flush.ok || ping.ok || close.ok || queued.ok { fail("limit ignored") }
        http.wsPing(id, reason + "12")?
        http.wsClose(id, 1000, reason)?
    } else if arg(1) == "bounds" {
        raw = http.textBytes("x")?
        last = 18446744073709551615
        if http.wsTrim(raw, 0, last) != raw.len || http.wsUntil(raw, 1, last, ',') != raw.len ||
            http.wsUpgradeToken(raw, 0, last) || http.wsNonce(raw, 0, 24) ||
            http.wsDeflateProfile(raw, 0, last, false) || http.wsDeflateOffer(raw, 0, last) {
            fail("accepted invalid field range")
        }
        if http.wsSame(raw, last, raw, 0, 2) || http.wsSame(raw, 0, raw, last, 1) ||
            !http.wsSame(raw, 1, raw, 1, 0) { fail("invalid comparison bounds") }
        short = array(1)
        if http.wsReadiness(short) != 0 || http.wsComplete(raw, mut short, 4, 8, 0) != 1002 ||
            http.wsClosePayload(raw, mut short, false) != 1002 { fail("invalid state bounds") }
        header = heap(14)
        if http.wsWireWrite(mut header, 9, 125, 0, 0, 0) != 2 ||
            http.wsWireWrite(mut header, 10, 125, 0, 0, 1) != 6 ||
            http.wsWireWrite(mut header, 9, 126, 0, 0, 0) != 0 ||
            http.wsWireWrite(mut header, 8, 1, 0, 0, 0) != 0 ||
            http.wsWireWrite(mut header, 10, 0, 0, 0, 2) != 0 ||
            http.wsWireWrite(mut header, last, 0, 0, 0, 0) != 0 { fail("control frame bounds") }
        tiny = heap(1)
        slots = heap(2048)
        if http.wsHasProtocol(tiny, last, raw, 0, 1) ||
            http.wsProtocols(raw, 0, 1, mut tiny, 0) != 17 ||
            http.wsProtocols(raw, 0, last, mut slots, 0) != 17 ||
            http.wsProtocols(raw, 0, 1, mut slots, 0) != 1 ||
            !http.wsHasProtocol(slots, 1, raw, 0, 1) { fail("invalid protocol bounds") }
        fields = http.textBytes("Sec-WebSocket-Extensions: permessage-deflate")?
        if http.wsReadFields(fields, raw, 3, true, mut slots, mut tiny) != 17 ||
            http.wsWriteFields(fields, raw, raw, false, false, mut tiny) != 3 ||
            http.wsOctets(mut tiny, last, raw) != 2 ||
            http.wsWireWrite(mut tiny, 1, 0, 0, last, 4) != 0 { fail("short wire buffer") }
    } else if arg(1) == "deadline" {
        id = http.wsConnect(arg(2), "", 300)?
        msg = http.wsRead(id)
        stale = http.wsRead(id)
        if msg.ok || stale.ok { fail("expected timeout") }
        print(msg.error)
    } else if arg(1) == "invalid" {
        id = http.wsConnect(arg(2), "", 3000)?
        msg = http.wsRead(id)
        again = http.wsClose(id, 1000, "")
        if msg.ok || again.ok { fail("expected terminal protocol error") }
        print(msg.error)
    } else {
        if arg(4) != "" { http.defaultTrust(arg(4))? }
        result = http.wsConnect(arg(2), arg(3), 2000)
        if result.ok { fail("accepted invalid handshake") }
        print(result.error)
    }
}
'''


def frame(op, data=b"", *, masked=False, final=True):
    size = len(data)
    if size < 126:
        length = bytes([size])
    elif size < 65536:
        length = b"\x7e" + struct.pack(">H", size)
    else:
        length = b"\x7f" + struct.pack(">Q", size)
    key = b"mask" if masked else b""
    if masked:
        data = bytes(c ^ key[i % 4] for i, c in enumerate(data))
    return bytes([final << 7 | op, masked << 7 | length[0]]) + length[1:] + key + data


def receive(stream, *, masked):
    op, size = stream.read(2)
    if not op & 128 or bool(size & 128) != masked:
        raise AssertionError("wrong FIN or mask flag")
    size &= 127
    if size in (126, 127):
        size = int.from_bytes(stream.read(2 if size == 126 else 8), "big")
    if size > 1_000_000:
        raise AssertionError("unexpected frame size")
    key = stream.read(4) if masked else b""
    data = stream.read(size)
    if len(data) != size:
        raise AssertionError("short payload")
    if masked:
        data = bytes(c ^ key[i % 4] for i, c in enumerate(data))
    return op & 127, data


def headers(stream):
    first = stream.readline().rstrip()
    fields = {}
    while True:
        line = stream.readline()
        if line == b"\r\n":
            return first, fields
        name, value = line.split(b":", 1)
        fields[name.lower()] = value.strip()


def switch(accept, more=b""):
    return (b"HTTP/1.1 101 Switching Protocols\r\nConnection: keep-alive, Upgrade\r\n"
            b"Upgrade: WebSocket\r\nSec-WebSocket-Accept: " + accept + b"\r\n" + more + b"\r\n")


class WebSocket(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = Path(temp.name)
        source = cls.work / "main.vel"
        source.write_text(PROGRAM)
        cls.exe = cls.work / "websocket"
        subprocess.run([ROOT / "vela", "build", source, "-o", cls.exe],
                       stdout=subprocess.PIPE, check=True, timeout=90)

    @contextmanager
    def program(self, *args):
        with subprocess.Popen([self.exe, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                yield proc
                self.output, err = proc.communicate(timeout=6)
                self.assertEqual((proc.returncode, err), (0, b""))
            finally:
                if proc.poll() is None:
                    proc.kill()

    @contextmanager
    def client(self, mode, scheme="ws"):
        extra = []
        if scheme == "wss":
            # A configured anchor lets the client start TLS. The untrusted
            # peer test presents a certificate from a different issuer.
            trust = self.work / "trust"
            if not trust.exists():
                trust.mkdir()
                helpers = runpy.run_path(str(Path(__file__).with_name("modern.py")))
                helpers["certificates"](next(helpers["tools"]("openssl")), trust)
            extra = ["", trust / "ca.pem"]
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(4)
            port = listener.getsockname()[1]
            with self.program(mode, f"{scheme}://127.0.0.1:{port}/chat?a=1", *extra):
                sock, _ = listener.accept()
                with sock, sock.makefile("rb") as stream:
                    sock.settimeout(4)
                    if scheme == "wss":
                        yield sock, stream, None
                        return
                    first, fields = headers(stream)
                    self.assertEqual(first, b"GET /chat?a=1 HTTP/1.1")
                    self.assertEqual(fields[b"host"], f"127.0.0.1:{port}".encode())
                    self.assertEqual(fields[b"sec-websocket-version"], b"13")
                    if mode == "client":
                        self.assertEqual(fields[b"x-example"], b"test")
                    nonce = fields[b"sec-websocket-key"]
                    self.assertEqual(len(base64.b64decode(nonce, validate=True)), 16)
                    yield sock, stream, base64.b64encode(hashlib.sha1(nonce + GUID).digest())

    @contextmanager
    def server(self, key=KEY, version=b"13", *, valid=True, more=b""):
        marker = self.work / "port"
        marker.unlink(missing_ok=True)
        with self.program("server", marker) as proc:
            deadline = time.monotonic() + 5
            while not marker.exists() or not marker.stat().st_size:
                if proc.poll() is not None or time.monotonic() > deadline:
                    self.fail("could not start Vela listener")
                time.sleep(.01)
            port = marker.read_bytes()
            with socket.create_connection(("127.0.0.1", int(port)), timeout=4) as sock, sock.makefile("rb") as stream:
                sock.sendall(b"GET /chat HTTP/1.1\r\nHost: localhost:" + port +
                             b"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: "
                             + key + b"\r\nSec-WebSocket-Version: " + version + b"\r\n" + more + b"\r\n")
                first, fields = headers(stream)
                if valid:
                    self.assertEqual(first.split()[1], b"101")
                    self.assertEqual(fields[b"sec-websocket-accept"], ACCEPT)
                else:
                    self.assertEqual(first.split()[1], b"400")
                    self.assertEqual(stream.read(8), b"rejected")
                yield sock, stream

    def test_client(self):
        with self.client("client") as (sock, stream, accept):
            data = bytes(range(256)) * 300
            text = "São Miguel 🌊".encode()
            # Coalesced handshake and frames, splitting the last UTF-8 character.
            sock.sendall(switch(accept) + frame(1, text[:-1], final=False) +
                         frame(9, b"\0") + frame(0, text[-1:]) + frame(2, data))
            self.assertEqual(receive(stream, masked=True), (9, b"hi"))
            self.assertEqual(receive(stream, masked=True), (10, b"\0"))
            self.assertEqual(receive(stream, masked=True), (1, text))
            self.assertEqual(receive(stream, masked=True), (2, data))
            self.assertEqual(receive(stream, masked=True), (8, b"\x03\xe8bye"))
            sock.sendall(frame(8, b"\x03\xe8"))

    def test_checked_socket_policies(self):
        details = json.loads(subprocess.check_output(
            [ROOT / "vela", "map", self.work / "main.vel", "--json"], cwd=ROOT))
        symbols = {item["name"]: item for item in details["symbols"]}
        for name in ("wsOpen", "wsAccept", "wsPoll", "wsFlush", "wsWaitAny"):
            self.assertEqual(symbols["http." + name]["file"], "@std/http.vel")
        for name in ("wsOpen", "wsAccept"):
            self.assertIn("http." + name + "Native", symbols["http." + name]["calls"])
        self.assertIn("http.hOpenClient", symbols["http.wsOpenNative"]["calls"])
        for name in ("hOpenClient", "wsAcceptNative"):
            self.assertIn("http.wsWireHandshake", symbols["http." + name]["calls"])
        self.assertIn("http.hReceiveRound", symbols["http.wsReadBlob"]["calls"])
        self.assertIn("http.hReceiveHeader", symbols["http.hReceiveRound"]["calls"])
        self.assertIn("http.wsWireParse", symbols["http.hReceiveHeader"]["calls"])
        self.assertIn("http.wsWireWrite", symbols["http.hSendEncode"]["calls"])
        self.assertIn("http.wsReadiness", symbols["http.wsWireParse"]["calls"])
        self.assertIn("http.wsComplete", symbols["http.wsWireParse"]["calls"])
        self.assertIn("http.wsSendError", symbols["http.wsWireWrite"]["calls"])

    def test_local_limits_leave_connection_usable(self):
        reason = b"12345678901234567890123456789012345678901" * 3
        with self.client("limits") as (sock, stream, accept):
            sock.sendall(switch(accept))
            self.assertEqual(receive(stream, masked=True), (9, reason + b"12"))
            self.assertEqual(receive(stream, masked=True), (8, b"\x03\xe8" + reason))
            # Complete incoming data after our close is consumed, not delivered.
            sock.sendall(frame(1, b"late") + frame(8, b"\x03\xe8"))

    def test_close_reason_and_client_only_code(self):
        for payload, echo in [(b"\x03\xf2extension", b""), (b"\x03\xe8a\x00b", b"\x03\xe8a\x00b")]:
            with self.subTest(payload=payload), self.server() as (sock, stream):
                sock.sendall(frame(8, payload, masked=True))
                self.assertEqual(receive(stream, masked=False), (8, echo))
        with self.client("invalid") as (sock, stream, accept):
            sock.sendall(switch(accept) + frame(8, b"\x03\xf2"))
            self.assertEqual(receive(stream, masked=True), (8, b"\x03\xea"))

    def test_wire_helper_bounds(self):
        with self.program("bounds"):
            pass

    def test_invalid_handshakes(self):
        for key, version, more in [(b"bad", b"13", b""), (KEY, b"12", b""),
                                   (KEY[:-3] + b"R==", b"13", b""),  # non-zero padding bits
                                   (KEY, b"13", b"Sec-WebSocket-Key: " + KEY + b"\r\n")]:
            with self.subTest(key=key, version=version, more=more), self.server(key, version, valid=False, more=more):
                pass
        for extra in [None, b"Sec-WebSocket-Extensions: unknown\r\n", b"Sec-WebSocket-Accept: bad\r\n"]:
            with self.subTest(extra=extra), self.client("reject") as (sock, _, accept):
                sock.sendall(switch(b"bad" if extra is None else accept, extra or b""))
            self.assertIn(b"invalid WebSocket handshake", self.output)

    def test_invalid_arguments(self):
        url = "ws://127.0.0.1:1/"
        for target, fields in [("file:///", ""), ("ws://user@127.0.0.1:1/", ""), (url + "#x", ""),
                               ("wss://", ""), ("ws:///path", ""), (url + "x" * 8192, ""),
                               (url, "Host: x"), (url, "Connection: close"), (url, "Sec-WebSocket-Key: x"),
                               (url, "X: a\nb"), (url, "X: a\r\n\r\nbody")]:
            with self.subTest(target=target, fields=fields), self.program("reject", target, fields):
                pass
            self.assertRegex(self.output, b"invalid|expected")

    def test_handshake_space_includes_generated_fields(self):
        # The user fields fit on their own, but the client handshake cannot.
        with self.program("reject", "ws://127.0.0.1:1/", "X-Pad: " + "x" * 16300):
            pass
        self.assertIn(b"request headers exceed 16 KiB", self.output)

    def test_tls_required(self):
        with self.client("reject", "wss") as (_, stream, _):
            self.assertEqual(stream.read(2), b"\x16\x03")  # TLS handshake, no plaintext request.

    def test_untrusted_certificate(self):
        cert, key = self.work / "cert.pem", self.work / "key.pem"
        # A minimal Linux root filesystem may not ship a global openssl.cnf.
        config = self.work / "local.cnf"
        config.write_text("[req]\ndistinguished_name=subject\n[subject]\nCN=localhost\n")
        subprocess.run(["/usr/bin/openssl", "req", "-config", config, "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-subj", "/CN=localhost", "-days", "1", "-out", cert, "-keyout", key],
                       check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        with self.client("reject", "wss") as (sock, _, _):
            try:
                with context.wrap_socket(sock, server_side=True) as tls:
                    self.assertEqual(tls.recv(1), b"")
            except (ssl.SSLError, ConnectionResetError):
                pass  # The client may abort before the server finishes the handshake.
        self.assertIn(b"certificate", self.output.lower())

    def test_client_rejects_masked_reply(self):
        with self.client("invalid") as (sock, stream, accept):
            sock.sendall(switch(accept) + frame(1, b"x", masked=True))
            self.assertEqual(receive(stream, masked=True), (8, struct.pack(">H", 1002)))
        self.assertIn(b"invalid WebSocket frame", self.output)

    def test_deadline(self):
        with self.client("deadline") as (sock, stream, accept):
            sock.sendall(switch(accept) + b"\x81\x02A")
            self.assertEqual(stream.read(1), b"")
        self.assertIn(b"timeout", self.output)

    def test_server(self):
        with self.server() as (sock, stream):
            payload = bytes(range(256)) * 300
            sock.sendall(frame(2, payload[:126], masked=True, final=False) + frame(9, b"?", masked=True)
                         + frame(0, payload[126:], masked=True))
            self.assertEqual(receive(stream, masked=False), (10, b"?"))
            self.assertEqual(receive(stream, masked=False), (2, payload))
            for message in (b"", b"x" * 125, b"x" * 126, b"x" * 65535, b"x" * 65536):
                sock.sendall(frame(1, message, masked=True))
                self.assertEqual(receive(stream, masked=False), (1, message))
            sock.sendall(frame(8, b"\x03\xe8", masked=True))
            self.assertEqual(receive(stream, masked=False), (8, b"\x03\xe8"))
        self.assertIn(b"peer closed (1000)", self.output)

    def test_opaque_handshake_fields(self):
        # HTTP field values may contain obs-text. Ignore unrelated octets
        # without decoding the entire handshake as Vela text.
        extra = b"X-Opaque: \x80\xff\r\n"
        with self.server(more=extra) as (sock, stream):
            sock.sendall(frame(8, b"", masked=True))
            self.assertEqual(receive(stream, masked=False), (8, b""))
        with self.client("invalid") as (sock, stream, accept):
            sock.sendall(switch(accept, extra) + frame(8, b"\x03\xe8"))
            self.assertEqual(receive(stream, masked=True), (8, b"\x03\xe8"))
        self.assertIn(b"peer closed (1000)", self.output)

    def test_fragment_count_includes_empty_frames(self):
        with self.server() as (sock, stream):
            first = frame(2, b"a", masked=True, final=False)
            empty = frame(0, b"", masked=True, final=False)
            last = frame(0, b"b", masked=True)
            sock.sendall(first + empty * 4094 + last)
            self.assertEqual(receive(stream, masked=False), (2, b"ab"))
            sock.sendall(first + empty * 4095 + last)
            self.assertEqual(receive(stream, masked=False), (8, struct.pack(">H", 1009)))

    def test_invalid_frames(self):
        cases = [
            (frame(1, b"x"), 1002),  # server requires masks
            (frame(0, b"", masked=True), 1002),
            (frame(9, b"", masked=True, final=False), 1002),
            (frame(3, b"", masked=True), 1002),  # reserved data opcode
            (frame(0x41, b"", masked=True), 1002),  # no negotiated RSV1
            (b"\x89\xfe", 1002),  # oversized control, no mask needed to reject
            (b"\x82\xff" + struct.pack(">Q", 1 << 63), 1002),
            (b"\x82\xff" + struct.pack(">Q", 65535), 1002),
            (b"\x82\xfe\x00\x01", 1002),  # nonminimal length
            (b"\x82\xff" + struct.pack(">Q", 16 * 1024 * 1024 + 1), 1009),
            (frame(1, b"\xff", masked=True), 1007),
            (frame(1, b"\0", masked=True), 1003),
            (frame(8, b"\x03\xed", masked=True), 1002),
            (frame(8, b"\x03\xe8\xff", masked=True), 1007),
        ]
        for data, code in cases:
            with self.subTest(frame=data), self.server() as (sock, stream):
                sock.sendall(data)
                self.assertEqual(receive(stream, masked=False), (8, struct.pack(">H", code)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
