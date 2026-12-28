"""Loopback interoperability for the standalone Vela RFC 6455 server."""
import base64
from contextlib import contextmanager
import hashlib
import os
import socket
import subprocess
import time
import unittest

PROGRAM = os.environ.get("PURE_WS")
KEY = b"dGhlIHNhbXBsZSBub25jZQ=="
GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
REQUEST = (b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive, Upgrade\r\n"
           b"Upgrade: WebSocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: " + KEY + b"\r\n\r\n")


def frame(opcode, data=b"", final=True):
    size = len(data)
    length = bytes([size | 128]) if size < 126 else b"\xfe" + size.to_bytes(2, "big")
    mask = os.urandom(4)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
    return bytes([opcode | (128 if final else 0)]) + length + mask + masked


@unittest.skipUnless(PROGRAM, "set PURE_WS to the built ws_example executable")
class WebSocket(unittest.TestCase):
    @contextmanager
    def server(self, count=1):
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            self.addr = reserve.getsockname()
        with subprocess.Popen([PROGRAM, str(self.addr[1]), str(count)],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            self.proc = proc
            try:
                yield
                out, err = proc.communicate(timeout=6)
                self.assertEqual((proc.returncode, out, err), (0, b"", b""))
            finally:
                if proc.poll() is None:
                    proc.kill()

    def connect(self):
        deadline = time.monotonic() + 5
        while True:
            try:
                return socket.create_connection(self.addr, timeout=4)
            except ConnectionRefusedError:
                if self.proc.poll() is not None:
                    self.fail(f"server exited before request: {self.proc.stderr.read()!r}")
                if time.monotonic() > deadline:
                    self.fail("server did not listen")
                time.sleep(.01)

    def handshake(self, reader, code=101, key=KEY):
        self.assertEqual(reader.readline().split()[:2], [b"HTTP/1.1", str(code).encode()])
        fields = {}
        while True:
            line = reader.readline()
            self.assertTrue(line.endswith(b"\r\n"), line)
            if line == b"\r\n":
                break
            name, value = line.split(b":", 1)
            self.assertNotIn(name.lower(), fields)
            fields[name.lower()] = value.strip()
        if code == 101:
            self.assertEqual(fields[b"connection"].lower(), b"upgrade")
            self.assertEqual(fields[b"upgrade"].lower(), b"websocket")
            self.assertEqual(fields[b"sec-websocket-accept"], base64.b64encode(hashlib.sha1(key + GUID).digest()))
            self.assertNotIn(b"sec-websocket-extensions", fields)
            self.assertNotIn(b"sec-websocket-protocol", fields)
            self.assertNotIn(b"content-length", fields)
        else:
            self.assertEqual(fields[b"content-length"], b"0")
            self.assertNotIn(b"sec-websocket-accept", fields)
            if code == 426:
                self.assertEqual(fields[b"sec-websocket-version"], b"13")

    def received(self, reader, opcode, data):
        head = reader.read(2)
        self.assertEqual(len(head), 2)
        self.assertEqual(head[0], 128 | opcode)
        self.assertLess(head[1], 128, "server sent a masked frame")
        size = head[1]
        if size == 126:
            size = int.from_bytes(reader.read(2), "big")
            self.assertGreaterEqual(size, 126)
        self.assertEqual(size, len(data))
        self.assertEqual(reader.read(size), data)

    def test_fragmented_text_ping_and_close(self):
        with self.server(), self.connect() as sock, sock.makefile("rb") as reader:
            sock.sendall(REQUEST)
            self.handshake(reader)
            text = "Pico 🌋\0".encode()
            sock.sendall(frame(1, text[:6], False) + frame(9, b"still here") + frame(10) +
                         frame(0, text[6:]) + frame(8, b"\x03\xe8bye"))
            self.received(reader, 10, b"still here")
            self.received(reader, 1, text)
            self.received(reader, 8, b"\x03\xe8bye")
            self.assertEqual(reader.read(), b"")

    def test_binary_and_dynamic_nonce(self):
        with self.server(), self.connect() as sock, sock.makefile("rb") as reader:
            key = base64.b64encode(os.urandom(16))
            request = REQUEST.replace(KEY, key).replace(b"/ws", b"/ws?mode=binary")
            sock.sendall(request[:-2] + b"Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n")
            self.handshake(reader, key=key)
            for size in (0, 1, 125, 126, 8192):
                value = bytes(range(256)) * 32
                raw = frame(2, value[:size])
                for part in (raw[:1], raw[1:3], raw[3:7], raw[7:]):
                    sock.sendall(part)
                self.received(reader, 2, value[:size])
            sock.sendall(frame(8))
            self.received(reader, 8, b"")

    def test_bad_handshakes(self):
        bad = [(REQUEST.replace(b"GET", b"POST"), 400),
               (REQUEST.replace(b"/ws", b"/other"), 404),
               (REQUEST.replace(b"HTTP/1.1", b"HTTP/1.0"), 400),
               (REQUEST.replace(b"Host: localhost\r\n", b""), 400),
               (REQUEST.replace(b"keep-alive", b"close"), 400),
               (REQUEST.replace(b"Upgrade: WebSocket", b"Upgrade: h2c"), 400),
               (REQUEST.replace(b"Version: 13", b"Version: 12"), 426),
               (REQUEST.replace(KEY, KEY[:-1]), 400),
               (REQUEST.replace(KEY, KEY[:-3] + b"R=="), 400),
               (REQUEST[:-2] + b"Sec-WebSocket-Key: " + KEY + b"\r\n\r\n", 400),
               (REQUEST[:-2] + b"Content-Length: 4\r\n\r\n", 413),
               (REQUEST[:-2] + b"Transfer-Encoding: chunked\r\n\r\n", 400)]
        with self.server(len(bad)):
            for request, status in bad:
                with self.subTest(request=request), self.connect() as sock, sock.makefile("rb") as reader:
                    sock.sendall(request)
                    self.handshake(reader, status)

    def test_protocol_errors(self):
        bad = [(b"\x81\x00", 1002), (frame(3), 1002), (frame(0, b"orphan"), 1002),
               (frame(1, b"open", False) + frame(2), 1002), (frame(9, b"x", False), 1002),
               (frame(9, bytes(126)), 1002), (frame(8, b"x"), 1002),
               (frame(8, b"\x03\xed"), 1002), (frame(8, b"\x03\xe8\x80"), 1007),
               (frame(1, b"\xc0\x80"), 1007), (frame(1, b"\xed\xa0\x80"), 1007),
               (frame(1, b"\xf4\x90\x80\x80"), 1007), (frame(1, b"\xe2"), 1007),
               (b"\x82\xfe\x00\x01maskx", 1002), (b"\x82\xfe\x20\x01mask", 1009),
               (frame(2, bytes(8192), False) + frame(0, b"x"), 1009)]
        with self.server(len(bad)):
            for wire, code in bad:
                with self.subTest(frame=wire[:10]), self.connect() as sock, sock.makefile("rb") as reader:
                    sock.sendall(REQUEST)
                    self.handshake(reader)
                    sock.sendall(wire)
                    self.received(reader, 8, code.to_bytes(2, "big"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
