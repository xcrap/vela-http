"""RFC 8441 on a live HTTP/2 connection shared with ordinary requests."""
from contextlib import contextmanager
from pathlib import Path
import os
import signal
import socket
import subprocess
import tempfile
import time
import unittest

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import DataReceived, ResponseReceived, StreamEnded, StreamReset
from h2.settings import SettingCodes

ROOT = Path(__file__).resolve().parents[3]
SERVER = r'''
import http

fn echo(req: string) -> Result {
    if http.method(req)? != "CONNECT" { return http.respond(req, 200, "", "sibling") }
    if http.target(req)? != "/chat" { return http.respond(req, 403, "", "") }
    bypass = http.respond(req, 200, "", "")
    if bypass.ok { return failure("CONNECT bypassed WebSocket handshake") }
    body = http.bodyBytes(req)
    if body.ok { return failure("read HTTP body on CONNECT") }
    id = http.wsAccept(req, 5000, "chat", true)
    if !id.ok { return http.respond(req, 400, "", "") }
    key = id.value
    stale = http.method(req)
    if stale.ok { return failure("CONNECT request remained live") }
    if http.wsProtocol(key)? != "chat" { return failure("missing protocol") }
    msg = http.wsReadBlob(key)?
    http.wsQueueBytes(key, msg)?
    if http.wsFlush(key, 5000)? != "1" { return failure("queued data") }
    return http.wsClose(key, 1000, "done")
}

fn main() {
    server = http.listenConcurrent("", 0)?
    if arg(2) == "stream" { http.streaming(server, true)? }
    writeFile(arg(1), http.port(server)?)?
    http.run(server, 4, 0, echo)?
}
'''


def masked(op, payload):
    width = len(payload)
    head = bytes([op])
    if width < 126:
        head += bytes([128 + width])
    elif width < 65536:
        head += b"\xfe" + width.to_bytes(2, "big")
    else:
        head += b"\xff" + width.to_bytes(8, "big")
    mask = os.urandom(4)
    return head + mask + bytes(v ^ mask[i % 4] for i, v in enumerate(payload))


class Peer:
    def __init__(self, conn):
        self.conn = conn
        self.h2 = H2Connection(config=H2Configuration(client_side=True, validate_outbound_headers=False))
        self.h2.initiate_connection()
        self.headers, self.data, self.ended = {}, {}, set()
        self.flush()
        self.pump(lambda: self.h2.remote_settings[SettingCodes.ENABLE_CONNECT_PROTOCOL] == 1)

    def flush(self):
        self.conn.sendall(self.h2.data_to_send())

    def pump(self, ready):
        deadline = time.monotonic() + 6
        while not ready():
            if time.monotonic() >= deadline:
                raise TimeoutError("no progress")
            data = self.conn.recv(65536)
            if not data:
                raise EOFError("connection lost")
            for event in self.h2.receive_data(data):
                if isinstance(event, ResponseReceived):
                    self.headers[event.stream_id] = dict(event.headers)
                elif isinstance(event, DataReceived):
                    self.data.setdefault(event.stream_id, bytearray()).extend(event.data)
                    self.h2.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                elif isinstance(event, StreamEnded):
                    self.ended.add(event.stream_id)
                elif isinstance(event, StreamReset):
                    raise AssertionError(str(event))
            self.flush()

    def open(self, stream, path=b"/chat", method=b"CONNECT", protocol=b"websocket", extra=(), end=False):
        headers = [(b":method", method), (b":scheme", b"http"),
                   (b":path", path), (b":authority", b"localhost")]
        if protocol:
            headers.extend([(b":protocol", protocol), (b"sec-websocket-version", b"13"),
                            (b"sec-websocket-protocol", b"fallback, chat")])
        self.h2.send_headers(stream, headers + list(extra), end_stream=end)
        self.flush()
        self.pump(lambda: stream in self.headers)
        return self.headers[stream]

    def send(self, stream, payload, end=False):
        while payload:
            self.pump(lambda: self.h2.local_flow_control_window(stream) > 0)
            n = min(len(payload), 8192, self.h2.local_flow_control_window(stream))
            self.h2.send_data(stream, payload[:n], end_stream=end and n == len(payload))
            self.flush()
            payload = payload[n:]

    def sibling(self, stream):
        self.open(stream, b"/", b"GET", None, end=True)
        self.pump(lambda: stream in self.ended)
        assert self.data[stream] == b"sibling"


class ExtendedConnect(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = Path(temp.name)
        cls.exe = cls.work / "server"
        source = cls.work / "server.vel"
        source.write_text(SERVER)
        subprocess.run([ROOT / "vela", "build", source, "-o", cls.exe], check=True, timeout=180)

    @contextmanager
    def listener(self, mode="buffered"):
        with tempfile.TemporaryDirectory(dir=self.work) as tmp:
            marker = Path(tmp) / "port"
            proc = subprocess.Popen([self.exe, marker, mode], start_new_session=True)
            try:
                for _ in range(500):
                    if marker.is_file() and marker.read_text():
                        break
                    if proc.poll() is not None:
                        self.fail("listener exited")
                    time.sleep(.01)
                yield int(marker.read_text())
            finally:
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGTERM)
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()

    def test_fragmented_and_concurrent(self):
        with self.listener() as port, socket.create_connection(("127.0.0.1", port), timeout=6) as conn:
            peer = Peer(conn)
            self.assertEqual(peer.open(1), {b":status": b"200", b"sec-websocket-protocol": b"chat"})
            peer.send(1, masked(2, b"start") + masked(0x89, b"ping"))
            peer.pump(lambda: len(peer.data.get(1, b"")) >= 6)
            self.assertEqual(peer.data[1], b"\x8a\x04ping")
            peer.sibling(3)
            payload = bytes(range(256)) * 384
            blob = masked(0x80, payload)
            peer.send(1, blob[:1])
            peer.send(1, blob[1:])
            peer.pump(lambda: len(peer.data[1]) >= 6 + 10 + 5 + len(payload) + 8)
            self.assertEqual(peer.data[1][6:], b"\x82\x7f" + (len(payload) + 5).to_bytes(8, "big") +
                             b"start" + payload + b"\x88\x06\x03\xe8done")
            peer.send(1, masked(0x88, b"\x03\xe8done"), end=True)
            peer.pump(lambda: 1 in peer.ended)
            peer.sibling(5)

    def test_rejection_and_reset(self):
        with self.listener("stream") as port, socket.create_connection(("127.0.0.1", port), timeout=6) as conn:
            peer = Peer(conn)
            for i, options in enumerate([
                    dict(protocol=b"other"), dict(method=b"POST"), dict(end=True),
                    dict(extra=[(b"sec-websocket-key", b"should-not-be-here")]),
                    dict(extra=[(b"sec-websocket-version", b"13")]),
                    dict(extra=[(b"content-length", b"0")])]):
                stream = i * 2 + 1
                self.assertEqual(peer.open(stream, **options)[b":status"], b"400")
                peer.pump(lambda: stream in peer.ended)
                if not options.get("end"):
                    peer.h2.end_stream(stream)
                    peer.flush()
            self.assertEqual(peer.open(13, path=b"/deny")[b":status"], b"403")
            self.assertEqual(peer.open(15)[b":status"], b"200")
            peer.h2.reset_stream(15)
            peer.flush()
            peer.sibling(17)


if __name__ == "__main__":
    unittest.main(verbosity=2)
