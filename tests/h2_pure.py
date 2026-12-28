"""Prior-knowledge h2c over loopback. Set PURE_H2 to the built h2_example."""
import contextlib
import os
import shutil
import socket
import struct
import subprocess
import time
import unittest


EXE = os.environ.get("PURE_H2")
PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
HELLO = b"Hello from Vela!\n"
CURL = shutil.which("curl")


def frame(kind, flags=0, stream=0, payload=b""):
    return len(payload).to_bytes(3, "big") + struct.pack("!BBI", kind, flags, stream) + payload


def setting(key, value):
    return struct.pack("!HI", key, value)


def octets(value):
    assert len(value) < 127
    return bytes([len(value)]) + value


def request(method=b"GET", path=b"/", length=None):
    # HPACK static indices or unindexed literals. No encoder dependency.
    verb = {b"GET": b"\x82", b"POST": b"\x83"}.get(method, b"\x02" + octets(method))
    target = b"\x84" if path == b"/" else b"\x04" + octets(path)
    fields = verb + b"\x86" + target + b"\x01" + octets(b"localhost")
    if length is not None:
        fields += b"\x0f\x0d" + octets(str(length).encode())
    return fields


def exact(peer, count):
    data = bytearray()
    while len(data) < count:
        part = peer.recv(count - len(data))
        if not part:
            raise EOFError(f"received {len(data)} of {count} bytes")
        data.extend(part)
    return bytes(data)


def receive(peer):
    size = int.from_bytes(exact(peer, 3), "big")
    kind, flags, stream = struct.unpack("!BBI", exact(peer, 6))
    return kind, flags, stream, exact(peer, size)


@contextlib.contextmanager
def listener(connections=1):
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        address = reservation.getsockname()
    proc = subprocess.Popen([EXE, str(address[1]), str(connections)])
    try:
        until = time.monotonic() + 5
        while True:
            try:
                peer = socket.create_connection(address, timeout=5)
                break
            except ConnectionRefusedError:
                if proc.poll() is not None or time.monotonic() >= until:
                    raise
                time.sleep(.01)
        with peer:
            yield peer, address[1]
        if proc.wait(timeout=5) != 0:
            raise AssertionError(f"server exited with {proc.returncode}")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


@unittest.skipUnless(EXE, "set PURE_H2 to the pure h2_example binary")
class PureH2(unittest.TestCase):
    def open(self, peer, options=b""):
        peer.sendall(PREFACE[:9])
        peer.sendall(PREFACE[9:] + frame(4, payload=options))
        self.assertEqual(receive(peer), (4, 0, 0, setting(1, 0) + setting(3, 1) + setting(6, 8192)))
        self.assertEqual(receive(peer), (4, 1, 0, b""))
        peer.sendall(frame(4, 1))

    def response(self, peer, stream, status, body, head=False):
        code = {200: b"\x88", 404: b"\x8d"}.get(status, b"\x08\x03" + str(status).encode())
        block = code + b"\x0f\x0d" + octets(str(len(body)).encode())
        empty = head or not body
        self.assertEqual(receive(peer), (1, 5 if empty else 4, stream, block))
        if not empty:
            self.assertEqual(receive(peer), (0, 1, stream, body))

    def test_preface_settings_ping_and_sequential_requests(self):
        with listener() as (peer, _):
            self.open(peer, setting(0xfefe, 1))
            peer.sendall(frame(255, payload=b"extension") + frame(6, payload=b"12345678"))
            self.assertEqual(receive(peer), (6, 1, 0, b"12345678"))
            peer.sendall(frame(1, 5, 1, request()) + frame(1, 5, 3, request(b"HEAD")) +
                         frame(1, 5, 5, request(path=b"/missing")))
            self.response(peer, 1, 200, HELLO)
            self.response(peer, 3, 200, HELLO, head=True)
            self.response(peer, 5, 404, b"Not found\n")
            peer.sendall(frame(7, payload=bytes(8)))
            self.assertEqual(peer.recv(1), b"")

    def test_continuation_padding_binary_and_priority(self):
        with listener() as (peer, _):
            self.open(peer)
            data = b"\x00\xff\x01abc"
            block = request(b"POST", b"/echo", len(data))
            first = b"\x01" + bytes(5) + block[:5] + b"\x00"
            peer.sendall(frame(1, 40, 1, first) + frame(9, 4, 1, block[5:]) +
                         frame(0, 8, 1, b"\x01" + data[:2] + b"\x00") + frame(0, 1, 1, data[2:]))
            for stream in (0, 1, 0):
                self.assertEqual(receive(peer), (8, 0, stream, struct.pack("!I", 4)))
            self.response(peer, 1, 200, data)

    def test_partial_response_waits_for_credit(self):
        with listener() as (peer, _):
            self.open(peer, setting(4, 2))
            peer.sendall(frame(1, 5, 1, request()) + frame(6, payload=b"blocked!"))
            self.assertEqual(receive(peer), (1, 4, 1, b"\x88\x0f\x0d\x0217"))
            self.assertEqual(receive(peer), (0, 0, 1, HELLO[:2]))
            self.assertEqual(receive(peer), (6, 1, 0, b"blocked!"))
            peer.sendall(frame(8, 0, 1, struct.pack("!I", 15)))
            self.assertEqual(receive(peer), (0, 1, 1, HELLO[2:]))

    def test_continue_and_maximum_payload(self):
        with listener() as (peer, _):
            self.open(peer)
            data = bytes(range(256)) * 64
            block = request(b"POST", b"/echo?binary", len(data))
            block += b"\x00" + octets(b"expect") + octets(b"100-continue")
            peer.sendall(frame(1, 4, 1, block))
            self.assertEqual(receive(peer), (1, 4, 1, b"\x08\x03100"))
            peer.sendall(frame(0, 1, 1, data))
            self.assertEqual(receive(peer), (8, 0, 0, struct.pack("!I", len(data))))
            self.response(peer, 1, 200, data)

    def test_refusing_a_second_stream_preserves_the_first(self):
        with listener() as (peer, _):
            self.open(peer)
            peer.sendall(frame(1, 4, 1, request(b"POST", b"/echo")) +
                         frame(1, 5, 3, request(b"HEAD")) + frame(0, 1, 1, b"abc"))
            self.assertEqual(receive(peer), (3, 0, 3, struct.pack("!I", 7)))
            self.assertEqual(receive(peer), (8, 0, 0, struct.pack("!I", 3)))
            self.response(peer, 1, 200, b"abc")

    def test_invalid_headers_and_length_reset_only_the_stream(self):
        with listener() as (peer, _):
            self.open(peer)
            bad = [b"\x82\x86\x84", request() + b"\x82", request(length=1),
                   request() + b"\x00" + octets(b"connection") + octets(b"close"),
                   request() + b"\x00" + octets(b"host") + octets(b"other"),
                   b"\x82\x86\x84\x01" + octets(b"localhost:65536")]
            for i, block in enumerate(bad):
                stream = i * 2 + 1
                peer.sendall(frame(1, 5, stream, block))
                self.assertEqual(receive(peer), (3, 0, stream, struct.pack("!I", 1)))
            stream = 2 * len(bad) + 1
            peer.sendall(frame(1, 5, stream, request()))
            self.response(peer, stream, 200, HELLO)

    def test_connection_errors(self):
        for packet, expected in ((frame(6, payload=b"short"), 6),
                                 (frame(4, payload=setting(2, 2)), 1),
                                 (frame(4, payload=setting(4, 1 << 31)), 3),
                                 (frame(1, 5, 2, request()), 1),
                                 (frame(1, 1, 1, b"\x82") + frame(9, 4, 3, b"\x84"), 1),
                                 (frame(1, 5, 1, b"\xbe"), 9),
                                 (frame(0, 1, 1), 1),
                                 (frame(0, 0, 1, bytes(16385))[:9], 6)):
            with self.subTest(packet=packet), listener() as (peer, _):
                self.open(peer)
                peer.sendall(packet)
                self.assertEqual(receive(peer), (7, 0, 0, struct.pack("!II", 0, expected)))

    def test_preface_requires_settings(self):
        with listener() as (peer, _):
            peer.sendall(PREFACE + frame(6, payload=b"12345678"))
            self.assertEqual(receive(peer)[:3], (4, 0, 0))
            self.assertEqual(receive(peer), (7, 0, 0, struct.pack("!II", 0, 1)))
        with listener() as (peer, _):
            peer.sendall(b"X" + PREFACE[1:])
            self.assertEqual(peer.recv(1), b"")

    @unittest.skipUnless(CURL, "curl not installed")
    def test_curl_prior_knowledge(self):
        if b"HTTP2" not in subprocess.check_output([CURL, "--version"]):
            self.skipTest("curl lacks HTTP/2")
        with listener(2) as (probe, port):
            probe.close()
            result = subprocess.run([CURL, "-q", "--noproxy", "*", "--http2-prior-knowledge",
                                     "-fsS", "--data-binary", "@-", "-w", "%{http_version}",
                                     f"http://127.0.0.1:{port}/echo"],
                                    input=b"\x00\xffvela", capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, b"\x00\xffvela2")


if __name__ == "__main__":
    unittest.main()
