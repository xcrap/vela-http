"""Hostile QUIC datagrams and stream data against both Vela roles over loopback.

Run with a Python that has aioquic. Every attack sits next to the ordinary
exchange that it must not disturb.
"""
import collections
from contextlib import contextmanager
import os
from pathlib import Path
import platform
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest

from aioquic import tls
from aioquic.buffer import encode_uint_var
from aioquic.h3.connection import H3Connection, encode_frame
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.crypto import CryptoPair
from aioquic.quic.events import ConnectionTerminated, HandshakeCompleted
from aioquic.quic.packet import QuicPacketType, QuicProtocolVersion
from aioquic.quic.packet_builder import QuicDeliveryState

import modern

ROOT = modern.ROOT
LOCAL = modern.LOCAL
PURE = ROOT / "packages/vela-http/pure"
PAGE = os.sysconf("SC_PAGE_SIZE")
WINDOW = 262144
SMALL, LARGE = 60000, 600000
PROGRAM = r'''
import http

fn handle(req: string) -> Result {
    target = http.target(req)?
    if target == "/sum" {
        data = http.bodyBytes(req)?
        total = 0
        for i in 0..data.len { total = (total * 31 + data[i]) % 1000003 }
        return http.respond(req, 200, "", text(data.len) + " " + text(total))
    }
    if target == "/small" || target == "/large" { return http.respond(req, 200, "", readFile(arg(1) + target)?) }
    return http.respond(req, 200, "", "ok")
}

fn main() {
    if arg(1) == "get" {
        q = http.request("GET", arg(2))
        q.options = http.version(http.options(2000, 9000, 0, 0, 0), "HTTP/3")?
        q.options = http.trust(q.options, arg(3))?
        sent = http.send(q)
        if !sent.ok { fail(sent.error) }
        reply = http.response(sent.value)
        body = reply.body
        print(text(reply.status) + " " + text(body.len))
        return
    }
    server = http.listenTls("", 0, arg(2), arg(3))?
    http.maxStreams(server, 16)?
    writeFile(arg(1) + "/port", http.port(server)?)?
    http.run(server, 16, 0, handle)?
}
'''


def digest(data):
    total = 0
    for byte in data:
        total = (total * 31 + byte) % 1000003
    return f"{len(data)} {total}".encode()


class Peer:
    """An aioquic client that can also place arbitrary frames in its packets."""

    def __init__(self, port, ca, relay=None):
        config = QuicConfiguration(is_client=True, alpn_protocols=["h3"], server_name="localhost",
                                   cipher_suites=[tls.CipherSuite.AES_128_GCM_SHA256],
                                   supported_versions=[QuicProtocolVersion.VERSION_1])
        config.load_verify_locations(cafile=str(ca))
        self.quic = QuicConnection(configuration=config)
        self.udp = socket.socket(type=socket.SOCK_DGRAM)
        self.udp.bind((LOCAL, 0))
        self.remote = (LOCAL, port)
        self.relay = relay
        self.http = self.closed = None
        self.first = None
        self.status, self.body, self.ended = {}, collections.defaultdict(bytes), set()
        self.pending, self.acked = [], 0
        original = self.quic._write_application

        def delivered(state, raw):
            if state == QuicDeliveryState.ACKED:
                self.acked += 1
            else:
                self.pending.append(raw)

        def write(builder, path, now):
            while self.http and self.pending:
                raw = self.pending[0]
                # Both calls stop here when the congestion window is full.
                builder.start_packet(QuicPacketType.ONE_RTT, self.quic._cryptos[tls.Epoch.ONE_RTT])
                builder.start_frame(1, capacity=len(raw), handler=delivered, handler_args=(raw,)).extend(raw)
                self.pending.pop(0)
            original(builder, path, now)

        self.quic._write_application = write
        self.quic.connect(self.remote, now=time.monotonic())

    def close(self):
        self.udp.close()

    def send(self, packet):
        if self.relay is None:
            self.udp.sendto(packet, self.remote)
        else:
            for item in self.relay(packet):
                self.udp.sendto(item, self.remote)

    def flush(self):
        timer = self.quic.get_timer()
        if timer is not None and timer <= time.monotonic():
            self.quic.handle_timer(now=time.monotonic())
        for packet, _ in self.quic.datagrams_to_send(now=time.monotonic()):
            self.send(packet)

    def run(self, until, limit=9):
        end = time.monotonic() + limit
        while not until() and not self.closed and time.monotonic() < end:
            self.flush()
            if select.select([self.udp], [], [], .005)[0]:
                packet, source = self.udp.recvfrom(4096)
                if self.first is None:
                    self.first = packet
                self.quic.receive_datagram(packet, source, now=time.monotonic())
            while (event := self.quic.next_event()) is not None:
                if isinstance(event, HandshakeCompleted):
                    self.http = H3Connection(self.quic)
                if isinstance(event, ConnectionTerminated):
                    self.closed = event
                for part in self.http.handle_event(event) if self.http else ():
                    if isinstance(part, HeadersReceived):
                        self.status[part.stream_id] = dict(part.headers)[b":status"]
                    elif isinstance(part, DataReceived):
                        self.body[part.stream_id] += part.data
                    if getattr(part, "stream_ended", False):
                        self.ended.add(part.stream_id)
        self.flush()
        return bool(until())

    @property
    def confirmed(self):
        return self.http is not None and self.quic._handshake_confirmed

    def fields(self, path, *extra, method=b"GET"):
        return [(b":method", method), (b":scheme", b"https"), (b":authority", b"localhost"),
                (b":path", path), *extra]

    def post(self, body):
        stream = self.quic.get_next_available_stream_id()
        self.http.send_headers(stream, self.fields(b"/sum", (b"content-length", str(len(body)).encode()),
                                                   method=b"POST"))
        self.http.send_data(stream, body, end_stream=True)
        return stream

    def get(self):
        stream = self.quic.get_next_available_stream_id()
        self.http.send_headers(stream, self.fields(b"/"), end_stream=True)
        return self.run(lambda: stream in self.ended) and self.body[stream] == b"ok"


def stream_frame(stream, offset, data, fin=False):
    return bytes([14 | fin]) + b"".join(map(encode_uint_var, (stream, offset, len(data)))) + data


class QuicCore(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = Path(temp.name)
        modern.certificates(next(modern.tools("openssl")), cls.work)
        cls.ca = cls.work / "ca.pem"
        source = cls.work / "main.vel"
        source.write_text(PROGRAM)
        cls.exe = cls.work / "server"
        subprocess.run([ROOT / "vela", "build", source, "-o", cls.exe], check=True,
                       stdout=subprocess.DEVNULL, timeout=300)
        (cls.work / "small").write_text("x" * SMALL)
        (cls.work / "large").write_text("x" * LARGE)

    @contextmanager
    def server(self):
        port = self.work / "port"
        port.unlink(missing_ok=True)
        with subprocess.Popen([self.exe, self.work, self.work / "server.pem", self.work / "server.key"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, start_new_session=True) as proc:
            try:
                end = time.monotonic() + 15
                while not port.exists() or not port.stat().st_size:
                    self.assertIsNone(proc.poll())
                    self.assertLess(time.monotonic(), end, "server never listened")
                    time.sleep(.01)
                proc.port = int(port.read_text())
                yield proc
            finally:
                os.killpg(proc.pid, signal.SIGKILL)

    @contextmanager
    def peer(self, port, relay=None):
        peer = Peer(port, self.ca, relay)
        try:
            self.assertTrue(peer.run(lambda: peer.confirmed), "handshake")
            yield peer
        finally:
            peer.close()

    def memory(self, proc):
        table = subprocess.check_output(["ps", "-o", "rss=", "-g", str(proc.pid)], text=True)
        return sum(map(int, table.split())) / 1024

    # A datagram from the client's address that starts with a long header
    # but never authenticates.
    def test_tail_after_a_long_packet(self):
        def forged(first, server, client, tail):
            token = b"\0" if first == 0xc0 else b""
            return (bytes([first, 0, 0, 0, 1, len(server)]) + server + bytes([len(client)]) + client +
                    token + b"\x14" + os.urandom(20) + tail)

        with self.server() as server:
            for first, tail in ((0xe0, b"\0\1"), (0xc0, b"\0\1"), (0xe0, bytes(900) + b"\1"), (0xe0, b"\0\0"),
                                (0xe0, b"\x41\1\2"), (0xe0, b"\0" + os.urandom(300))):
                with self.subTest(first=first, tail=tail[:3]), self.peer(server.port) as peer:
                    self.assertTrue(peer.get())
                    size = peer.first[5]
                    source = peer.first[7 + size:7 + size + peer.first[6 + size]]
                    peer.udp.sendto(forged(first, source, peer.quic.host_cid, tail), peer.remote)
                    self.assertTrue(peer.get(), "the connection ended")

    def fetch(self, port, path):
        return subprocess.Popen([self.exe, "get", f"https://{LOCAL}:{port}{path}", self.ca],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    # The Vela client behind a relay that stands in for the server address.
    # inject(relay, client, server packets so far) returns the relay.
    def relayed(self, server, path, inject):
        relay = socket.socket(type=socket.SOCK_DGRAM)
        upstream = socket.socket(type=socket.SOCK_DGRAM)
        relay.bind((LOCAL, 0))
        upstream.bind((LOCAL, 0))
        with self.fetch(relay.getsockname()[1], path) as client:
            address, count = None, 0
            try:
                end = time.monotonic() + 11
                while client.poll() is None and time.monotonic() < end:
                    if select.select([relay], [], [], .002)[0]:
                        packet, address = relay.recvfrom(4096)
                        if count == 0:
                            relay = inject(relay, address, 0)
                        upstream.sendto(packet, (LOCAL, server.port))
                    if select.select([upstream], [], [], .002)[0]:
                        relay.sendto(upstream.recv(4096), address)
                        count += 1
                        relay = inject(relay, address, count)
                if client.poll() is None:
                    client.kill()
                output, error = client.communicate()
                return output.decode().strip() or error.decode().strip()
            finally:
                relay.close()
                upstream.close()

    def test_client_discards_datagrams(self):
        cid = bytes(range(8))
        cases = {"nothing": None, "one byte": b"\0", "empty": b"", "30 bytes": bytes(30), "1351 bytes": bytes(1351),
                 "1400 random bytes": os.urandom(1400), "1350 random bytes": os.urandom(1350),
                 "long header": b"\xe0\0\0\0\1\x08" + cid + b"\x08" + cid + b"\x14" + bytes(20),
                 "version negotiation": b"\x80\0\0\0\0\x08" + cid + b"\x08" + cid + b"\xff\0\0\x1d"}
        with self.server() as server:
            for name, packet in cases.items():
                # Before the server's first reply, in the handshake and later.
                for moment in (0, 2, 12):
                    def inject(relay, address, count):
                        if count == moment and packet is not None:
                            relay.sendto(packet, address)
                        return relay
                    if packet is not None or moment == 0:
                        with self.subTest(name, moment=moment):
                            self.assertEqual(self.relayed(server, "/small", inject), f"200 {SMALL}")

    def test_client_survives_an_unreachable_port(self):
        # The client's next packet draws a real ICMP error from the loopback
        # interface, which looks the same to the client as a forged one.
        def inject(relay, address, count):
            if count != 12:
                return relay
            port = relay.getsockname()[1]
            relay.close()
            time.sleep(.05)
            again = socket.socket(type=socket.SOCK_DGRAM)
            again.bind((LOCAL, port))
            return again

        with self.server() as server:
            self.assertEqual(self.relayed(server, "/small", inject), f"200 {SMALL}")
        # Without any reply the same error still ends the attempt early.
        with socket.socket(type=socket.SOCK_DGRAM) as unused:
            unused.bind((LOCAL, 0))
            port = unused.getsockname()[1]
        start = time.monotonic()
        with self.fetch(port, "/") as client:
            self.assertIn(b"HTTP/3 handshake or request failed", client.communicate(timeout=12)[1])
        self.assertLess(time.monotonic() - start, 6)

    def test_version_negotiation_from_the_server(self):
        with socket.socket(type=socket.SOCK_DGRAM) as udp:
            udp.bind((LOCAL, 0))
            udp.settimeout(8)
            start = time.monotonic()
            with self.fetch(udp.getsockname()[1], "/") as client:
                try:
                    packet, address = udp.recvfrom(4096)
                    refusal = b"\x80\0\0\0\0\x08" + packet[15:23] + b"\x08" + packet[6:14]
                    udp.sendto(refusal + b"\0\0\0\1", address)
                    packet, address = udp.recvfrom(4096)
                    self.assertEqual(packet[6:14], refusal[15:23])
                    udp.sendto(refusal + b"\xff\0\0\x1d", address)
                    self.assertIn(b"HTTP/3 handshake or request failed", client.communicate(timeout=8)[1])
                    self.assertLess(time.monotonic() - start, 6)
                finally:
                    client.kill()

    def test_rejected_datagrams_do_not_delay_probes(self):
        # Acknowledge the ClientHello and nothing else. The client then has
        # to send padded PINGs, however often other datagrams wake it.
        with socket.socket(type=socket.SOCK_DGRAM) as udp:
            udp.bind((LOCAL, 0))
            udp.settimeout(.1)
            with self.fetch(udp.getsockname()[1], "/") as client:
                try:
                    keys = address = None
                    probed = False
                    number = 0
                    end = time.monotonic() + 8
                    while not probed and time.monotonic() < end:
                        self.assertIsNone(client.poll(), "the client gave up")
                        if address:
                            udp.sendto(b"\0", address)
                        try:
                            packet, address = udp.recvfrom(4096)
                        except TimeoutError:
                            continue
                        if keys is None:
                            keys = CryptoPair()
                            keys.setup_initial(cid=packet[6:14], is_client=False, version=1)
                            expected = 0
                        _, payload, received = keys.decrypt_packet(packet, 26, expected)
                        expected = received + 1
                        probed = payload[0] == 1
                        ack = b"\2" + encode_uint_var(received) + b"\0\0" + encode_uint_var(received) + bytes(1100)
                        head = (b"\xc1\0\0\0\1\x08" + packet[15:23] + b"\x08" + b"testpeer" + b"\0" +
                                (len(ack) + 18 | 0x4000).to_bytes(2, "big") + number.to_bytes(2, "big"))
                        udp.sendto(keys.encrypt_packet(head, ack, number), address)
                        number += 1
                    self.assertTrue(probed, "no probe arrived")
                finally:
                    client.kill()

    def test_sparse_streams_do_not_commit_memory(self):
        with self.server() as server, self.peer(server.port) as peer:
            window = peer.quic._remote_max_stream_data_bidi_remote
            self.assertGreaterEqual(peer.quic._remote_max_data, 16 * window)
            before = self.memory(server)
            batch, count = b"", 0
            for stream in range(4):
                for offset in range(PAGE - 1, window, PAGE):
                    batch += stream_frame(stream * 4, offset, b"\0")
                    if len(batch) > 1000 or offset + PAGE >= window:
                        peer.pending.append(batch)
                        batch, count = b"", count + 1
            self.assertTrue(peer.run(lambda: peer.acked == count), (peer.acked, count, peer.closed))
            self.assertLess(self.memory(server) - before, 12)
            # Other streams of the same connection still work.
            peer.quic._local_next_stream_id_bidi = 16
            self.assertTrue(peer.get())

    def test_data_past_the_advertised_window(self):
        with self.server() as server:
            for extra, closed in ((0, False), (1, True)):
                with self.subTest(extra=extra), self.peer(server.port) as peer:
                    window = peer.quic._remote_max_stream_data_bidi_remote
                    peer.pending.append(stream_frame(0, window - 1, bytes(1 + extra)))
                    peer.run(lambda: peer.acked, 5)
                    self.assertEqual(peer.acked, not closed)
                    if closed:
                        self.assertIsNotNone(peer.closed, "no CONNECTION_CLOSE")
                        self.assertEqual(peer.closed.error_code, 3)

    def test_uploads_larger_than_the_first_window(self):
        body = os.urandom(LARGE)

        def lossy():
            held, count = [], 0

            def relay(packet):
                nonlocal count
                count += 1
                if packet[0] >= 128:
                    return [packet]
                if count % 12 == 0:
                    return []
                if count % 5 == 0:
                    held.append(packet)
                    return []
                released, held[:] = [packet, *held], []
                return released
            return relay

        with self.server() as server:
            for name, relay in (("direct", None), ("loss and reordering", lossy())):
                with self.subTest(name), self.peer(server.port, relay) as peer:
                    stream = peer.post(body)
                    limits = []

                    def done():
                        if stream in peer.quic._streams:
                            limits.append(peer.quic._streams[stream].max_stream_data_remote)
                        return stream in peer.ended
                    self.assertTrue(peer.run(done, 10), (peer.closed, limits[-1:]))
                    self.assertEqual((peer.status[stream], peer.body[stream]), (b"200", digest(body)))
                    self.assertGreater(max(limits), WINDOW)
                    self.assertLessEqual(max(limits), 2 * (LARGE + 1024) + WINDOW)

    def test_upload_over_a_long_path(self):
        # 200 ms of round trip, more than the first window in flight.
        body = os.urandom(WINDOW + 60000)
        with self.server() as server, socket.socket(type=socket.SOCK_DGRAM) as udp:
            udp.bind((LOCAL, 0))
            remote = (LOCAL, server.port)
            queue, client = collections.deque(), None

            def forward():
                nonlocal client
                while select.select([udp], [], [], 0)[0]:
                    packet, source = udp.recvfrom(4096)
                    if source != remote:
                        client = source
                    queue.append((time.monotonic() + .1, packet, client if source == remote else remote))
                while queue and queue[0][0] <= time.monotonic():
                    _, packet, target = queue.popleft()
                    udp.sendto(packet, target)

            peer = Peer(udp.getsockname()[1], self.ca)
            try:
                self.assertTrue(peer.run(lambda: forward() or peer.confirmed))
                stream = peer.post(body)
                self.assertTrue(peer.run(lambda: forward() or stream in peer.ended), peer.closed)
                self.assertEqual(peer.body[stream], digest(body))
            finally:
                peer.close()

    def test_more_gaps_than_the_table_holds(self):
        body = os.urandom(20000)
        with self.server() as server, self.peer(server.port) as peer:
            head = peer.http._encode_headers(0, peer.fields(
                b"/sum", (b"content-length", str(len(body)).encode()), method=b"POST"))
            data = encode_frame(1, head) + encode_frame(0, body)
            pieces = [stream_frame(0, at, data[at:at + 100], at + 100 >= len(data)) for at in range(0, len(data), 100)]
            # aioquic only accepts a reply on a stream that it opened.
            peer.quic._get_or_create_stream_for_send(0)
            peer.pending += pieces[1::2]
            # Packets that would need another range are not acknowledged.
            peer.run(lambda: peer.acked > 64, 1)
            self.assertEqual(peer.acked, 64)
            self.assertIsNone(peer.closed)
            # The gaps go first. Everything unacknowledged is sent again.
            peer.pending[:0] = pieces[::2]
            self.assertTrue(peer.run(lambda: 0 in peer.ended), (peer.closed, peer.acked))
            self.assertEqual((peer.status[0], peer.body[0]), (b"200", digest(body)))

    def test_client_receives_more_than_the_first_window(self):
        with self.server() as server, self.fetch(server.port, "/large") as client:
            output, error = client.communicate(timeout=15)
            self.assertEqual(output.decode().strip(), f"200 {LARGE}", error)

    def test_pure_functions(self):
        # Ranges, credit and rejected datagrams without a TLS handshake.
        for name in ("test_qreceive", "test_quic", "test_qcredit"):
            with self.subTest(name):
                exe = self.work / name
                source = PURE / (name + ".vel")
                if platform.system() == "Linux":
                    subprocess.run([ROOT / "vela", "build", source, "--target", "aarch64-linux-freestanding",
                                    "-o", exe], check=True, stdout=subprocess.DEVNULL)
                else:
                    # The compiler's own system call shim for hosted programs.
                    runtime = ROOT / "packages/vela/src"
                    code = self.work / (name + ".s")
                    subprocess.run([ROOT / "vela", "asm", source, "-o", code], check=True, stdout=subprocess.DEVNULL)
                    subprocess.run(["clang", "-I", runtime, code, runtime / "hostsys_darwin.s", "-o", exe], check=True)
                result = subprocess.run([exe], capture_output=True, timeout=30)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (0, b"", b""))


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    unittest.main()
