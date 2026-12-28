"""Loopback HTTP/3 with independent aioquic / pylsqpack peers.

The test peers hold back encoder-stream bytes to force cross-stream
reordering, and observe feedback on the wire. Vela uses its own codec.
"""
from pathlib import Path
import socket
import subprocess
import sys
import time
import unittest

import pylsqpack
from aioquic.buffer import Buffer
from aioquic.h3.connection import H3Connection, FrameType, Setting, encode_frame
from aioquic.h3.events import HeadersReceived, DataReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import ConnectionTerminated, HandshakeCompleted, StreamDataReceived
from aioquic.quic.packet import pull_quic_header, QuicProtocolVersion
from aioquic.tls import CipherSuite

# Do not let tests/http.py shadow the standard library's http package.
sys.path.insert(0, str(Path(__file__).parent))
import modern
sys.path.pop(0)


class DynamicConnection(H3Connection):
    def _init_connection(self):
        # Some aioquic releases default to a zero-capacity decoder.
        self._max_table_capacity = 4096
        self._blocked_streams = 16
        self._decoder = pylsqpack.Decoder(4096, 16)
        super()._init_connection()


def flush(udp, quic):
    timer = quic.get_timer()
    if timer is not None and timer <= time.monotonic():
        quic.handle_timer(now=time.monotonic())
    for data, peer in quic.datagrams_to_send(now=time.monotonic()):
        udp.sendto(data, peer)


def packets(udp, fixture, client):
    conf = QuicConfiguration(is_client=client, alpn_protocols=["h3"], server_name="localhost",
                             cipher_suites=[CipherSuite.AES_128_GCM_SHA256],
                             supported_versions=[QuicProtocolVersion.VERSION_1])
    http = quic = None
    if client:
        conf.load_verify_locations(cafile=str(fixture.ca))
        quic = QuicConnection(configuration=conf)
        quic.connect((modern.LOCAL, fixture.port), now=time.monotonic())
    else:
        conf.load_cert_chain(fixture.cert, fixture.key)
    udp.settimeout(.01)
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        if quic:
            flush(udp, quic)
        try:
            packet, address = udp.recvfrom(2048)
        except socket.timeout:
            continue
        if not quic:
            header = pull_quic_header(Buffer(data=packet), host_cid_length=8)
            quic = QuicConnection(configuration=conf,
                                  original_destination_connection_id=header.destination_cid)
        quic.receive_datagram(packet, address, now=time.monotonic())
        while (event := quic.next_event()) is not None:
            if isinstance(event, HandshakeCompleted):
                http = DynamicConnection(quic)
            if isinstance(event, ConnectionTerminated):
                raise AssertionError(str(event))
            if http:
                yield quic, http, event, http.handle_event(event)
    raise AssertionError("timed out waiting for QPACK")


class QpackInterop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.addClassCleanup(modern.Modern.doClassCleanups)
        modern.Modern.setUpClass()

    def test_vela_server(self):
        fixture = modern.Modern()
        request = [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"localhost"),
                   (b":path", b"/qpack"), (b"x-name", b"repeated")]
        started = False
        held = b""
        bodies = {}
        complete = set()
        decoder = bytearray()
        encoder = bytearray()
        responses = {}
        with fixture.server(3), socket.socket(type=socket.SOCK_DGRAM) as udp:
            udp.bind((modern.LOCAL, 0))
            for quic, http, event, parts in packets(udp, fixture, True):
                if isinstance(event, StreamDataReceived):
                    if event.stream_id % 4 == 0:
                        responses.setdefault(event.stream_id, bytearray()).extend(event.data)
                    if event.stream_id == 11:
                        decoder.extend(event.data)
                    if event.stream_id == 7:
                        encoder.extend(event.data)
                if not started and http.received_settings is not None:
                    settings = http.received_settings
                    self.assertEqual(settings[Setting.QPACK_MAX_TABLE_CAPACITY], 4096)
                    self.assertEqual(settings[Setting.QPACK_BLOCKED_STREAMS], 16)
                    # Learn the first request, then send a compressed one
                    # with its last insertion held back until stream 0 ends.
                    # A stream may carry substantially more instructions
                    # than the size of its current table. Repeated capacity
                    # updates leave the table empty and restore 4096 bytes.
                    quic.send_stream_data(http._local_encoder_stream_id, b"\x20\x3f\xe1\x1f" * 1024)
                    http.send_headers(0, request, end_stream=True)
                    commands, section = http._encoder.encode(4, request)
                    self.assertTrue(commands and section[0])
                    quic.send_stream_data(http._local_encoder_stream_id, commands[:-1])
                    held = commands[-1:]
                    quic.send_stream_data(4, encode_frame(FrameType.HEADERS, section), end_stream=True)
                    started = True
                for item in parts:
                    if isinstance(item, HeadersReceived):
                        self.assertEqual(dict(item.headers)[b"content-type"], b"application/x-vela")
                    elif isinstance(item, DataReceived):
                        bodies.setdefault(item.stream_id, bytearray()).extend(item.data)
                    else:
                        continue
                    if item.stream_ended:
                        complete.add(item.stream_id)
                        if held:
                            self.assertEqual(item.stream_id, 0)
                            quic.send_stream_data(http._local_encoder_stream_id, held)
                            held = b""
                        elif item.stream_id == 4:
                            # Reuse the same table with relative references
                            # after all encoder instructions have arrived.
                            http.send_headers(8, request, end_stream=True)
                if complete == {0, 4, 8} and 132 in decoder and 136 in decoder:
                    self.assertEqual(bodies, {i: b"GET /qpack repeated " for i in complete})
                    self.assertEqual(decoder[0], 3)
                    self.assertEqual(encoder[0], 2)
                    self.assertEqual(encoder.count(b"application/x-vela"), 1, bytes(encoder))
                    for response in responses.values():
                        # Type and length fit a byte. A nonzero Required
                        # Insert Count proves the peer used the table.
                        self.assertEqual(response[0], FrameType.HEADERS)
                        self.assertLess(response[1], 64)
                        self.assertEqual(response[2], 2)
                    quic.close(error_code=0x100)
                    flush(udp, quic)
                    return

    def test_vela_client(self):
        fixture = modern.Modern()
        with socket.socket(type=socket.SOCK_DGRAM) as udp:
            udp.bind((modern.LOCAL, 0))
            command = [fixture.binary, str(udp.getsockname()[1]), "early", fixture.ca]
            with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
                try:
                    pending = b""
                    seen = False
                    decoder = bytearray()
                    for quic, http, event, parts in packets(udp, fixture, False):
                        if isinstance(event, StreamDataReceived) and event.stream_id == 10:
                            decoder.extend(event.data)
                        if any(isinstance(item, HeadersReceived) for item in parts):
                            seen = True
                        if seen and http.received_settings is not None and not pending:
                            headers = [(b":status", b"200"), (b"content-type", b"application/x-vela")]
                            # Prime the independent encoder's repetition policy
                            # without transmitting anything or inserting entries.
                            first, _ = http._encoder.encode(4, headers)
                            self.assertFalse(first)
                            pending, section = http._encoder.encode(0, headers)
                            self.assertTrue(pending and section[0])
                            quic.send_stream_data(0, encode_frame(FrameType.HEADERS, section))
                            flush(udp, quic)
                            quic.send_stream_data(http._local_encoder_stream_id, pending)
                        if 128 in decoder:
                            # The Vela reader must acknowledge before DATA/FIN,
                            # otherwise waiting for the whole body would deadlock.
                            quic.send_stream_data(0, encode_frame(FrameType.DATA, b"decoded"), end_stream=True)
                            flush(udp, quic)
                            output, err = proc.communicate(timeout=6)
                            self.assertEqual((proc.returncode, output), (0, b"200 decoded\n"), err)
                            return
                finally:
                    if proc.poll() is None:
                        proc.kill()


if __name__ == "__main__":
    unittest.main(verbosity=2)
