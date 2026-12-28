"""Independent QUIC migration over loopback. Only this test peer uses aioquic."""
import select
import socket
import subprocess
import time
import unittest

from aioquic.h3.connection import H3Connection
from aioquic.h3.events import HeadersReceived, DataReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import ConnectionTerminated, HandshakeCompleted, PingAcknowledged
from aioquic.quic.logger import QuicLogger
from aioquic.quic.packet import QuicProtocolVersion, encode_quic_retry, pull_quic_header
from aioquic.buffer import Buffer
from aioquic.tls import CipherSuite

import modern


class Migration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.addClassCleanup(modern.Modern.doClassCleanups)
        modern.Modern.setUpClass()

    def move(self, lose_probe, *, retry=False, update=False, large=False):
        fixture = modern.Modern()
        trace = QuicLogger()
        config = QuicConfiguration(is_client=True, alpn_protocols=["h3"], server_name="localhost",
                                   cipher_suites=[CipherSuite.AES_128_GCM_SHA256],
                                   supported_versions=[QuicProtocolVersion.VERSION_1],
                                   quic_logger=trace)
        config.load_verify_locations(cafile=str(fixture.ca))
        quic = QuicConnection(configuration=config)
        with fixture.server(1, retry=retry), socket.socket(type=socket.SOCK_DGRAM) as old, \
                socket.socket(type=socket.SOCK_DGRAM) as new:
            target = b"/move"
            expected = b"GET /move Pico "
            if large:
                target = b"/rotation"
                expected = b"long response" * 93000
                fixture.port_file.with_suffix(".large").write_bytes(expected)
            old.bind((modern.LOCAL, 0))
            new.bind((modern.LOCAL, 0))
            remote = (modern.LOCAL, fixture.port)
            quic.connect(remote, now=time.monotonic())
            http = None
            udp = old
            before = after = None
            dropped = False
            status = None
            body = bytearray()
            end = time.monotonic() + 8
            while time.monotonic() < end:
                timer = quic.get_timer()
                if timer and timer <= time.monotonic():
                    quic.handle_timer(now=time.monotonic())
                for packet, destination in quic.datagrams_to_send(now=time.monotonic()):
                    if packet[0] < 128:
                        if udp is old:
                            before = packet[1:9]
                        elif after is None:
                            after = packet[1:9]
                    udp.sendto(packet, destination)
                if not select.select([udp], [], [], .01)[0]:
                    continue
                packet, source = udp.recvfrom(2048)
                if lose_probe and udp is new and not dropped:
                    dropped = True
                    continue
                quic.receive_datagram(packet, source, now=time.monotonic())
                while (event := quic.next_event()) is not None:
                    if isinstance(event, ConnectionTerminated):
                        self.fail(str(event))
                    if isinstance(event, HandshakeCompleted):
                        http = H3Connection(quic)
                        quic.send_ping(1)
                    if isinstance(event, PingAcknowledged):
                        # One full 1-RTT flight has arrived with spare
                        # server CIDs. Change both source port and CID.
                        quic.change_connection_id()
                        udp = new
                        if update:
                            quic.request_key_update()
                        http.send_headers(0, [(b":method", b"GET"), (b":scheme", b"https"),
                                              (b":authority", b"localhost"), (b":path", target), (b"x-name", b"Pico")],
                                          end_stream=True)
                    if http is None:
                        continue
                    for part in http.handle_event(event):
                        if isinstance(part, HeadersReceived):
                            status = dict(part.headers)[b":status"]
                        elif isinstance(part, DataReceived):
                            body.extend(part.data)
                        else:
                            continue
                        if part.stream_ended:
                            self.assertIsNotNone(before)
                            self.assertIsNotNone(after)
                            self.assertNotEqual(before, after)
                            self.assertEqual(status, b"200")
                            self.assertTrue(bytes(body) == expected)
                            self.assertEqual(dropped, lose_probe)
                            events = trace.to_dict()["traces"][0]["events"]
                            if retry:
                                self.assertTrue(any(e["data"].get("header", {}).get("packet_type") == "retry"
                                                    for e in events))
                            if update or large:
                                trigger = "local_update" if update else "remote_update"
                                self.assertTrue(any(e["data"].get("trigger") == trigger for e in events))
                            frames = [f for e in events for f in e["data"].get("frames", [])]
                            challenges = {f["data"] for f in frames if f["frame_type"] == "path_challenge"}
                            responses = {f["data"] for f in frames if f["frame_type"] == "path_response"}
                            self.assertTrue(challenges & responses)
                            self.assertTrue(any(f["frame_type"] == "retire_connection_id" for f in frames))
                            quic.close(error_code=0x100)
                            for packet, destination in quic.datagrams_to_send(now=time.monotonic()):
                                udp.sendto(packet, destination)
                            return
            self.fail(f"migration timed out, before={before!r}, after={after!r}")

    def test_change_connection_id(self):
        self.move(False)

    def test_retry_lost_probe(self):
        self.move(True)

    def test_retry_with_peer_key_update(self):
        self.move(False, retry=True, update=True)

    def test_vela_key_update(self):
        self.move(False, large=True)

    def test_vela_client_long_retry(self):
        fixture = modern.Modern()
        config = QuicConfiguration(is_client=False, alpn_protocols=["h3"],
                                   cipher_suites=[CipherSuite.AES_128_GCM_SHA256],
                                   supported_versions=[QuicProtocolVersion.VERSION_1])
        config.load_cert_chain(fixture.cert, fixture.key)
        with socket.socket(type=socket.SOCK_DGRAM) as udp:
            udp.bind((modern.LOCAL, 0))
            udp.settimeout(4)
            cmd = [fixture.binary, str(udp.getsockname()[1]), "early", fixture.ca]
            with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as client:
                try:
                    first, peer = udp.recvfrom(2048)
                    initial = pull_quic_header(Buffer(data=first), host_cid_length=8)
                    # The repeated ClientHello must be fragmented to leave
                    # room for this long token in every Initial packet.
                    retry = b"retry-dcid"
                    token = bytes(range(256)) * 4
                    udp.sendto(encode_quic_retry(QuicProtocolVersion.VERSION_1, retry,
                                                 initial.source_cid, initial.destination_cid, token), peer)
                    quic = QuicConnection(configuration=config,
                                          original_destination_connection_id=initial.destination_cid,
                                          retry_source_connection_id=retry)
                    http = None
                    received = 0
                    end = time.monotonic() + 6
                    while client.poll() is None:
                        self.assertLess(time.monotonic(), end)
                        if not select.select([udp], [], [], .01)[0]:
                            continue
                        packet, source = udp.recvfrom(2048)
                        if packet[0] >> 4 == 12:
                            header = pull_quic_header(Buffer(data=packet), host_cid_length=8)
                            self.assertEqual(header.token, token)
                            self.assertEqual(header.source_cid, initial.source_cid)
                            received += 1
                        quic.receive_datagram(packet, source, now=time.monotonic())
                        while (event := quic.next_event()) is not None:
                            if isinstance(event, HandshakeCompleted):
                                http = H3Connection(quic)
                            if http is None:
                                continue
                            for part in http.handle_event(event):
                                if isinstance(part, HeadersReceived):
                                    self.assertEqual(dict(part.headers)[b":path"], b"/early")
                                    http.send_headers(0, [(b":status", b"200")])
                                    http.send_data(0, b"acknowledged", end_stream=True)
                        for packet, destination in quic.datagrams_to_send(now=time.monotonic()):
                            udp.sendto(packet, destination)
                    body, err = client.communicate(timeout=1)
                    self.assertGreaterEqual(received, 2)
                    self.assertEqual((client.returncode, body), (0, b"200 acknowledged\n"), err)
                finally:
                    if client.poll() is None:
                        client.kill()


if __name__ == "__main__":
    unittest.main(verbosity=2)
