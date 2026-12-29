"""Interoperate with aioquic in both roles over actual loopback UDP.

Only the test peer imports aioquic. Vela binaries are built before this
driver runs. A new short-lived Ed25519 test identity is used on every run.
"""
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest

from aioquic.h3.connection import H3Connection
from aioquic.h3.events import HeadersReceived, DataReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import ConnectionTerminated, HandshakeCompleted
from aioquic.quic.packet import pull_quic_header, QuicProtocolVersion
from aioquic.buffer import Buffer
from aioquic.tls import CipherSuite, Group

from secure_fixture import identity
from quic_pure import EXE, LOCAL, listening

REQUEST = [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"localhost"),
           (b":path", b"/")]
BODY = bytes(range(256)) * 13 + b"\x00\xff"


def config(folder, client):
    conf = QuicConfiguration(is_client=client, alpn_protocols=["h3"], server_name="localhost",
                             cipher_suites=[CipherSuite.AES_128_GCM_SHA256],
                             supported_versions=[QuicProtocolVersion.VERSION_1],
                             idle_timeout=5)
    if client:
        # A large opaque transport parameter forces a multi-datagram Initial
        # even on peers with only short key shares.
        conf.quantum_readiness_test = True
        conf.load_verify_locations(cafile=str(folder / "test.pem"))
    else:
        conf.load_cert_chain(folder / "test.pem", folder / "test.key")
    return conf


def exchange(udp, conf, address=None, group=None):
    class Peer(QuicConnection):
        # aioquic creates the TLS context lazily in both roles. Restrict
        # only this peer, before it creates or consumes the first flight.
        def _initialize(self, *args, **kwargs):
            super()._initialize(*args, **kwargs)
            if group is not None:
                self.tls._supported_groups = [group]

    client = conf.is_client
    quic = http = None
    if client:
        quic = Peer(configuration=conf)
        quic.connect(address, now=time.monotonic())
    udp.settimeout(.05)
    end = time.monotonic() + 8
    complete = sent = False
    fields, payload = {}, bytearray()
    while time.monotonic() < end:
        if quic:
            timer = quic.get_timer()
            if timer is not None and timer <= time.monotonic():
                quic.handle_timer(now=time.monotonic())
            for datagram, destination in quic.datagrams_to_send(now=time.monotonic()):
                udp.sendto(datagram, destination)
        try:
            packet, source = udp.recvfrom(65536)
        except socket.timeout:
            continue
        if quic is None:
            header = pull_quic_header(Buffer(data=packet), host_cid_length=8)
            quic = Peer(configuration=conf, original_destination_connection_id=header.destination_cid)
        quic.receive_datagram(packet, source, now=time.monotonic())
        # Serve until the client closes with H3_NO_ERROR. The pacer may hold
        # back part of the response, and packets can be lost.
        close = quic._close_event
        if sent and not client and close and close.error_code == 0x100:
            return fields, bytes(payload)
        while (event := quic.next_event()) is not None:
            if isinstance(event, ConnectionTerminated):
                raise AssertionError(f"peer ended connection: {event}")
            if isinstance(event, HandshakeCompleted):
                if event.alpn_protocol != "h3":
                    raise AssertionError("incorrect ALPN")
                complete = True
                http = H3Connection(quic)
                if client:
                    http.send_headers(0, REQUEST, end_stream=True)
            if not http:
                continue
            for item in http.handle_event(event):
                if isinstance(item, HeadersReceived):
                    fields.update(item.headers)
                elif isinstance(item, DataReceived):
                    payload.extend(item.data)
                else:
                    continue
                if item.stream_id != 0:
                    raise AssertionError("unexpected stream")
                if item.stream_ended:
                    if client:
                        quic.close(error_code=0x100, reason_phrase="HTTP/3 complete")
                        for datagram, destination in quic.datagrams_to_send(now=time.monotonic()):
                            udp.sendto(datagram, destination)
                        return fields, bytes(payload)
                    http.send_headers(0, [(b":status", b"200"), (b"content-length", str(len(BODY)).encode())])
                    http.send_data(0, BODY, end_stream=True)
                    sent = True
    raise AssertionError(f"independent peer timed out, handshake complete={complete}, fields={fields!r}")


@unittest.skipUnless(EXE, "set PURE_QUIC")
class IndependentHttp3(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.identity, self.pin = identity(self.folder)

    def test_vela_client(self):
        for group in (None, Group.SECP256R1, Group.SECP384R1):
            with self.subTest(group=group):
                self.vela_client(group)

    def vela_client(self, group):
        with socket.socket(type=socket.SOCK_DGRAM) as udp:
            udp.bind((LOCAL, 0))
            with subprocess.Popen([EXE, str(udp.getsockname()[1]), "3"],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
                try:
                    proc.stdin.write(self.pin)
                    proc.stdin.close()
                    fields, body = exchange(udp, config(self.folder, False), group=group)
                    self.assertEqual(fields[b":method"], b"GET")
                    self.assertEqual(fields[b":path"], b"/")
                    self.assertEqual(fields[b":scheme"], b"https")
                    self.assertEqual(fields[b":authority"], f"localhost:{udp.getsockname()[1]}".encode())
                    self.assertEqual(body, b"")
                    self.assertEqual(proc.wait(timeout=5), 0)
                    self.assertEqual(proc.stdout.read(), BODY)
                finally:
                    if proc.poll() is None:
                        proc.kill()

    def test_vela_server(self):
        for group in (None, Group.SECP256R1, Group.SECP384R1):
            with self.subTest(group=group):
                self.vela_server(group)

    def vela_server(self, group):
        with socket.socket(type=socket.SOCK_DGRAM) as reserve:
            reserve.bind((LOCAL, 0))
            port = reserve.getsockname()[1]
        with self.identity.open("rb") as credentials:
            with subprocess.Popen([EXE, str(port), "1"], stdin=credentials) as proc:
                try:
                    for _ in range(250):
                        if listening(port):
                            break
                        if proc.poll() is not None:
                            self.fail(f"server exited {proc.returncode}")
                        time.sleep(.01)
                    with socket.socket(type=socket.SOCK_DGRAM) as udp:
                        udp.bind((LOCAL, 0))
                        fields, body = exchange(udp, config(self.folder, True), (LOCAL, port), group)
                    self.assertEqual(fields[b":status"], b"200")
                    self.assertEqual(body, b"\x00\xffA\r\n")
                    self.assertEqual(proc.wait(timeout=5), 0)
                finally:
                    if proc.poll() is None:
                        proc.kill()


if __name__ == "__main__":
    unittest.main()
