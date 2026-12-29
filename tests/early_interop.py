"""Loopback QUIC 0-RTT against independent TLS and HTTP/3 peers.

Run with aioquic installed in the test interpreter. The Vela binaries
perform their own cryptography, ticket handling and HTTP processing.
"""
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest

from aioquic.buffer import Buffer
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import HeadersReceived, DataReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import ConnectionTerminated, HandshakeCompleted, ProtocolNegotiated
from aioquic.quic.packet import pull_quic_header, QuicProtocolVersion
from aioquic.tls import CipherSuite

import modern

PROGRAM = r'''
import http

fn serve(req: string) -> Result {
    if http.method(req)? != "GET" || http.target(req)? != "/" { return failure("wrong request") }
    if http.header(req, "user-agent")? == "loopback" && http.quicEarlyAccepted(req) {
        return http.respond(req, 500, "", "ordinary fields delivered early")
    }
    return http.respond(req, 200, "", "ok")
}

fn main() {
    if arg(2) == "server" {
        server = http.listenTls("", 0, "server.pem", "server.key")?
        http.quicEarlyData(server, true)?
        writeFile(arg(1), http.port(server)?)?
        http.run(server, 1, 3, serve)?
        return
    }
    session = http.session()?
    http.quicEarlyData(session, true)?
    for i in 0..2 {
        q = http.request("GET", "https://127.0.0.1:" + arg(1) + "/")
        q.session = session
        q.options = http.version(http.options(2000, 4000, 0, 0, 0), "HTTP/3")?
        q.options = http.trust(q.options, "ca.pem")?
        reply = http.response(http.send(q)?)
        print(text(reply.status) + " " + reply.body)
        print(http.quicEarlyAccepted(session))
    }
    http.closeSession(session)?
}
'''

HEADERS = [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"localhost"),
           (b":path", b"/")]


class LimitedFields(H3Connection):
    def _get_local_settings(self):
        settings = super()._get_local_settings()
        settings[6] = 8192
        return settings


class OmittedFields(H3Connection):
    def _get_local_settings(self):
        settings = super()._get_local_settings()
        settings.pop(6, None)
        return settings


def flush(udp, quic):
    timer = quic.get_timer()
    if timer is not None and timer <= time.monotonic():
        quic.handle_timer(now=time.monotonic())
    for data, peer in quic.datagrams_to_send(now=time.monotonic()):
        udp.sendto(data, peer)


class EarlyInterop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.folder = folder = Path(temp.name)
        modern.certificates(next(modern.tools("openssl")), folder)
        source = folder / "test.vel"
        source.write_text(PROGRAM)
        cls.exe = folder / "probe"
        subprocess.run([modern.ROOT / "vela", "build", source, "-o", cls.exe],
                       check=True, stdout=subprocess.PIPE, timeout=300)

    def conf(self, client):
        conf = QuicConfiguration(is_client=client, alpn_protocols=["h3"], server_name="localhost",
                                 cipher_suites=[CipherSuite.AES_128_GCM_SHA256],
                                 supported_versions=[QuicProtocolVersion.VERSION_1])
        if client:
            conf.load_verify_locations(cafile=str(self.folder / "ca.pem"))
        else:
            conf.load_cert_chain(self.folder / "server.pem", self.folder / "server.key")
        return conf

    def request(self, peer, ticket=None, *, controls_first=False, extra=()):
        config = self.conf(True)
        config.session_ticket = ticket
        tickets = []
        quic = QuicConnection(configuration=config, session_ticket_handler=tickets.append)
        with socket.socket(type=socket.SOCK_DGRAM) as udp:
            udp.bind((modern.LOCAL, 0))
            udp.settimeout(.01)
            quic.connect(peer, now=time.monotonic())
            http = H3Connection(quic)
            if controls_first:
                # Put the three unidirectional streams in the first
                # early packet and the GET in another datagram.
                flush(udp, quic)
            http.send_headers(0, HEADERS + list(extra), end_stream=True)
            status = handshake = None
            body = bytearray()
            end = time.monotonic() + 6
            while time.monotonic() < end:
                flush(udp, quic)
                try:
                    data, src = udp.recvfrom(2048)
                except socket.timeout:
                    continue
                quic.receive_datagram(data, src, now=time.monotonic())
                while (event := quic.next_event()) is not None:
                    if isinstance(event, ConnectionTerminated):
                        self.fail(str(event))
                    if isinstance(event, HandshakeCompleted):
                        handshake = (event.session_resumed, event.early_data_accepted)
                    for item in http.handle_event(event):
                        if isinstance(item, HeadersReceived):
                            status = dict(item.headers)[b":status"]
                        elif isinstance(item, DataReceived):
                            body.extend(item.data)
                        else:
                            continue
                        if item.stream_ended:
                            self.assertEqual((status, bytes(body)), (b"200", b"ok"))
                            self.assertEqual(len(tickets), 1)
                            self.assertEqual(tickets[0].max_early_data_size, 0xffffffff)
                            quic.close(error_code=0x100)
                            flush(udp, quic)
                            return handshake, tickets[0]
            self.fail(f"timeout waiting for Vela server, handshake={handshake}")

    def server_exchange(self, controls_first=False, extra=(), early=True):
        marker = self.folder / "port"
        marker.unlink(missing_ok=True)
        with subprocess.Popen([self.exe, marker, "server"], cwd=self.folder) as proc:
            try:
                port = modern.Modern().marker(marker, proc)
                peer = (modern.LOCAL, int(port))
                first, ticket = self.request(peer)
                self.assertEqual(first, (False, False))
                if not early:
                    ticket.max_early_data_size = None
                second, _ = self.request(peer, ticket, controls_first=controls_first, extra=extra)
                self.assertEqual(second, (True, early))
                # The same credential offered again must fall back to a
                # complete authenticated handshake on a different worker.
                third, _ = self.request(peer, ticket)
                self.assertEqual(third, (False, False))
                self.assertEqual(proc.wait(timeout=10), 0)
            finally:
                if proc.poll() is None:
                    proc.kill()

    def test_resume_without_early_data(self):
        self.server_exchange(early=False)

    def test_vela_server_single_use(self):
        self.server_exchange()

    def test_normal_request_headers_defer_to_one_rtt(self):
        self.server_exchange(extra=[(b"user-agent", b"loopback"), (b"accept", b"*/*")])

    def test_vela_server_controls_first(self):
        self.server_exchange(controls_first=True)

    def vela_client(self, accept, *, drop_early=False, omit_limit=False):
        store = {}
        def publish(ticket):
            store[ticket.ticket] = ticket
        def fetch(identity):
            ticket = store.pop(identity)
            return ticket if accept else None
        with socket.socket(type=socket.SOCK_DGRAM) as udp:
            udp.bind((modern.LOCAL, 0))
            udp.settimeout(.01)
            cmd = [self.exe, str(udp.getsockname()[1]), "client"]
            with subprocess.Popen(cmd, cwd=self.folder, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
                try:
                    peers = {}
                    results = []
                    requests = []
                    offered = False
                    arrived_early = []
                    deadline = time.monotonic() + 10
                    # An accepted 0-RTT request can finish before this peer
                    # processes the queued client Finished. Drain the UDP
                    # socket before checking both handshake events.
                    while time.monotonic() < deadline:
                        if proc.poll() is not None and len(results) == 2:
                            break
                        for quic, http in peers.values():
                            flush(udp, quic)
                        try:
                            data, src = udp.recvfrom(2048)
                        except socket.timeout:
                            if proc.poll() is not None:
                                break
                            continue
                        if data[0] >> 4 == 13:
                            offered = True
                            if drop_early:
                                continue
                        if src not in peers:
                            header = pull_quic_header(Buffer(data=data), host_cid_length=8)
                            quic = QuicConnection(configuration=self.conf(False),
                                original_destination_connection_id=header.destination_cid,
                                session_ticket_handler=publish, session_ticket_fetcher=fetch)
                            peers[src] = (quic, None)
                        quic, http = peers[src]
                        quic.receive_datagram(data, src, now=time.monotonic())
                        while (event := quic.next_event()) is not None:
                            if isinstance(event, ProtocolNegotiated):
                                protocol = H3Connection
                                if omit_limit:
                                    protocol = OmittedFields if results else LimitedFields
                                http = protocol(quic)
                                peers[src] = (quic, http)
                            if isinstance(event, HandshakeCompleted):
                                results.append((event.session_resumed, event.early_data_accepted))
                            if http:
                                for item in http.handle_event(event):
                                    if isinstance(item, HeadersReceived):
                                        fields = dict(item.headers)
                                        self.assertEqual(fields[b":method"], b"GET")
                                        self.assertEqual(fields[b":path"], b"/")
                                        requests.append(item.stream_id)
                                        # Observe delivery before Finished, independently
                                        # of the server's willingness to accept 0-RTT.
                                        arrived_early.append(len(results) < len(requests))
                                        http.send_headers(0, [(b":status", b"200")])
                                        http.send_data(0, b"ok", end_stream=True)
                    output, err = proc.communicate(timeout=3)
                    if omit_limit:
                        self.assertEqual(results, [(False, False), (True, True)])
                        self.assertNotEqual(proc.returncode, 0)
                        self.assertEqual(output, b"200 ok\nfalse\n")
                        # The peer sees an HTTP/3 SETTINGS error, not a
                        # request retry or a normal connection shutdown.
                        end = time.monotonic() + 2
                        while time.monotonic() < end:
                            flush(udp, quic)
                            while (event := quic.next_event()) is not None:
                                if isinstance(event, ConnectionTerminated):
                                    self.assertEqual(event.error_code, 0x109)
                                    return
                            try:
                                data, src = udp.recvfrom(2048)
                            except socket.timeout:
                                continue
                            quic.receive_datagram(data, src, now=time.monotonic())
                        self.fail("no H3_SETTINGS_ERROR after omitted MAX_FIELD_SECTION_SIZE")
                    self.assertEqual(proc.returncode, 0, (err, output, results, requests))
                    self.assertTrue(offered, "no QUIC 0-RTT packet was sent")
                    self.assertEqual(requests, [0, 0])
                    self.assertEqual(arrived_early, [False, accept and not drop_early])
                    self.assertEqual(results, [(False, False), (accept, accept)])
                    expected = b"true" if accept else b"false"
                    self.assertEqual(output, b"200 ok\nfalse\n200 ok\n" + expected + b"\n")
                finally:
                    if proc.poll() is None:
                        proc.kill()

    def test_vela_client_resume(self):
        self.vela_client(True)

    def test_vela_client_fallback(self):
        self.vela_client(False)

    def test_vela_client_lost_early_packet(self):
        self.vela_client(True, drop_early=True)

    def test_vela_client_missing_previous_limit(self):
        self.vela_client(True, omit_limit=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
