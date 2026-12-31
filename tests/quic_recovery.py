"""Loopback HTTP/3 recovery with an independent QUIC v1 peer."""
from contextlib import contextmanager
import errno
import os
import select
import socket
import subprocess
import time
import unittest
from unittest.mock import Mock, call

from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived
from aioquic.quic.connection import QuicConnection
from aioquic.quic.events import HandshakeCompleted

import security_h3_streams as wire


def bind_preferred(udp, host):
    """Bind the advertised endpoint and return the original loopback address."""
    try:
        udp.bind((host, 0))
    except OSError as exc:
        if host != "127.0.0.2" or exc.errno != errno.EADDRNOTAVAIL:
            raise
        # macOS usually has only one IPv4 loopback. Start on IPv6 so
        # advertising IPv4 still tests a change of IP, not just of port.
        udp.bind(("127.0.0.1", 0))
        return "::1"
    return "127.0.0.1"


@contextmanager
def preferred_path(host):
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as alternate:
        start = bind_preferred(alternate, host)
        family = socket.AF_INET6 if start == "::1" else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as original:
            original.bind((start, 0))
            yield original, alternate


class PreferredPath(unittest.TestCase):
    def test_alias_available(self):
        udp = Mock()
        self.assertEqual(bind_preferred(udp, "127.0.0.2"), "127.0.0.1")
        udp.bind.assert_called_once_with(("127.0.0.2", 0))

    def test_single_ipv4_loopback(self):
        udp = Mock()
        udp.bind.side_effect = [OSError(errno.EADDRNOTAVAIL, "no alias"), None]
        self.assertEqual(bind_preferred(udp, "127.0.0.2"), "::1")
        self.assertEqual(udp.bind.call_args_list, [call(("127.0.0.2", 0)), call(("127.0.0.1", 0))])

    def test_other_bind_errors_propagate(self):
        for host, code in (("127.0.0.2", errno.EACCES), ("::1", errno.EADDRNOTAVAIL),
                           ("127.0.0.1", errno.EADDRNOTAVAIL)):
            with self.subTest(host=host):
                udp = Mock()
                udp.bind.side_effect = OSError(code, "bind failed")
                with self.assertRaises(OSError) as exc:
                    bind_preferred(udp, host)
                self.assertEqual(exc.exception.errno, code)
                udp.bind.assert_called_once()


class Recovery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        wire.Streams.setUpClass()
        cls.addClassCleanup(wire.Streams.doClassCleanups)

    def setUp(self):
        self.fixture = wire.Streams()
        self.addCleanup(self.fixture.doCleanups)

    def test_rotation_past_initial_pool(self):
        with self.fixture.server() as server:
            peer = self.fixture.peer(server)
            self.fixture.ordinary(peer, 0)
            ids = {peer.quic._peer_cid.cid}
            for i in range(1, 25):
                self.assertTrue(peer.wait(lambda: peer.quic._peer_cid_available, 2))
                peer.quic.change_connection_id()
                current = peer.quic._peer_cid
                self.assertNotIn(current.cid, ids)
                self.assertEqual(len(current.stateless_reset_token), 16)
                ids.add(current.cid)
                self.fixture.ordinary(peer, i * 4)

    def test_client_validates_preferred_port(self):
        self.preferred("127.0.0.1", False, True)

    def test_client_validates_approved_ipv4(self):
        self.preferred("127.0.0.2", True, True)

    def test_client_declines_unapproved_address(self):
        self.preferred("127.0.0.2", False, False)

    @unittest.skipUnless(socket.has_ipv6, "needs IPv6 loopback")
    def test_client_validates_approved_ipv6(self):
        self.preferred("::1", True, True)

    def test_preferred_address_authority(self):
        for mode in ("port", "other", "revoke"):
            with self.subTest(mode=mode):
                self.preferred("127.0.0.2", True, False, mode)

    def preferred(self, requested, authorize, expect_move, mode=""):
        with preferred_path(requested) as (original, alternate):
            family = alternate.family
            start, port = original.getsockname()[:2]
            host = alternate.getsockname()[0]
            self.assertEqual(start == host, requested == "127.0.0.1")
            client_mode = "client6" if start == "::1" else "client"
            cmd = [self.fixture.binary, client_mode, str(port), self.fixture.work / "ca.pem"]
            if authorize:
                allowed_port = alternate.getsockname()[1]
                if mode == "port":
                    allowed_port = 1 + allowed_port % 65535
                cmd.extend([host, str(allowed_port), mode])
            with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as client:
                try:
                    original.settimeout(4)
                    initial, address = original.recvfrom(2048)
                    header = wire.pull_quic_header(wire.Buffer(data=initial), host_cid_length=8)
                    peer = QuicConnection(configuration=wire.configuration(self.fixture.work, False),
                                          original_destination_connection_id=header.destination_cid)
                    serialize = peer._serialize_transport_parameters

                    def parameters():
                        # Preferred address uses sequence 1. aioquic can also
                        # advertise that exact ID later in NEW_CONNECTION_ID.
                        peer._replenish_connection_ids()
                        cid = peer._host_cids[1]
                        ip, port = alternate.getsockname()[:2]
                        addr = socket.inet_pton(family, ip) + port.to_bytes(2, "big")
                        both = bytes(6) + addr if family == socket.AF_INET6 else addr + bytes(18)
                        preferred = both + bytes([len(cid.cid)]) + cid.cid + cid.stateless_reset_token
                        return serialize() + wire.frame(13, preferred)

                    peer._serialize_transport_parameters = parameters
                    peer.receive_datagram(initial, address, now=time.monotonic())
                    end = time.monotonic() + 8
                    routing = {address: original}
                    http = None
                    moved = False
                    size = 0
                    while client.poll() is None and time.monotonic() < end:
                        timer = peer.get_timer()
                        if timer and timer <= time.monotonic():
                            peer.handle_timer(now=time.monotonic())
                        for data, addr in peer.datagrams_to_send(now=time.monotonic()):
                            routing[addr].sendto(data, addr)
                        for udp in select.select([original, alternate], [], [], .01)[0]:
                            data, addr = udp.recvfrom(2048)
                            routing[addr] = udp
                            if udp is alternate:
                                if not moved:
                                    self.assertEqual(data[1:9], peer._host_cids[1].cid)
                                    self.assertEqual(len(data), 1200)
                                moved = True
                            peer.receive_datagram(data, addr, now=time.monotonic())
                            while (event := peer.next_event()) is not None:
                                if isinstance(event, HandshakeCompleted):
                                    http = H3Connection(peer)
                                if http:
                                    for item in http.handle_event(event):
                                        if isinstance(item, DataReceived):
                                            size += len(item.data)
                                            if item.stream_ended:
                                                http.send_headers(0, [(b":status", b"200")])
                                                http.send_data(0, b"moved", end_stream=True)
                    output, err = client.communicate(timeout=1)
                    self.assertEqual(moved, expect_move)
                    self.assertEqual(size, 300000)
                    self.assertEqual((client.returncode, output), (0, b"200 moved\n"), err)
                finally:
                    if client.poll() is None:
                        client.kill()

    def test_burst_loss_while_streaming(self):
        with self.fixture.server() as server:
            peer = self.fixture.peer(server)
            self.fixture.ordinary(peer, 0)
            receive = peer.quic.receive_datagram
            skipped = []

            def drop(data, addr, now):
                if len(skipped) < 3 and data[0] < 128 and len(data) > 60:
                    skipped.append(data)
                else:
                    receive(data, addr, now)

            peer.quic.receive_datagram = drop
            peer.send(4, wire.head(b"/drip"), True)
            self.assertTrue(peer.wait(lambda: peer.closed or 4 in peer.ended, 12))
            self.assertIsNone(peer.closed)
            self.assertEqual(len(skipped), 3)
            self.assertEqual(peer.reply(4), (200, b"0123456789abcdef0123456789abcdef\n" * 2000))
            self.fixture.ordinary(peer, 8)

    def test_close_replay_then_stateless_reset(self):
        with self.fixture.server(idle=500) as server:
            peer = self.fixture.peer(server)
            self.fixture.ordinary(peer, 0)
            cid = peer.quic._peer_cid
            remote = ("127.0.0.1", server.port)
            received = []
            receive = peer.quic.receive_datagram

            def capture(data, addr, now):
                receive(data, addr, now)
                if peer.quic._close_event:
                    received.append(data)

            peer.quic.receive_datagram = capture
            self.assertTrue(peer.wait(lambda: received, 3))
            self.assertEqual(peer.quic._close_event.error_code, 0x100)
            packet = b"\x41" + cid.cid + os.urandom(80)
            # A different address must not elicit a cached close.
            with socket.socket(type=socket.SOCK_DGRAM) as other:
                other.sendto(packet, remote)
                self.assertFalse(select.select([other], [], [], .05)[0])
            peer.udp.sendto(packet, remote)
            self.assertTrue(select.select([peer.udp], [], [], .5)[0])
            self.assertEqual(peer.udp.recv(1350), received[0])
            # Three PTOs after close the listener can reset without
            # retaining traffic keys, a handler or a live connection.
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                peer.udp.sendto(packet, remote)
                if not select.select([peer.udp], [], [], .05)[0]:
                    continue
                reply = peer.udp.recv(1350)
                if reply == received[0]:
                    continue
                self.assertLess(len(reply), len(packet))
                self.assertEqual(reply[0] & 0xC0, 0x40)
                self.assertEqual(reply[-16:], cid.stateless_reset_token)
                return
            self.fail("no stateless reset after closing period")

    def test_peer_error_enters_silent_drain(self):
        with self.fixture.server() as server:
            peer = self.fixture.peer(server)
            self.fixture.ordinary(peer, 0)
            cid = peer.quic._peer_cid
            peer.quic.close(error_code=0x102)
            peer.flush()
            # Allow packets already in the UDP queues to arrive.
            while select.select([peer.udp], [], [], .1)[0]:
                peer.udp.recv(1350)
            for _ in range(3):
                packet = b"\x41" + cid.cid + os.urandom(80)
                peer.udp.sendto(packet, ("127.0.0.1", server.port))
                self.assertFalse(select.select([peer.udp], [], [], .05)[0])


if __name__ == "__main__":
    unittest.main(verbosity=2)
