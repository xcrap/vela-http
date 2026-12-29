"""One-shot QUIC v1 and HTTP/3 over Linux loopback with a temporary identity."""
import contextlib
import hashlib
import os
from pathlib import Path
import socket
import select
import subprocess
import time
import unittest

EXE = os.environ.get("PURE_QUIC")
IDENTITY = os.environ.get("PURE_IDENTITY")
LOCAL = "127.0.0.1"


def listening(port):
    """Look the socket up instead of sending it a datagram."""
    table = Path("/proc/net/udp")
    if table.exists():
        return f"0100007F:{port:04X}" in table.read_text()
    return subprocess.run(["lsof", "-nP", f"-iUDP:{port}"], stdout=subprocess.DEVNULL).returncode == 0


@contextlib.contextmanager
def server(mode=1):
    with socket.socket(type=socket.SOCK_DGRAM) as reserve:
        reserve.bind((LOCAL, 0))
        port = reserve.getsockname()[1]
    with open(IDENTITY, "rb") as identity:
        with subprocess.Popen([EXE, str(port), str(mode)], stdin=identity) as proc:
            try:
                until = time.monotonic() + 5
                while not listening(port):
                    if proc.poll() is not None or time.monotonic() >= until:
                        raise AssertionError(f"UDP bind failed: {proc.poll()}")
                    time.sleep(.01)
                yield port, proc
            finally:
                if proc.poll() is None:
                    proc.kill()


@unittest.skipUnless(EXE and IDENTITY, "set PURE_QUIC and PURE_IDENTITY")
class PureQuic(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        identity = Path(IDENTITY).read_bytes()
        if len(identity) < 35 or int.from_bytes(identity[32:34], "big") != len(identity) - 34:
            raise ValueError("invalid test identity")
        cls.pin = hashlib.sha256(identity[34:]).digest()

    def client(self, port, mode):
        return subprocess.run([EXE, str(port), str(mode)], input=self.pin,
                              capture_output=True, timeout=15)

    def test_http3_handlers(self):
        large = (bytes(range(256)) * 32)[:8000]
        for mode, body in ((3, b"\x00\xffA\r\n"), (4, large), (5, large), (6, b"")):
            with self.subTest(mode=mode), server() as (port, proc):
                result = self.client(port, mode)
                code = 62 if mode == 6 else 0
                self.assertEqual((result.returncode, proc.wait(timeout=12)), (code, 0))
                self.assertEqual(result.stdout, body)

    def test_client_migration(self):
        # Mode 8 waits for HANDSHAKE_DONE, obtains a new server CID,
        # probes from a fresh UDP socket and only then sends the GET.
        with server() as (port, proc):
            result = self.client(port, 8)
            self.assertEqual((result.returncode, proc.wait(timeout=12)), (0, 0), result.stderr)
            self.assertEqual(result.stdout, b"\x00\xffA\r\n")

    def test_fragmented_retry(self):
        with server(mode=9) as (port, proc):
            result = self.client(port, 7)
            self.assertEqual((result.returncode, proc.wait(timeout=12)), (0, 0), result.stderr)
            self.assertEqual(result.stdout, b"\x00\xffA\r\n")

    def test_datagram_loss_reordering_and_duplicate(self):
        # A local forwarding socket never decrypts or modifies any bytes.
        # Drop the first Initial and one large 1-RTT packet in each direction.
        with server() as (port, worker), socket.socket(type=socket.SOCK_DGRAM) as relay:
            relay.bind((LOCAL, 0))
            upstream = (LOCAL, port)
            client = None
            initial = False
            initial_replies = 0
            attempts = 0
            reversed_handshake = False
            dropped = set()
            delayed = {}
            reversed_pairs = set()
            with subprocess.Popen([EXE, str(relay.getsockname()[1]), "5"],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
                try:
                    proc.stdin.write(self.pin)
                    proc.stdin.flush()
                    until = time.monotonic() + 13
                    while time.monotonic() < until and (proc.poll() is None or worker.poll() is None):
                        if not select.select([relay], [], [], .05)[0]:
                            continue
                        data, sender = relay.recvfrom(2048)
                        if sender != upstream:
                            client = sender
                        target = client if sender == upstream else upstream
                        if not initial:
                            initial = True
                            continue
                        # Drop ServerHello twice. The server runs out of
                        # anti-amplification credit until a fresh client probe.
                        if data[0] & 0xF0 == 0xC0 and len(data) == 1200:
                            if sender == upstream:
                                initial_replies += 1
                                if initial_replies < 3:
                                    continue
                            elif initial_replies < 3:
                                attempts += 1
                        if sender == upstream and data[0] & 0xF0 == 0xE0 and initial_replies < 3:
                            reversed_handshake = True
                        if data[0] < 128 and len(data) > 400:
                            if sender not in dropped:
                                dropped.add(sender)
                                continue
                            if sender not in reversed_pairs:
                                if sender not in delayed:
                                    delayed[sender] = data
                                    continue
                                relay.sendto(data, target)
                                relay.sendto(delayed.pop(sender), target)
                                reversed_pairs.add(sender)
                        relay.sendto(data, target)
                    output, _ = proc.communicate(timeout=2)
                    self.assertEqual((proc.returncode, worker.wait(timeout=2)), (0, 0))
                    self.assertTrue(reversed_handshake)
                    self.assertGreaterEqual(initial_replies, 3)
                    self.assertGreaterEqual(attempts, 2)
                    self.assertEqual(reversed_pairs, {client, upstream})
                    self.assertEqual(output, (bytes(range(256)) * 32)[:8000])
                finally:
                    if proc.poll() is None:
                        proc.kill()

    def test_fragmented_initial(self):
        # The 64-byte client CRYPTO limit forces multiple Initial packets.
        # Reverse the first two, keeping the complete UDP datagrams intact.
        with server() as (port, worker), socket.socket(type=socket.SOCK_DGRAM) as relay:
            relay.bind((LOCAL, 0))
            relay.settimeout(4)
            upstream = (LOCAL, port)
            with subprocess.Popen([EXE, str(relay.getsockname()[1]), "7"],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
                try:
                    proc.stdin.write(self.pin)
                    proc.stdin.flush()
                    first, client = relay.recvfrom(2048)
                    second, sender = relay.recvfrom(2048)
                    self.assertEqual(sender, client)
                    self.assertEqual((len(first), len(second)), (1200, 1200))
                    self.assertNotEqual(first, second)
                    for packet in (second, first):
                        self.assertEqual(packet[0] & 0xf0, 0xc0)
                        relay.sendto(packet, upstream)
                    until = time.monotonic() + 13
                    while time.monotonic() < until and (proc.poll() is None or worker.poll() is None):
                        if select.select([relay], [], [], .05)[0]:
                            packet, sender = relay.recvfrom(2048)
                            relay.sendto(packet, client if sender == upstream else upstream)
                    output, _ = proc.communicate(timeout=2)
                    self.assertEqual((proc.returncode, worker.wait(timeout=2)), (0, 0))
                    self.assertEqual(output, b"\x00\xffA\r\n")
                finally:
                    if proc.poll() is None:
                        proc.kill()

    def test_wrong_leaf_pin(self):
        with server() as (port, _):
            result = self.client(port, 2)
            self.assertEqual(result.returncode, 27)  # TLS Certificate rejected.
            self.assertEqual(result.stdout, b"")

    def test_invalid_first_datagrams(self):
        # None of these may take the one association or end the server.
        long = b"\xc0\0\0\0\1\x08" + bytes(8) + b"\x08" + bytes(8) + b"\0"
        with server() as (port, proc):
            with socket.socket(type=socket.SOCK_DGRAM) as peer:
                for packet in (b"", bytes(1), bytes(1199), bytes(1200), bytes(1351), long,
                               long + bytes(1177), b"\xc0\0\0\0\2" + long[5:] + bytes(1177)):
                    peer.sendto(packet, (LOCAL, port))
            result = self.client(port, 3)
            self.assertEqual((result.returncode, proc.wait(timeout=12)), (0, 0), result.stderr)
            self.assertEqual(result.stdout, b"\x00\xffA\r\n")

    def test_initial_wire_and_bad_replies(self):
        with socket.socket(type=socket.SOCK_DGRAM) as peer:
            peer.bind((LOCAL, 0))
            peer.settimeout(5)
            with subprocess.Popen([EXE, str(peer.getsockname()[1]), "0"], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE) as proc:
                try:
                    proc.stdin.write(self.pin)
                    proc.stdin.flush()
                    packet, source = peer.recvfrom(2048)
                    self.assertEqual(len(packet), 1200)
                    self.assertEqual(packet[0] & 0xF0, 0xC0)
                    self.assertEqual(packet[1:6], b"\0\0\0\1\x08")
                    self.assertEqual(packet[14], 8)
                    self.assertEqual(packet[23], 0)
                    self.assertEqual(int.from_bytes(packet[24:26], "big") & 0x3FFF, len(packet) - 26)
                    # Version Negotiation that swaps both connection IDs.
                    refusal = b"\x80\0\0\0\0\x08" + packet[15:23] + b"\x08" + packet[6:14]
                    for reply in (bytes(25), b"", refusal + b"\xff\0\0\x1d\0\0\0\1",
                                  refusal[:6] + bytes(8) + refusal[14:] + b"\xff\0\0\x1d"):
                        peer.sendto(reply, source)
                    # The client ignored them all and repeats its Initial.
                    again, source = peer.recvfrom(2048)
                    self.assertEqual((len(again), again[1:23]), (1200, packet[1:23]))
                    self.assertIsNone(proc.poll())
                    # A server without version 1 ends the attempt at once.
                    peer.sendto(refusal + b"\xff\0\0\x1d", source)
                    stdout, _ = proc.communicate(timeout=5)
                    self.assertEqual(proc.returncode, 11)
                    self.assertEqual(stdout, b"")
                finally:
                    if proc.poll() is None:
                        proc.kill()


if __name__ == "__main__":
    unittest.main()
