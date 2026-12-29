"""TLS 1.2 and 1.3, HTTPS, secure HTTP/2 and WSS against local independent peers."""
import base64
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import unittest

from secure_fixture import identity
from identity_pure import identity as local_identity
from h2_pure import PREFACE, frame, octets, receive, setting

EXE = os.environ.get("PURE_SECURE")
LOCAL = "127.0.0.1"
V12, V13 = ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3
BINARY = b"\x00\xffA\r\n"
GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
HELLO = b"Hello over TLS!\n"


def exact(peer, n):
    data = bytearray()
    while len(data) < n:
        part = peer.recv(n - len(data))
        if not part:
            raise EOFError(f"received {len(data)} of {n} bytes")
        data.extend(part)
    return bytes(data)


def headers(peer):
    data = bytearray()
    while not data.endswith(b"\r\n\r\n"):
        data.extend(exact(peer, 1))
        if len(data) > 8192:
            raise ValueError("header exceeds byte budget")
    return bytes(data)


def send_masked(peer, opcode, data):
    key = os.urandom(4)
    peer.sendall(bytes([opcode | 128, len(data) | 128]) + key +
                 bytes(v ^ key[i % 4] for i, v in enumerate(data)))


def masked(peer, opcode):
    head = exact(peer, 2)
    if head[0] != 128 + opcode or not 128 <= head[1] < 254:
        raise ValueError("expected a short masked frame")
    mask = exact(peer, 4)
    return bytes(v ^ mask[i % 4] for i, v in enumerate(exact(peer, head[1] - 128)))


@unittest.skipUnless(EXE, "set PURE_SECURE to secure_example")
class Secure(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.folder = Path(cls.temp.name)
        path, cls.pin = identity(cls.folder)
        cls.credential = path.read_bytes()
        cls.pins = {"test": cls.pin}
        for kind, args in (("rsa", ["rsa:2048"]),
                           ("ec", ["ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"])):
            cert = cls.folder / (kind + ".pem")
            subprocess.run(["openssl", "req", "-config", cls.folder / "test.cnf", "-new",
                            "-x509", "-nodes", "-days", "1", "-newkey", *args, "-sha256",
                            "-out", cert, "-keyout", cls.folder / (kind + ".key")],
                           capture_output=True, check=True, timeout=15)
            cls.pins[kind] = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).digest()

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def context(self, server, version=V13, curve="X25519", kind="test"):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ctx.maximum_version = version
        ctx.set_alpn_protocols(["http/1.1"])
        ctx.set_ecdh_curve(curve)
        if version == V12:
            ctx.set_ciphers("ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256")
        if server:
            ctx.load_cert_chain(self.folder / (kind + ".pem"), self.folder / (kind + ".key"))
        else:
            ctx.load_verify_locations(self.folder / "test.pem")
        return ctx

    @contextmanager
    def server(self, mode, credentials=None):
        with socket.socket() as reserve:
            reserve.bind((LOCAL, 0))
            port = reserve.getsockname()[1]
        with subprocess.Popen([EXE, str(port), str(mode)], stdin=subprocess.PIPE) as proc:
            try:
                proc.stdin.write(self.credential if credentials is None else credentials)
                proc.stdin.close()
                for _ in range(250):
                    if proc.poll() is not None:
                        self.fail(f"server exited before listen, status {proc.returncode}")
                    try:
                        listening = Path("/proc/net/tcp").read_text().splitlines()[1:]
                        if any(row.split()[1] == f"0100007F:{port:04X}" and row.split()[3] == "0A"
                               for row in listening):
                            break
                    except FileNotFoundError:
                        time.sleep(.1)
                        break
                    time.sleep(.01)
                yield port, proc
            finally:
                if proc.poll() is None:
                    proc.kill()

    @contextmanager
    def peer(self, mode, pin=None, version=V13, curve="X25519", kind="test"):
        with socket.socket() as listener:
            listener.bind((LOCAL, 0))
            listener.listen()
            listener.settimeout(8)
            ctx = self.context(True, version, curve, kind)
            alpn = "h2" if mode == 4 else "http/1.1"
            ctx.set_alpn_protocols([alpn])
            with subprocess.Popen([EXE, str(listener.getsockname()[1]), str(mode)],
                                  stdout=subprocess.PIPE, stdin=subprocess.PIPE) as proc:
                try:
                    proc.stdin.write(self.pins[kind] if pin is None else pin)
                    proc.stdin.close()
                    raw, _ = listener.accept()
                    with raw:
                        raw.settimeout(10)
                        with ctx.wrap_socket(raw, server_side=True) as peer:
                            self.assertEqual(peer.version(), "TLSv1.2" if version == V12 else "TLSv1.3")
                            self.assertEqual(peer.selected_alpn_protocol(), alpn)
                            yield peer, proc
                finally:
                    if proc.poll() is None:
                        proc.kill()

    def test_https_server(self):
        with self.server(1) as (port, proc):
            with socket.create_connection((LOCAL, port), timeout=10) as raw:
                with self.context(False).wrap_socket(raw, server_hostname="localhost") as peer:
                    self.assertEqual(peer.version(), "TLSv1.3")
                    self.assertEqual(peer.selected_alpn_protocol(), "http/1.1")
                    data = bytes(range(256)) * 60
                    peer.sendall(b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 15360\r\n\r\n")
                    peer.sendall(data)
                    self.assertIn(b"200 OK", headers(peer))
                    self.assertEqual(exact(peer, len(data)), data)
                    peer.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    self.assertIn(b"200 OK", headers(peer))
                    self.assertEqual(exact(peer, len(HELLO)), HELLO)
                    self.assertEqual(peer.recv(1), b"")
            self.assertEqual(proc.wait(timeout=5), 0)

    def test_https_truncation(self):
        # An orderly TCP EOF alone cannot terminate an authenticated body.
        with self.peer(0) as (peer, proc):
            headers(peer)
            peer.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\npartial")
            os.close(peer.detach())
            self.assertNotEqual(proc.wait(timeout=8), 0)
            self.assertEqual(proc.stdout.read(), b"")

    def test_https_h2_curl(self):
        curl = shutil.which("curl")
        if not curl or b"HTTP2" not in subprocess.check_output([curl, "--version"]):
            self.skipTest("requires curl with HTTP/2")
        with self.server(5) as (port, server):
            result = subprocess.run([curl, "-q", "--http2", "--noproxy", "*", "--silent",
                                     "--show-error", "--fail", "--max-time", "10",
                                     "--cacert", self.folder / "test.pem",
                                     "--resolve", f"localhost:{port}:{LOCAL}",
                                     "--write-out", "%{http_version}", f"https://localhost:{port}/"],
                                    capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, b"Hello over h2!\n2")
            self.assertEqual(server.wait(timeout=5), 0)

    def test_mismatched_identity(self):
        bad = bytearray(self.credential)
        bad[0] ^= 1
        with self.server(1, bad) as (port, server):
            with socket.create_connection((LOCAL, port), timeout=5) as peer:
                with self.assertRaises((ssl.SSLError, ConnectionResetError)):
                    self.context(False).wrap_socket(peer, server_hostname="localhost")
            self.assertNotEqual(server.wait(timeout=6), 0)

    def test_https_client(self):
        with self.peer(0) as (peer, proc):
            self.assertIn(b"GET / HTTP/1.1\r\nHost: localhost:", headers(peer))
            peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n" + BINARY)
            self.assertEqual(proc.wait(timeout=8), 0)
            self.assertEqual(proc.stdout.read(), BINARY)

    def test_https_client_groups(self):
        # TLS 1.3 starts with X25519. The two NIST cases therefore require
        # a group HelloRetryRequest and a new shared secret.
        for version in (V12, V13):
            for curve in ("X25519", "prime256v1", "secp384r1"):
                for kind in ("test", "rsa", "ec"):
                    with self.subTest(version=version, curve=curve, kind=kind), self.peer(
                            0, version=version, curve=curve, kind=kind) as (peer, proc):
                        self.assertIn(b"GET / HTTP/1.1", headers(peer))
                        peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n" + BINARY)
                        self.assertEqual(proc.wait(timeout=8), 0)
                        self.assertEqual(proc.stdout.read(), BINARY)

    def test_https_server_groups(self):
        for version in (V12, V13):
            for curve in ("X25519", "prime256v1", "secp384r1"):
                with self.subTest(version=version, curve=curve), self.server(1) as (port, server):
                    context = self.context(False, version, curve)
                    with socket.create_connection((LOCAL, port), timeout=10) as raw:
                        with context.wrap_socket(raw, server_hostname="localhost") as peer:
                            peer.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                            self.assertIn(b"200 OK", headers(peer))
                            self.assertEqual(exact(peer, len(HELLO)), HELLO)
                            self.assertEqual(peer.recv(1), b"")
                    self.assertEqual(server.wait(timeout=8), 0)

    def test_tls12_pin_required(self):
        with self.assertRaises(ssl.SSLError):
            with self.peer(0, version=V12, kind="rsa", pin=self.pin):
                self.fail("TLS 1.2 accepted a mismatched pin")

    def test_https_h2_client(self):
        self.h2_client()
        self.h2_client(version=V12, kind="rsa", curve="prime256v1")

    def h2_client(self, **options):
        with self.peer(4, **options) as (peer, proc):
            self.assertEqual(exact(peer, len(PREFACE)), PREFACE)
            self.assertEqual(receive(peer), (4, 0, 0, setting(1, 0) + setting(2, 0) + setting(6, 8192)))
            # HPACK static GET, https, / and literal :authority.
            authority = f"localhost:{peer.getsockname()[1]}".encode()
            self.assertEqual(receive(peer), (1, 5, 1, b"\x82\x87\x84\x01" + octets(authority)))
            peer.sendall(frame(4) + frame(4, 1) + frame(1, 4, 1, b"\x88") + frame(0, 1, 1, BINARY))
            self.assertEqual(proc.wait(timeout=8), 0)
            self.assertEqual(proc.stdout.read(), BINARY)

    def test_pinned_leaf_outside_validity(self):
        for offset in (-172800, 172800):
            blob = local_identity(os.environ["PURE_KEYGEN"], int(time.time()) + offset)
            pin = hashlib.sha256(blob[34:]).digest()
            with self.subTest(offset=offset), self.server(1, blob) as (port, server):
                result = subprocess.run([EXE, str(port), "0"], input=pin,
                                        capture_output=True, timeout=12)
                self.assertEqual(result.returncode, 23)
                self.assertEqual(result.stdout, b"")
                self.assertNotEqual(server.wait(timeout=8), 0)

    def test_wss_server(self):
        with self.server(3) as (port, proc):
            with socket.create_connection((LOCAL, port), timeout=10) as raw:
                with self.context(False).wrap_socket(raw, server_hostname="localhost") as peer:
                    key = base64.b64encode(os.urandom(16))
                    peer.sendall(b"GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\n"
                                 b"Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: "
                                 + key + b"\r\n\r\n")
                    self.assertIn(base64.b64encode(hashlib.sha1(key + GUID).digest()), headers(peer))
                    send_masked(peer, 2, BINARY)
                    self.assertEqual(exact(peer, 7), b"\x82\x05" + BINARY)
                    send_masked(peer, 8, b"\x03\xe8")
                    self.assertEqual(exact(peer, 4), b"\x88\x02\x03\xe8")
                    self.assertEqual(peer.recv(1), b"")
            self.assertEqual(proc.wait(timeout=5), 0)

    def test_wss_client(self):
        self.wss_client()
        self.wss_client(version=V12, kind="ec", curve="secp384r1")

    def wss_client(self, **options):
        with self.peer(2, **options) as (peer, proc):
            request = headers(peer)
            key = request.split(b"Sec-WebSocket-Key: ")[1].split(b"\r\n")[0]
            self.assertEqual(len(base64.b64decode(key, validate=True)), 16)
            peer.sendall(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"
                         b"Upgrade: websocket\r\nSec-WebSocket-Accept: "
                         + base64.b64encode(hashlib.sha1(key + GUID).digest()) + b"\r\n\r\n")
            self.assertEqual(masked(peer, 2), BINARY)
            peer.sendall(b"\x02\x02" + BINARY[:2] + b"\x89\x01!\x80\x03" + BINARY[2:])
            self.assertEqual(masked(peer, 10), b"!")
            self.assertEqual(masked(peer, 8), b"\x03\xe8")
            peer.sendall(b"\x88\x02\x03\xe8")
            self.assertEqual(proc.wait(timeout=8), 0)
            self.assertEqual(proc.stdout.read(), BINARY)

    def test_wss_unauthorized_upgrade(self):
        for extra in (b"Sec-WebSocket-Protocol: other\r\n",
                      b"Sec-WebSocket-Extensions: permessage-deflate\r\n",
                      b"Sec-WebSocket-Accept: duplicate\r\n", b""):
            with self.subTest(extra=extra), self.peer(2) as (peer, proc):
                request = headers(peer)
                key = request.split(b"Sec-WebSocket-Key: ")[1].split(b"\r\n")[0]
                accept = base64.b64encode(hashlib.sha1(key + GUID).digest())
                if not extra:
                    accept = b"x" * len(accept)
                peer.sendall(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"
                             b"Upgrade: websocket\r\nSec-WebSocket-Accept: "
                             + accept + b"\r\n" + extra + b"\r\n")
                self.assertEqual(peer.recv(1), b"")
                self.assertNotEqual(proc.wait(timeout=8), 0)
                self.assertEqual(proc.stdout.read(), b"")

    def test_vela_to_vela(self):
        for mode, expected in ((0, HELLO), (2, BINARY), (4, b"Hello over h2!\n")):
            with self.subTest(mode=mode), self.server(mode + 1) as (port, server):
                result = subprocess.run([EXE, str(port), str(mode)], input=self.pin,
                                        capture_output=True, timeout=15)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, expected)
                self.assertEqual(server.wait(timeout=8), 0)

    def test_wrong_trust_anchor(self):
        with self.server(1) as (port, server):
            result = subprocess.run([EXE, str(port), "0"], input=bytes(32),
                                    capture_output=True, timeout=12)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b"")
            self.assertNotEqual(server.wait(timeout=8), 0)

    def test_plaintext_is_rejected(self):
        with self.server(1) as (port, server):
            with socket.create_connection((LOCAL, port), timeout=5) as peer:
                peer.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                try:
                    self.assertNotIn(HELLO, peer.recv(1024))
                except ConnectionResetError:
                    pass
            self.assertNotEqual(server.wait(timeout=6), 0)


if __name__ == "__main__":
    unittest.main()
