"""Correctness and cost of the TLS primitives, with loopback peers.

AES-GCM and SHA-256 are compared with the openssl command and hashlib on
fresh random input. The cost checks use CPU time, not elapsed time, and leave
a wide margin on both sides, so a busy machine does not change the verdict.
"""
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import resource
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import unittest

HTTP = Path(__file__).resolve().parents[1]
ROOT = HTTP.parents[1]
LOCAL = "127.0.0.1"
WORD = (1 << 64) - 1

# next() is the generator that Stream repeats below. Each case takes a key, a
# nonce, a text length, an AAD length, the AAD and the text from it.
SEALER = r'''
import gcm
import hex
import sha256

fn next(mut state: u64[]) -> u64 {
    state[0] = state[0] * 6_364_136_223_846_793_005 + 1_442_695_040_888_963_407
    return state[0] >> 33
}

fn fill(mut state: u64[], mut out: u8[], n: u64) {
    for i in 0..n { out[i] = next(mut state) & 255 }
}

fn number(text: string) -> u64 {
    value = 0
    for c in text { value = value * 10 + c - '0' }
    return value
}

fn main() {
    state = array(1)
    state[0] = number(arg(1))
    first = number(arg(2))
    count = number(arg(3))
    step = number(arg(4))
    key = bytes(16)
    nonce = bytes(12)
    digest = bytes(32)
    for turn in 0..count {
        n = first + turn * step
        fill(mut state, mut key, 16)
        fill(mut state, mut nonce, 12)
        an = next(mut state) % 80
        aad = heap(an + 1)
        fill(mut state, mut aad, an)
        plain = heap(n + 1)
        fill(mut state, mut plain, n)
        sealed = heap(n + 16)
        back = heap(n + 1)
        if !gcm.seal(key, nonce, aad, an, plain, n, mut sealed) { fail("seal") }
        if !gcm.open(key, nonce, aad, an, sealed, n + 16, mut back) { fail("open") }
        for i in 0..n { if back[i] != plain[i] { fail("round trip") } }
        if !sha256.hash(sealed, n + 16, mut digest) { fail("digest") }
        at = next(mut state) % (n + 16)
        sealed[at] = sealed[at] ^ (1 << (next(mut state) & 7))
        for i in 0..n { back[i] = 0 }
        if gcm.open(key, nonce, aad, an, sealed, n + 16, mut back) { fail("accepted a changed message") }
        for i in 0..n { if back[i] != 0 { fail("wrote rejected text") } }
        print(hex.encode(digest))
    }
}
'''

# Sign, verify and exchange keys count times. Print the results of the last
# turn as the public key, the signature and the shared secret.
CURVES = r'''
import ed25519
import hex
import x25519

fn main() {
    seed = bytes(32)
    peer = bytes(32)
    if !hex.decode(arg(1), mut seed) || !hex.decode(arg(2), mut peer) { fail("input") }
    key = bytes(32)
    signature = bytes(64)
    shared = bytes(32)
    turns = 0
    count = arg(3)
    for c in count { turns = turns * 10 + c - '0' }
    for i in 0..turns {
        if !ed25519.publicKey(seed, mut key) || !x25519.exchange(seed, peer, mut shared) { fail("keys") }
        if !ed25519.sign(seed, peer, 32, mut signature) { fail("sign") }
    }
    if !ed25519.verify(key, peer, 32, signature) { fail("verify") }
    signature[turns % 64] = signature[turns % 64] ^ 1
    if ed25519.verify(key, peer, 32, signature) { fail("accepted a changed signature") }
    signature[turns % 64] = signature[turns % 64] ^ 1
    print(hex.encode(key))
    print(hex.encode(signature))
    print(hex.encode(shared))
}
'''

SERVER = r'''
import http

fn answer(req: string) -> Result {
    if http.method(req)? == "POST" {
        body = http.bodyBytes(req)?
        sum = 0
        for i in 0..body.len { sum = sum * 31 + body[i] }
        return http.respond(req, 200, "", text(body.len) + " " + text(sum))
    }
    return http.respond(req, 200, "", "ready")
}

fn number(text: string) -> u64 {
    value = 0
    for c in text { value = value * 10 + c - '0' }
    return value
}

fn main() {
    s = http.listenTls("127.0.0.1", 0, arg(1), arg(2))?
    writeFile(arg(3), http.port(s)?)?
    http.run(s, 2, number(arg(4)), answer)?
}
'''


class Stream:
    def __init__(self, seed):
        self.state = seed

    def next(self):
        self.state = (self.state * 6364136223846793005 + 1442695040888963407) & WORD
        return self.state >> 33

    def bytes(self, n):
        return bytes(self.next() & 255 for _ in range(n))


def product(x, h):
    """GF(2^128) product with the bit order of NIST SP 800-38D."""
    z = 0
    for i in range(127, -1, -1):
        if x >> i & 1:
            z ^= h
        h = h >> 1 ^ (0xE1 << 120 if h & 1 else 0)
    return z


def seal(key, nonce, aad, text):
    """AES-128-GCM from the block cipher of the openssl command."""
    blocks = bytes(16) + b"".join(nonce + (i + 1).to_bytes(4, "big") for i in range(len(text) // 16 + 2))
    stream = subprocess.run(["openssl", "enc", "-aes-128-ecb", "-nopad", "-K", key.hex()],
                            input=blocks, capture_output=True, check=True, timeout=60).stdout
    h = int.from_bytes(stream[:16], "big")
    pad = stream[32:32 + len(text)]
    data = (int.from_bytes(text, "big") ^ int.from_bytes(pad, "big")).to_bytes(len(text), "big")
    # Multiplication by h is linear, so one table per byte position covers it.
    table = [[0] * 256 for _ in range(16)]
    for place in range(16):
        for bit in range(8):
            table[place][1 << bit] = product(1 << bit + 8 * (15 - place), h)
        for value in range(1, 256):
            low = value & -value
            table[place][value] = table[place][low] ^ table[place][value ^ low]
    y = 0
    padded = (aad + bytes(-len(aad) % 16) + data + bytes(-len(data) % 16)
              + (8 * len(aad)).to_bytes(8, "big") + (8 * len(data)).to_bytes(8, "big"))
    for at in range(0, len(padded), 16):
        x = (y ^ int.from_bytes(padded[at:at + 16], "big")).to_bytes(16, "big")
        y = 0
        for place in range(16):
            y ^= table[place][x[place]]
    return data + (y ^ int.from_bytes(stream[16:32], "big")).to_bytes(16, "big")


def child_cpu():
    used = resource.getrusage(resource.RUSAGE_CHILDREN)
    return used.ru_utime + used.ru_stime


class Crypto(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.folder = folder = Path(temp.name)
        pure = folder / "pure"
        pure.mkdir()
        for name in ("aes", "gcm", "sha256", "sha512", "x25519", "ed25519"):
            shutil.copy(HTTP / "pure" / (name + ".vel"), pure)
        (pure / "sealer.vel").write_text(SEALER)
        (pure / "curves.vel").write_text(CURVES)
        (folder / "server.vel").write_text(SERVER)
        cls.sealer, cls.curves, cls.server = pure / "sealer", pure / "curves", folder / "server"
        for program in (cls.sealer, cls.curves, cls.server):
            subprocess.run([ROOT / "vela", "build", str(program) + ".vel", "-o", program], check=True)
        for name, options in (
            ("ed25519", ["-newkey", "ed25519"]),
            ("p256", ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"]),
            *((str(bits), ["-newkey", f"rsa:{bits}"]) for bits in (2048, 3072, 4096)),
        ):
            subprocess.run(["openssl", "req", "-new", "-x509", "-nodes", "-days", "2", *options,
                            "-keyout", folder / (name + ".key"), "-out", folder / (name + ".pem"),
                            "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"],
                           check=True, capture_output=True, timeout=60)

    def sealed(self, first, count, step):
        seed = int.from_bytes(os.urandom(7), "big")
        out = subprocess.run([self.sealer, str(seed), str(first), str(count), str(step)],
                             capture_output=True, check=True, timeout=60).stdout.split()
        self.assertEqual(len(out), count)
        stream = Stream(seed)
        for turn, digest in enumerate(out):
            n = first + turn * step
            key, nonce = stream.bytes(16), stream.bytes(12)
            aad = stream.bytes(stream.next() % 80)
            text = stream.bytes(n)
            stream.next(), stream.next()
            want = hashlib.sha256(seal(key, nonce, aad, text)).hexdigest()
            self.assertEqual(digest.decode(), want, f"seed {seed}, {n} bytes, {len(aad)} of AAD")

    def test_every_length(self):
        self.sealed(0, 641, 1)

    def test_long_messages(self):
        self.sealed(65000, 6, 107)

    def test_bulk_cost(self):
        # 64 messages of 64 KB are sealed once and authenticated three times.
        # This took 7 to 13 seconds of CPU with an S-box computed per byte.
        used = []
        for _ in range(3):
            before = child_cpu()
            subprocess.run([self.sealer, "1", "65535", "64", "0"], stdout=subprocess.DEVNULL,
                           check=True, timeout=120)
            used.append(child_cpu() - before)
            if min(used) < 2:
                return
        self.fail(f"4 MB took {min(used):.1f} s of CPU")

    def curve(self, turns, seed, peer):
        out = subprocess.run([self.curves, seed.hex(), peer.hex(), str(turns)],
                             capture_output=True, check=True, timeout=60).stdout.decode()
        return [bytes.fromhex(line) for line in out.split()]

    def openssl(self, *args):
        return subprocess.run(["openssl", *args], cwd=self.folder, capture_output=True, check=True,
                              timeout=30).stdout

    def test_curves(self):
        private, public = "302e020100300506032b65%s04220420", "302a300506032b65%s032100"
        for turn in range(12):
            seed, scalar = os.urandom(32), os.urandom(32)
            (self.folder / "peer.der").write_bytes(bytes.fromhex(private % "6e") + scalar)
            peer = self.openssl("pkey", "-inform", "DER", "-in", "peer.der", "-pubout", "-outform", "DER")[-32:]
            key, signature, shared = self.curve(1, seed, peer)
            for name, data in (("own.der", bytes.fromhex(private % "6e") + seed),
                               ("sign.der", bytes.fromhex(private % "70") + seed),
                               ("peer.der", bytes.fromhex(public % "6e") + peer), ("message", peer)):
                (self.folder / name).write_bytes(data)
            want = self.openssl("pkeyutl", "-derive", "-keyform", "DER", "-inkey", "own.der",
                                "-peerform", "DER", "-peerkey", "peer.der")
            self.assertEqual(shared, want, f"seed {seed.hex()}, peer {peer.hex()}")
            want = self.openssl("pkey", "-inform", "DER", "-in", "sign.der", "-pubout", "-outform", "DER")
            self.assertEqual(key, want[-32:], seed.hex())
            want = self.openssl("pkeyutl", "-sign", "-keyform", "DER", "-inkey", "sign.der", "-rawin",
                                "-in", "message")
            self.assertEqual(signature, want, seed.hex())

    @contextmanager
    def serve(self, name, requests):
        port = self.folder / "port"
        port.unlink(missing_ok=True)
        with subprocess.Popen([self.server, self.folder / (name + ".pem"), self.folder / (name + ".key"),
                               port, str(requests)]) as proc:
            try:
                deadline = time.monotonic() + 20
                while not (port.exists() and port.stat().st_size):
                    self.assertIsNone(proc.poll(), "listener exited before publishing its port")
                    self.assertLess(time.monotonic(), deadline, "listener did not start")
                    time.sleep(.01)
                yield int(port.read_text())
                self.assertEqual(proc.wait(timeout=20), 0)
            finally:
                if proc.poll() is None:
                    proc.kill()

    def exchange(self, name, port, body=None, version=None):
        ctx = ssl.create_default_context(cafile=str(self.folder / (name + ".pem")))
        if version:
            ctx.minimum_version = ctx.maximum_version = version
        with socket.create_connection((LOCAL, port), timeout=60) as sock:
            with ctx.wrap_socket(sock, server_hostname="localhost") as peer:
                if body is None:
                    peer.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                else:
                    peer.sendall(b"POST / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
                                 b"Content-Length: %d\r\n\r\n" % len(body))
                    try:
                        peer.sendall(body)
                    except (ConnectionError, ssl.SSLError):
                        pass  # An early refusal still has to be read.
                try:
                    return peer.makefile("rb").read()
                except (ConnectionError, ssl.SSLError) as error:
                    return repr(error).encode()

    def test_upload(self):
        # The default timeouts allow five seconds for the request.
        with self.serve("p256", 2) as port:
            for size in (1000, 8_000_000):
                with self.subTest(size=size):
                    body, total = os.urandom(size), 0
                    for value in body:
                        total = (total * 31 + value) & WORD
                    reply = self.exchange("p256", port, body)
                    self.assertTrue(reply.startswith(b"HTTP/1.1 200 "), reply[:200])
                    self.assertTrue(reply.endswith(b"\r\n\r\n%d %d" % (size, total)), reply[-200:])

    def test_identities(self):
        # The peer checks the handshake signature. Every signature is blinded
        # anew. An Ed25519 identity serves TLS 1.3 only.
        for name in ("2048", "3072", "4096", "p256", "ed25519"):
            with self.subTest(name=name), self.serve(name, 12) as port:
                for turn in range(12):
                    version = ssl.TLSVersion.TLSv1_3 if turn % 2 or name == "ed25519" else ssl.TLSVersion.TLSv1_2
                    self.assertTrue(self.exchange(name, port, version=version).endswith(b"ready"))

    def hello(self, name):
        out = ssl.MemoryBIO()
        ctx = ssl.create_default_context(cafile=str(self.folder / (name + ".pem")))
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        with self.assertRaises(ssl.SSLWantReadError):
            ctx.wrap_bio(ssl.MemoryBIO(), out, server_hostname="localhost").do_handshake()
        return out.read()

    def reference(self, name, hello, count):
        """CPU that Python's ssl module needs to answer one ClientHello."""
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.folder / (name + ".pem"), self.folder / (name + ".key"))
        before = time.process_time()
        for _ in range(count):
            incoming, out = ssl.MemoryBIO(), ssl.MemoryBIO()
            incoming.write(hello)
            with self.assertRaises(ssl.SSLWantReadError):
                ctx.wrap_bio(incoming, out, server_side=True).do_handshake()
            self.assertGreater(out.pending, 500)
        return (time.process_time() - before) / count

    def test_rsa_cost(self):
        # Anyone can make the server sign by repeating one ClientHello. That
        # used to cost about 30 times as much as with OpenSSL.
        count, ratios = 20, []
        for _ in range(4):
            hello = self.hello("4096")
            before = child_cpu()
            with self.serve("4096", 1) as port:
                for _ in range(count):
                    with socket.create_connection((LOCAL, port), timeout=20) as sock:
                        sock.sendall(hello)
                        self.assertEqual(sock.recv(1), b"\x16")
                self.assertTrue(self.exchange("4096", port).endswith(b"ready"))
            used = (child_cpu() - before) / (count + 1)
            ratios.append(used / self.reference("4096", hello, count))
            print(f"RSA-4096 ClientHello: {1000 * used:.1f} ms of CPU, {ratios[-1]:.1f} times OpenSSL")
            if min(ratios) < 11:
                return
        self.fail(f"one ClientHello costs {min(ratios):.1f} times as much as with OpenSSL")

    def test_curve_cost(self):
        # Two public keys, one signature and one exchange, against the
        # comparable work of OpenSSL for a ClientHello.
        count, ratios = 200, []
        for _ in range(4):
            before = child_cpu()
            self.curve(count, os.urandom(32), bytes([9]) + bytes(31))
            used = (child_cpu() - before) / count
            ratios.append(used / self.reference("ed25519", self.hello("ed25519"), count))
            print(f"Curve25519: {1000 * used:.2f} ms of CPU, {ratios[-1]:.1f} times OpenSSL")
            if min(ratios) < 15:
                return
        self.fail(f"Curve25519 costs {min(ratios):.1f} times as much as with OpenSSL")


if __name__ == "__main__":
    unittest.main()
