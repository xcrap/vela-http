"""RSA private and public operations against Python integers, and with faults.

Keys are fresh and synthetic. The fault cases compile an error into the CRT
signer, because one faulty signature is enough to factor the modulus. Nothing
may leave the signer unless it matches the message under the public exponent.
"""
from concurrent.futures import ThreadPoolExecutor
from math import gcd
import os
from pathlib import Path
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

HTTP = Path(__file__).resolve().parents[1]
ROOT = HTTP.parents[1]
MODULES = ("cert", "sock", "rsader", "rsaops")
SMALL = [q for q in range(3, 2000, 2) if all(q % d for d in range(3, int(q ** .5) + 1, 2))]

# Each case is two length-prefixed fields. Mode 1 applies a public key to a
# signature. Mode 2 applies a private key to an encoded message.
PROBE = r'''
import rsader
import rsaops
import cert
import sock

fn word() -> u64 {
    b = bytes(4)
    if !cert.readExact(mut b, 4) { fail("short input") }
    return (b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]
}

fn main() {
    mode = sock.argNumber(1, 0)
    count = word()
    for i in 0..count {
        a = heap(word())
        b = heap(word())
        if !cert.readExact(mut a, a.len) || !cert.readExact(mut b, b.len) { fail("short case") }
        key = bytes(520)
        out = bytes(513)
        whole = bytes(512)
        ok = false
        if mode == 1 { ok = rsaops.recover(a, b, b.len, mut whole) } else {
            parts = array(12)
            ok = rsader.privateParts(a, mut key, mut parts)
            if ok { ok = rsaops.applyPrivate(key, a, parts, b, mut whole) }
        }
        if ok { out[0] = 1 }
        for j in 0..512 { out[j + 1] = whole[j] }
        sock.output(out, 0, b.len + 1)
    }
}
'''

COMBINE = "    // Constants for p remain active."
RESULT = "    return publicResult(mut w, cell(41), signature, e, wide, size) &&\n" \
         "        same(w, cell(41), message, wide)\n"
POWER = "    privatePower(mut w, out, r, count, m, len)\n"
LAST = "    times(mut w, h, h, cell(6), p, len)\n"
# Name, the line that the fault goes in front of, and the fault.
FAULTS = (
    ("one bit of sP", COMBINE, "w[sp] = w[sp] ^ 1"),
    ("a high limb of sQ", COMBINE, "w[sq + len - 2] = w[sq + len - 2] ^ 4"),
    ("sP is zero", COMBINE, "clearWords(mut w, sp, len)"),
    ("one bit of qInv", COMBINE, "w[cell(6) + 1] = w[cell(6) + 1] ^ 2"),
    ("the difference h", LAST, "w[h + 3] = w[h + 3] ^ 256"),
    ("the blinded exponent", POWER, "w[cell(15)] = w[cell(15)] ^ 2"),
    ("the blinded base", POWER, "w[r + 2] = w[r + 2] ^ 16"),
    ("the last factor", POWER, "w[x + 1] = w[x + 1] ^ 1"),
    ("the finished signature", RESULT, "w[signature + 5] = w[signature + 5] ^ 1"),
)


def der(tag, body):
    if len(body) < 128:
        return bytes([tag, len(body)]) + body
    size = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
    return bytes([tag, 128 + len(size)]) + size + body


def integer(value):
    return der(2, value.to_bytes(value.bit_length() // 8 + 1, "big"))


class Rsa(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = work = Path(temp.name)
        if sys.platform == "linux":
            # The freestanding target already supplies the Linux syscall ABI.
            cls.target = ["--target", "aarch64-linux-freestanding"]
        else:
            subprocess.run(["clang", "-arch", "arm64", "-c", ROOT / "packages/vela/src/hostsys_darwin.s",
                            "-o", work / "host.o"], check=True)
            (work / "host.link").write_text("input host.o\n")
            cls.target = ["--native", work / "host.link"]
        cls.source = (HTTP / "pure/rsaops.vel").read_text()
        cls.probe = cls.build("probe", cls.source)

    @classmethod
    def build(cls, name, source):
        folder = cls.work / name
        folder.mkdir()
        for module in MODULES:
            shutil.copy(HTTP / "pure" / (module + ".vel"), folder)
        (folder / "rsaops.vel").write_text(source)
        (folder / "main.vel").write_text(PROBE)
        subprocess.run([ROOT / "vela", "build", folder / "main.vel", *cls.target,
                        "-o", folder / "probe"], check=True, stdout=subprocess.DEVNULL)
        return folder / "probe"

    def setUp(self):
        seed = int.from_bytes(os.urandom(6), "big")
        self.random = random.Random(seed)
        self.seed = f"seed {seed}"

    def run_probe(self, exe, mode, cases):
        data = struct.pack(">I", len(cases)) + b"".join(
            struct.pack(">2I", len(a), len(b)) + a + b for a, b in cases)
        done = subprocess.run([exe, str(mode)], input=data, capture_output=True, timeout=120)
        self.assertEqual(done.returncode, 0, done.stderr[-400:])
        out = done.stdout
        results = []
        for _, b in cases:
            results.append((out[0] == 1, int.from_bytes(out[1:len(b) + 1], "big")))
            out = out[len(b) + 1:]
        self.assertEqual(out, b"")
        return results

    def prime(self, bits, e):
        while True:
            p = self.random.getrandbits(bits) | 3 << (bits - 2) | 1
            if all(p % q for q in SMALL) and gcd(p - 1, e) == 1 and pow(2, p - 1, p) == 1 and pow(3, p - 1, p) == 1:
                return p

    def key(self, bits, e, skew=0):
        half = (bits + 1) // 2 + skew
        p, q = self.prime(half, e), self.prime(bits - half, e)
        if self.random.random() < .5:
            p, q = q, p
        n, d = p * q, pow(e, -1, (p - 1) * (q - 1))
        fields = (n, e, d, p, q, d % (p - 1), d % (q - 1), pow(q, -1, p))
        return der(48, b"\2\1\0" + b"".join(map(integer, fields))), n, d, p, q

    def test_private_operation(self):
        cases, want = [], []
        # The last key has a prime longer than half of the modulus, which the
        # signer does not support. It must refuse that key, not sign wrongly.
        for bits, e, skew in ((2048, 65537, 0), (2049, 3, 0), (2060, 17, 1), (2112, 65537, 0),
                              (3072, 65537, 0), (4090, 2 ** 32 - 5, 1), (4096, 65537, 0), (2112, 65537, 3)):
            blob, n, d, p, q = self.key(bits, e, skew)
            size = (n.bit_length() + 7) // 8
            for m in (0, 1, n - 1, p, q * 7, n, *(self.random.randrange(n) for _ in range(4))):
                cases.append((blob, m.to_bytes(size, "big")))
                want.append((True, pow(m, d, n)) if m < n and skew < 3 else (False, 0))
        for turn, got in enumerate(self.run_probe(self.probe, 2, cases)):
            self.assertEqual(got, want[turn], f"{self.seed}, case {turn}")

    def test_public_operation(self):
        pick, cases, want = self.random, [], []
        for turn in range(200):
            bits = pick.choice((2048, 2049, 2055, 2056, 2057, 2111, 2112, 2113, 3072, 4065, 4095, 4096))
            top = 1 << (bits - 1)
            n = pick.choice((pick.getrandbits(bits), 2 * top - 1, top, top + pick.getrandbits(bits // 2),
                             2 * top - 1 - pick.getrandbits(bits // 2))) | top | 1
            e = pick.choice((3, 5, 17, 65537, 2 ** 32 - 1, 2 ** 31 + 1))
            size = (bits + 7) // 8
            s = pick.choice((0, 1, n - 1, n, min(n + 1, 256 ** size - 1), n >> 1, pick.randrange(n), pick.randrange(n)))
            key = struct.pack(">HI", size, e) + b"\0\0" + n.to_bytes(size, "big").ljust(512, b"\0")
            cases.append((key, s.to_bytes(size, "big")))
            want.append((True, pow(s, e, n)) if s < n else (False, 0))
        for turn, got in enumerate(self.run_probe(self.probe, 1, cases)):
            self.assertEqual(got, want[turn], f"{self.seed}, case {turn}")

    def test_faults_stay_inside(self):
        blob, n, d, _, _ = self.key(2048, 65537)
        messages = [self.random.randrange(2, n) for _ in range(8)]
        cases = [(blob, m.to_bytes(256, "big")) for m in messages]

        def check(turn):
            name, line, fault = FAULTS[turn]
            self.assertEqual(self.source.count(line), 1, name)
            self.assertEqual(self.source.count(RESULT), 1)
            faulty = self.source.replace(line, "    " + fault + "\n" + line)
            guarded = self.run_probe(self.build(f"fault{turn}", faulty), 2, cases)
            # The same fault without the final check shows that it matters.
            loose = self.run_probe(self.build(f"loose{turn}", faulty.replace(RESULT, "    return true\n")), 2, cases)
            return name, guarded, loose

        with ThreadPoolExecutor(4) as pool:
            for name, guarded, loose in pool.map(check, range(len(FAULTS))):
                with self.subTest(fault=name):
                    self.assertEqual(guarded, [(False, 0)] * len(cases), self.seed)
                    for m, (released, value) in zip(messages, loose):
                        self.assertTrue(released)
                        self.assertNotEqual(value, pow(m, d, n), f"{self.seed}: the fault had no effect")


if __name__ == "__main__":
    unittest.main()
