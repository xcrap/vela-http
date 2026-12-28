"""Independent gzip checks against the freestanding gzip_example executable."""
import gzip
import os
import random
import subprocess
import unittest
import zlib

PROGRAM = os.environ.get("PURE_GZIP")


def pack(payload, level=6, strategy=zlib.Z_DEFAULT_STRATEGY):
    encoder = zlib.compressobj(level, zlib.DEFLATED, 31, 8, strategy)
    return encoder.compress(payload) + encoder.flush()


@unittest.skipUnless(PROGRAM, "set PURE_GZIP to a standalone gzip_example executable")
class PureGzip(unittest.TestCase):
    def run_codec(self, mode, raw, expected=0):
        proc = subprocess.run([PROGRAM, str(mode)], input=raw, capture_output=True, timeout=10)
        self.assertEqual(proc.returncode, expected, (proc.stderr, proc.stdout[:80]))
        if expected:
            self.assertEqual(proc.stdout, b"")
        return proc.stdout

    def test_vela_to_python(self):
        for body in (b"", b"abc", bytes(range(256)) * 27, b"\x00" * 16384):
            with self.subTest(n=len(body)):
                wire = self.run_codec(0, body)
                self.assertEqual(gzip.decompress(wire), body)
                self.assertEqual(self.run_codec(1, wire), body)

    def test_python_to_vela(self):
        body = b"painted turtles abcde" * 600
        for kind, wire in enumerate((pack(body, 0), pack(body, 6, zlib.Z_FIXED), pack(body))):
            with self.subTest(kind=kind):
                self.assertEqual((wire[10] >> 1) & 3, kind)
                self.assertEqual(self.run_codec(1, wire), body)

    def test_history_across_blocks(self):
        first = bytes(range(256)) * 20
        encoder = zlib.compressobj(6, zlib.DEFLATED, 31)
        wire = encoder.compress(first) + encoder.flush(zlib.Z_SYNC_FLUSH)
        wire += encoder.compress(first) + encoder.flush()
        self.assertEqual(self.run_codec(1, wire), first * 2)

    def test_optional_header_and_checksum(self):
        body = b"\xff\x01\x00\x02"
        plain = pack(body)
        # FEXTRA | FNAME | FCOMMENT | FHCRC
        header = plain[:3] + b"\x1e" + plain[4:10]
        header += b"\x06\x00AB\x02\x00\x01\x02path.bin\0test member\0"
        checksum = (zlib.crc32(header) & 65535).to_bytes(2, "little")
        wire = header + checksum + plain[10:]
        self.assertEqual(gzip.decompress(wire), body)
        self.assertEqual(self.run_codec(1, wire), body)
        damaged = bytearray(wire)
        damaged[len(header)] ^= 1
        self.run_codec(1, damaged, 3)
        self.run_codec(1, header[:10] + b"\xff\xff" + plain[10:], 3)

    def test_bad_member(self):
        raw = pack(b"A" * 13, 6, zlib.Z_FIXED)
        for offset in (0, 1, 2, 3, -8, -5, -4, -1):
            with self.subTest(offset=offset):
                damaged = bytearray(raw)
                damaged[offset] ^= 128
                self.run_codec(1, damaged, 3)
        for stop in (0, 9, 10, len(raw) - 9, len(raw) - 1):
            with self.subTest(stop=stop):
                self.run_codec(1, raw[:stop], 3)
        # Reserved block type and a bad stored-block complement.
        self.run_codec(1, raw[:10] + b"\x07" + b"\0" * 8, 3)
        stored = bytearray(pack(b"example", 0))
        stored[13] ^= 1
        self.run_codec(1, stored, 3)

    def test_limits(self):
        body = b"A" * 16384
        self.assertEqual(self.run_codec(1, pack(body)), body)
        self.run_codec(1, pack(body + b"B"), 3)
        self.run_codec(0, body + b"B", 4)
        rng = random.Random(938)
        incompressible = bytes(rng.randrange(256) for _ in range(16384))
        self.run_codec(0, incompressible, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
