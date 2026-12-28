"""Check fresh Vela-generated localhost certificates with independent tools."""
import datetime
import hashlib
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import time
import unittest

KEYGEN = os.environ.get("PURE_KEYGEN")
UTC = datetime.timezone.utc


def identity(exe, now):
    return subprocess.check_output([exe, "1", str(now)], timeout=8)


@unittest.skipUnless(KEYGEN, "set PURE_KEYGEN")
class TestIdentity(unittest.TestCase):
    def test_der_pin_and_public_key(self):
        now = int(time.time())
        blob = identity(KEYGEN, now)
        self.assertNotEqual(blob, identity(KEYGEN, now))
        self.assertEqual(len(blob) - 34, int.from_bytes(blob[32:34], "big"))
        der = blob[34:]
        pin = subprocess.check_output([KEYGEN, "0"], input=blob, timeout=5)
        self.assertEqual(pin, hashlib.sha256(der).digest())
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "local.pem"
            path.write_text(ssl.DER_cert_to_PEM_cert(der))
            subprocess.run(["openssl", "verify", "-check_ss_sig", "-purpose", "sslserver",
                            "-CAfile", path, "-verify_hostname", "localhost", path],
                           stdout=subprocess.DEVNULL, check=True, timeout=5)
            subprocess.run(["openssl", "verify", "-CAfile", path, "-verify_ip", "127.0.0.1", path],
                           stdout=subprocess.DEVNULL, check=True, timeout=5)

    def test_calendar_boundaries(self):
        for day in ("1999-12-31", "2000-02-29", "2024-02-29", "2049-12-30"):
            now = int(datetime.datetime.fromisoformat(day).replace(tzinfo=UTC).timestamp())
            blob = identity(KEYGEN, now)
            dates = subprocess.check_output(["openssl", "x509", "-inform", "DER", "-noout", "-dates"],
                                            input=blob[34:], timeout=5).decode().splitlines()
            start, end = [ssl.cert_time_to_seconds(date.split("=", 1)[1]) for date in dates]
            self.assertEqual((start, end), (now - 300, now + 86400))

    def test_invalid_inputs(self):
        for mode, value in (("1", "0"), ("1", "2524608000"), ("1", "abc"), ("0", "0")):
            result = subprocess.run([KEYGEN, mode, value], input=b"bad", capture_output=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(result.stdout)


if __name__ == "__main__":
    unittest.main()
