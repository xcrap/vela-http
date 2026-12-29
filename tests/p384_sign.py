"""TLS peers verify P-384 signatures using freshly generated local identities."""
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import unittest

import certificate_paths as paths


class Signing(unittest.TestCase):
    serve = paths.Paths.serve
    client = paths.Paths.client

    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.folder = folder = Path(temp.name)
        paths.certificates(folder)
        (folder / "peer.vel").write_text(paths.PROGRAM)
        cls.app = folder / "peer"
        subprocess.run([paths.ROOT / "vela", "build", folder / "peer.vel", "-o", cls.app], check=True)

        def generate(*args):
            return subprocess.run(["openssl", *args], cwd=folder, capture_output=True,
                                  env=dict(os.environ, OPENSSL_CONF="test.cnf"),
                                  timeout=15, check=True).stdout

        # The P-384 client is issued under the existing RSA root. The P-384
        # server uses a different, all-P-384 path.
        generate("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:secp384r1",
                 "-out", "client.key")
        generate("req", "-new", "-key", "client.key", "-subj", "/CN=client", "-out", "client.csr")
        leaf = generate("x509", "-req", "-in", "client.csr", "-CA", "issuer.pem",
                        "-CAkey", "issuer.key", "-set_serial", "42", "-days", "2",
                        "-extfile", "test.cnf", "-extensions", "client", "-sha384")
        (folder / "client.chain").write_bytes(leaf + (folder / "issuer.pem").read_bytes())
        cls.sec1 = generate("ec", "-in", "wide.key", "-outform", "DER")
        for name, options in (("plain", ()), ("compact", ("-no_public", "-outform", "DER"))):
            (folder / (name + ".key")).write_bytes(generate("ec", "-in", "wide.key", *options))
            (folder / (name + ".chain")).write_bytes((folder / "wide.chain").read_bytes())

    def test_server(self):
        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            for name in ("wide", "plain", "compact"):
                with self.subTest(version=version, key=name), self.serve(name) as port:
                    ctx = ssl.create_default_context(cafile=str(self.folder / "wideroot.pem"))
                    ctx.minimum_version = ctx.maximum_version = version
                    with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
                        with ctx.wrap_socket(sock, server_hostname="localhost") as peer:
                            peer.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                            self.assertIn(b"accepted", peer.makefile("rb").read())

    def test_client(self):
        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            with self.subTest(version=version):
                self.client(mutual=True, version=version)

    def test_mutual(self):
        for version in ("HTTP/1.1", "HTTP/2", "HTTP/3"):
            with self.subTest(version=version), self.serve("wide", mutual=True) as port:
                result = subprocess.run([self.app, "mutual", "wideroot.pem", str(port), version],
                                        cwd=self.folder, capture_output=True, timeout=15)
                self.assertEqual((result.returncode, result.stdout), (0, b"accepted\n"), result.stderr)

    def test_wrong_identity(self):
        bad_point = self.sec1[:-1] + bytes([self.sec1[-1] ^ 1])
        bad_curve = self.sec1.replace(bytes.fromhex("06052b81040022"), bytes.fromhex("06052b81040023"))
        self.assertNotEqual(bad_curve, self.sec1)
        for key, reason in ((bad_point, b"invalid EC private key"),
                            (bad_curve, b"invalid EC private key"),
                            ((self.folder / "client.key").read_bytes(), b"mismatched or unsupported TLS identity")):
            (self.folder / "invalid.key").write_bytes(key)
            proc = subprocess.run([self.app, "serve", "server", "wide.chain", "invalid.key"],
                                  cwd=self.folder, capture_output=True, timeout=5)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn(reason, proc.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
