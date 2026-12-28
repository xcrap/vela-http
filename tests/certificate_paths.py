"""Loopback public API tests with an independent TLS peer and throwaway PKI."""
from contextlib import contextmanager
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[3]
PROGRAM = r'''
import http

fn echo(req: string) -> Result {
    if arg(2) == "mutual" {
        peer = http.clientCertificate(req)?
        if peer.len == 0 { return failure("missing peer") }
    }
    return http.respond(req, 200, "", "accepted")
}

fn main() {
    if arg(1) == "serve" {
        s = http.listenTls("127.0.0.1", 0, arg(3), arg(4))?
        if arg(2) == "mutual" { http.clientCA(s, "roots.pem")? }
        writeFile("port", http.port(s)?)?
        http.run(s, 1, 1, echo)?
        return
    }
    if arg(1) == "roots" {
        http.systemTrust()?
        print("loaded")
        return
    }
    if arg(2) != "system" { http.defaultTrust(arg(2))? }
    q = http.request("GET", "https://127.0.0.1:" + arg(3) + "/")
    q.options = http.version("", arg(4))?
    if arg(1) == "mutual" { q.options = http.identity(q.options, "client.chain", "client.key")? }
    response = http.response(http.send(q)?)
    print(response.body)
}
'''

CONFIG = """[req]
distinguished_name=dn
[dn]
[root]
basicConstraints=critical,CA:TRUE,pathlen:2
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
[zero]
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign
subjectKeyIdentifier=hash
[ca]
basicConstraints=critical,CA:TRUE,pathlen:1
keyUsage=critical,keyCertSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
[server]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=IP:127.0.0.1,DNS:localhost
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
[client]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
"""


def certificates(folder):
    (folder / "test.cnf").write_text(CONFIG)

    def issue(name, kind, ca=None, algorithm="RSA", serial=1, *options):
        def generate(*args):
            subprocess.run(["openssl", *args], cwd=folder, capture_output=True,
                           check=True, timeout=30, env=dict(os.environ, OPENSSL_CONF="test.cnf"))

        if not (folder / (name + ".key")).exists():
            curve = "secp384r1" if name.startswith("wide") else "prime256v1"
            args = ["-pkeyopt", "rsa_keygen_bits:2048" if algorithm == "RSA" else "ec_paramgen_curve:" + curve]
            generate("genpkey", "-algorithm", algorithm, *args, "-out", name + ".key")
        args = ["req", "-new", "-key", name + ".key", "-subj", "/CN=" + name]
        validity = ["-days", "2", "-set_serial", str(serial), "-out", name + ".pem"]
        if not ca:
            generate(*args, "-x509", "-extensions", kind, *validity)
        else:
            generate(*args, "-out", name + ".csr")
            generate("x509", "-req", "-in", name + ".csr", "-CA", ca + ".pem", "-CAkey", ca + ".key",
                     "-extfile", "test.cnf", "-extensions", kind, *validity, *options)

    for label, names in (
        ("allow", "permitted;DNS:localhost,permitted;IP:127.0.0.0/255.0.0.0"),
        ("exclude", "excluded;DNS:localhost"),
        ("other", "permitted;DNS:other.test"),
        ("excludeip", "excluded;IP:127.0.0.1/255.255.255.255"),
    ):
        (folder / "test.cnf").write_text(CONFIG + """
[constrained]
basicConstraints=critical,CA:TRUE,pathlen:2
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
nameConstraints=critical,""" + names + "\n")
        issue("root", "constrained")
        (folder / (label + ".pem")).write_bytes((folder / "root.pem").read_bytes())
    (folder / "test.cnf").write_text(CONFIG)
    issue("root", "zero")
    (folder / "zero.pem").write_bytes((folder / "root.pem").read_bytes())
    issue("root", "root")
    issue("unrelated", "root", None, "EC")
    issue("issuer", "ca", "root", "RSA", 2, "-sha384")
    issue("server", "server", "issuer", "RSA", 3, "-sha256")
    issue("client", "client", "issuer", "RSA", 4, "-sha512")
    issue("ec", "server", "issuer", "EC", 5, "-sha256", "-sigopt", "rsa_padding_mode:pss",
          "-sigopt", "rsa_pss_saltlen:digest")

    issue("wideroot", "root", None, "EC")
    issue("wideissuer", "ca", "wideroot", "EC", 6, "-sha384")
    issue("wide", "server", "wideissuer", "EC", 7, "-sha384")
    issue("mixed", "server", "wideissuer", "EC", 8, "-sha384")

    def combine(name, *entries):
        (folder / name).write_bytes(b"".join((folder / (entry + ".pem")).read_bytes() for entry in entries))

    combine("wide.chain", "wide", "wideissuer")
    combine("mixed.chain", "mixed", "wideissuer")
    combine("roots.pem", "unrelated", "root")
    for identity in ("server", "client", "ec"):
        combine(identity + ".chain", identity, "issuer")
    combine("extra.chain", "server", "unrelated", "issuer", "root")
    combine("missing.chain", "server", "unrelated")
    combine("wrong.chain", "client", "issuer")


class Paths(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.folder = folder = Path(temp.name)
        certificates(folder)
        (folder / "peer.vel").write_text(PROGRAM)
        cls.app = folder / "peer"
        subprocess.run([ROOT / "vela", "build", folder / "peer.vel", "-o", cls.app], check=True)

    @contextmanager
    def serve(self, name="server", mutual=False):
        port = self.folder / "port"
        port.unlink(missing_ok=True)
        args = [self.app, "serve", "mutual" if mutual else "server", name + ".chain", name + ".key"]
        with subprocess.Popen(args, cwd=self.folder) as proc:
            try:
                for _ in range(500):
                    if port.exists() and port.stat().st_size:
                        break
                    self.assertIsNone(proc.poll(), "listener exited before publishing its port")
                    time.sleep(.01)
                yield int(port.read_text())
                self.assertEqual(proc.wait(timeout=12), 0)
            finally:
                if proc.poll() is None:
                    proc.kill()

    def client(self, name="server.chain", trust="roots.pem", key="server", accepted=True, mutual=False):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(self.folder / name, self.folder / (key + ".key"))
        if mutual:
            ctx.load_verify_locations(self.folder / "root.pem")
            ctx.verify_mode = ssl.CERT_REQUIRED
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            sock.listen()
            sock.settimeout(8)
            args = [self.app, "mutual" if mutual else "client", trust, str(sock.getsockname()[1]), "HTTP/1.1"]
            with subprocess.Popen(args, cwd=self.folder, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
                try:
                    conn, _ = sock.accept()
                    with conn:
                        conn.settimeout(8)
                        if accepted:
                            with ctx.wrap_socket(conn, server_side=True) as peer:
                                self.assertTrue(peer.recv(4096).startswith(b"GET / "))
                                peer.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 8\r\n\r\naccepted")
                                peer.unwrap().close()
                        else:
                            with self.assertRaises((ssl.SSLError, ConnectionError)):
                                ctx.wrap_socket(conn, server_side=True).close()
                    out, err = proc.communicate(timeout=10)
                    if accepted:
                        self.assertEqual((proc.returncode, out), (0, b"accepted\n"), err)
                    else:
                        self.assertNotEqual(proc.returncode, 0)
                        self.assertIn(b"TLS handshake failed", err)
                finally:
                    if proc.poll() is None:
                        proc.kill()

    def test_chain(self):
        self.client()
        self.client("extra.chain")
        self.client("ec.chain", key="ec")

    def test_p384_issuers(self):
        for name in ("wide", "mixed"):
            with self.subTest(name=name):
                self.client(name + ".chain", "wideroot.pem", key=name)

    def test_untrusted_or_missing_intermediate(self):
        self.client("missing.chain", accepted=False)
        self.client("extra.chain", trust="unrelated.pem", accepted=False)

    def test_purpose_and_depth(self):
        self.client("wrong.chain", key="client", accepted=False)
        self.client(trust="zero.pem", accepted=False)

    def test_constraints_across_intermediate(self):
        # The same root key issues the intermediate in every case. The CA's
        # constraints cover *all* names, even on a connection to an IP.
        self.client(trust="allow.pem")
        for root in ("exclude", "other", "excludeip"):
            with self.subTest(root=root):
                self.client(trust=root + ".pem", accepted=False)

    def test_client_identity(self):
        self.client(mutual=True)

    def test_server_chain(self):
        for version in (ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_2):
            for name in ("server", "ec"):
                with self.subTest(version=version, name=name), self.serve(name) as port:
                    ctx = ssl.create_default_context(cafile=str(self.folder / "root.pem"))
                    ctx.minimum_version = ctx.maximum_version = version
                    with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
                        with ctx.wrap_socket(sock, server_hostname="localhost") as peer:
                            peer.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                            self.assertIn(b"accepted", peer.makefile("rb").read())

    def test_verify_client_chain_before_dispatch(self):
        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            with self.subTest(version=version), self.serve(mutual=True) as port:
                for name, key, valid in (("client.pem", "client", False),
                                         ("server.chain", "server", False),
                                         ("client.chain", "client", True)):
                    ctx = ssl.create_default_context(cafile=str(self.folder / "root.pem"))
                    ctx.load_cert_chain(self.folder / name, self.folder / (key + ".key"))
                    ctx.minimum_version = ctx.maximum_version = version
                    with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
                        try:
                            with ctx.wrap_socket(sock, server_hostname="localhost") as peer:
                                peer.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                                response = peer.makefile("rb").read()
                        except (ConnectionError, ssl.SSLError):
                            if valid:
                                raise
                            response = b""
                        if valid:
                            self.assertIn(b"accepted", response)
                        else:
                            self.assertFalse(response, name)

    def test_mutual_all_protocols(self):
        for version in ("HTTP/1.1", "HTTP/2", "HTTP/3"):
            with self.subTest(version=version), self.serve(mutual=True) as port:
                result = subprocess.run([self.app, "mutual", "roots.pem", str(port), version],
                                        cwd=self.folder, capture_output=True, timeout=15)
                self.assertEqual((result.returncode, result.stdout), (0, b"accepted\n"), result.stderr)

    def test_system_bundle(self):
        roots = subprocess.run([self.app, "roots"], cwd=self.folder, capture_output=True, timeout=10)
        if any(Path(p).is_file() for p in ("/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/cert.pem",
                                          "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem",
                                          "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem")):
            self.assertEqual((roots.returncode, roots.stdout), (0, b"loaded\n"), roots.stderr)
            self.client(trust="system", accepted=False)
        else:
            self.assertIn(b"no system CA bundle", roots.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
