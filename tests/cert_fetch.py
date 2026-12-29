"""Loopback AIA, CRL distribution point and local revocation policy checks."""
import os
from pathlib import Path
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[3]
PROGRAM = r'''
import http

fn echo(req: string) -> Result {
    peer = http.clientCertificate(req)?
    if peer.len == 0 { return failure("missing client certificate") }
    return http.respond(req, 200, "", "accepted")
}

fn main() {
    http.certificateFetch(arg(1))?
    http.revocation(arg(2), arg(3))?
    if arg(4) == "serve" {
        server = http.listenTls("127.0.0.1", 0, "server.chain", "server.key")?
        http.clientCA(server, "root.pem")?
        writeFile("port", http.port(server)?)?
        http.run(server, 1, 1, echo)?
        return
    }
    http.defaultTrust(arg(5))?
    query = http.request("GET", "https://127.0.0.1:" + arg(4) + "/")
    query.options = http.version("", "HTTP/1.1")?
    if arg(6) == "short" {
        query.options = http.version(http.options(500, 750, 0, 0, 0), "HTTP/1.1")?
    }
    answer = http.response(http.send(query)?)
    print(answer.body)
}
'''

CONFIG = """[req]
distinguished_name=dn
[dn]
[root]
basicConstraints=critical,CA:TRUE,pathlen:2
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
[issuer]
basicConstraints=critical,CA:TRUE,pathlen:1
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
crlDistributionPoints=URI:{origin}/root.crl
[server]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=IP:127.0.0.1,DNS:localhost
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
authorityInfoAccess=OCSP;URI:{origin}/status,caIssuers;URI:{origin}/issuer.der
crlDistributionPoints=URI:{origin}/issuer.crl
[client]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
authorityInfoAccess=caIssuers;URI:{origin}/issuer.der
crlDistributionPoints=URI:{origin}/issuer.crl
[plain]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=IP:127.0.0.1
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
[crl]
authorityKeyIdentifier=keyid:always
[ca]
default_ca=rootCA
[rootCA]
database=root.db
certificate=root.pem
private_key=root.key
default_md=sha256
default_crl_days=2
crlnumber=root.num
crl_extensions=crl
[issuerCA]
database=issuer.db
certificate=issuer.pem
private_key=issuer.key
default_md=sha256
default_crl_days=2
crlnumber=issuer.num
crl_extensions=crl
"""


def pki(folder, origin):
    scopes = {
        "leaf": ("issuer", "onlyuser=TRUE"),
        "all": ("issuer", ""),
        "ca": ("root", "onlyCA=TRUE"),
        "other": ("other", "onlyuser=TRUE"),
        "wrong": ("issuer", "onlyCA=TRUE"),
        "part": ("issuer", "onlysomereasons=keyCompromise"),
        "weak": ("issuer", ""),
    }
    config = CONFIG.format(origin=origin)
    for name, (path, flags) in scopes.items():
        critical = "" if name == "weak" else "critical,"
        config += f"""
[shard_{name}]
authorityKeyIdentifier=keyid:always
issuingDistributionPoint={critical}@scope_{name}
[scope_{name}]
fullname=URI:{origin}/{path}.crl
{flags}
"""
    (folder / "test.cnf").write_text(config)

    def sslcmd(*args, data=b""):
        proc = subprocess.run(["openssl", *args], input=data, capture_output=True, timeout=15,
                              cwd=folder, env=dict(os.environ, OPENSSL_CONF="test.cnf"))
        if proc.returncode:
            raise RuntimeError(proc.stderr.decode(errors="replace"))
        return proc.stdout

    def issue(name, ca, serial, profile=None):
        sslcmd("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1",
               "-out", name + ".key")
        req = ["req", "-new", "-key", name + ".key", "-subj", "/CN=" + name]
        args = ["-set_serial", str(serial), "-days", "2", "-out", name + ".pem"]
        if not ca:
            sslcmd(*req, "-x509", "-extensions", "root", *args)
        else:
            csr = sslcmd(*req)
            sslcmd("x509", "-req", "-CA", ca + ".pem", "-CAkey", ca + ".key",
                   "-extfile", "test.cnf", "-extensions", profile or name, *args, data=csr)

    issue("root", None, 1)
    issue("other", None, 2)
    issue("issuer", "root", 3)
    issue("server", "issuer", 4)
    issue("client", "issuer", 5)
    issue("plain", "root", 6)
    issue("lower", "issuer", 7, "issuer")
    issue("tiered", "lower", 8, "server")
    issue("below", "lower", 9, "issuer")
    issue("deep", "below", 10, "server")
    for name in ("server", "client"):
        (folder / (name + ".chain")).write_bytes((folder / (name + ".pem")).read_bytes() +
                                                 (folder / "issuer.pem").read_bytes())

    files = {"/issuer.der": sslcmd("x509", "-in", "issuer.pem", "-outform", "DER")}

    def bundle(*names):
        args = [arg for name in names for arg in ("-certfile", name + ".pem")]
        return sslcmd("crl2pkcs7", "-nocrl", "-outform", "DER", *args)

    # The upper CA precedes the issuer selected by the leaf.
    files["cms"] = bundle("issuer", "lower")
    files["cms-root"] = bundle("root", "issuer")
    files["cms-single"] = bundle("issuer")
    files["cms-too-deep"] = bundle("issuer", "lower", "below")
    files["cms-limit"] = bundle(*(["issuer"] * 9))
    files["cms-over-limit"] = bundle(*(["issuer"] * 10))
    pem = b""
    for ca, revoked in (("root", "issuer"), ("issuer", "server")):
        (folder / (ca + ".db")).touch()
        (folder / (ca + ".num")).write_text("01\n")
        command = ["ca", "-batch", "-name", ca + "CA"]
        current = sslcmd(*command, "-gencrl")
        pem += current
        files["/" + ca + ".crl"] = sslcmd("crl", "-outform", "DER", data=current)
        for name in scopes:
            if (ca == "root") == (name == "ca"):
                sslcmd(*command, "-gencrl", "-crlexts", "shard_" + name, "-out", "shard.pem")
                files["shard-" + name] = sslcmd("crl", "-in", "shard.pem", "-outform", "DER")
        old = sslcmd(*command, "-gencrl", "-crl_lastupdate", "20200101000000Z",
                     "-crl_nextupdate", "20200102000000Z")
        files["expired-" + ca] = sslcmd("crl", "-outform", "DER", data=old)
        sslcmd(*command, "-revoke", revoked + ".pem", "-crl_reason", "keyCompromise")
        invalid = sslcmd(*command, "-gencrl")
        files["revoked-" + ca] = sslcmd("crl", "-outform", "DER", data=invalid)
        if ca == "issuer":
            entry = sslcmd(*command, "-gencrl", "-crlexts", "shard_leaf")
            files["shard-revoked"] = sslcmd("crl", "-outform", "DER", data=entry)
    (folder / "lists.pem").write_bytes(pem)
    (folder / "lists-annotated.pem").write_bytes(
        b"# CA bundle\r\n" + pem.replace(b"-----BEGIN", b"\n  # Issuer status\n-----BEGIN"))
    (folder / "lists.der").write_bytes(files["/issuer.crl"] + files["/root.crl"])
    (folder / "partial.der").write_bytes(files["/issuer.crl"])
    (folder / "revoked.der").write_bytes(files["/root.crl"] + files["revoked-issuer"])
    return files


class Distribution(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(4)
        method, path, version = self.rfile.readline(4096).decode("ascii").split()
        headers = {}
        while True:
            line = self.rfile.readline(4096)
            if line in (b"\r\n", b""):
                break
            key, value = line.split(b":", 1)
            headers[key.lower()] = value.strip()
        if method == "POST":
            self.rfile.read(int(headers[b"content-length"]))
        self.server.requests.append((method, path, headers))
        body = self.server.files.get(path)
        if body == "redirect":
            self.wfile.write(b"HTTP/1.1 302 Found\r\nLocation: /redirect.der\r\nContent-Length: 0\r\n\r\n")
            return
        if body == "stall":
            self.connection.settimeout(3)
            try:
                if self.connection.recv(1) == b"":
                    self.server.closed_early.set()
            except TimeoutError:
                pass
            return
        status = "200 OK" if body is not None else "404 Not Found"
        body = body or b""
        mime = "application/pkix-cert" if path.endswith(".der") else "application/pkix-crl"
        if path == "/issuer.der" and body == self.server.files["cms"]:
            mime = "application/pkcs7-mime; smime-type=certs-only"
        head = (f"HTTP/1.1 {status}\r\nContent-Type: {mime}\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n")
        self.wfile.write(head.encode("ascii") + body)


class Fetch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.folder = folder = Path(temp.name)
        cls.http = http = socketserver.TCPServer(("127.0.0.1", 0), Distribution)
        cls.addClassCleanup(http.server_close)
        cls.origin = "http://127.0.0.1:" + str(http.server_address[1])
        cls.files = pki(folder, cls.origin)
        (folder / "fetch.vel").write_text(PROGRAM)
        cls.app = folder / "fetch"
        subprocess.run([ROOT / "vela", "build", folder / "fetch.vel", "-o", cls.app], check=True)
        worker = threading.Thread(target=http.serve_forever, args=(.02,), daemon=True)
        worker.start()
        cls.addClassCleanup(worker.join, 2)
        cls.addClassCleanup(http.shutdown)

    def setUp(self):
        self.http.files = dict(self.files)
        self.http.requests = []

    def requested(self, *expected):
        self.assertCountEqual([path for _, path, _ in self.http.requests], expected)
        for method, path, headers in self.http.requests:
            self.assertEqual(method, "POST" if path == "/status" else "GET")
            self.assertEqual(headers[b"host"], self.origin[7:].encode("ascii"))
            self.assertNotIn(b"cookie", headers)
            self.assertNotIn(b"authorization", headers)

    def connect(self, accepted, chain="server.chain", mode="off", local="", fetch=None, trust="root.pem", short=False):
        self.http.requests = []
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(self.folder / chain, self.folder / (chain.split('.')[0] + ".key"))
        policy = self.origin if fetch is None else fetch
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(5)
            cmd = [self.app, policy, mode, local, str(listener.getsockname()[1]), trust, "short" if short else ""]
            with subprocess.Popen(cmd, cwd=self.folder, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
                try:
                    sock, _ = listener.accept()
                    with sock:
                        sock.settimeout(8)
                        if accepted:
                            with ctx.wrap_socket(sock, server_side=True) as peer:
                                self.assertTrue(peer.recv(4096).startswith(b"GET / "))
                                peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\naccepted")
                                peer.unwrap().close()
                        else:
                            with self.assertRaises((ConnectionError, ssl.SSLError)):
                                ctx.wrap_socket(sock, server_side=True).close()
                    out, err = proc.communicate(timeout=10)
                    if accepted:
                        self.assertEqual((proc.returncode, out), (0, b"accepted\n"), err)
                    else:
                        self.assertNotEqual(proc.returncode, 0)
                        self.assertIn(b"TLS handshake failed", err)
                finally:
                    if proc.poll() is None:
                        proc.kill()

    def test_complete_chain_no_network(self):
        self.connect(True)
        self.requested()

    def test_aia_missing_issuer(self):
        self.connect(True, "server.pem")
        self.requested("/issuer.der")
        self.connect(False, "server.pem", trust="other.pem")
        self.requested("/issuer.der")

    def test_aia_no_redirect_or_trailing_bytes(self):
        issuer = self.files["/issuer.der"]
        self.http.files["/redirect.der"] = issuer
        for body in ("redirect", issuer + b"trailing", b"", issuer[:-1]):
            with self.subTest(length=len(body)):
                self.http.files["/issuer.der"] = body
                self.connect(False, "server.pem")
                self.requested("/issuer.der")

    def test_aia_respects_original_client_deadline(self):
        self.http.files["/issuer.der"] = "stall"
        self.http.closed_early = threading.Event()
        self.connect(False, "server.pem", short=True)
        self.assertTrue(self.http.closed_early.wait(1), "issuer lookup outlived the transfer budget")
        self.requested("/issuer.der")

    def test_aia_certificates_only(self):
        for leaf, key, trust, ok in (
                ("tiered.pem", "cms", "root.pem", True),
                ("server.pem", "cms-single", "root.pem", True),
                ("server.pem", "cms-root", "other.pem", False),
                ("tiered.pem", "cms-single", "root.pem", False),
                ("deep.pem", "cms-too-deep", "root.pem", False),
                ("server.pem", "cms-limit", "root.pem", True),
                ("server.pem", "cms-over-limit", "root.pem", False)):
            with self.subTest(leaf=leaf, bundle=key, trust=trust):
                self.http.files["/issuer.der"] = self.files[key]
                self.connect(ok, leaf, trust=trust)
                self.requested("/issuer.der")

    def test_aia_cms_revocation(self):
        self.http.files["/issuer.der"] = self.files["cms-single"]
        self.connect(True, "server.pem", mode="required")
        self.requested("/issuer.der", "/root.crl", "/issuer.crl")
        self.http.files["/root.crl"] = self.files["revoked-root"]
        self.connect(False, "server.pem", mode="required")
        self.requested("/issuer.der", "/root.crl")

    def test_aia_cms_framing(self):
        # Indefinite-length BER wrappers may contain only DER certificates.
        signed = bytes.fromhex("06092a864886f70d010702")
        data = bytes.fromhex("06092a864886f70d010701")
        issuer = self.files["/issuer.der"]
        version = bytes.fromhex("020101")
        empty = bytes.fromhex("3100")
        end = bytes(2)

        def ber(oid=signed, v=version, digests=empty, content=data, certs=issuer, signers=empty):
            return (b"\x30\x80" + oid + b"\xa0\x80\x30\x80" + v + digests +
                    b"\x30\x80" + content + end + b"\xa0\x80" + certs + end + signers + end * 3)

        self.http.files["/issuer.der"] = ber()
        self.connect(True, "server.pem")
        self.requested("/issuer.der")
        invalid = {
            "content type": ber(oid=data),
            "version": ber(v=bytes.fromhex("020103")),
            "digest": ber(digests=bytes.fromhex("31023000")),
            "data type": ber(content=signed),
            "encapsulated": ber(content=data + bytes.fromhex("a0020400")),
            "signers": ber(signers=bytes.fromhex("31023000")),
            "truncated": ber()[:-1],
            "trailing": ber() + end,
            "empty": ber(certs=b""),
            "invalid sibling": ber(certs=issuer + bytes.fromhex("3000")),
            "invalid signature": ber(certs=issuer[:-1] + bytes([issuer[-1] ^ 1])),
        }
        for kind, body in invalid.items():
            with self.subTest(invalid=kind):
                self.http.files["/issuer.der"] = body
                self.connect(False, "server.pem")
                self.requested("/issuer.der")

    def test_explicit_fetch_scope(self):
        for policy in ("", "public", "http://127.0.0.1:1"):
            with self.subTest(fetch=policy):
                self.connect(False, "server.pem", fetch=policy)
                self.requested()

    def test_remote_both_issuers(self):
        self.connect(True, "server.pem", mode="required")
        self.requested("/issuer.der", "/root.crl", "/issuer.crl")
        self.connect(True, mode="advertised")
        self.requested("/root.crl", "/issuer.crl")

    def test_signed_distribution_point_scope(self):
        self.http.files["/root.crl"] = self.files["shard-ca"]
        for name in ("leaf", "all", "other", "wrong", "part", "weak", "revoked"):
            with self.subTest(scope=name):
                self.http.files["/issuer.crl"] = self.files["shard-" + name]
                self.connect(name in ("leaf", "all"), mode="advertised")
                self.assertIn("/issuer.crl", [u for _, u, _ in self.http.requests])

    def test_offline_shard_requires_matching_certificate(self):
        for name in ("leaf", "other", "revoked"):
            with self.subTest(scope=name):
                bundle = self.files["shard-ca"] + self.files["shard-" + name]
                (self.folder / "shards.der").write_bytes(bundle)
                self.connect(name == "leaf", mode="required", local="shards.der", fetch="")
                self.requested()

    def test_local_bundles(self):
        for name in ("lists.pem", "lists.der", "lists-annotated.pem", "partial.der", "revoked.der"):
            with self.subTest(bundle=name):
                self.connect(name.startswith("lists"), mode="required", local=name, fetch="")
                self.requested()

    def test_no_distribution_point(self):
        self.connect(True, "plain.pem", mode="advertised")
        self.requested()
        self.connect(False, "plain.pem", mode="required")
        self.requested()
        self.connect(True, "plain.pem", mode="required", local="lists.pem")
        self.requested()

    def test_revoked_leaf_and_intermediate(self):
        for ca in ("issuer", "root"):
            with self.subTest(ca=ca):
                path = "/" + ca + ".crl"
                self.http.files = dict(self.files)
                self.http.files[path] = self.files["revoked-" + ca]
                self.connect(False, mode="required")
                self.assertIn(path, [u for _, u, _ in self.http.requests])

    def test_invalid_or_unavailable_crl(self):
        path = "/issuer.crl"
        good = self.files[path]
        for kind, body in (("missing", None), ("expired", self.files["expired-issuer"]),
                           ("wrong issuer", self.files["/root.crl"]),
                           ("signature", good[:-1] + bytes([good[-1] ^ 1]))):
            with self.subTest(kind=kind):
                self.http.files[path] = body
                self.connect(False, mode="advertised")
                self.requested("/root.crl", path, "/status")

    def test_bad_fetch_configuration(self):
        (self.folder / "empty.der").write_bytes(b"")
        for origin, mode, local in (("https://127.0.0.1", "off", ""),
                                    (self.origin + "/pki/../path", "off", ""),
                                    ("", "off", "lists.pem"),
                                    ("", "optional", ""),
                                    ("", "required", "empty.der")):
            with self.subTest(origin=origin, mode=mode, local=local):
                proc = subprocess.run([self.app, origin, mode, local, "serve"], cwd=self.folder,
                                      capture_output=True, timeout=5)
                self.assertNotEqual(proc.returncode, 0)
                self.assertTrue(proc.stderr)
                self.requested()

    def incoming(self, port, chain):
        ctx = ssl.create_default_context(cafile=str(self.folder / "root.pem"))
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(self.folder / chain, self.folder / "client.key")
        with socket.create_connection(("127.0.0.1", port), timeout=8) as sock:
            try:
                with ctx.wrap_socket(sock, server_hostname="localhost") as peer:
                    peer.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    return peer.makefile("rb").read()
            except (ConnectionError, ssl.SSLError):
                return b""

    def test_client_ca_policy(self):
        # A listener must never let a client certificate initiate ambient
        # lookups. An approved private origin supplies current CRLs for both
        # path edges, and the missing client issuer only when the setting
        # names that exact document.
        document = self.origin + "/issuer.der"
        for policy in ("", "public", self.origin, document):
            with self.subTest(fetch=policy):
                self.http.requests = []
                ready = self.folder / "port"
                ready.unlink(missing_ok=True)
                private = policy.startswith(self.origin)
                mode = "required" if private else "off"
                with subprocess.Popen([self.app, policy, mode, "", "serve"], cwd=self.folder) as proc:
                    try:
                        for _ in range(500):
                            if ready.exists() and ready.stat().st_size:
                                break
                            self.assertIsNone(proc.poll(), "listener exited before publishing its port")
                            time.sleep(.01)
                        port = int(ready.read_text())
                        reply = self.incoming(port, "client.pem")
                        if policy == document:
                            self.requested("/issuer.der", "/root.crl", "/issuer.crl")
                        else:
                            self.assertEqual(reply, b"")
                            self.requested()
                            reply = self.incoming(port, "client.chain")
                            self.requested(*(["/root.crl", "/issuer.crl"] if private else []))
                        self.assertIn(b"accepted", reply)
                        self.assertEqual(proc.wait(timeout=10), 0)
                    finally:
                        if proc.poll() is None:
                            proc.kill()


if __name__ == "__main__":
    unittest.main(verbosity=2)
