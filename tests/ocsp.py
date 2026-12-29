"""Loopback OCSP POST with independent, freshly issued OpenSSL responses."""
import os
from pathlib import Path
import socketserver
import subprocess
import tempfile
import threading
import time
import unittest

import cert_fetch as harness


CONFIG = """[req]
distinguished_name=dn
[dn]
[root]
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign,digitalSignature
subjectKeyIdentifier=hash
[caonly]
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
[server]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=IP:127.0.0.1
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
authorityInfoAccess=OCSP;URI:{origin}/status
[ca]
default_ca=direct
[direct]
database=status.db
certificate=root.pem
private_key=root.key
default_md=sha256
new_certs_dir=.
policy=names
serial=serial
[names]
commonName=supplied
"""

DELEGATE = dict(basicConstraints="critical,CA:FALSE", keyUsage="critical,digitalSignature",
                extendedKeyUsage="OCSPSigning", subjectKeyIdentifier="hash",
                authorityKeyIdentifier="keyid:always", noCheck="ignored")
PROFILES = {
    "delegate": {},
    "no_check": {"noCheck": None},
    "bad_check": {"noCheck": "DER:04:00"},
    "no_eku": {"extendedKeyUsage": None},
    "wrong_eku": {"extendedKeyUsage": "serverAuth"},
    "no_usage": {"keyUsage": None},
    "wrong_usage": {"keyUsage": "critical,keyEncipherment"},
    "ca_signer": {"basicConstraints": "critical,CA:TRUE"},
    "no_aki": {"authorityKeyIdentifier": "none"},
    "other_ca": {},
    "other_name": {},
    "ambiguous": {},
    "expired": {},
    "future": {},
}


def openssl(folder, *args):
    proc = subprocess.run(["openssl", *args], cwd=folder, capture_output=True, timeout=15,
                          env=dict(os.environ, OPENSSL_CONF="ocsp.cnf"))
    if proc.returncode:
        raise RuntimeError(proc.stderr.decode(errors="replace"))
    return proc.stdout


def pki(folder, origin):
    config = CONFIG.format(origin=origin)
    for name, changes in PROFILES.items():
        config += f"[{name}]\n"
        for key, value in (DELEGATE | changes).items():
            if value is not None:
                config += f"{key}={value}\n"
    (folder / "ocsp.cnf").write_text(config)

    def run(*args):
        return openssl(folder, *args)

    for name in ("root", "wrong", "server", "delegate"):
        run("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-out", name + ".key")
    # Same key with a different name, then same name with a different key.
    # This distinguishes ResponderID validation from signature validation.
    for name, key, subject in (("root", "root", "issuer"), ("alias", "root", "other"),
                               ("wrong", "wrong", "issuer"), ("caonly", "root", "issuer")):
        run("req", "-new", "-x509", "-key", key + ".key", "-subj", "/CN=" + subject,
            "-extensions", "caonly" if name == "caonly" else "root",
            "-set_serial", "1", "-days", "2", "-out", name + ".pem")
    for name, serial in (("server", "128"), ("other", "129")):
        run("req", "-new", "-key", "server.key", "-subj", "/CN=" + name, "-out", "server.csr")
        run("x509", "-req", "-in", "server.csr", "-CA", "root.pem", "-CAkey", "root.key",
            "-set_serial", serial, "-days", "2", "-extfile", "ocsp.cnf", "-extensions", "server",
            "-out", name + ".pem")
        run("ocsp", "-sha256", "-issuer", "root.pem", "-cert", name + ".pem",
            "-no_nonce", "-reqout", name + ".der")
    run("ocsp", "-sha1", "-issuer", "root.pem", "-cert", "server.pem",
        "-no_nonce", "-reqout", "id-only.der")
    (folder / "status.db").touch()
    (folder / "unknown.db").touch()
    run("ca", "-batch", "-valid", "server.pem")
    run("ca", "-batch", "-valid", "other.pem")
    (folder / "valid.db").write_bytes((folder / "status.db").read_bytes())
    run("ca", "-batch", "-revoke", "server.pem", "-crl_reason", "keyCompromise")
    (folder / "serial").write_text("0100\n")
    for serial, name in enumerate([*PROFILES, "alternate"], 200):
        subject = {"ambiguous": "issuer"}.get(name, name)
        run("req", "-new", "-key", "delegate.key", "-subj", "/CN=" + subject, "-out", "delegate.csr")
        if name in ("expired", "future"):
            year = 2020 if name == "expired" else 2090
            run("ca", "-batch", "-notext", "-in", "delegate.csr", "-extensions", name,
                "-startdate", f"{year}0101000000Z", "-enddate", f"{year}0102000000Z", "-out", name + ".pem")
            continue
        issuer = {"other_ca": "wrong", "other_name": "alias"}.get(name, "root")
        key = "wrong" if issuer == "wrong" else "root"
        run("x509", "-req", "-in", "delegate.csr", "-CA", issuer + ".pem", "-CAkey", key + ".key",
            "-set_serial", str(serial), "-days", "1", "-extfile", "ocsp.cnf",
            "-extensions", "delegate" if name == "alternate" else name,
            "-out", name + ".pem")


def attach(data, certificate):
    # Preserve the signed bytes from OpenSSL and supply a different, valid
    # certificate for the same key. By-name must reject it, by-key must pass.
    def wrap(tag, value):
        n = len(value)
        width = (n.bit_length() + 7) // 8
        length = bytes([n]) if n < 128 else bytes([128 + width]) + n.to_bytes(width, "big")
        return bytes([tag]) + length + value

    oid = bytes.fromhex("06092b0601050507300101")
    pos = data.index(oid) + len(oid)
    for tag in (4, 48):
        assert data[pos] == tag
        length = data[pos + 1]
        pos += 2 + (length - 128 if length > 127 else 0)
    basic = wrap(48, data[pos:] + wrap(160, wrap(48, certificate)))
    return wrap(48, bytes.fromhex("0a0100") + wrap(160, wrap(48, oid + wrap(4, basic))))


def response(folder, mode, body):
    # Feed the exact POST bytes to the OpenSSL responder. The wrong-serial
    # case deliberately returns a valid signed status for another request.
    if mode == "delayed":
        time.sleep(1.05)  # producedAt crosses the chain's verification second
    if mode.startswith("id-only/"):
        if body == (folder / "server.der").read_bytes():
            return bytes.fromhex("30030a0101")  # malformedRequest
        mode = mode.split("/", 1)[1]
    (folder / "received.der").write_bytes(body)
    delegated = mode.startswith("delegated/")
    if delegated:
        mode = mode.split("/", 1)[1]
    req = "other.der" if mode == "serial" else "received.der"
    index = {"revoked": "status.db", "unknown": "unknown.db"}.get(mode, "valid.db")
    signer = {"name": "alias", "key": "wrong"}.get(mode, "root")
    private = "wrong" if signer == "wrong" else "root"
    if delegated:
        signer = mode if mode in PROFILES else "delegate"
        private = "delegate"
    options = []
    if mode != "missing_next":
        options.extend(["-nmin", "5"])
    if mode in ("duplicate", "with_issuer"):
        options.extend(["-rother", "delegate.pem" if mode == "duplicate" else "root.pem"])
    alias = mode in ("alias_name", "alias_key")
    if mode == "missing_cert" or alias or (not delegated and mode != "embedded"):
        options.append("-resp_no_certs")
    if mode in ("by_key", "alias_key"):
        options.append("-resp_key_id")
    openssl(folder, "ocsp", "-index", index, "-CA", "root.pem", "-rsigner", signer + ".pem",
            "-rkey", private + ".key", "-reqin", req, "-rmd", "sha256", "-respout", "response.der",
            *options)
    data = (folder / "response.der").read_bytes()
    if alias:
        other = openssl(folder, "x509", "-in", "alternate.pem", "-outform", "DER")
        return attach(data, other)
    if mode == "response_signature":
        # The P-256 response signature precedes the attached certificate.
        at = data.index(bytes.fromhex("300a06082a8648ce3d04030203")) + 13
        assert data[at] < 128
        last = at + data[at]
        return data[:last] + bytes([data[last] ^ 1]) + data[last + 1:]
    if mode in ("signature", "cert_signature"):
        return data[:-1] + bytes([data[-1] ^ 1])
    if mode == "truncated":
        return data[:-1]
    if mode == "trailing":
        return data + b"\x00"
    return data


class Responder(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(4)
        line = self.rfile.readline(4096)
        headers = {}
        while True:
            field = self.rfile.readline(4096)
            if field in (b"\r\n", b""):
                break
            key, value = field.split(b":", 1)
            headers[key.lower()] = value.strip()
        body = self.rfile.read(int(headers.get(b"content-length", b"0")))
        self.server.requests.append((line, headers, body))
        try:
            data = response(self.server.folder, self.server.mode, body)
        except Exception as exc:
            self.server.errors.append(exc)
            data = b""
        self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/ocsp-response\r\n"
                         b"Connection: close\r\nContent-Length: " + str(len(data)).encode() + b"\r\n\r\n" + data)


class Online(unittest.TestCase):
    connect = harness.Fetch.connect

    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.folder = folder = Path(temp.name)
        cls.http = http = socketserver.TCPServer(("127.0.0.1", 0), Responder)
        cls.addClassCleanup(http.server_close)
        http.folder = folder
        http.errors = []
        cls.origin = "http://127.0.0.1:" + str(http.server_address[1])
        pki(folder, cls.origin)
        (folder / "fetch.vel").write_text(harness.PROGRAM)
        cls.app = folder / "fetch"
        subprocess.run([harness.ROOT / "vela", "build", folder / "fetch.vel", "-o", cls.app], check=True)
        worker = threading.Thread(target=http.serve_forever, args=(.02,), daemon=True)
        worker.start()
        cls.addClassCleanup(worker.join, 2)
        cls.addClassCleanup(http.shutdown)

    def check_status(self, mode, accepted, policy="required", trust="root.pem"):
        self.http.mode = mode
        self.connect(accepted, "server.pem", mode=policy, trust=trust)
        self.assertEqual(self.http.errors, [])
        self.assertEqual(len(self.http.requests), 1)
        line, headers, body = self.http.requests[0]
        self.assertEqual(line, b"POST /status HTTP/1.1\r\n")
        self.assertEqual(headers[b"content-type"], b"application/ocsp-request")
        self.assertEqual(headers[b"accept"], b"application/ocsp-response")
        self.assertNotIn(b"cookie", headers)
        self.assertNotIn(b"authorization", headers)
        self.assertEqual(body, (self.folder / "server.der").read_bytes())

    def test_explicit_cert_id_retry(self):
        for mode in ("good", "revoked", "serial", "signature"):
            with self.subTest(mode=mode):
                self.http.mode = "id-only/" + mode
                self.connect(mode == "good", "server.pem", mode="required")
                self.assertEqual(self.http.errors, [])
                self.assertEqual([body for _, _, body in self.http.requests],
                                 [(self.folder / name).read_bytes() for name in ("server.der", "id-only.der")])

    def test_production_during_fetch(self):
        self.check_status("delayed", True)

    def test_signed_status(self):
        for mode in ("good", "by_key", "embedded"):
            with self.subTest(mode=mode):
                self.check_status(mode, True)

    def test_invalid_status(self):
        for mode in ("revoked", "unknown", "missing_next", "signature", "trailing", "truncated"):
            with self.subTest(mode=mode):
                self.check_status(mode, False)

    def test_issuer_and_cert_id(self):
        for mode in ("name", "key", "serial"):
            with self.subTest(mode=mode):
                self.check_status(mode, False)

    def test_delegated_status(self):
        for mode in ("good", "by_key", "with_issuer", "alias_key"):
            with self.subTest(mode=mode):
                self.check_status("delegated/" + mode, True)
        self.check_status("delegated/good", True, trust="caonly.pem")
        self.check_status("good", False, trust="caonly.pem")

    def test_delegated_authorization(self):
        for mode in sorted(PROFILES.keys() - {"delegate"}):
            with self.subTest(mode=mode):
                self.check_status("delegated/" + mode, False)

    def test_delegated_signatures_and_binding(self):
        for mode in ("missing_cert", "duplicate", "cert_signature", "response_signature", "alias_name",
                     "serial", "revoked", "unknown", "missing_next"):
            with self.subTest(mode=mode):
                self.check_status("delegated/" + mode, False)

    def test_policy(self):
        self.check_status("good", True, policy="advertised")
        self.check_status("revoked", False, policy="advertised")
        self.connect(True, "server.pem", mode="off")
        self.assertFalse(self.http.requests)
        for policy in ("", "public"):
            with self.subTest(fetch=policy):
                self.connect(False, "server.pem", mode="required", fetch=policy)
                self.assertFalse(self.http.requests)


if __name__ == "__main__":
    unittest.main(verbosity=2)
