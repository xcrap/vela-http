"""Loopback HTTPS proxy. The tunnel has an independent TLS server and CA."""
from pathlib import Path
import runpy
import socket
import ssl
import subprocess
import tempfile
import time
import unittest

modern = runpy.run_path(str(Path(__file__).with_name("modern.py")))
ROOT = modern["ROOT"]

PROGRAM = r'''
import http

fn main() {
    q = http.request("GET", arg(1))
    q.headers = http.addHeader("", "X-Private", "origin")?
    q.options = http.options(2000, 4000, 0, 0, 0)
    if arg(3) == "stall" { q.options = http.options(300, 500, 0, 0, 0) }
    q.options = http.proxy(q.options, arg(2), arg(3) == "tunnel")?
    if arg(3) == "snapshot" {
        http.defaultTrust("bundle.pem")?
        id = http.submit(q)?
        http.defaultTrust("")?
        print(http.responseBody(http.wait(id)?))
        return
    }
    if arg(3) == "untrusted" { http.defaultTrust("")? } else { q.options = http.trust(q.options, "bundle.pem")? }
    if arg(3) == "cancel" {
        id = http.submit(q)?
        if http.poll(id, 250)? != "0" { fail("unexpected complete response") }
        // Cancel a request stalled at the origin, after both TLS handshakes.
        ready = readFile("origin.ready")
        while !ready.ok {
            if http.poll(id, 25)? != "0" { fail("tunnel ended before the origin received the request") }
            ready = readFile("origin.ready")
        }
        http.cancel(id)?
        print("cancelled")
        return
    }
    if arg(3) == "identity" { q.options = http.identity(q.options, "client.pem", "client.key")? }
    if arg(3) == "h2" { q.options = http.version(q.options, "HTTP/2")? }
    response = http.response(http.send(q)?)
    print(text(response.status) + " " + response.body)
}
'''

OK = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone"
CONNECTED = b"HTTP/1.1 200 Connection Established\r\n\r\n"
SECURE = "https://origin.test/path"
PLAIN = "http://origin.test/path"


def headers(read):
    data = b""
    while b"\r\n\r\n" not in data:
        part = read(8192)
        if not part or len(data) > 65536:
            raise ValueError(f"incomplete request: {data[:128]!r}")
        data += part
    return data


class Tunnel:
    """Drive the origin's TLS over authenticated proxy application data."""
    def __init__(self, proxy, context):
        self.proxy = proxy
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = context.wrap_bio(self.incoming, self.outgoing, server_side=True)

    def call(self, operation, *args):
        while True:
            try:
                return operation(*args)
            except ssl.SSLWantReadError:
                pass
            finally:
                if self.outgoing.pending:
                    self.proxy.sendall(self.outgoing.read())
            data = self.proxy.recv(16384)
            if not data:
                raise EOFError("tunnel closed")
            self.incoming.write(data)

    def read(self, size):
        return self.call(self.tls.read, size)


class HttpsProxy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        openssl = next(modern["tools"]("openssl"), None)
        if not openssl:
            raise unittest.SkipTest("requires OpenSSL for temporary identities")
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        d = cls.work = Path(temp.name)
        origin = d / "origin"
        origin.mkdir()
        modern["certificates"](openssl, d)
        modern["certificates"](openssl, origin)
        (d / "bundle.pem").write_bytes((d / "ca.pem").read_bytes() + (origin / "ca.pem").read_bytes())
        cfg = (origin / "tls.cnf").read_text().replace("DNS:localhost,IP:127.0.0.1", "DNS:origin.test")
        (origin / "tls.cnf").write_text(cfg + "\n[client]\nextendedKeyUsage=clientAuth\n")
        def run(*cmd):
            subprocess.run([openssl, *cmd], cwd=origin, capture_output=True, check=True, timeout=10)
        run("req", "-config", "tls.cnf", "-new", "-newkey", "ec", "-pkeyopt",
            "ec_paramgen_curve:prime256v1", "-nodes", "-subj", "/CN=client",
            "-keyout", "../client.key", "-out", "client.csr")
        for serial, csr, cert, usage in [(3, "server.csr", "server.pem", "leaf"),
                                         (4, "client.csr", "../client.pem", "client")]:
            run("x509", "-req", "-in", csr, "-CA", "ca.pem", "-CAkey", "ca.key",
                "-set_serial", str(serial), "-days", "1", "-sha256", "-extfile", "tls.cnf",
                "-extensions", usage, "-out", cert)
        cls.binary = d / "client"
        (d / "client.vel").write_text(PROGRAM)
        subprocess.run([ROOT / "vela", "build", d / "client.vel", "-o", cls.binary],
                       check=True, stdout=subprocess.PIPE, timeout=300)

    def context(self, origin=False, alpn="http/1.1", required=False):
        folder = self.work / "origin" if origin else self.work
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(folder / "server.pem", folder / "server.key")
        context.set_alpn_protocols([alpn])
        context.load_verify_locations(self.work / "origin/ca.pem")
        context.verify_mode = ssl.CERT_REQUIRED if required else ssl.CERT_OPTIONAL
        return context

    def request(self, url, mode, handle=None, error=b"", expected=b"200 done\n"):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(4)
            proxy = f"https://127.0.0.1:{listener.getsockname()[1]}"
            with subprocess.Popen([self.binary, url, proxy, mode], cwd=self.work,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) as client:
                try:
                    if handle:
                        conn, _ = listener.accept()
                        with conn:
                            conn.settimeout(4)
                            context = self.context(mode == "badproxy")
                            if mode == "badproxy":
                                with self.assertRaises((OSError, EOFError)):
                                    context.wrap_socket(conn, server_side=True)
                            else:
                                with context.wrap_socket(conn, server_side=True) as channel:
                                    self.assertIsNone(channel.getpeercert(binary_form=True))
                                    self.assertEqual(channel.selected_alpn_protocol(), "http/1.1")
                                    handle(channel, headers(channel.recv))
                    body, err = client.communicate(timeout=6)
                    if error:
                        self.assertNotEqual(client.returncode, 0, body)
                        self.assertIn(error, err)
                    else:
                        self.assertEqual((client.returncode, body), (0, expected), err)
                finally:
                    if client.poll() is None:
                        client.kill()

    def test_forward_and_connect(self):
        def forward(proxy, request):
            self.assertTrue(request.startswith(b"GET http://origin.test/path HTTP/1.1\r\n"), request)
            proxy.sendall(OK)
        def tunnel(proxy, request):
            self.assertTrue(request.startswith(b"CONNECT origin.test:80 HTTP/1.1\r\n"), request)
            self.assertNotIn(b"X-Private", request)
            proxy.sendall(CONNECTED)
            self.assertTrue(headers(proxy.recv).startswith(b"GET /path HTTP/1.1\r\n"))
            proxy.sendall(OK)
        self.request(PLAIN, "forward", forward)
        self.request(PLAIN, "snapshot", forward, expected=b"done\n")
        self.request(PLAIN, "tunnel", tunnel)

    def test_identity_only_reaches_origin(self):
        def handle(proxy, request):
            self.assertTrue(request.startswith(b"CONNECT origin.test:443 HTTP/1.1\r\n"), request)
            self.assertNotIn(b"X-Private", request)
            proxy.sendall(CONNECTED)
            ctx = self.context(True, required=True)
            ctx.minimum_version = ctx.maximum_version = version
            ctx.set_ecdh_curve("prime256v1")
            channel = Tunnel(proxy, ctx)
            channel.call(channel.tls.do_handshake)
            self.assertEqual(channel.tls.getpeercert(binary_form=True),
                             ssl.PEM_cert_to_DER_cert((self.work / "client.pem").read_text()))
            self.assertIn(b"X-Private: origin", headers(channel.read))
            channel.call(channel.tls.write, OK)
            while channel.read(8192):
                pass
        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            with self.subTest(version=version):
                self.request(SECURE, "identity", handle)

    def test_http2(self):
        def handle(proxy, request):
            self.assertTrue(request.startswith(b"CONNECT origin.test:443 HTTP/1.1\r\n"), request)
            proxy.sendall(CONNECTED)
            channel = Tunnel(proxy, self.context(True, "h2"))
            channel.call(channel.tls.do_handshake)
            self.assertEqual(channel.tls.selected_alpn_protocol(), "h2")
            self.assertTrue(headers(channel.read).startswith(b"PRI * HTTP/2.0"))
            channel.call(channel.tls.write, bytes.fromhex("000000040000000000 00000101040000000188 "
                                                          "000004000100000001") + b"done")
            while channel.read(8192):
                pass
        self.request(SECURE, "h2", handle)

    def test_refused_and_stalled_tunnel(self):
        def denied(proxy, request):
            proxy.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            self.assertEqual(proxy.recv(1), b"")
        def stall(proxy, request):
            proxy.sendall(CONNECTED)
            self.assertTrue(proxy.recv(8192))
            self.assertEqual(proxy.recv(1), b"")
        self.request(SECURE, "deny", denied, b"declined CONNECT")
        start = time.monotonic()
        self.request(SECURE, "stall", stall, b"TLS handshake failed")
        self.assertLess(time.monotonic() - start, 2.5)

    def test_cancel_tunnel(self):
        def handle(proxy, request):
            proxy.sendall(CONNECTED)
            channel = Tunnel(proxy, self.context(True))
            channel.call(channel.tls.do_handshake)
            self.assertIn(b"GET /path ", headers(channel.read))
            (self.work / "origin.ready").touch()
            # The proxy should see the transport close on cancellation
            # even though its origin has sent no response at all. The
            # client may still end the origin's TLS session before that.
            try:
                self.assertEqual(channel.read(1), b"")
            except EOFError:
                return
            self.assertEqual(proxy.recv(1), b"")
        self.request(SECURE, "cancel", handle, expected=b"cancelled\n")

    def test_separate_hostname_checks(self):
        def mismatch(proxy, request):
            proxy.sendall(CONNECTED)
            channel = Tunnel(proxy, self.context(True))
            with self.assertRaises((OSError, EOFError)):
                channel.call(channel.tls.do_handshake)
        self.request(SECURE, "badproxy", mismatch, b"proxy TLS handshake failed (local alert 42, certificate rejected)")
        self.request("https://wrong.test/path", "mismatch", mismatch, b"TLS handshake failed (local alert 42, certificate rejected)")
        self.request(PLAIN, "untrusted", error=b"TLS requires")
        self.request(PLAIN, "identity", error=b"TLS settings require HTTPS")


if __name__ == "__main__":
    unittest.main(verbosity=2)
