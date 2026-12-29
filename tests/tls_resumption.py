"""TLS 1.3 PSK-DHE and ChaCha20-Poly1305 over fresh TCP connections."""
from contextlib import contextmanager
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import time
import unittest

from h2_pure import PREFACE, exact, frame, receive
import modern

LOCAL = "127.0.0.1"
V13 = ssl.TLSVersion.TLSv1_3
CHACHA = "TLS_CHACHA20_POLY1305_SHA256"
PROGRAM = r'''
import http

fn echo(req: string) -> Result {
    if http.target(req)? == "/reload" { http.reloadTLS(req)? }
    return http.respond(req, 200, "", "ok")
}

fn main() {
    mode = arg(1)
    if mode == "serve" {
        s = http.listenTls("127.0.0.1", 0, "server.pem", "server.key")?
        if arg(2) != "off" { http.tlsResumption(s, true)? }
        if arg(2) == "auth" {
            http.clientCA(s, "ca.pem")?
            setting = http.tlsResumption(s, true)
            if setting.ok { fail("resumed mandatory client authentication") }
            http.shutdown(s)?
            return
        }
        writeFile("port", http.port(s)?)?
        http.run(s, 2, 0, echo)?
        return
    }
    if mode == "status" { http.revocation("advertised", "")? }
    jar = http.session()?
    if mode != "off" { http.tlsResumption(jar, true)? }
    for i in 0..3 {
        if i == 1 && mode == "clear" { http.clearCookies(jar)? }
        if i == 1 && mode == "toggle" { http.tlsResumption(jar, false)? }
        name = "127.0.0.1"
        if mode == "origin" && i == 1 { name = "localhost" }
        q = http.request("GET", "https://" + name + ":" + arg(2) + "/")
        q.session = jar
        v = "HTTP/1.1"
        if mode == "h2" || (mode == "protocol" && i == 1) { v = "HTTP/2" }
        q.options = http.version(http.options(3000, 10000, 0, 0, 0), v)?
        if mode == "openssl" { q.options = "" }
        q.options = http.trust(q.options, "ca.pem")?
        if mode == "stream" {
            job = http.stream(q)?
            http.streamHead(job)?
            piece = http.readChunkBytes(job)?
            if http.bytesText(piece)? != "ok" { fail("stream data") }
            http.wait(job)?
        } else {
            job = http.submit(q)?
            setting = http.tlsResumption(jar, false)
            if setting.ok { fail("changed a busy session") }
            if mode == "poll" { while http.poll(job, 200)? == "0" { } }
            reply = http.response(http.wait(job)?)
            if reply.status != 200 || (mode != "openssl" && reply.body != "ok") { fail("response") }
        }
        if http.tlsResumed(jar) { print("resumed") }
        else { print("full") }
    }
    http.closeSession(jar)?
}
'''


class Resumption(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = Path(temp.name)
        modern.certificates(next(modern.tools("openssl")), cls.work)
        cls.app = cls.work / "tls"
        path = cls.work / "tls.vel"
        path.write_text(PROGRAM)
        subprocess.run([modern.ROOT / "vela", "build", path, "-o", cls.app], check=True, timeout=300)

    @contextmanager
    def server(self, mode="on"):
        port = self.work / "port"
        port.unlink(missing_ok=True)
        proc = subprocess.Popen([self.app, "serve", mode], cwd=self.work)
        try:
            until = time.monotonic() + 10
            while not port.exists() or not port.read_text():
                self.assertIsNone(proc.poll())
                self.assertLess(time.monotonic(), until)
                time.sleep(.02)
            yield int(port.read_text())
        finally:
            proc.kill()
            proc.wait()

    def context(self):
        ctx = ssl.create_default_context(cafile=str(self.work / "ca.pem"))
        ctx.minimum_version = ctx.maximum_version = V13
        ctx.set_alpn_protocols(["http/1.1"])
        return ctx

    def request(self, port, ctx, ticket=None, resumed=False, name="localhost", path="/"):
        with socket.create_connection((LOCAL, port), timeout=10) as raw:
            with ctx.wrap_socket(raw, server_hostname=name, session=ticket) as peer:
                self.assertEqual(peer.session_reused, resumed)
                peer.sendall(f"GET {path} HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode())
                data = b""
                while not data.endswith(b"\r\n\r\nok"):
                    chunk = peer.recv(8192)
                    self.assertTrue(chunk, data)
                    data += chunk
                return peer.session

    def test_listener(self):
        with self.server() as port:
            ctx = self.context()
            first = self.request(port, ctx)
            self.assertTrue(first.has_ticket)
            second = self.request(port, ctx, first, True)
            self.assertTrue(second.has_ticket)
            self.request(port, ctx, first)  # consumed
            self.request(port, ctx, second, True)

    def test_listener_bindings(self):
        with self.server() as port:
            ctx = self.context()
            first = self.request(port, ctx)
            self.request(port, ctx, first, name=LOCAL)
            second = self.request(port, ctx)
            ctx.set_alpn_protocols([])
            self.request(port, ctx, second)
            third = self.request(port, ctx, path="/reload")
            self.assertTrue(third.has_ticket)
            self.request(port, ctx, third)

    def test_listener_policy(self):
        subprocess.run([self.app, "serve", "auth"], cwd=self.work, check=True, timeout=10)
        with self.server("off") as port:
            self.assertFalse(self.request(port, self.context()).has_ticket)

    def test_chacha_listener(self):
        with self.server() as port:
            command = ["openssl", "s_client", "-connect", f"{LOCAL}:{port}", "-tls1_3",
                       "-ciphersuites", CHACHA, "-alpn", "http/1.1", "-servername", "localhost",
                       "-verify_return_error", "-verify_hostname", "localhost", "-CAfile", "ca.pem", "-quiet"]
            proc = subprocess.run(command, cwd=self.work, input=b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                                  capture_output=True, timeout=10)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(proc.stdout.endswith(b"\r\n\r\nok"), proc.stdout)

    def serve_h2(self, peer):
        self.assertEqual(exact(peer, len(PREFACE)), PREFACE)
        self.assertEqual(receive(peer)[0], 4)
        peer.sendall(frame(4) + frame(4, 1))
        while True:
            kind, flags, stream, payload = receive(peer)
            if kind == 1:
                self.assertEqual(stream, 1)
                # Retire this connection after exactly one stream.
                peer.sendall(frame(7, 0, 0, b"\0\0\0\1\0\0\0\0") +
                             frame(1, 4, 1, b"\x88") + frame(0, 1, 1, b"ok"))
                # Drain the SETTINGS acknowledgement before closing TCP.
                while peer.recv(8192):
                    pass
                return

    def fragmented(self, raw, context, resumed, retry):
        # Let the standard TLS stack create and verify every handshake
        # message. Split only the unprotected Hello records, including
        # the 24-bit handshake length. Protected records pass unchanged.
        source, sink = ssl.MemoryBIO(), ssl.MemoryBIO()
        peer = context.wrap_bio(source, sink, server_side=True)
        request = b""
        hellos = 0
        while not request.endswith(b"\r\n\r\n"):
            try:
                part = peer.read(8192)
                self.assertTrue(part)
                request += part
            except ssl.SSLWantReadError:
                wire = bytearray()
                while sink.pending:
                    header = sink.read(5)
                    body = sink.read(int.from_bytes(header[3:], "big"))
                    if header[0] == 22 and body[0] == 2:
                        hellos += 1
                        wire.extend(b"\x14\x03\x03\x00\x01\x01")
                        for fragment in (body[:1], body[1:3], body[3:]):
                            wire.extend(header[:3] + len(fragment).to_bytes(2, "big") + fragment)
                    else:
                        wire.extend(header + body)
                if wire:
                    raw.sendall(wire)
                chunk = raw.recv(16384)
                self.assertTrue(chunk, "peer closed during the fragmented handshake")
                source.write(chunk)
        self.assertEqual(hellos, 2 if retry else 1)
        self.assertEqual(peer.session_reused, resumed)
        self.assertEqual(peer.selected_alpn_protocol(), "http/1.1")
        self.assertTrue(request.startswith(b"GET / HTTP/1.1\r\n"))
        peer.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok")
        raw.sendall(sink.read())

    def client(self, mode, expected, curve="X25519", fragmented=False):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = context.maximum_version = V13
        context.set_ecdh_curve(curve)
        context.load_cert_chain(self.work / "server.pem", self.work / "server.key")
        context.set_alpn_protocols(["h2", "http/1.1"])
        with socket.create_server((LOCAL, 0)) as listener:
            listener.settimeout(10)
            proc = subprocess.Popen([self.app, mode, str(listener.getsockname()[1])], cwd=self.work,
                                    stdout=subprocess.PIPE)
            try:
                for resumed in expected:
                    with listener.accept()[0] as raw:
                        raw.settimeout(10)
                        if fragmented:
                            self.fragmented(raw, context, resumed, curve != "X25519")
                            continue
                        with context.wrap_socket(raw, server_side=True) as peer:
                            self.assertEqual(peer.session_reused, resumed)
                            if peer.selected_alpn_protocol() == "h2":
                                self.serve_h2(peer)
                            else:
                                data = b""
                                while not data.endswith(b"\r\n\r\n"):
                                    chunk = peer.recv(8192)
                                    self.assertTrue(chunk)
                                    data += chunk
                                self.assertTrue(data.startswith(b"GET / HTTP/1.1\r\n"))
                                peer.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok")
                output = proc.communicate(timeout=10)[0]
                self.assertEqual(proc.returncode, 0)
                self.assertEqual(output.splitlines(), [b"resumed" if item else b"full" for item in expected])
            finally:
                proc.kill()
                proc.wait()
                proc.stdout.close()

    def test_client(self):
        for mode in ("wait", "stream", "poll", "h2"):
            with self.subTest(mode=mode):
                self.client(mode, [False, True, True])

    def test_client_retry(self):
        self.client("wait", [False, True, True], "prime256v1")

    def test_fragmented_hellos_with_compatibility_ccs(self):
        # X25519 goes straight to ServerHello. P-256 needs a retry.
        for curve in ("X25519", "prime256v1"):
            with self.subTest(curve=curve):
                self.client("wait", [False, True, True], curve, fragmented=True)

    def test_early_ccs_requires_tls13(self):
        # A compatibility record cannot advance, or be silently ignored
        # by, a TLS 1.2 handshake. No application request may be sent.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2
        context.set_ciphers("ECDHE-ECDSA-AES128-GCM-SHA256")
        context.set_alpn_protocols(["http/1.1"])
        context.load_cert_chain(self.work / "server.pem", self.work / "server.key")
        with socket.create_server((LOCAL, 0)) as listener:
            listener.settimeout(10)
            args = [self.app, "wait", str(listener.getsockname()[1])]
            with subprocess.Popen(args, cwd=self.work, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
                try:
                    with listener.accept()[0] as raw:
                        raw.settimeout(10)
                        self.assertEqual(raw.recv(1, socket.MSG_PEEK), b"\x16")
                        raw.sendall(b"\x14\x03\x03\x00\x01\x01")
                        with self.assertRaises((ssl.SSLError, ConnectionResetError, BrokenPipeError)):
                            with context.wrap_socket(raw, server_side=True):
                                self.fail("TLS 1.2 accepted a premature ChangeCipherSpec")
                    out, err = proc.communicate(timeout=10)
                    self.assertEqual((proc.returncode, out), (1, b""), err)
                    self.assertIn(b"HTTP TLS handshake failed", err)
                finally:
                    proc.kill()

    def test_client_policy(self):
        for mode in ("off", "toggle", "status", "origin", "protocol", "clear"):
            with self.subTest(mode=mode):
                self.client(mode, [False, False, mode == "clear"])

    def test_chacha_client(self):
        cmd = ["openssl", "s_server", "-accept", f"{LOCAL}:0", "-tls1_3", "-ciphersuites", CHACHA,
               "-cert", "server.pem", "-key", "server.key", "-www", "-alpn", "http/1.1", "-naccept", "3"]
        with subprocess.Popen(cmd, cwd=self.work, stdout=subprocess.PIPE) as peer:
            try:
                while True:
                    line = peer.stdout.readline()
                    self.assertTrue(line, "s_server did not start")
                    if line.startswith(b"ACCEPT "):
                        port = int(line.rsplit(b":", 1)[1])
                        break
                out = subprocess.check_output([self.app, "openssl", str(port)], cwd=self.work, timeout=20)
                self.assertEqual(out.splitlines(), [b"full", b"resumed", b"resumed"])
            finally:
                peer.kill()


if __name__ == "__main__":
    unittest.main()
