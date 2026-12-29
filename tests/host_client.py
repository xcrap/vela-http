"""Public hosted-client tests. All network traffic stays on loopback."""
from pathlib import Path
import socket
import shutil
import time
import socketserver
import subprocess
import sys
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[3]
PROGRAM = r'''
import http
import hex

fn main() {
    mode = arg(1)
    base = arg(2)
    if mode == "expiredQueue" {
        q = http.request("GET", base)
        q.options = http.options(100, 100, 0, 0, 0)
        id = http.submit(q)?
        http.hcDelay(150)
        print(http.poll(id, 0)?)
        result = http.wait(id)
        print(result.error)
        return
    }
    if mode == "cancelFile" || mode == "expireFile" {
        q = http.request("GET", base + "/stall")
        q.session = http.session()?
        q.output = "target"
        q.options = http.options(500, 1500, 0, 0, 0)
        id = http.submit(q)?
        if http.poll(id, 500)? != "0" { fail("unexpected early completion") }
        probe = http.request("GET", base + "/inspect")
        print(http.responseBody(http.send(probe)?))
        if mode == "cancelFile" { http.cancel(id)? }
        else { http.hcDelay(1600) }
        // Drive the pool using another job before consuming this result.
        print(http.responseBody(http.send(probe)?))
        result = http.wait(id)
        print(result.error)
        stale = http.cancel(id)
        if stale.ok { fail("stale transfer survived") }
        http.closeSession(q.session)?
        return
    }
    if mode == "failedUploads" {
        q = http.request("PUT", base + "/reject-upload")
        q.kind = "multipart"
        q.session = http.session()?
        q.options = http.options(500, 2000, 0, 0, 0)
        for i in 0..6 {
            q.body = http.file(q.body, "data", "source", "application/octet-stream")?
        }
        jobs = stringVector()
        for i in 0..12 {
            id = http.submit(q)?
            if http.poll(id, 2000)? != "1" { fail("upload still pending") }
            push(mut jobs, id)
        }
        for i in 0..jobs.len {
            result = http.wait(jobs[i])
            if result.error != "conflicting HTTP response framing" { fail("lost terminal error") }
        }
        http.closeSession(q.session)?
        return
    }
    if mode == "secure6" {
        http.defaultTrust("bundle.pem")?
        q = http.request("GET", "https://" + base + "/")
        q.options = http.version("", "HTTP/2")?
        print(http.responseBody(http.send(q)?))
        q.options = http.version("", "HTTP/3")?
        print(http.responseBody(http.send(q)?))
        socket = http.wsConnect("wss://" + base + "/ws", "", 5000)?
        http.wsSend(socket, "echo")?
        print(http.wsRead(socket)?)
        close = http.wsReadBlob(socket)
        if close.ok { fail("missing close handshake") }
        return
    }
    if mode == "pair" {
        q = http.request("GET", base)
        q.options = http.version(http.options(2000, 4000, 0, 0, 0), "HTTP/2")?
        first = http.submit(q)?
        second = http.submit(q)?
        print(http.responseBody(http.wait(first)?))
        print(http.responseBody(http.wait(second)?))
        return
    }
    if mode == "cancelModern" {
        q = http.request("GET", base)
        q.options = http.version(http.options(2000, 4000, 0, 0, 0), arg(3))?
        if arg(3) == "HTTP/3" { q.options = http.trust(q.options, "ca.pem")? }
        id = http.submit(q)?
        print(http.poll(id, 250)?)
        // The loopback peer never replies. Keep driving the job until
        // it has observed a full Initial, even on a busy emulated CPU.
        if arg(3) == "HTTP/3" {
            while true {
                seen = readFile("initial.seen")
                if seen.ok { break }
                if http.poll(id, 10)? != "0" { fail("unexpected early completion") }
            }
        }
        print(http.poll(id, 0)?)
        http.cancel(id)?
        stale = http.wait(id)
        print(!stale.ok)
        return
    }
    if mode == "large" {
        q = http.request("POST", base)
        q.options = http.version("", arg(3))?
        q.options = http.trust(q.options, "ca.pem")?
        q.options = http.identity(q.options, "client.pem", "client.key")?
        q.headers = http.addHeader("", "X-Test", "ok")?
        if arg(3) == "HTTP/3" { q.headers = http.addHeader(q.headers, "Expect", "100-continue")? }
        data = heap(196_611)
        for i in 0..data.len { data[i] = i & 255 }
        id = http.submitBytes(q, data)?
        http.poll(id, 1)?
        reply = http.collectBytes(id)?
        body = reply.body
        if reply.status != 200 || body.len != data.len { fail("unexpected payload length") }
        for i in 0..data.len { if body[i] != data[i] { fail("corrupt payload") } }
        print(reply.version)
        return
    }
    if mode == "secure" {
        q = http.request("GET", base)
        http.defaultTrust("bundle.pem")?
        badPath = http.defaultTrust("empty.pem")
        if badPath.ok { fail("accepted empty trust store") }
        q.options = http.version("", arg(3))?
        if arg(3) == "HTTP/2" { q.options = http.trust(q.options, "bundle.pem")? }
        q.options = http.identity(q.options, "client.pem", "client.key")?
        q.headers = http.addHeader("", "X-Test", "ok")?
        id = http.submit(q)?
        http.defaultTrust("")?
        if arg(3) != "HTTP/2" {
            rejected = http.submit(q)
            if rejected.ok { fail("unexpected trust") }
        }
        response = http.wait(id)?
        print(http.responseVersion(response))
        print(http.findHeader(http.responseHeaders(response), "x-peer")?)
        print(http.responseBody(response))
        return
    }
    if mode == "url" {
        print(http.get(base + "/a/../echo?x=1#fragment")?)
        return
    }
    if mode == "reject" {
        q = http.request("GET", base)
        queued = http.submit(q)
        if queued.ok { http.cancel(queued.value)? }
        print(!queued.ok)
        return
    }
    q = http.request("GET", base + "/" + mode)
    q.options = http.options(1000, 4000, 0, 0, 0)
    if mode == "cookies" {
        q.session = http.session()?
        q.url = base + "/nested/set"
        http.send(q)?
        q.url = base + "/nested/read?query=1"
        print(http.responseBody(http.send(q)?))
        q.url = base + "/nestedness/read"
        print(http.responseBody(http.send(q)?))
        q.url = base + "/nested/drop"
        http.send(q)?
        q.url = base + "/nested/read"
        print(http.responseBody(http.send(q)?))
        http.clearCookies(q.session)?
        print(http.responseBody(http.send(q)?))
        http.closeSession(q.session)?
        return
    }
    if mode == "stream" {
        id = http.stream(q)?
        head = http.streamHead(id)?
        print(http.statusCode(head))
        first = http.readChunkBytes(id)?
        print(hex.encode(first))
        print(http.get(base + "/release")?)
        rest = http.readChunkBytes(id)?
        print(hex.encode(rest))
        print(http.statusCode(http.wait(id)?))
        return
    }
    id = http.submitBinary(q)?
    print(http.poll(id, 150)?)
    print(http.poll(id, 0)?)
    if mode == "cancel" {
        http.cancel(id)?
        stale = http.wait(id)
        print(!stale.ok)
    }
    print(http.get(base + "/release")?)
    if mode != "cancel" {
        if mode != "chunk" { print(http.poll(id, 2000)?) }
        reply = http.collectBytes(id)?
        print(reply.status)
        print(hex.encode(reply.body))
    }
}
'''


class Peer(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(4)
        line = self.rfile.readline()
        if not line:
            return
        path = line.split()[1]
        headers = {}
        while True:
            field = self.rfile.readline()
            if field in (b"", b"\r\n"):
                break
            key, value = field.split(b":", 1)
            headers[key.lower()] = value.strip()
        if path == b"/stall":
            self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\npart")
            try:
                self.connection.recv(1)
            except ConnectionResetError:
                pass
            return
        if path == b"/inspect":
            partial = list(self.server.work.glob("target.tmp.*"))
            content = partial[0].read_bytes() if len(partial) == 1 else str(len(partial)).encode()
            self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(content) + content)
            return
        if path == b"/reject-upload":
            self.rfile.read(int(headers[b"content-length"]))
            self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx")
            return
        if path.startswith(b"/nested"):
            extra = b""
            if path == b"/nested/set":
                extra = (b"Set-Cookie: id=global; Path=/; HttpOnly\r\n"
                         b"Set-Cookie: id=nested; Max-Age=60; Expires=Thu, 01 Jan 1970 00:00:00 GMT\r\n"
                         b"Set-Cookie: expired=no; Expires=Thu, 01 Jan 1970 00:00:00 GMT\r\n"
                         b"Set-Cookie: invalid=no; Domain=other.test\r\n"
                         b"Set-Cookie: secret=no; Secure\r\n"
                         b"Set-Cookie: __Host-spoof=no; Path=/\r\n"
                         b"Set-Cookie: extra=one; Domain=127.0.0.1; Path=/nested\r\n")
            if path == b"/nested/drop":
                extra = (b"Set-Cookie: id=deleted; Max-Age=0\r\n"
                         b"Set-Cookie: extra=two; Path=/nested\r\n")
            content = headers.get(b"cookie", b"none")
            self.wfile.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\n" + extra +
                             b"Content-Length: %d\r\n\r\n" % len(content) + content)
            return
        if path.startswith(b"/echo") or path == b"/release":
            content = headers[b"host"] + path
            if path == b"/release":
                self.server.release.set()
                content = b"ready"
            self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(content) + content)
            return
        head = b"HTTP/1.1 200 OK\r\n"
        if path in (b"/chunk", b"/stream"):
            prefix = head + b"Transfer-Encoding: chunked\r\n\r\n2\r\n\x00\xff\r\n"
            suffix = b"2\r\n\x80x\r\n0\r\nX-Trailer: ok\r\n\r\n"
        elif path == b"/head":
            prefix = b"HTTP/1.1 103 Early Hints\r\n\r\n" + head + b"Content-Le"
            suffix = b"ngth: 4\r\n\r\n\x00\xff\x80x"
        elif path == b"/eof":
            prefix = head + b"Connection: close\r\n\r\n\x00\xff"
            suffix = b"\x80x"
        else:
            prefix = head + b"Content-Length: 4\r\n\r\n\x00\xff"
            suffix = b"\x80x"
        self.wfile.write(prefix)
        # Releasing the last bytes requires a second request from this same
        # program. An implementation which blocks in poll cannot pass.
        if self.server.release.wait(3) and path != b"/cancel":
            self.wfile.write(suffix)


class IPv6Server(socketserver.ThreadingTCPServer):
    address_family = socket.AF_INET6


class HostedClient(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        source = Path(directory.name) / "main.vel"
        source.write_text(PROGRAM)
        cls.binary = source.with_suffix("")
        subprocess.run([ROOT / "vela", "build", source, "-o", cls.binary], check=True, timeout=180)

    def invoke(self, mode, base):
        return subprocess.check_output([self.binary, mode, base], text=True, timeout=10).splitlines()

    def peer(self, ipv6=False, work=None):
        cls = IPv6Server if ipv6 else socketserver.ThreadingTCPServer
        host = "::1" if ipv6 else "127.0.0.1"
        try:
            server = cls((host, 0), Peer)
        except OSError:
            if ipv6:
                self.skipTest("IPv6 loopback unavailable")
            raise
        server.release = threading.Event()
        server.work = work
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, args=(.02,), daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.shutdown)
        return f"http://{'[::1]' if ipv6 else '127.0.0.1'}:{server.server_address[1]}"

    def test_h2_poll_and_parallel_submissions(self):
        class H2Peer(socketserver.StreamRequestHandler):
            def handle(self):
                if self.rfile.read(24) == b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n":
                    self.wfile.write(bytes.fromhex("000000040000000000"))
                    self.request.settimeout(4)
                    if self.server.sent.is_set():
                        self.server.both.wait(timeout=3)
                        # Indexed HPACK field 8 means :status 200. One DATA frame closes the stream.
                        self.wfile.write(bytes.fromhex("00000101040000000188 000002000100000001") + b"ok")
                    self.server.sent.set()
                    try:
                        while self.rfile.read(256):
                            pass
                    except ConnectionError:
                        pass

        server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), H2Peer)
        self.addCleanup(server.server_close)
        server.sent = threading.Event()
        server.both = threading.Barrier(2)
        base = f"http://127.0.0.1:{server.server_address[1]}/"
        thread = threading.Thread(target=server.serve_forever, args=(.02,), daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.shutdown)
        result = subprocess.run([self.binary, "cancelModern", base, "HTTP/2"], capture_output=True,
                                text=True, timeout=3)
        self.assertTrue(server.sent.is_set())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), ["0", "0", "true"])
        self.assertEqual(self.invoke("pair", base), ["ok", "ok"])

    @unittest.skipUnless(shutil.which("openssl"), "requires openssl for temporary certificates")
    def test_authenticated_protocols(self):
        # The test tool only creates local credentials. Both peers below
        # are the hosted public API, with no native link options.
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            folder.joinpath("tls.cnf").write_text("""
[req]
distinguished_name = dn
[dn]
[ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
[server]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = IP:127.0.0.1,IP:::1
[client]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
""")
            def generate(*args):
                subprocess.run(["openssl", *args], cwd=folder, capture_output=True, check=True, timeout=15)

            request = ["req", "-config", "tls.cnf", "-new", "-newkey", "ec",
                       "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-sha256"]
            generate(*request, "-subj", "/CN=CA", "-keyout", "ca.key", "-out", "ca.pem",
                     "-x509", "-extensions", "ca", "-days", "1")
            for number, name in enumerate(("server", "client"), 2):
                generate(*request, "-subj", "/CN=" + name, "-keyout", name + ".key", "-out", name + ".csr")
                generate("x509", "-req", "-in", name + ".csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                         "-set_serial", str(number), "-days", "1", "-sha256", "-extfile", "tls.cnf",
                         "-extensions", name, "-out", name + ".pem")
            generate("x509", "-in", "client.pem", "-outform", "DER", "-out", "client.der")
            (folder / "bundle.pem").write_bytes((folder / "client.pem").read_bytes() + (folder / "ca.pem").read_bytes())
            (folder / "empty.pem").write_bytes(b"")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                probe.bind(("127.0.0.1", 0))
                probe.settimeout(1)
                url = f"https://127.0.0.1:{probe.getsockname()[1]}/"
                # Synchronize cancellation with the transport event it
                # is meant to interrupt. Keep the one-second UDP limit
                # and the overall three-second process limit.
                deadline = time.monotonic() + 3
                with subprocess.Popen([self.binary, "cancelModern", url, "HTTP/3"], cwd=folder,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
                    try:
                        self.assertGreaterEqual(len(probe.recv(2048)), 1200)
                        (folder / "initial.seen").touch()
                        out, err = proc.communicate(timeout=deadline - time.monotonic())
                    finally:
                        if proc.poll() is None:
                            proc.kill()
                    self.assertEqual(proc.returncode, 0, err)
                    self.assertEqual(out.splitlines(), ["0", "0", "true"])
            source = folder / "server.vel"
            source.write_text(r'''
import http
import hex
fn reply(req: string) -> Result {
    if arg(1) == "ipv6" {
        if http.target(req)? == "/ws" {
            socket = http.wsUpgrade(req, 5000)?
            http.wsSend(socket, http.wsRead(socket)?)?
            return http.wsClose(socket, 1000, "done")
        }
        return http.respond(req, 200, "", http.header(req, "host")?)
    }
    der = http.clientCertificate(req)?
    if http.header(req, "x-test")? != "ok" { return failure("missing application header") }
    if http.method(req)? == "POST" {
        if arg(1) == "buffered" {
            data = http.bodyBytes(req)?
            return http.respondBytes(req, 200, "", data)
        }
        data = heap(196_611)
        n = 0
        chunk = http.bodyChunk(req)?
        while chunk.len > 0 {
            if !copyBytes(mut data, n, chunk, 0, chunk.len) { return failure("oversized chunk") }
            n = n + chunk.len
            chunk = http.bodyChunk(req)?
        }
        final = http.bodyChunk(req)?
        if n != data.len || final.len != 0 { return failure("invalid final length") }
        return http.respondBytes(req, 200, "", data)
    }
    return http.respond(req, 200, "X-Peer: " + http.protocol(req)?, hex.encode(der))
}
fn main() {
    if arg(1) == "ipv6" {
        v6 = http.listenTls("::1", 0, "server.pem", "server.key")?
        writeFile("port", http.port(v6)?)?
        http.run(v6, 1, 3, reply)?
        return
    }
    listener = http.listenTls("127.0.0.1", 0, "server.pem", "server.key")?
    http.clientCA(listener, "ca.pem")?
    if arg(1) == "streaming" { http.streaming(listener, true)? }
    writeFile("port", http.port(listener)?)?
    http.run(listener, 1, 5, reply)?
}
''')
            binary = folder / "server"
            subprocess.run([ROOT / "vela", "build", source, "-o", binary], check=True, timeout=180)
            modes = ["buffered", "streaming"]
            try:
                with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as probe:
                    probe.bind(("::1", 0))
                modes.append("ipv6")
            except OSError:
                pass
            for mode in modes:
                (folder / "port").unlink(missing_ok=True)
                with subprocess.Popen([binary, mode], cwd=folder) as server:
                    try:
                        deadline = time.monotonic() + 10
                        while not folder.joinpath("port").exists() or not folder.joinpath("port").stat().st_size:
                            if server.poll() is not None or time.monotonic() > deadline:
                                self.fail("TLS listener failed to start")
                            time.sleep(.01)
                        if mode == "ipv6":
                            base = "[::1]:" + (folder / "port").read_text()
                            result = subprocess.run([self.binary, "secure6", base], cwd=folder,
                                                    capture_output=True, text=True, timeout=20)
                            self.assertEqual(result.returncode, 0, result.stderr)
                            self.assertEqual(result.stdout.splitlines(), [base, base, "echo"])
                            self.assertEqual(server.wait(timeout=15), 0)
                            continue
                        base = "https://127.0.0.1:" + folder.joinpath("port").read_text() + "/"
                        for version in ("HTTP/1.1", "HTTP/2", "HTTP/3"):
                            result = subprocess.run([self.binary, "secure", base, version], cwd=folder,
                                                    capture_output=True, text=True, timeout=20)
                            self.assertEqual(result.returncode, 0, (version, result.stderr))
                            self.assertEqual(result.stdout.splitlines(),
                                             [version, version, folder.joinpath("client.der").read_bytes().hex()])
                        for version in ("HTTP/2", "HTTP/3"):
                            result = subprocess.run([self.binary, "large", base, version], cwd=folder,
                                                    capture_output=True, text=True, timeout=20)
                            self.assertEqual(result.returncode, 0, (version, result.stderr))
                            self.assertEqual(result.stdout.strip(), version)
                        self.assertEqual(server.wait(timeout=15), 0)
                    finally:
                        if server.poll() is None:
                            server.kill()

    def test_session_cookie_scope_and_expiry(self):
        self.assertEqual(self.invoke("cookies", self.peer()),
                         ["id=nested; extra=one; id=global", "id=global", "extra=two; id=global", "none"])

    def test_fragmented_responses(self):
        for mode in ("head", "body", "eof", "chunk"):
            with self.subTest(mode=mode):
                rows = self.invoke(mode, self.peer())
                self.assertEqual(rows, ["0", "0", "ready"] + ([] if mode == "chunk" else ["1"]) +
                                 ["200", "00ff8078"])

    def test_stream_before_completion(self):
        self.assertEqual(self.invoke("stream", self.peer()), ["200", "00ff", "ready", "8078", "200"])

    def test_cancel_after_partial_response(self):
        self.assertEqual(self.invoke("cancel", self.peer()), ["0", "0", "true", "ready"])

    def test_ipv6_and_origin_form(self):
        base = self.peer(True)
        self.assertEqual(self.invoke("url", base), [base[7:] + "/echo?x=1"])

    def test_expired_submission_never_connects(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            base = f"http://127.0.0.1:{listener.getsockname()[1]}"
            result = self.invoke("expiredQueue", base)
            listener.settimeout(.1)
            with self.assertRaises(socket.timeout):
                conn, _ = listener.accept()
                conn.close()
            self.assertEqual(result, ["1", "HTTP transfer timed out"])

    def test_discard_stalled_download_before_wait(self):
        for mode, reason in (("cancelFile", "invalid HTTP transfer"),
                             ("expireFile", "HTTP transfer timed out")):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as work:
                target = Path(work) / "target"
                target.write_bytes(b"old")
                base = self.peer(work=Path(work))
                result = subprocess.run([self.binary, mode, base], cwd=work, text=True,
                                        capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.splitlines(), ["part", "0", reason])
                self.assertEqual(target.read_bytes(), b"old")
                self.assertEqual(list(Path(work).glob("target.tmp.*")), [])

    def test_failed_multipart_jobs_release_descriptors_before_wait(self):
        # A terminal error belongs to its job until wait. Its input files
        # can close immediately, even when the caller holds every job ID.
        helper = ("import os,resource,sys; soft,hard=resource.getrlimit(resource.RLIMIT_NOFILE); "
                  "resource.setrlimit(resource.RLIMIT_NOFILE,(min(48,soft),hard)); "
                  "os.execv(sys.argv[1], sys.argv[1:])")
        with tempfile.TemporaryDirectory() as work:
            (Path(work) / "source").write_bytes(b"payload")
            result = subprocess.run([sys.executable, "-c", helper, self.binary, "failedUploads", self.peer()],
                                    cwd=work, capture_output=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_invalid_authority(self):
        for host in ("[::1", "[::1]x", "[127.0.0.1]", "[::1]:0", "::1", "[::1]:65536",
                     "user@localhost", "127.1", "127.0.0.01", "localhost:80:81"):
            with self.subTest(host=host):
                self.assertEqual(self.invoke("reject", "http://" + host + "/"), ["true"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
