"""Loopback-only integration of Vela HTTP client, preview server and Result."""
from pathlib import Path
import base64
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[3]
VELA = ROOT / "vela"
LOCAL = "127.0.0.1"


class Fixture(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(4)
        method, path, _ = self.rfile.readline().split()
        headers = {}
        while True:
            line = self.rfile.readline()
            if line in (b"\r\n", b""):
                break
            key, value = line.split(b":", 1)
            headers[key.lower()] = value.strip()
        status = 200
        if path == b"/interim":
            self.wfile.write(b"HTTP/1.1 103 Early Hints\r\nX-Interim: only\r\n\r\n"
                             b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                             b"2\r\nok\r\n0\r\nX-Trailer: ignored\r\n\r\n")
            return
        if path in (b"/at-limit", b"/over-limit"):
            fields = b"Content-Length: 2\r\nX-Long: "
            padding = 65536 - len(fields) - 2 + (path == b"/over-limit")
            self.wfile.write(b"HTTP/1.1 200 OK\r\n" + fields + b"x" * padding + b"\r\n\r\nok")
            return
        if path in (b"/duplicate", b"/ambiguous", b"/switch", b"/invalid-field"):
            if method == b"POST":
                self.rfile.read(int(headers[b"content-length"]))
            if path == b"/switch":
                self.wfile.write(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: chat\r\n\r\n")
            elif path == b"/invalid-field":
                self.wfile.write(b"HTTP/1.1 200 OK\r\nX-Field: \xff\r\nContent-Length: 2\r\n\r\nok")
            else:
                more = b"content-length: 2\r\n\r\nok" if path == b"/duplicate" else (
                    b"Transfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n")
                self.wfile.write(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n" + more)
            return
        if path == b"/echo" and method == b"POST":
            body = self.rfile.read(int(headers[b"content-length"]))
            body = headers[b"content-type"] + b"\n" + body
        elif path == b"/empty":
            body = b""
        elif path == b"/invalid":
            body = b"\xff"
        elif path == b"/invalid-status":
            status = 404
            body = b"\xff"
        elif path == b"/nul":
            body = b"hello\0world"
        elif path == b"/large":
            body = b"a" * (16 * 1024 * 1024 + 1)
        elif path == b"/redirect":
            body = b""
            status = 302
        elif path == b"/text" and method == b"GET":
            body = "São Miguel 🌊".encode()
        else:
            status = 404
            body = b"missing"
        msg = f"HTTP/1.1 {status} Fixture\r\nContent-Length: {len(body)}\r\n"
        if status == 302:
            msg += "Location: /text\r\n"
        self.wfile.write(msg.encode() + b"Connection: close\r\n\r\n")
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            # The client can reject the oversized Content-Length before reading the body.
            if path != b"/large":
                raise


class Http(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.work = Path(directory.name)

    def build(self, source):
        path = self.work / "main.vel"
        path.write_text("import http\n" + source)
        binary = self.work / "preview"
        subprocess.run([VELA, "build", path, "-o", binary], check=True,
                       stdout=subprocess.PIPE, timeout=30)
        return binary

    def test_assembly_keeps_external_callers_and_prunes_unused_http(self):
        source = self.work / "main.vel"
        source.write_text('''import http
fn external() -> Result { return http.get("invalid") }
fn main() { print(42) }
''')
        asm = subprocess.check_output([VELA, "asm", source], text=True, timeout=30)
        self.assertIn("external:", asm)
        self.assertIn("http.get:", asm)
        self.assertNotIn("http.serve:", asm)
        self.assertNotIn("http.queue:", asm)
        self.assertNotIn("http.clientRetryDelay:", asm)
        self.assertNotIn("http.resumeDecision:", asm)

    def test_client(self):
        exe = self.build("""
            fn main() {
                base = arg(1)
                print(http.get(base + "/text")?)
                print(http.post(base + "/echo", "Pico ✨")?)
                empty = http.get(base + "/empty")
                print(empty.ok && empty.value == "")
                bad = http.get(base + "/missing")
                print(bad.error)
                binaryError = http.get(base + "/invalid-status")
                if binaryError.error != bad.error { fail("lost HTTP status") }
                redirect = http.get(base + "/redirect")
                print(redirect.error)
                invalid = http.get(base + "/invalid")
                nul = http.get(base + "/nul")
                denied = http.get("file:///")
                print(!invalid.ok && !nul.ok && !denied.ok)
                large = http.get(base + "/large")
                print(large.error)
            }
        """)
        with socketserver.TCPServer((LOCAL, 0), Fixture) as server:
            thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
            thread.start()
            try:
                url = "http://%s:%d" % server.server_address
                actual = subprocess.check_output([exe, url], timeout=20, text=True)
            finally:
                server.shutdown()
                thread.join(5)
        self.assertEqual(actual, "São Miguel 🌊\ntext/plain; charset=utf-8\nPico ✨\ntrue\n"
                         "HTTP status 404\nHTTP status 302\ntrue\nHTTP response exceeds 16 MiB\n")

    def test_one_shot_response_framing(self):
        exe = self.build("""
            fn main() {
                base = arg(1)
                for i in 0..3 {
                    duplicate = http.get(base + "/duplicate")
                    ambiguous = http.post(base + "/ambiguous", "body")
                    upgrade = http.get(base + "/switch")
                    invalid = http.get(base + "/invalid-field")
                    large = http.get(base + "/over-limit")
                    print(duplicate.error)
                    print(ambiguous.error)
                    print(upgrade.error)
                    print(invalid.error)
                    print(large.error)
                    print(http.get(base + "/at-limit")?)
                    print(http.get(base + "/interim")?)
                }
            }
        """)
        with socketserver.TCPServer((LOCAL, 0), Fixture) as server:
            thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
            thread.start()
            try:
                url = "http://%s:%d" % server.server_address
                actual = subprocess.check_output([exe, url], timeout=20, text=True)
            finally:
                server.shutdown()
                thread.join(5)
        self.assertEqual(actual.splitlines(), [
            "conflicting HTTP response framing", "conflicting HTTP response framing",
            "unexpected HTTP protocol switch", "invalid HTTP response header or headers exceed 64 KiB",
            "invalid HTTP response header or headers exceed 64 KiB", "ok", "ok"
        ] * 3)

    def test_binary_codecs(self):
        exe = self.build(r"""
            fn roundTrip(n: u64) -> Result {
                input = heap(n)
                for i in 0..n { input[i] = (i * 197 + 13) & 255 }
                encoded = http.encodeBytes(input)?
                data = http.decodeBlob(encoded)?
                if data != freeze(input) { return failure("blob mismatch") }
                dest = heap(n + 1)
                dest[n] = 123
                if http.decodeInto(encoded, mut dest)? != text(n) || dest[n] != 123 {
                    return failure("invalid destination length")
                }
                for i in 0..n {
                    if input[i] != dest[i] { return failure("buffer mismatch") }
                }
                return success(encoded)
            }
            fn main() {
                for n in 0..65 { print(roundTrip(n)?) }
                print(roundTrip(1048576)?)
                large = heap(16777217)
                oversized = http.encodeBytes(large)
                if oversized.ok { fail("oversized input") }
                binary = http.decode("AP8=")
                if binary.ok { fail("binary as text") }
                dest = [1, 2, 3, 4]
                initial = freeze(dest)
                i = 1
                while arg(i) != "" {
                    result = http.decodeInto(arg(i), mut dest)
                    if result.ok || initial != freeze(dest) { fail("changed destination") }
                    i = i + 1
                }
            }
        """)
        bad = ["Zh==", "Zm9=", "Zg", "Zg=", "Z===", "====", "=AAA", "Zg==Zg==",
               "Zg=A", "Zm9v\n", "Zm9-", "Zm8_", "QUJDZh==", "QUJDREU="]
        output = subprocess.check_output([exe, *bad], timeout=30).splitlines()
        data = bytes((i * 197 + 13) & 255 for i in range(256)) * 4096
        self.assertEqual(len(output), 66)
        for encoded, n in zip(output, [*range(65), len(data)]):
            self.assertEqual(encoded, base64.b64encode(data[:n]))

    def test_preview_uses_vela_sockets(self):
        source = self.work / "main.vel"
        source.write_text('import http\nfn main() { http.serve(8080, "test", 1)? }\n')
        asm = subprocess.check_output([VELA, "asm", source], text=True, timeout=30)
        self.assertIn("http.previewReply:", asm)
        self.assertIn("http.sock.accept:", asm)
        self.assertIn("vx_host_osAccept", asm)
        self.assertNotIn("vx_net_", asm)

    def test_preview_rebind_and_early_rejection(self):
        with socket.socket() as probe:
            probe.bind((LOCAL, 0))
            port = probe.getsockname()[1]
        exe = self.build(f'fn main() {{ http.serve({port}, "Pico", 1)? }}')
        for raw, status in [(b"GET / HTTP/1.0\r\n\r\n", b"200"),
                            (b"GET / HTTP/1.1\r\nX-Test: \0", b"400"),
                            (b"GET / HTTP/1.1\n", b"400"),
                            (b"GET / HTTP/1.1\rX", b"400"),
                            (b"GET / HTTP/1.1\r\nHost: localhost\n", b"400"),
                            (b"GET / HTTP/1.1\r\nHost: localhost\r\r", b"400")]:
            with subprocess.Popen([exe], stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
                try:
                    deadline = time.monotonic() + 5
                    while True:
                        try:
                            connection = socket.create_connection((LOCAL, port), timeout=2)
                            break
                        except ConnectionRefusedError:
                            if proc.poll() is not None or time.monotonic() >= deadline:
                                raise
                            time.sleep(0.01)
                    with connection, connection.makefile("rb") as stream:
                        connection.sendall(raw)
                        self.assertEqual(stream.readline().split()[1], status)
                        stream.read()
                    self.assertEqual(proc.communicate(timeout=5), (b"", b""))
                    self.assertEqual(proc.returncode, 0)
                finally:
                    if proc.poll() is None:
                        proc.kill()

    def test_listen_errors(self):
        with socket.socket() as claimed:
            claimed.bind((LOCAL, 0))
            claimed.listen()
            exe = self.build("""
                fn main() {
                    low = http.serve(0, "test", 1)
                    high = http.serve(65_536, "test", 1)
                    taken = http.serve(%s, "test", 1)
                    print(!low.ok && !high.ok && !taken.ok)
                }
            """ % claimed.getsockname()[1])
            self.assertEqual(subprocess.check_output([exe], timeout=5), b"true\n")

    def test_preview(self):
        with socket.socket() as probe:
            probe.bind((LOCAL, 0))
            port = probe.getsockname()[1]
        html = "<h1>Açores</h1>"
        host = f"Host: localhost:{port}\r\n"
        padding = 8192 - len(host) - len("GET / HTTP/1.1\r\nX: \r\n\r\n")
        cases = [
            ("GET / HTTP/1.1\r\n" + host, 200),
            ("HEAD / HTTP/1.0\r\n", 200),
            ("GET / HTTP/1.0\r\nExpect: 100-continue\r\n", 200),
            ("GET / HTTP/1.0\r\nExpect: other\r\n", 417),
            ("GET /?query=1 HTTP/1.1\r\n" + host, 200),
            ("GET /missing HTTP/1.1\r\n" + host, 404),
            ("POST / HTTP/1.1\r\n" + host, 405),
            ("GET / HTTP/1.1\r\n", 400),
            ("GET / HTTP/1.1\r\n" + host * 2, 400),
            ("GET / HTTP/1.1\r\nHost: elsewhere.invalid\r\n", 400),
            ("GET / HTTP/1.1\r\n" + host + "Content-Length: 1\r\n", 400),
            ("GET / HTTP/1.1\r\n" + host + "Transfer-Encoding: chunked\r\n", 400),
            ("GET / HTTP/1.1\r\n" + host + "Invalid Name: value\r\n", 400),
            ("GET / HTTP/1.1\r\n" + host + "X: " + "x" * padding + "\r\n", 200),
            ("GET / HTTP/1.1\r\n" + host + "X: " + "x" * 8200 + "\r\n", 431),
        ]
        exe = self.build(f'fn main() {{ http.serve({port}, "{html}", {len(cases)})? }}')
        with subprocess.Popen([exe], stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                deadline = time.monotonic() + 5
                for request, status in cases:
                    while True:
                        try:
                            connection = socket.create_connection((LOCAL, port), timeout=3)
                            break
                        except ConnectionRefusedError:
                            if proc.poll() is not None or time.monotonic() >= deadline:
                                raise
                            time.sleep(0.01)
                    with connection:
                        connection.sendall((request + "\r\n").encode())
                        with connection.makefile("rb") as stream:
                            line = stream.readline()
                            self.assertEqual(int(line.split()[1]), status, request[:100])
                            headers = {}
                            while True:
                                line = stream.readline()
                                if line in (b"\r\n", b""):
                                    break
                                key, value = line.split(b":", 1)
                                headers[key.lower()] = value.strip()
                            payload = html.encode() if status == 200 else b""
                            self.assertEqual(int(headers[b"content-length"]), len(payload))
                            if request.startswith("HEAD"):
                                self.assertEqual(stream.read(), b"")
                            elif payload:
                                self.assertEqual(stream.read(), payload)
                out, err = proc.communicate(timeout=5)
                self.assertEqual((proc.returncode, out, err), (0, b"", b""))
            finally:
                if proc.poll() is None:
                    proc.kill()


if __name__ == "__main__":
    unittest.main(verbosity=2)
