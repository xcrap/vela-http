"""Loopback-only integration of Vela HTTP client, preview server and Result."""
from pathlib import Path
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
        if path == b"/echo" and method == b"POST":
            body = self.rfile.read(int(headers[b"content-length"]))
            body = headers[b"content-type"] + b"\n" + body
        elif path == b"/empty":
            body = b""
        elif path == b"/invalid":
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
        self.wfile.write(body)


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
