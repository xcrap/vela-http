"""Count actual connections while changing HTTP session and body boundaries."""
from pathlib import Path
import socketserver
import ssl
import subprocess
import tempfile
import threading
import unittest

import modern

PROGRAM = r'''
import http

fn main() {
    q = http.request("GET", arg(1))
    q.options = http.trust("", "ca.pem")?
    a = http.session()?
    b = http.session()?
    q.session = a
    mode = arg(2)
    for i in 0..3 {
        if mode == "separate" && i == 1 { q.session = b }
        else { q.session = a }
        if mode == "reset" && i == 1 { http.clearCookies(a)? }
        if mode == "stream" {
            id = http.stream(q)?
            http.streamHead(id)?
            data = http.readChunkBytes(id)?
            print(http.bytesText(data)?)
            http.wait(id)?
        } else {
            id = http.submit(q)?
            if mode == "poll" {
                while http.poll(id, 500)? == "0" { }
            }
            print(http.responseBody(http.wait(id)?))
        }
    }
    http.closeSession(a)?
    http.closeSession(b)?
}
'''


class Peer(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(4)
        number = len(self.server.connections) + 1
        self.server.connections.append(self.connection)
        while self.rfile.readline():
            fields = {}
            while True:
                field = self.rfile.readline()
                if not field or field == b"\r\n":
                    break
                key, value = field.lower().split(b":", 1)
                fields[key] = value.strip()
            stop = self.server.mode == "close"
            body = str(number).encode()
            if self.server.mode == "chunked":
                payload = b"Transfer-Encoding: chunked\r\n\r\n1\r\n" + body + b"\r\n0\r\nX-Done: yes\r\n\r\n"
            else:
                payload = b"Content-Length: 1\r\n\r\n" + body
            connection = b"close" if stop else b"keep-alive"
            self.wfile.write(b"HTTP/1.1 200 OK\r\nConnection: " + connection + b"\r\n" + payload)
            if stop or fields.get(b"connection") == b"close":
                return


class Reuse(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not ssl.HAS_TLSv1_3:
            raise unittest.SkipTest("requires Python with TLS 1.3")
        scratch = tempfile.TemporaryDirectory()
        cls.addClassCleanup(scratch.cleanup)
        cls.work = Path(scratch.name)
        modern.certificates(next(modern.tools("openssl")), cls.work)
        cls.binary = cls.work / "client"
        path = cls.work / "client.vel"
        path.write_text(PROGRAM)
        subprocess.run([modern.ROOT / "vela", "build", path, "-o", cls.binary], check=True, timeout=300)

    def exercise(self, mode, expected):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.work / "server.pem", self.work / "server.key")
        context.set_alpn_protocols(["http/1.1"])
        with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Peer) as server:
            server.mode = mode
            server.connections = []
            server.socket = context.wrap_socket(server.socket, server_side=True)
            thread = threading.Thread(target=server.serve_forever, args=(.02,), daemon=True)
            thread.start()
            try:
                url = f"https://127.0.0.1:{server.server_address[1]}/"
                result = subprocess.run([self.binary, url, mode], cwd=self.work, capture_output=True,
                                        text=True, timeout=12)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.splitlines(), list(expected))
                self.assertEqual(len(server.connections), len(set(expected)))
            finally:
                server.shutdown()
                thread.join(3)

    def test_direct_and_streamed_https(self):
        for mode in ("wait", "stream", "chunked", "poll"):
            with self.subTest(mode=mode):
                self.exercise(mode, "111")

    def test_clear_and_separate_sessions(self):
        self.exercise("separate", "121")
        self.exercise("reset", "122")

    def test_connection_close(self):
        self.exercise("close", "123")


if __name__ == "__main__":
    unittest.main(verbosity=2)
