"""Loopback HTTP forms, multipart parsing and atomic binary file transfers."""
from email import policy
from email.parser import BytesParser
from pathlib import Path
import socketserver
import subprocess
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[3]
SOURCE = r'''
import http

fn main() {
    mode = arg(1)
    path = arg(3)
    q = http.request("POST", arg(2))
    if mode == "form" {
        q.kind = "form"
        form = http.form("", "name +", "São & %=")?
        q.body = http.form(form, "name +", "")?
    } else if mode == "multipart" {
        q.kind = "multipart"
        parts = http.field("", "title", "Pico 🌊\r\ninside")?
        parts = http.file(parts, "data", path, "application/octet-stream")?
        q.body = http.field(parts, "title", "")?
    } else if mode == "upload" {
        q.kind = "upload"
        q.method = "PUT"
        q.body = path
        q.options = http.options(1000, 10000, 0, 1, 1)
    } else if mode == "invalid" {
        name = http.field("", "a\r\n", "x")
        media = http.file("", "a", path, "text/plain\r\nX: y")
        prefix = http.field("a\n\n32\nx", "b", "y")
        print(!name.ok && !media.ok && !prefix.ok)
        parts = ""
        for i in 0..64 {
            parts = http.field(parts, "key", text(i))?
        }
        tooMany = http.field(parts, "last", "value")
        print(!tooMany.ok)
        q.kind = "multipart"
        q.body = "a\n\n99999999999999999999999999\nx"
    } else {
        q.method = "GET"
        q.output = path
        if mode == "conflicts" {
            binary = http.sendBinary(q)
            stream = http.stream(q)
            q.method = "HEAD"
            head = http.send(q)
            print(!binary.ok && !stream.ok && !head.ok)
            return
        }
        q.options = http.options(1000, 10000, 2, 1, 1)
        if mode == "cancel" {
            pending = http.submit(q)?
            http.cancel(pending)?
            return
        }
    }
    raw = http.send(q)?
    reply = http.response(raw)
    print(reply.status)
    print(reply.body)
}
'''


class Fixture(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(8)
        line = self.rfile.readline()
        if not line:
            return
        method, path, _ = line.split()
        headers = {}
        while True:
            line = self.rfile.readline()
            if line in (b"\r\n", b""):
                break
            key, value = line.split(b":", 1)
            headers[key.lower()] = value.strip()
        if headers.get(b"expect", b"").lower() == b"100-continue":
            self.wfile.write(b"HTTP/1.1 100 Continue\r\n\r\n")
        data = self.rfile.read(int(headers.get(b"content-length", 0)))
        self.server.requests.append((method, path, headers, data))
        status, extra, body = b"200 OK", b"", b"received"
        if path == b"/redirect":
            status, extra, body = b"302 Found", b"Location: /retry\r\n", b"redirect"
        if path in (b"/retry", b"/retry-upload"):
            if sum(req[1] == path for req in self.server.requests) == 1:
                status, body = b"503 Busy", b"try again"
            elif path == b"/retry":
                body = self.server.payload
        if path == b"/download":
            body = self.server.payload
        if path == b"/missing":
            status, body = b"404 Not Found", b"unexpected"
        size = len(body) + (path == b"/short")
        self.wfile.write(b"HTTP/1.1 " + status + b"\r\n" + extra +
                         b"Content-Length: %d\r\nConnection: close\r\n\r\n" % size)
        self.wfile.write(body)


class Transfer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        source = Path(temp.name) / "main.vel"
        source.write_text(SOURCE)
        cls.binary = source.with_suffix("")
        subprocess.run([ROOT / "vela", "build", source, "-o", cls.binary],
                       check=True, stdout=subprocess.PIPE, timeout=60)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.file = Path(temp.name) / "notes.bin"
        self.server = socketserver.TCPServer(("127.0.0.1", 0), Fixture)
        self.server.payload = bytes(range(256)) + b"\0\xff"
        self.server.requests = []
        self.addCleanup(self.server.server_close)
        thread = threading.Thread(target=self.server.serve_forever, args=(.02,), daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.server.shutdown)

    def invoke(self, mode, route="/", error=False):
        url = "http://%s:%d" % self.server.server_address + route
        result = subprocess.run([self.binary, mode, url, self.file], capture_output=True, timeout=20)
        self.assertEqual(result.returncode, int(error), result.stderr)
        self.assertEqual(list(self.file.parent.glob(".vela-http-*")), [])
        return result.stdout

    def test_form(self):
        self.assertEqual(self.invoke("form"), b"200\nreceived\n")
        method, _, headers, body = self.server.requests[0]
        self.assertEqual(method, b"POST")
        self.assertTrue(headers[b"content-type"].startswith(b"application/x-www-form-urlencoded"))
        self.assertEqual(body, b"name+%2B=S%C3%A3o+%26+%25%3D&name+%2B=")

    def test_multipart(self):
        self.file.write_bytes(self.server.payload)
        self.assertEqual(self.invoke("multipart"), b"200\nreceived\n")
        method, _, headers, body = self.server.requests[0]
        self.assertEqual(method, b"POST")
        message = b"Content-Type: " + headers[b"content-type"] + b"\r\n\r\n" + body
        parts = BytesParser(policy=policy.default).parsebytes(message)
        self.assertEqual(parts.get_content_type(), "multipart/form-data")
        first, data, empty = parts.iter_parts()
        self.assertEqual(first.get_param("name", header="content-disposition"), "title")
        self.assertEqual(first.get_payload(decode=True), "Pico 🌊\r\ninside".encode())
        self.assertEqual(data.get_filename(), self.file.name)
        self.assertEqual(data.get_content_type(), "application/octet-stream")
        self.assertEqual(data.get_payload(decode=True), self.server.payload)
        self.assertEqual(empty.get_payload(decode=True), b"")

    def test_large_and_empty_files(self):
        # Exceed the in-memory text ceiling with an unaligned binary payload.
        for data in (bytes(range(256)) * 65536 + b"\0\xff!", b""):
            self.file.write_bytes(data)
            self.assertEqual(self.invoke("upload"), b"200\nreceived\n")
            method, _, _, uploaded = self.server.requests.pop()
            self.assertEqual(method, b"PUT")
            self.assertTrue(uploaded == data)
            self.server.payload = data
            self.file.write_bytes(b"old")
            self.assertEqual(self.invoke("download", "/download"), b"200\n\n")
            self.assertTrue(self.file.read_bytes() == data)

    def test_atomic_download(self):
        self.file.write_bytes(b"old")
        self.assertEqual(self.invoke("download", "/missing"), b"404\n\n")
        self.assertEqual(self.file.read_bytes(), b"old")
        self.invoke("download", "/short", error=True)
        self.assertEqual(self.file.read_bytes(), b"old")
        self.assertEqual(self.invoke("download", "/redirect"), b"200\n\n")
        self.assertEqual(self.file.read_bytes(), self.server.payload)
        self.assertEqual(sum(r[1] == b"/retry" for r in self.server.requests), 2)

    def test_upload_restarts_at_zero_on_retry(self):
        self.file.write_bytes(self.server.payload)
        self.assertEqual(self.invoke("upload", "/retry-upload"), b"200\nreceived\n")
        self.assertEqual([r[3] for r in self.server.requests], [self.server.payload] * 2)

    def test_cancel_keeps_destination(self):
        self.file.write_bytes(b"old")
        self.assertEqual(self.invoke("conflicts"), b"true\n")
        self.assertEqual(self.server.requests, [])
        self.invoke("cancel", "/download")
        self.assertEqual(self.file.read_bytes(), b"old")

    def test_invalid_input_never_sent(self):
        self.assertEqual(self.invoke("invalid", error=True), b"true\ntrue\n")
        self.invoke("multipart", error=True)
        target = self.file.with_name("target.bin")
        target.write_bytes(b"untouched")
        self.file.symlink_to(target)
        self.invoke("upload", error=True)
        self.invoke("multipart", error=True)
        self.invoke("download", error=True)
        self.assertEqual(self.server.requests, [])
        self.assertTrue(self.file.is_symlink())
        self.assertEqual(target.read_bytes(), b"untouched")


if __name__ == "__main__":
    unittest.main(verbosity=2)
