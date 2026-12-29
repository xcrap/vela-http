"""Loopback multipart uploads through the shared positional file reader."""
from contextlib import contextmanager
from email.parser import BytesHeaderParser
from pathlib import Path
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest

import modern

PROGRAM = r'''
import http
import hex

fn receive(req: string) -> Result {
    data = http.bodyBytes(req)?
    media = http.header(req, "Content-Type")?
    length = http.header(req, "Content-Length")?
    writeFile("received", media + "\n" + length + "\n" + hex.encode(data))?
    return http.respond(req, 200, "", http.protocol(req)?)
}

fn main() {
    mode = arg(1)
    if mode == "server" {
        server = http.listenTls("127.0.0.1", 0, "server.pem", "server.key")?
        writeFile("port", http.port(server)?)?
        http.run(server, 1, 0, receive)?
        return
    }
    q = http.request("PUT", arg(2))
    q.options = http.options(2000, 45000, 2, 1, 0)
    q.kind = "multipart"
    parts = http.field("", "title", "Pico 🌊\r\ninside")?
    parts = http.file(parts, "data", "first.bin", "application/octet-stream")?
    parts = http.field(parts, "title", "")?
    parts = http.file(parts, "data", "empty.bin", "application/octet-stream")?
    q.body = http.file(parts, "data", "last.bin", "application/octet-stream")?
    if mode == "cleanup" || mode == "limit" {
        q.session = http.session()?
        if mode == "cleanup" {
            invalid = http.file(q.body, "x", "missing.bin", "text/plain")?
            for i in 0..96 {
                q.body = invalid
                rejected = http.submit(q)
                if rejected.ok { fail("missing file accepted") }
                q.body = parts
                http.cancel(http.submit(q)?)?
            }
        } else {
            rejected = http.submit(q)
            if rejected.ok { fail("oversized request accepted") }
            print(rejected.error)
        }
        http.closeSession(q.session)?
        return
    }
    if mode == "HTTP/2" || mode == "HTTP/3" {
        q.options = http.version(http.options(2000, 20000, 0, 0, 0), mode)?
        q.options = http.trust(q.options, "ca.pem")?
        job = http.submit(q)?
        while http.poll(job, 1000)? == "0" { }
        print(http.responseBody(http.wait(job)?))
        return
    }
    print(http.statusCode(http.send(q)?))
}
'''


class MultipartStream(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        folder = Path(temp.name)
        source = folder / 'main.vel'
        source.write_text(PROGRAM)
        cls.binary = folder / 'app'
        subprocess.run([modern.ROOT / 'vela', 'build', source, '-o', cls.binary], check=True, timeout=300)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.first = self.work / 'first.bin'
        self.first.write_bytes(bytes(range(256)) * 512 + b'end')
        self.empty = self.work / 'empty.bin'
        self.empty.touch()
        self.last = self.work / 'last.bin'
        self.last.write_bytes(b'\x00tail\xff')

    def pieces(self, content_type):
        self.assertRegex(content_type, r'^multipart/form-data; boundary=[0-9a-f]{48}$')
        boundary = b'--' + content_type.split('=', 1)[1].encode()
        key = boundary + b'\r\nContent-Disposition: form-data; name="'
        for part in ('Pico 🌊\r\ninside', self.first, '', self.empty, self.last):
            if isinstance(part, Path):
                yield key + b'data"; filename="' + part.name.encode() + b'"\r\nContent-Type: application/octet-stream\r\n\r\n'
                with part.open('rb') as file:
                    while chunk := file.read(65536):
                        yield chunk
            else:
                yield key + b'title"\r\n\r\n' + part.encode()
            yield b'\r\n'
        yield boundary + b'--\r\n'

    @contextmanager
    def client(self):
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen(3)
            listener.settimeout(8)
            url = f'http://127.0.0.1:{listener.getsockname()[1]}/begin'
            with subprocess.Popen([self.binary, 'plain', url], cwd=self.work,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
                try:
                    yield listener, child
                finally:
                    if child.poll() is None:
                        child.kill()

    def attempt(self, listener, path, status, location=None, change=None):
        peer, _ = listener.accept()
        with peer, peer.makefile('rb') as stream:
            peer.settimeout(10)
            method = 'GET' if path == '/result' else 'PUT'
            self.assertEqual(stream.readline(), f'{method} {path} HTTP/1.1\r\n'.encode())
            # tests/http.py shares its name with the standard library package.
            lines = []
            while line := stream.readline():
                if line == b'\r\n':
                    break
                lines.append(line)
            headers = BytesHeaderParser().parsebytes(b''.join(lines))
            media = headers.get('Content-Type')
            if method == 'GET':
                self.assertIsNone(media)
                self.assertEqual(int(headers.get('Content-Length', 0)), 0)
            else:
                total = 0
                for piece in self.pieces(media):
                    actual = stream.read(len(piece))
                    self.assertTrue(actual == piece, f'multipart data mismatch at offset {total}')
                    total += len(piece)
                self.assertEqual(total, int(headers['Content-Length']))
            if change:
                change.write_bytes(b'changed')
            extra = f'Location: {location}\r\n' if location else ''
            peer.sendall(f'HTTP/1.1 {status} Test\r\n{extra}Content-Length: 0\r\nConnection: close\r\n\r\n'.encode())
            return media

    def test_large_file(self):
        with self.first.open('wb') as file:
            for _ in range(256):
                file.write(bytes(range(256)) * 256)
            file.write(b'end')
        with self.client() as (listener, child):
            self.attempt(listener, '/begin', 200)
            out, err = child.communicate(timeout=5)
            self.assertEqual(child.returncode, 0, err)
            self.assertEqual(out, b'200\n')

    def test_redirect_retry_and_switch_to_get(self):
        with self.client() as (listener, child):
            media = self.attempt(listener, '/begin', 307, '/store')
            self.assertEqual(self.attempt(listener, '/store', 503), media)
            self.assertEqual(self.attempt(listener, '/store', 303, '/result'), media)
            self.attempt(listener, '/result', 200)
            out, err = child.communicate(timeout=5)
            self.assertEqual(child.returncode, 0, err)
            self.assertEqual(out, b'200\n')

    def test_replay_checks_even_empty_file_stamp(self):
        with self.client() as (listener, child):
            self.attempt(listener, '/begin', 503, change=self.empty)
            out, err = child.communicate(timeout=5)
            self.assertEqual(child.returncode, 1, err)
            self.assertIn(b'upload changed', err)
            self.assertEqual(out, b'')

    def test_partial_failure_and_cancel_release_files(self):
        # A low descriptor limit catches leaks without touching the parent.
        helper = ('import os,resource,sys; soft,hard=resource.getrlimit(resource.RLIMIT_NOFILE); '
                  'resource.setrlimit(resource.RLIMIT_NOFILE,(min(48,soft),hard)); '
                  'os.execv(sys.argv[1], sys.argv[1:])')
        result = subprocess.run([sys.executable, '-c', helper, self.binary, 'cleanup', 'http://127.0.0.1/'],
                                cwd=self.work, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_combined_wire_limit_includes_framing(self):
        # Sparse files fit the limit individually and in aggregate. The
        # framing pushes the entity over the limit during submission.
        for path in (self.first, self.last):
            with path.open('wb') as file:
                file.truncate(1 << 29)
        result = subprocess.run([self.binary, 'limit', 'http://127.0.0.1/'],
                                cwd=self.work, capture_output=True, timeout=6)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b'exceeds 1 GiB', result.stdout)

    def test_tls_multipart_across_protocols(self):
        modern.certificates(next(modern.tools('openssl')), self.work)
        port = self.work / 'port'
        with subprocess.Popen([self.binary, 'server'], cwd=self.work, start_new_session=True) as server:
            try:
                until = time.monotonic() + 6
                while not port.exists() or not port.read_text():
                    self.assertIsNone(server.poll())
                    self.assertLess(time.monotonic(), until)
                    time.sleep(.01)
                url = f'https://127.0.0.1:{port.read_text()}/'
                for version in ('HTTP/2', 'HTTP/3'):
                    with self.subTest(version=version):
                        received = self.work / 'received'
                        received.unlink(missing_ok=True)
                        result = subprocess.run([self.binary, version, url], cwd=self.work,
                                                capture_output=True, text=True, timeout=25)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(result.stdout.strip(), version)
                        media, length, body = received.read_text().splitlines()
                        expected = b''.join(self.pieces(media))
                        self.assertEqual(int(length), len(expected))
                        self.assertTrue(bytes.fromhex(body) == expected)
            finally:
                if server.poll() is None:
                    os.killpg(server.pid, signal.SIGKILL)


if __name__ == '__main__':
    unittest.main(verbosity=2)
