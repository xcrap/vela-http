"""Loopback tests for the standalone serve_example.vel executable (PURE_SERVER)."""
from contextlib import contextmanager
import gzip
import os
import socket
import subprocess
import time
import unittest

LOCAL = "127.0.0.1"
PROGRAM = os.environ.get("PURE_SERVER")
HOST = b"Host: localhost\r\n"
POST = b"POST /echo HTTP/1.1\r\n" + HOST
GET = b"GET / HTTP/1.1\r\n" + HOST + b"\r\n"
HELLO = b"Hello from Vela!\n"


@unittest.skipUnless(PROGRAM, "set PURE_SERVER to the built serve_example executable")
class Standalone(unittest.TestCase):
    @contextmanager
    def server(self, requests):
        with socket.socket() as reserve:
            reserve.bind((LOCAL, 0))
            self.addr = reserve.getsockname()
        with subprocess.Popen([PROGRAM, str(self.addr[1]), str(requests)],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            self.server_process = proc
            try:
                yield
                out, err = proc.communicate(timeout=6)
                self.assertEqual((proc.returncode, out, err), (0, b"", b""))
            finally:
                if proc.poll() is None:
                    proc.kill()

    def connect(self):
        deadline = time.monotonic() + 5
        while True:
            try:
                return socket.create_connection(self.addr, timeout=4)
            except ConnectionRefusedError:
                if self.server_process.poll() is not None:
                    self.fail(f"server exited before request: {self.server_process.stderr.read()!r}")
                if time.monotonic() > deadline:
                    self.fail("server did not listen")
                time.sleep(.01)

    def reply(self, reader, status, head=False, version=b"1.1"):
        line = reader.readline()
        self.assertEqual(line.split()[:2], [b"HTTP/" + version, str(status).encode()], line)
        fields = {}
        while True:
            line = reader.readline()
            self.assertTrue(line.endswith(b"\r\n"), line)
            if line == b"\r\n":
                break
            key, value = line.split(b":", 1)
            self.assertNotIn(key.lower(), fields)
            fields[key.lower()] = value.strip()
        if status == 100:
            self.assertNotIn(b"content-length", fields)
            return fields, b""
        n = int(fields[b"content-length"])
        body = b"" if head else reader.read(n)
        self.assertEqual(len(body), 0 if head else n)
        return fields, body

    def test_pipeline_and_head(self):
        requests = [b"HEAD /?x=1 HTTP/1.1\r\n" + HOST + b"\r\n", GET,
                    b"PUT / HTTP/1.1\r\n" + HOST + b"\r\n", GET.replace(b"/ ", b"/lost ")]
        with self.server(4), self.connect() as sock, sock.makefile("rb") as reader:
            sock.sendall(b"".join(requests))
            fields, _ = self.reply(reader, 200, head=True)
            self.assertEqual(int(fields[b"content-length"]), len(HELLO))
            self.assertEqual(fields[b"connection"], b"keep-alive")
            fields, body = self.reply(reader, 200)
            self.assertEqual((fields[b"content-type"], body), (b"text/plain; charset=utf-8", HELLO))
            self.assertEqual(self.reply(reader, 405)[0][b"allow"], b"GET, HEAD")
            fields, body = self.reply(reader, 404)
            self.assertEqual((fields[b"connection"], body), (b"close", b"Not found\n"))
            self.assertEqual(reader.read(), b"")

    def test_continue_before_upload(self):
        data = bytes(range(256)) * 64
        with self.server(2), self.connect() as sock, sock.makefile("rb") as reader:
            sock.sendall(POST + b"Expect: 100-continue\r\nContent-Length: 16384\r\n\r\n")
            self.reply(reader, 100)
            sock.sendall(data + GET)
            self.assertEqual(self.reply(reader, 200)[1], data)
            self.assertEqual(self.reply(reader, 200)[1], HELLO)

    def test_opt_in_gzip(self):
        def request(*offers, method=b"GET"):
            fields = b"".join(b"Accept-Encoding: " + offer + b"\r\n" for offer in offers)
            return method + b" /gzip HTTP/1.1\r\n" + HOST + fields + b"\r\n"

        identity = [(), (b"",), (b"br",), (b"gzip;q=0, *",), (b"gzip;q=1.1",),
                    (b"gzip;q=0.1234",), (b"gzip;q=0.2, identity;q=0.9",)]
        encoded = [(b"gzip",), (b"identity;q=0", b"br, GZip; Q=0.750"), (b"*",)]
        forbidden = [(b"*;q=0",), (b"gzip;q=0, identity;q=0",)]
        count = len(identity) + len(encoded) + len(forbidden) + 2
        with self.server(count), self.connect() as sock, sock.makefile("rb") as reader:
            for offers in encoded:
                sock.sendall(request(*offers))
                fields, data = self.reply(reader, 200)
                self.assertEqual(fields[b"vary"], b"Accept-Encoding")
                self.assertEqual(fields[b"content-encoding"], b"gzip")
                self.assertEqual(gzip.decompress(data), HELLO * 64)
                self.assertLess(len(data), len(HELLO * 64))
            # The next status line must follow HEAD with no intervening bytes.
            sock.sendall(request(b"gzip", method=b"HEAD") + GET.replace(HOST, HOST + b"Accept-Encoding: gzip\r\n"))
            fields, _ = self.reply(reader, 200, head=True)
            self.assertEqual(fields[b"content-length"], str(len(data)).encode())
            self.assertEqual(fields[b"content-encoding"], b"gzip")
            self.assertEqual(fields[b"vary"], b"Accept-Encoding")
            fields, data = self.reply(reader, 200)
            self.assertEqual(data, HELLO)
            self.assertNotIn(b"content-encoding", fields)
            for offers in identity:
                sock.sendall(request(*offers))
                fields, data = self.reply(reader, 200)
                self.assertEqual(fields[b"vary"], b"Accept-Encoding")
                self.assertNotIn(b"content-encoding", fields)
                self.assertEqual(data, HELLO * 64)
            for offers in forbidden:
                sock.sendall(request(*offers))
                fields, data = self.reply(reader, 406)
                self.assertEqual(fields[b"vary"], b"Accept-Encoding")
                self.assertNotIn(b"content-encoding", fields)
                self.assertEqual(data, b"")

    def test_chunk_extensions_and_trailers(self):
        with self.server(2), self.connect() as sock, sock.makefile("rb") as reader:
            for part in (POST, b"Expect: 100-CoNtInUe\r", b"\nTransfer-Encoding: chunked\r\n\r", b"\n"):
                sock.sendall(part)
            self.reply(reader, 100)
            for part in (b'3;tag="a;b"\r', b'\n\xff\0A\r\n', b'2\r\n\r\n\r', b'\n0\r\n\r\n'):
                sock.sendall(part)
            self.assertEqual(self.reply(reader, 200)[1], b"\xff\0A\r\n")
            sock.sendall(POST.replace(b"/echo", b"/fields") + b"X-Name: \tPico \r\n"
                         b"X-End: wrong\r\nTransfer-Encoding: chunked\r\n\r\n"
                         b"1\r\nx\r\n0\r\nX-End: ok\xff\r\n\r\n")
            self.assertEqual(self.reply(reader, 200)[1], b"Pico/ok\xff")

    def test_exact_header_limit_and_chunk_pipeline(self):
        prefix = POST + b"Transfer-Encoding: chunked\r\nX-Pad: "
        head = prefix + b"a" * (8192 - len(prefix) - 4) + b"\r\n\r\n"
        with self.server(2), self.connect() as sock, sock.makefile("rb") as reader:
            sock.sendall(head + b"2\r\nok\r\n0\r\nX-End: yes\r\n\r\n" + GET)
            self.assertEqual(self.reply(reader, 200)[1], b"ok")
            self.assertEqual(self.reply(reader, 200)[1], HELLO)

    def test_disconnect_and_premature_eof(self):
        with self.server(2):
            self.connect().close()  # No request. This must not spend the limit.
            with self.connect() as sock, sock.makefile("rb") as reader:
                sock.sendall(POST + b"Content-Length: 4\r\n\r\nabc")
                sock.shutdown(socket.SHUT_WR)
                self.reply(reader, 400)
            with self.connect() as sock, sock.makefile("rb") as reader:
                sock.sendall(GET)
                self.assertEqual(self.reply(reader, 200)[1], HELLO)

    def test_multipart_upload(self):
        prefix = POST.replace(b"/echo", b"/upload")
        kind = b'Content-Type: Multipart/Form-Data; boundary="Pico-7"\r\n'
        field = b'--Pico-7\r\nContent-Disposition: form-data; name="note"\r\n\r\nx\r\n'
        file_head = (b'--Pico-7\r\nContent-Disposition: form-data; name="upload"; filename="a.bin"\r\n'
                     b'Content-Type: application/octet-stream\r\n\r\n')
        data = bytes(range(256)) + b"\r\n--Pico-7prefix\r\n--Pico-7--suffix"
        parts = field + file_head + data + b"\r\n" + file_head + b"second\r\n"
        close = b"--Pico-7--\r\n"
        valid = parts + close
        bad = [(kind, field + close), (kind * 2, valid), (kind, parts + b"--Pico-7-"),
               (kind, valid + b"junk"), (kind, parts + b"--Pico-7\r\nBad header\r\n\r\n" + close),
               (kind[:-2] + b"; boundary=second\r\n", valid)]
        with self.server(len(bad) + 2), self.connect() as sock, sock.makefile("rb") as reader:
            sock.sendall(prefix + kind + b"Transfer-Encoding: chunked\r\n\r\n" +
                         b"%x\r\n" % len(valid) + valid + b"\r\n0\r\n\r\n")
            fields, result = self.reply(reader, 200)
            self.assertEqual((fields[b"content-type"], result), (b"application/octet-stream", data))
            for media, body in bad:
                sock.sendall(prefix + media + b"Content-Length: %d\r\n\r\n" % len(body) + body)
                self.reply(reader, 400)
            empty = file_head + b"\r\n" + close
            sock.sendall(prefix + kind.replace(b'"', b'') + b"Content-Length: %d\r\n\r\n" % len(empty) + empty)
            self.assertEqual(self.reply(reader, 200)[1], b"")

    def test_expect_without_continue(self):
        with self.server(3):
            with self.connect() as sock, sock.makefile("rb") as reader:
                sock.sendall(POST + b"Expect: 100-continue\r\nContent-Length: 0\r\n"
                             b"Connection: other, ClOsE\r\n\r\n" + GET)
                self.assertEqual(self.reply(reader, 200)[0][b"connection"], b"close")
                self.assertEqual(reader.read(), b"")
            with self.connect() as sock, sock.makefile("rb") as reader:
                sock.sendall(b"POST /echo HTTP/1.0\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\nabc")
                self.assertEqual(self.reply(reader, 200, version=b"1.0")[1], b"abc")
            with self.connect() as sock, sock.makefile("rb") as reader:
                sock.sendall(GET)
                self.assertEqual(self.reply(reader, 200)[1], HELLO)

    def test_preflight_rejections(self):
        expect = b"Expect: 100-continue\r\n"
        bad = [(b"GET / HTTP/1.1\n", 400), (b"GET / HTTP/1.1\rX", 400),
               (b"GET / HTTP/1.1\r\n\r\n", 400), (POST + HOST + b"\r\n", 400),
               (b"GET / HTTP/1.1\r\nHost: a:65536\r\n\r\n", 400),
               (GET.replace(b"localhost", b"[1::2::3]"), 400),
               (GET.replace(b"localhost", b"[::ffff:127.0.0.256]"), 400),
               (b"CONNECT / HTTP/1.1\r\n" + HOST + b"\r\n", 501),
               (POST + b"Bad Header: X\r\n\r\n", 400), (POST + b"X: a\0b\r\n\r\n", 400),
               (POST + b"Expect: soon\r\n\r\n", 417), (POST + expect * 2 + b"\r\n", 417),
               (POST + expect + b"Content-Length: 16385\r\n\r\n", 413),
               (POST + expect + b"Content-Length: 4\r\n" * 2 + b"\r\n", 400),
               (POST + b"Transfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n", 400),
               (POST + b"Transfer-Encoding: identity\r\n\r\n", 400),
               (POST + b"X: v\r\n" * 100 + b"\r\n", 431),
               (POST + b"X: " + bytes([65]) * (8192 - len(POST) - 3), 431)]
        with self.server(len(bad)):
            for request, status in bad:
                with self.subTest(data=request[:72]), self.connect() as sock, sock.makefile("rb") as reader:
                    sock.sendall(request)
                    fields, body = self.reply(reader, status)
                    self.assertEqual((fields[b"connection"], body), (b"close", b""))

    def test_virtual_hosts_and_reuse_cap(self):
        names = [b"[::1]:8080", b"[::ffff:127.0.0.1]", b"127.0.0.1", b"example.org"]
        with self.server(101):
            with self.connect() as sock, sock.makefile("rb") as reader:
                sock.sendall(b"".join(GET.replace(b"localhost", host) for host in names) * 25)
                for i in range(100):
                    fields, body = self.reply(reader, 200)
                    self.assertEqual(body, HELLO)
                    self.assertEqual(fields[b"connection"], b"close" if i == 99 else b"keep-alive")
                self.assertEqual(reader.read(), b"")
            with self.connect() as sock, sock.makefile("rb") as reader:
                sock.sendall(GET)
                self.assertEqual(self.reply(reader, 200)[1], HELLO)

    def test_chunk_rejections(self):
        bad = [(b"ZZ\r\n", 400), (b'2;bad="\r\n', 400), (b"4001\r\n", 413),
               (b"1\r\nx!\n", 400), (b"1\r\nx\r\n4000\r\n", 413),
               (b"0\r\nContent-Length: 0\r\n\r\n", 400), (b"0\r\nHost: bad\r\n\r\n", 400),
               (b"0\r\nX: bad\n", 400)]
        with self.server(len(bad)):
            for data, status in bad:
                with self.subTest(data=data), self.connect() as sock, sock.makefile("rb") as reader:
                    sock.sendall(POST + b"Transfer-Encoding: chunked\r\n\r\n" + data)
                    self.reply(reader, status)


if __name__ == "__main__":
    unittest.main(verbosity=2)
