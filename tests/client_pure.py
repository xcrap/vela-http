"""Run with PURE_CLIENT pointing to the pure/client_example.vel executable."""
import gzip
import os
import socket
import subprocess
import unittest

CLIENT = os.environ.get("PURE_CLIENT")
OK = b"HTTP/1.1 200 OK\r\n"
CHUNKED = OK + b"Transfer-Encoding: chunked\r\n\r\n"
POST = b"\x00\xffA\r\n"


@unittest.skipUnless(CLIENT, "set PURE_CLIENT to a standalone client_example executable")
class PureClient(unittest.TestCase):
    def exchange(self, wire, expected=b"", *, method=0, head=False, error=0, eof=False, extra=b""):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.settimeout(4)
            port = listener.getsockname()[1]
            args = [CLIENT, str(port), str(method), str(int(head))]
            if extra:
                args += ["2130706433", "3000", str(len(extra))]
            with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE) as proc:
                try:
                    if extra:
                        proc.stdin.write(extra)
                        proc.stdin.flush()
                    sock, _ = listener.accept()
                    with sock, sock.makefile("rb") as stream:
                        sock.settimeout(4)
                        verb = (b"GET", b"POST", b"HEAD", b"PUT", b"PATCH", b"DELETE", b"OPTIONS")[method]
                        self.assertEqual(stream.readline(), verb + b" / HTTP/1.1\r\n")
                        fields = {}
                        while True:
                            line = stream.readline()
                            if line == b"\r\n":
                                break
                            key, value = line.split(b":", 1)
                            self.assertNotIn(key.lower(), fields)
                            fields[key.lower()] = value.strip()
                        self.assertEqual(fields[b"host"], f"127.0.0.1:{port}".encode())
                        self.assertEqual(fields[b"connection"], b"close")
                        if head == 3:
                            self.assertEqual(fields[b"accept-encoding"], b"gzip")
                        else:
                            self.assertNotIn(b"accept-encoding", fields)
                        for item in extra.splitlines():
                            name, value = item.split(b":", 1)
                            self.assertEqual(fields[name.lower()], value.strip())
                        if method in (1, 3, 4):
                            self.assertEqual(fields[b"content-length"], str(len(POST)).encode())
                            if b"content-type:" not in extra.lower():
                                self.assertEqual(fields[b"content-type"], b"application/octet-stream")
                            self.assertEqual(stream.read(len(POST)), POST)
                        else:
                            self.assertNotIn(b"content-length", fields)
                        for part in ([wire] if isinstance(wire, bytes) else wire):
                            sock.sendall(part)
                        # A framed response must finish without waiting for EOF.
                        if eof or error == 5:
                            sock.shutdown(socket.SHUT_WR)
                        out, err = proc.communicate(timeout=5)
                finally:
                    if proc.poll() is None:
                        proc.kill()
            self.assertEqual(proc.returncode, error, (out[:80], err[:200]))
            self.assertEqual(err, b"")
            self.assertEqual(out, expected)

    def test_interim_final_and_binary_post(self):
        final = b"HTTP/1.1 422 Unprocessable Content\r\nX-Reply: yes\r\nContent-Length: 5\r\n\r\n"
        self.exchange([b"HTTP/1.1 100 Continue\r", b"\n\r\nHTTP/1.1 103 Early Hints\r\n",
                       b"Link: </a>\r\n\r\n" + final[:-1], final[-1:] + POST],
                      final + POST, method=1, head=True)

    def test_application_headers_and_methods(self):
        extra = b"Authorization: Bearer test-token\r\nX-Trace:\tleft:right\r\nIf-Match: \"v1\"\r\n"
        for method in range(7):
            with self.subTest(method=method):
                fields = extra
                if method == 4:
                    fields += b"cOnTeNt-TyPe: application/vnd.example\r\n"
                self.exchange(b"HTTP/1.1 204 No Content\r\n\r\n", method=method, extra=fields)

    def test_invalid_headers_before_connect(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            port = str(listener.getsockname()[1])
            for fields in (b"HOST: other\r\n", b"X: one\r\nContent-Length: 1\r\n",
                           b"X: one\r\n\r\nX: injected\r\n", b"X: bad\x00value\r\n",
                           b"X: wrong\n", b"X: a\r\n" * 129, b"X: " + b"a" * 4050 + b"\r\n"):
                with self.subTest(fields=fields[:32]):
                    args = [CLIENT, port, "4", "0", "2130706433", "3000", str(len(fields))]
                    proc = subprocess.run(args, input=fields, capture_output=True, timeout=5)
                    self.assertEqual((proc.returncode, proc.stdout), (1, b""))
            listener.setblocking(False)
            with self.assertRaises(BlockingIOError):
                listener.accept()

    def test_close_delimited_and_bodyless(self):
        raw = bytes(range(256)) * 27
        self.exchange(b"HTTP/1.0 200 OK\r\n\r\n" + raw, raw, eof=True)
        self.exchange(OK + b"Content-Length: 999999\r\n\r\n", method=2)
        self.exchange(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 999999\r\n\r\n")
        self.exchange(b"HTTP/1.1 204 No Content\r\n\r\n")
        self.exchange(OK + b"Content-Length: 0\r\n\r\n")

    def test_parsed_status_and_header_span(self):
        self.exchange(b"HTTP/1.1 103 Early Hints\r\nContent-Type: early\r\n\r\n"
                      b"HTTP/1.1 418 Example\r\nX-First: yes\r\ncOnTeNT-tYpe:\ttext/plain \t\r\n"
                      b"Content-Length: 0\r\n\r\n", b"418\ntext/plain\n", head=2)
        self.exchange(b"HTTP/1.1 204 No Content\r\n\r\n", b"204\n\n", head=2)

    def test_explicit_gzip_decode(self):
        body = bytes(range(256)) * 51
        packed = gzip.compress(body, mtime=0)
        field = b"cOnTenT-EnCoding:\tGZip \r\n"
        size = b"Content-Length: %d\r\n\r\n" % len(packed)
        self.exchange(OK + field + size + packed, packed)
        self.exchange(OK + field + size + packed, body, head=3)
        self.exchange(OK + field + b"Transfer-Encoding: chunked\r\n\r\n" +
                      b"%x\r\n" % len(packed) + packed + b"\r\n0\r\n\r\n", body, head=3)
        self.exchange(OK + size + packed, head=3, error=11)
        self.exchange(OK + field + field + size + packed, head=3, error=11)
        broken = packed[:-8] + bytes([packed[-8] ^ 1]) + packed[-7:]
        self.exchange(OK + field + size + broken, head=3, error=12)

    def test_chunk_extensions_and_trailers(self):
        raw = bytes(range(256)) * 19
        header = OK + b"tRaNsFeR-EnCoDiNg:\tChunked \t\r\n\r\n"
        self.exchange([header + b'5;name="a;\\"b"\r', b"\n" + POST + b"\r", b"\n1300\r\n",
                       raw, b"\r\n0;last\r\nX-Trailer: ignored\r\n\r\n"],
                      header + POST + raw, head=True)

    def test_caller_buffer_limits(self):
        raw = bytes(range(256)) * 64
        fields = OK + b"Content-Length: 16384\r\nX: "
        exact = fields + b"x" * (8192 - len(fields) - 4) + b"\r\n\r\n"
        self.exchange(exact + raw, exact + raw, head=True)
        self.exchange(exact[:-4] + b"x\r\n\r\n", error=7)
        self.exchange(OK + b"Content-Length: 16385\r\n\r\n", error=8)
        self.exchange(CHUNKED + b"4001\r\n", error=8)
        self.exchange(OK + b"\r\n" + raw, raw, eof=True)
        self.exchange(OK + b"\r\n" + raw + b"x", error=8)
        self.exchange(CHUNKED + b"4000\r\n" + raw + b"\r\n0\r\n\r\n", raw)

    def test_metadata_budget(self):
        # 63 maximum-size trailer lines plus one shorter line and the terminators.
        trailers = (b"X:" + b"a" * 1020 + b"\r\n") * 63
        prefix = CHUNKED + b"0\r\n" + trailers + b"Y:" + b"x" * 1015
        self.exchange(prefix + b"\r\n\r\n")
        self.exchange(prefix + b"x\r\n\r\n", error=10)

    def test_bad_framing_has_no_partial_output(self):
        for wire, code in [
            (b"HTTP/1.1 101 Switching Protocols\r\n\r\n", 9),
            (b"HTTP/1.1 100 Continue\r\n\r\n" * 9, 7),
            (b"HTTP/1.1 200 OK\n\n", 6),
            (b"HTTP/1.1 600 Invalid\r\n\r\n", 6),
            (b"HTTP/1.1 103 Early Hints\r\n", 5),
            (b"HTTP/1.1 204 No Content\r\nContent-Length: 1\r\n\r\nx", 6),
            (OK + b"Bad Header: oops\r\n\r\n", 6),
            (OK + b"Content-Length: 2\r\nContent-Length: 2\r\n\r\nok", 6),
            (OK + b"Content-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n", 6),
            (OK + b"Transfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n", 6),
            (OK + b"Content-Length: 18446744073709551616\r\n\r\n", 6),
            (OK + b"Transfer-Encoding: gzip\r\n\r\n", 9),
            (OK + b"Content-Length: 2\r\n\r\nx", 5),
            (CHUNKED + b"1\r\nx\r\n", 5),
            (CHUNKED + b"1\r\nx!!", 6),
            (CHUNKED + b"10000000000000000\r\n", 6),
            (CHUNKED + b"1;broken=\r\nx\r\n0\r\n\r\n", 6),
            (CHUNKED + b"1\r\nx\r\n0\r\nContent-Length: 1\r\n\r\n", 6),
            (CHUNKED + b"1;" + b"a" * 1022, 10),
        ]:
            with self.subTest(wire=wire[:72]):
                self.exchange(wire, error=code, head=True)

    def test_invalid_arguments(self):
        for args in (["0"], ["65536"], ["8080", "7"], ["8080", "0", "0", "4294967296"]):
            result = subprocess.run([CLIENT, *args], capture_output=True, timeout=5)
            self.assertEqual((result.returncode, result.stdout), (1, b""))


if __name__ == "__main__":
    unittest.main(verbosity=2)
