"""HTTP/1.1 wire behavior at the receive and reply buffer boundaries."""
from pathlib import Path
import socket
import tempfile
import time
import unittest

import perf_http1 as perf


def reply(data, head=False):
    fields = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: keep-alive\r\n\r\n" % len(data)
    return fields if head else fields + data


class HTTP1Buffers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.binary = perf.build(perf.ROOT, Path(tmp.name) / "server")

    def test_normalization_and_field_count(self):
        prefix = b"GET /headers HTTP/1.1\r\nHost: localhost\r\n"
        raw = b"X:\t \t\r\n" + b"x:1\r\nX: two\t \r\n" * 49
        expected = b"Host: localhost\r\nX: " + b"\r\nx: 1\r\nX: two" * 49
        with perf.serve(self.binary) as (_, address):
            with socket.create_connection(address, timeout=5) as conn, conn.makefile("rb") as reader:
                conn.sendall(prefix + raw + b"\r\n")
                self.assertEqual(reader.read(len(reply(expected))), reply(expected))
                conn.sendall(prefix + raw + b"Y: extra\r\n\r\n")
                self.assertTrue(reader.read().startswith(b"HTTP/1.1 431 "))

    def test_split_chunk_lines_trailers_and_pipeline(self):
        long = b"q" * 301
        parts = [
            b"POST /trailers HTTP/1.1\r\nHost: local",
            b"host\r\nTransfer-Encoding: chunked\r\n\r",
            b"\n2;name=" + long,
            b"\r\nAB\r",
            b"\n0\r\nX-First: yes\r\nX-Middle:\t" + long + b"  \r",
            b"\nX-Last:\r\n\r\nGET / HTTP/1.1\r\nHost: localhost\r\nX-Binary: \xff\r\nX-Id: abc\r\n\r\n",
        ]
        expected = reply(b"X-First: yes\r\nX-Middle: " + long + b"\r\nX-Last: ") + reply(b"hello abc")
        with perf.serve(self.binary) as (_, address):
            with socket.create_connection(address, timeout=5) as conn, conn.makefile("rb") as reader:
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                for part in parts:
                    conn.sendall(part)
                    time.sleep(.01)
                self.assertEqual(reader.read(len(expected)), expected)

    def test_head_and_fixed_body_boundary(self):
        short, body = perf.workloads()["small"]
        prefix = b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: %d\r\n\r\n"
        capacity = 8448 - len(reply(bytes(8000), head=True))
        with perf.serve(self.binary) as (_, address):
            with socket.create_connection(address, timeout=5) as conn, conn.makefile("rb") as reader:
                conn.sendall(short.replace(b"GET", b"HEAD") + short)
                expected = reply(body, head=True) + reply(body)
                self.assertEqual(reader.read(len(expected)), expected)
                for size in (1, capacity - 1, capacity, capacity + 1, 16384):
                    with self.subTest(size=size):
                        data = (bytes(range(256)) * 64)[:size]
                        conn.sendall(prefix % size + data + short)
                        expected = reply(data) + reply(body)
                        self.assertEqual(reader.read(len(expected)), expected)


if __name__ == "__main__":
    unittest.main(verbosity=2)
