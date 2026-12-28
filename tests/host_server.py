"""Hosted Vela listeners, including HTTP/2 without external client tools."""
from contextlib import contextmanager
from pathlib import Path
import ctypes
import gzip
import random
import runpy
import socket
import subprocess
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[3]
PROGRAM = r'''
import http

fn echo(req: string) -> Result {
    verb = http.method(req)?
    path = http.target(req)?
    remote = http.peer(req)?
    if path == "/stream" {
        first = http.bodyChunk(req)?
        if first.len == 0 { return failure("missing data") }
        count = first.len
        part = http.bodyChunk(req)?
        while part.len != 0 {
            count = count + part.len
            part = http.bodyChunk(req)?
        }
        return http.respond(req, 200, "", text(count) + "/" + http.trailers(req)?)
    }
    if path == "/encode" {
        data = http.bodyBytes(req)?
        coding = http.header(req, "X-Coding")?
        encoded = http.compressBytes(coding, data)?
        short = heap(encoded.len - 1)
        bad = http.compressInto(coding, data, mut short)
        if bad.ok { fail("truncated output accepted") }
        exact = heap(encoded.len)
        n = http.compressInto(coding, data, mut exact)?
        if n != encoded.len { fail("inconsistent encoding size") }
        for i in 0..n {
            if exact[i] != encoded[i] { fail("inconsistent encoding") }
        }
        return http.respondBytes(req, 200, "", encoded)
    }
    if path == "/size" {
        body = http.bodyBytes(req)?
        return http.respond(req, 200, "", text(body.len))
    }
    if path == "/metadata" {
        value = http.header(req, "X-miXed")?
        return http.respond(req, 200, "", remote + "/" + value)
    }
    return http.respond(req, 200, "", http.protocol(req)? + " " + verb + " " + path)
}

fn chat(req: string) -> Result {
    id = http.wsUpgrade(req, 5000)?
    data = http.wsReadBlob(id)?
    http.wsSendBytes(id, data)?
    return http.wsClose(id, 1000, "done")
}

fn main() {
    if arg(2) == "wss-client" {
        http.defaultTrust(arg(1))?
        id = http.wsConnect("wss://127.0.0.1:" + arg(3) + "/chat", "", 5000)?
        http.wsSend(id, "São Miguel")?
        reply = http.wsReadBlob(id)?
        if http.bytesText(reply)? != "São Miguel" || http.wsBinary(id)? != "1" { fail("unexpected echo") }
        end = http.wsReadBlob(id)
        if end.ok || !contains(end.error, "peer closed") { fail("missing close handshake") }
        return
    }
    if arg(2) == "wss-server" {
        listener = http.listenTls("", 0, arg(3), arg(4))?
        writeFile(arg(1), http.port(listener)?)?
        http.run(listener, 1, 1, chat)?
        return
    }
    if arg(2) == "direct" || arg(2) == "v6" {
        server = http.listen(arg(3), 0)?
        writeFile(arg(1), http.port(server)?)?
        req = http.accept(server)?
        echo(req)?
        expired = http.method(req)
        if expired.ok { fail("responded handle still live") }
        http.shutdown(server)?
        return
    }
    server = http.listenConcurrent("", 0)?
    if arg(2) == "stream" { http.streaming(server, true)? }
    writeFile(arg(1), http.port(server)?)?
    http.run(server, 2, 2, echo)?
}
'''


def frame(kind, flags, stream, payload=b""):
    return (len(payload).to_bytes(3, "big") + bytes((kind, flags))
            + stream.to_bytes(4, "big") + payload)


def headers(path):
    # Indexed GET and http, literal :authority and :path.
    return b"\x82\x86\x01\x09localhost\x04" + bytes([len(path)]) + path


def response(reader, stream, pause=None):
    data = bytearray()
    head = False
    while True:
        prefix = reader.read(9)
        if len(prefix) != 9:
            raise AssertionError("truncated HTTP/2 response")
        size = int.from_bytes(prefix[:3], "big")
        kind, flags = prefix[3:5]
        payload = reader.read(size)
        if kind in (4, 8):
            continue
        if kind not in (0, 1) or int.from_bytes(prefix[5:], "big") != stream:
            raise AssertionError((prefix, payload))
        if kind == 1:
            if head or not flags & 4:
                raise AssertionError("invalid HEADERS sequence")
            head = True
        else:
            if not head:
                raise AssertionError("DATA before HEADERS")
            data.extend(payload)
            if pause is not None and not flags & 1:
                pause()
                pause = None
        if flags & 1:
            return bytes(data)


class Hosted(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = Path(temp.name)
        cls.source = cls.work / "main.vel"
        cls.source.write_text(PROGRAM)
        cls.exe = cls.work / "listener"
        subprocess.run([ROOT / "vela", "build", cls.source, "-o", cls.exe],
                       check=True, stdout=subprocess.PIPE, timeout=120)

    @contextmanager
    def serve(self, mode, host="127.0.0.1"):
        with tempfile.TemporaryDirectory(dir=self.work) as tmp:
            marker = Path(tmp) / "port"
            with subprocess.Popen([self.exe, marker, mode, host],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
                try:
                    deadline = time.monotonic() + 8
                    while not marker.exists() or not marker.stat().st_size:
                        if proc.poll() is not None:
                            self.fail(proc.communicate())
                        if time.monotonic() >= deadline:
                            self.fail("no listening port")
                        time.sleep(.01)
                    with socket.create_connection((host, int(marker.read_text())), timeout=8) as conn:
                        yield conn
                    output, err = proc.communicate(timeout=10)
                    self.assertEqual((proc.returncode, output, err), (0, b"", b""))
                finally:
                    if proc.poll() is None:
                        proc.kill()

    def test_wss_client_and_server(self):
        helpers = runpy.run_path(str(Path(__file__).with_name("modern.py")))
        openssl = next(helpers["tools"]("openssl"), None)
        if not openssl:
            self.skipTest("openssl needed only to create a temporary identity")
        with tempfile.TemporaryDirectory(dir=self.work) as tmp:
            directory = Path(tmp)
            helpers["certificates"](openssl, directory)
            marker = directory / "port"
            args = [self.exe, marker, "wss-server", directory / "server.pem", directory / "server.key"]
            with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
                try:
                    deadline = time.monotonic() + 8
                    while not marker.exists() or not marker.stat().st_size:
                        if proc.poll() is not None:
                            self.fail(proc.communicate())
                        if time.monotonic() >= deadline:
                            self.fail("no listening TLS port")
                        time.sleep(.01)
                    client = subprocess.run([self.exe, directory / "ca.pem", "wss-client", marker.read_text()],
                                            capture_output=True, timeout=15)
                    self.assertEqual((client.returncode, client.stdout, client.stderr), (0, b"", b""))
                    output, err = proc.communicate(timeout=10)
                    self.assertEqual((proc.returncode, output, err), (0, b"", b""))
                finally:
                    if proc.poll() is None:
                        proc.kill()

    def test_import_uses_vela_server(self):
        asm = subprocess.check_output([ROOT / "vela", "asm", self.source], text=True, timeout=60)
        for label in ("http.run:", "http.hsPoll:", "http.hhRead:"):
            self.assertIn(label, asm)
        self.assertNotIn("vx_http_", asm)

    def test_opaque_field_does_not_hide_usable_metadata(self):
        with self.serve("direct") as conn:
            conn.sendall(b"GET /metadata HTTP/1.1\r\nHost: localhost\r\nOpaque: \xff\r\n"
                         b"X-mixed: first\r\nX-Mixed: second\r\nConnection: close\r\n\r\n")
            with conn.makefile("rb") as reader:
                self.assertEqual(reader.read().split(b"\r\n\r\n", 1)[1], b"127.0.0.1/first")

    @unittest.skipUnless(socket.has_ipv6, "IPv6 unavailable")
    def test_ipv6_listener_and_authority(self):
        with socket.socket(socket.AF_INET6) as probe:
            try:
                probe.bind(("::1", 0))
            except OSError:
                self.skipTest("IPv6 loopback unavailable")
        with self.serve("v6", "::1") as conn:
            conn.sendall(b"GET /metadata HTTP/1.1\r\nHost: [::1]\r\nConnection: close\r\n\r\n")
            with conn.makefile("rb") as reader:
                self.assertEqual(reader.read().split(b"\r\n\r\n", 1)[1], b"::1/")

    def test_content_coding_across_block_boundaries(self):
        # The independent decoders are optional test oracles. They are
        # never loaded by the Vela executable.
        rng = random.Random(731)
        payload = rng.randbytes(65537) + bytes(65536) + bytes(range(256)) * 512
        for coding, library, package in (("gzip", "", ""), ("br", "libbrotlidec", "brotli"),
                                        ("zstd", "libzstd", "zstd")):
            with self.subTest(coding=coding):
                with self.serve("direct") as conn, conn.makefile("rb") as reader:
                    header = (f"POST /encode HTTP/1.1\r\nHost: a\r\nX-Coding: {coding}\r\n"
                              f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n")
                    conn.sendall(header.encode() + payload)
                    fields, wire = reader.read().split(b"\r\n\r\n", 1)
                    self.assertTrue(fields.startswith(b"HTTP/1.1 200"))
                    self.assertLess(len(wire), len(payload))
                if coding == "gzip":
                    self.assertEqual(gzip.decompress(wire), payload)
                    continue
                try:
                    decoder = ctypes.CDLL(f"{library}.so.1")
                except OSError:
                    try:
                        decoder = ctypes.CDLL(f"/opt/homebrew/opt/{package}/lib/{library}.dylib")
                    except OSError:
                        self.skipTest(f"no independent {coding} decoder")
                out = ctypes.create_string_buffer(len(payload))
                capacity = ctypes.c_size_t(len(out))
                size = ctypes.c_size_t(len(wire))
                if coding == "br":
                    rc = decoder.BrotliDecoderDecompress(size, wire, ctypes.byref(capacity), out)
                    self.assertEqual((rc, capacity.value), (1, len(payload)))
                else:
                    decoder.ZSTD_decompress.restype = ctypes.c_size_t
                    self.assertEqual(decoder.ZSTD_decompress(out, capacity, wire, size), len(payload))
                self.assertEqual(out.raw, payload)

    def test_buffered_body_batch_boundary(self):
        payload = bytes(1048577)
        with self.serve("direct") as conn:
            conn.sendall(b"POST /size HTTP/1.1\r\nHost: a\r\nContent-Length: 1048577\r\n"
                         b"Connection: close\r\n\r\n" + payload)
            with conn.makefile("rb") as reader:
                self.assertTrue(reader.read().endswith(b"\r\n\r\n1048577"))

    def test_pipelined_suffix_survives_worker_exit(self):
        with self.serve("stream") as conn:
            conn.sendall(b"POST /stream HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"
                         b"1\r\nA\r\n0\r\nX-End: yes\r\n\r\n"
                         b"GET /next HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
            with conn.makefile("rb") as reader:
                data = reader.read()
                self.assertEqual(data.count(b"HTTP/1.1 200 OK"), 2)
                self.assertIn(b"1/X-End: yesHTTP/1.1 200 OK", data)
                self.assertTrue(data.endswith(b"HTTP/1.1 GET /next"))

    def test_hpack_dynamic_entries_and_eviction(self):
        preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0)
        first = (b"\x82\x86\x41\x09localhost\x04\x09/metadata"
                 b"\x40\x07x-mixed\x05first")
        # Newest first. Indices 62 and 63 now refer to x-mixed and :authority.
        reused = b"\x82\x86\xbf\x04\x09/metadata\xbe"
        with self.serve("h2") as conn, conn.makefile("rb") as reader:
            conn.sendall(preface + frame(1, 5, 1, first))
            self.assertEqual(response(reader, 1), b"127.0.0.1/first")
            conn.sendall(frame(1, 5, 3, reused))
            self.assertEqual(response(reader, 3), b"127.0.0.1/first")
        with self.serve("h2") as conn:
            # One request on a separate connection. Shrinking the table to
            # zero invalidates index 63 before it can enter the handler.
            with socket.create_connection(conn.getpeername(), timeout=8) as other, other.makefile("rb") as stream:
                other.sendall(preface + frame(1, 5, 1, first))
                self.assertEqual(response(stream, 1), b"127.0.0.1/first")
                other.sendall(frame(1, 5, 3, b"\x20" + reused))
                head = stream.read(9)
                self.assertEqual(head[3], 7)
                payload = stream.read(int.from_bytes(head[:3], "big"))
                self.assertEqual(int.from_bytes(payload[4:8], "big"), 9)
            # A compression error only closes the affected HTTP/2 connection.
            conn.sendall(preface + frame(1, 5, 1, first))
            with conn.makefile("rb") as reader:
                self.assertEqual(response(reader, 1), b"127.0.0.1/first")

    def test_stalled_stream_allows_sibling_and_continuation(self):
        with self.serve("h2") as conn, conn.makefile("rb") as reader:
            conn.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" +
                         frame(4, 0, 0, b"\0\x04\0\0\0\x02") +
                         frame(1, 5, 1, headers(b"/first")))
            credit = (65535).to_bytes(4, "big")

            def sibling():
                block = headers(b"/other")
                conn.sendall(frame(1, 1, 3, block[:3]) + frame(9, 4, 3, block[3:]) +
                             frame(8, 0, 3, credit))
                self.assertEqual(response(reader, 3), b"HTTP/2 GET /other")
                conn.sendall(frame(8, 0, 1, credit))

            self.assertEqual(response(reader, 1, sibling), b"HTTP/2 GET /first")


if __name__ == "__main__":
    unittest.main()
