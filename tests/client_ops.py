"""Loopback tests of public byte buffers, protocol policy, proxies and resume."""
import base64
import json
from pathlib import Path
import runpy
import shutil
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[3]
PAYLOAD = bytes(range(256)) * 769 + b"\x00\xff\x80"
PREFIX = 65539
PROGRAM = r'''
import http
import hex

fn main() {
    mode = arg(1)
    q = http.request("GET", arg(2))
    q.options = http.options(2000, 8000, 0, 0, 0)
    if mode == "queued" {
        first = http.submitBinary(q)?
        second = http.submitBinary(q)?
        http.poll(second, 5000)?
        print(http.responseBody(http.wait(second)?))
        print(http.responseBody(http.wait(first)?))
        stale = http.waitBytes(first)
        print(!stale.ok)
    } else if mode == "upload64" {
        q.kind = "base64"
        q.method = "POST"
        q.body = arg(3)
        if q.body != "" { q.headers = "Content-Type: image/png" }
        id = http.submitBinary(q)?
        raw = http.wait(id)?
        print(http.statusCode(raw))
        print(http.responseVersion(raw))
        print(http.responseBody(raw))
        stale = http.wait(id)
        print(!stale.ok)
    } else if mode == "binaryFailure" {
        q.session = http.session()?
        id = http.submitBinary(q)?
        failed = http.wait(id)
        stale = http.waitBytes(id)
        print(!failed.ok && !stale.ok)
        http.closeSession(q.session)?
    } else if mode == "blob" {
        r = http.sendBytes(q)?
        print(r.status)
        print(r.version)
        print(http.findHeader(r.headers, "x-test")?)
        print(hex.encode(r.body))
        q.method = "POST"
        id = http.submitBytes(q, r.body)?
        head = http.jobHead(id)?
        print(http.statusCode(head))
        print(http.responseBody(head))
        received = http.waitBytes(id)?
        print(hex.encode(received))
        data = [0, 255, 0, 128]
        next = http.submitBytes(q, data)?
        data[1] = 2
        echo = http.collectBytes(next)?
        print(hex.encode(echo.body))
        q.body = "conflict"
        invalid = http.submitBytes(q, data)
        print(!invalid.ok)
    } else if mode == "into" {
        data = [7, 7, 7, 7, 7]
        raw = http.sendInto(q, mut data)?
        print(http.statusCode(raw))
        print(http.responseVersion(raw))
        print(http.responseBody(raw))
        print(hex.encode(data))
        small = [1, 2]
        id = http.submit(q)?
        failed = http.waitInto(id, mut small)
        print(!failed.ok)
        print(hex.encode(small))
        stale = http.wait(id)
        print(!stale.ok)
    } else if mode == "stream" {
        id = http.stream(q)?
        print(http.responseVersion(http.streamHead(id)?))
        empty = heap(0)
        invalid = http.readInto(id, mut empty)
        print(!invalid.ok)
        data = heap(101)
        size = http.readInto(id, mut data)?
        while size > 0 {
            part = snapshot(data, 0, size)?
            print(hex.encode(part))
            size = http.readInto(id, mut data)?
        }
        print(http.statusCode(http.wait(id)?))
    } else if mode == "mixed" {
        id = http.stream(q)?
        data = heap(1)
        if http.readInto(id, mut data)? != 1 { fail("missing first byte") }
        print(hex.encode(data))
        part = http.readChunk(id)?
        while part != "" {
            print(part)
            part = http.readChunk(id)?
        }
        http.wait(id)?
    } else if mode == "rawChunks" {
        id = http.stream(q)?
        first = http.readChunkBytes(id)?
        print(hex.encode(first))
        part = http.readChunkBytes(id)?
        while part.len > 0 {
            print(hex.encode(part))
            part = http.readChunkBytes(id)?
        }
        print(http.statusCode(http.wait(id)?))
        print(hex.encode(first))
        stale = http.readChunkBytes(id)
        print(!stale.ok)
    } else if mode == "empty" {
        data = heap(0)
        print(http.responseBody(http.sendInto(q, mut data)?))
        reply = http.sendBytes(q)?
        print(hex.encode(reply.body))
        print(reply.status)
    } else if mode == "failed" {
        q.session = http.session()?
        data = [2, 4, 6, 8]
        failed = http.sendInto(q, mut data)
        print(!failed.ok)
        print(hex.encode(data))
        r = http.sendBytes(q)
        print(!r.ok)
        http.closeSession(q.session)?
    } else if mode == "protocol" {
        print(http.supportsVersion(arg(3)))
        q.options = http.version(q.options, arg(3))?
        raw = http.send(q)?
        print(http.responseVersion(raw))
        print(http.responseBody(raw))
    } else if mode == "retryPolicy" || mode == "retryDeadline" {
        q.options = http.options(2000, 8000, 0, 2, 0)
        if mode == "retryDeadline" { q.options = http.options(2000, 2000, 0, 1, 2500) }
        reply = http.response(http.send(q)?)
        print(reply.status)
        print(reply.body)
    } else if mode == "pause" || mode == "retryBudget" || mode == "trailer" {
        input = arg(3)
        fields = heap(input.len)
        for i in 0..input.len { fields[i] = input[i] }
        if mode == "trailer" {
            print(http.clientResponseLine(fields, true, 4)? == 2)
            return
        }
        if mode == "retryBudget" {
            for remaining in 249..252 { print(http.clientRetryDelay(fields, 125, 1, remaining)) }
            print(http.clientRetryDelay(fields, 0, 0, 0))
            print(http.clientRetryDelay(fields, 0, 0, 1))
            return
        }
        print(http.clientRetryDelay(fields, 250, 0, 60001))
        print(http.clientRetryDelay(fields, 250, 4, 60001))
        print(http.clientRetryDelay(fields, 0, 1, 2000))
    } else if mode == "badStream" {
        q.session = http.session()?
        id = http.stream(q)?
        head = http.streamHead(id)
        print(!head.ok)
        http.closeSession(q.session)?
    } else if mode == "headPolicy" {
        q.session = http.session()?
        result = http.send(q)
        if result.ok {
            reply = http.response(result.value)
            print(reply.status)
            print(http.responseVersion(result.value))
            print(http.findHeader(reply.headers, "x-test")?)
            print(!contains(reply.headers, "Interim") && !contains(reply.headers, "Trailer-Only"))
            print(reply.body)
        } else {
            print("rejected")
        }
        http.closeSession(q.session)?
    } else if mode == "auto" {
        raw = http.send(q)?
        print(http.responseVersion(raw))
        print(http.responseBody(raw))
        print(http.statusCode("299\r\n\r\nlegacy"))
        print(http.responseBody("299\r\n\r\nlegacy"))
        print(http.responseVersion("299\r\n\r\nlegacy"))
        print(http.statusCode("200 40\r\n\r\ninvalid"))
    } else if mode == "envelope" {
        raw = arg(3)
        r = http.response(raw)
        print(r.status)
        print(http.responseVersion(raw))
        print(r.headers)
        print(r.body)
        print(r.status == http.statusCode(raw) && r.headers == http.responseHeaders(raw) &&
            r.body == http.responseBody(raw))
    } else if mode == "settings" || mode == "fields" {
        if mode == "settings" {
            q.options = arg(3)
        } else {
            q.method = "POST"
            q.headers = arg(3)
        }
        id = http.submit(q)
        if id.ok { http.cancel(id.value)? }
        data = [1]
        bytes = http.submitBytes(q, data)
        if bytes.ok { http.cancel(bytes.value)? }
        print(id.ok)
        print(bytes.ok)
    } else if mode == "redirectBytes" {
        q.method = "POST"
        q.options = http.options(2000, 8000, 2, 1, 0)
        q.headers = http.addHeader("", "Content-Language", "pt")?
        q.headers = http.addHeader(q.headers, "dIgEsT", "old")?
        q.headers = http.addHeader(q.headers, "Repr-Digest", "")?
        q.headers = http.addHeader(q.headers, "X-Digest", "keep:yes")?
        data = [0, 255, 0, 128]
        id = http.submitBytes(q, data)?
        data[1] = 9
        reply = http.collectBytes(id)?
        print(reply.status)
        print(hex.encode(reply.body))
    } else if mode == "redirectMethod" {
        q.method = arg(3)
        if q.method == "POST" { q.body = "discard on GET" }
        q.options = http.options(2000, 8000, 10, 0, 0)
        print(http.statusCode(http.send(q)?))
    } else if mode == "proxy" || mode == "tunnel" {
        q.url = "http://127.0.0.1:1/resource"
        q.options = http.version(q.options, "HTTP/1.1")?
        q.options = http.proxy(q.options, arg(2), mode == "tunnel")?
        q.headers = http.addHeader("", "X-Origin", "private")?
        raw = http.send(q)?
        print(http.responseVersion(raw))
        print(http.responseHeaders(raw))
        print(http.responseBody(raw))
    } else if mode == "tls" || mode == "identity" || mode == "isolate" {
        q.options = http.trust(q.options, arg(3))?
        q.options = http.version(q.options, "HTTP/1.1")?
        anonymous = q.options
        if mode != "tls" { q.options = http.identity(q.options, arg(4), arg(5))? }
        if mode == "isolate" { q.session = http.session()? }
        raw = http.send(q)?
        print(http.responseVersion(raw))
        print(http.responseBody(raw))
        if mode == "isolate" {
            q.options = anonymous
            blocked = http.submit(q)
            print(!blocked.ok)
            http.clearCookies(q.session)?
            print(http.responseBody(http.send(q)?))
            http.closeSession(q.session)?
        }
    } else if mode == "invalid" {
        bad = http.proxy(q.options, "http://host\nresume x", false)
        weak = http.resume(q.options, "W/\"weak\"")
        empty = http.resume(q.options, "")
        unknown = http.version(q.options, "HTTP/4")
        print(!bad.ok && !weak.ok && !empty.ok && !unknown.ok)
        q.options = http.proxy("", "http://user:pass@127.0.0.1/", false)?
        a = http.send(q)
        q.options = http.proxy("", "http://127.0.0.1/path", false)?
        b = http.send(q)
        q.options = http.version("", "HTTP/1.1")?
        q.options = http.version(q.options, "HTTP/1.1")?
        c = http.send(q)
        print(!a.ok && !b.ok && !c.ok)
    } else {
        q.output = arg(3)
        if mode == "initial" {
            q.headers = http.addHeader("", "Range", "bytes=0-65538")?
        } else if mode != "ordinary" {
            if mode == "retry" { q.options = http.options(2000, 8000, 0, 1, 0) }
            if mode == "follow" { q.options = http.options(2000, 8000, 1, 0, 0) }
            q.options = http.resume(q.options, "\"v1\"")?
            if mode == "conflict" { q.headers = "range: bytes=0-2" }
            if mode == "method" { q.method = "POST" }
        }
        id = http.submit(q)?
        if mode == "cancel" || mode == "replace" {
            if http.poll(id, 5000)? != "1" { fail("request incomplete") }
            if mode == "cancel" {
                http.cancel(id)?
                return
            }
            writeFile(q.output, "changed")?
        }
        r = http.response(http.wait(id)?)
        print(r.status)
        tag = http.findHeader(r.headers, "etag")
        if tag.ok { print(tag.value) }
    }
}
'''


class Peer(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(8)
        try:
            line = self.rfile.readline()
        except (BrokenPipeError, ConnectionResetError):
            # A client rejecting the server certificate can leave before
            # any HTTP request. Keep non-TLS and mid-request errors visible.
            if isinstance(self.connection, ssl.SSLSocket):
                return
            raise
        if not line:
            return
        if line == b"PRI * HTTP/2.0\r\n":
            self.h2()
            return
        method, path, headers = self.request_fields(line)
        if method == b"CONNECT":
            self.wfile.write(b"HTTP/1.1 200 Established\r\nX-Proxy: tunnel\r\n\r\n")
            method, path, headers = self.request_fields(self.rfile.readline())
        body = self.rfile.read(int(headers.get(b"content-length", 0)))
        code, extra, data = 200, [], b"from origin"
        if path == b"/binary":
            data = body if method == b"POST" else b"\x00\xff\x00\x80"
            code = 200 if method == b"POST" else 422
        elif path == b"/empty":
            code, data = 204, b""
        elif path == b"/short":
            data = b"\x00\xff"
        elif path == b"/large":
            data = PAYLOAD
        elif path == b"/tls":
            data = b"identified" if self.connection.getpeercert() else b"anonymous"
        elif path in (b"/preserve", b"/see-other"):
            if body != b"\x00\xff\x00\x80":
                code = 400
            elif path == b"/preserve":
                code, extra = 307, [b"Location: /see-other"]
            else:
                code, extra = 303, [b"Location: /retry-get"]
        elif path == b"/retry-get":
            if sum(url == path for _, url, _ in self.server.requests) == 1:
                code, data = 503, b"busy"
            else:
                data = b"\xff\x01"
        elif path.startswith(b"/delay/"):
            if sum(url == path for _, url, _ in self.server.requests) == 1:
                code, data = 429, b"busy"
                if path == b"/delay/duplicate":
                    extra = [b"Retry-After: 0", b"retry-after: 0"]
                else:
                    extra = [b"rEtRy-AfTeR:\t" + path[7:] + b" \t"]
        elif path in (b"/301", b"/302", b"/303"):
            code, extra = int(path[1:]), [b"Location: /resolved"]
        elif path == b"/loop":
            code, extra = 308, [b"Location: /loop"]
        elif path in (b"/interim", b"/status-trailer"):
            trailer = b"HTTP/1.1 404 fake: yes" if path == b"/status-trailer" else b"X-Trailer-Only: ignore"
            self.wfile.write(b"HTTP/1.1 103 Early Hints\r\nX-Interim: only\r\nX-Test: no\r\n\r\n"
                             b"HTTP/1.1 200 OK\r\nX-Test: yes\r\nTransfer-Encoding: chunked\r\n"
                             b"Connection: close\r\n\r\n2\r\nok\r\n0\r\n" + trailer + b"\r\n\r\n")
            return
        elif path == b"/switch":
            self.wfile.write(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: chat\r\nConnection: Upgrade\r\n\r\nxyz")
            return
        elif path in (b"/cl-te", b"/te-cl"):
            fields = [b"content-LENGTH: 2", b"Transfer-Encoding: chunked"]
            if path == b"/te-cl":
                fields.reverse()
            self.wfile.write(b"HTTP/1.1 200 OK\r\nX-Test: yes\r\n" + b"\r\n".join(fields) +
                             b"\r\nConnection: close\r\n\r\n2\r\nok\r\n0\r\n\r\n")
            return
        elif path == b"/same-cl":
            extra.append(b"content-LENGTH: 11")
        elif path == b"/other-cl":
            extra.append(b"content-LENGTH: 8")
        elif path == b"/list-cl":
            self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2, 2\r\nConnection: close\r\n\r\nok")
            return
        elif path == b"/bad-key":
            extra.append(b"Invalid Name: bad")
        elif path == b"/bad-value":
            extra.append(b"X-Bad: a\x01b")
        elif path == b"/bad-status":
            code = 600
        elif path == b"/pair":
            try:
                self.server.barrier.wait(timeout=5)
                data = b"\x00\xff\x00\x80"
            except threading.BrokenBarrierError:
                code, data = 409, b"sequential"
        elif path.startswith(b"/range"):
            code, extra, data = self.range_reply(path)
        version = b"1.0" if path == b"/old" else b"1.1"
        head = b"HTTP/" + version + b" %d Reply\r\n" % code
        head += b"X-Test: yes\r\nHTTP-Version: HTTP/3\r\n"
        for field in extra:
            head += field + b"\r\n"
        head += b"Content-Length: %d\r\nConnection: close\r\n\r\n" % (len(data) + (path == b"/short"))
        try:
            self.wfile.write(head if method == b"HEAD" else head + data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def request_fields(self, line):
        method, path, _ = line.split()
        headers = {}
        while True:
            field = self.rfile.readline()
            if field in (b"\r\n", b""):
                break
            key, value = field.split(b":", 1)
            headers[key.lower()] = value.strip()
        self.server.requests.append((method, path, headers))
        return method, path, headers

    def h2(self):
        # Minimal h2c prior-knowledge peer. Indexed HPACK field 8 means :status 200.
        if self.rfile.read(8) != b"\r\nSM\r\n\r\n":
            return

        def frame(kind, flags, stream, payload=b""):
            self.wfile.write(len(payload).to_bytes(3, 'big') + bytes([kind, flags]) + stream + payload)

        frame(4, 0, bytes(4))
        while True:
            header = self.rfile.read(9)
            if len(header) != 9:
                return
            self.rfile.read(int.from_bytes(header[:3], 'big'))
            if header[3] == 4 and not header[4]:
                frame(4, 1, bytes(4))
            if header[3] == 1:
                frame(1, 4, header[5:], b"\x88")
                frame(0, 1, header[5:], b"h2")
                return

    def range_reply(self, path):
        if path == b"/range/full":
            return 200, [b'ETag: "v2"'], b"updated"
        if path == b"/range/error":
            return 416, [], b"invalid"
        if path == b"/range/retry" and len(self.server.requests) == 1:
            return 503, [], b"try again"
        start, end = PREFIX, len(PAYLOAD)
        if path == b"/range/initial":
            start, end = 0, PREFIX
        data = PAYLOAD[start:end]
        if path == b"/range/short":
            data = data[:-1]
        if path == b"/range/long":
            data += b"\x00"
        if path == b"/range/offset":
            start -= 1
        if path == b"/range/partial":
            end -= 1
        fields = [b'ETag: "v1"', b"Content-Range: bytes %d-%d/%d" % (start, end-1, len(PAYLOAD))]
        if path == b"/range/tag":
            fields[0] = b'ETag: "v2"'
        if path == b"/range/duplicate":
            fields += fields
        if path == b"/range/missing":
            fields.pop(0)
        if path == b"/range/large":
            fields[1] = b"Content-Range: bytes 65539-1073741824/1073741825"
        if path == b"/range/encoded":
            fields.append(b"Content-Encoding: gzip")
        if path == b"/range/repeated":
            fields.append(fields[1])
        if path == b"/range/multipart":
            fields.append(b"Content-Type: MultiPart/ByteRanges; boundary=b")
        if path == b"/range/wildcard":
            fields[1] = fields[1].split(b"/")[0] + b"/*"
        if path == b"/range/overflow":
            fields[1] = b"Content-Range: bytes 65539-18446744073709551615/0"
        if path == b"/range/whole":
            return 200, fields, data
        if path == b"/range/mixed-case":
            fields[1] = fields[1].replace(b"Content-Range: bytes", b"cOnTent-RAngE:\tBYTES") + b" \t"
            fields.append(b"Content-Encoding: Identity")
        return 206, fields, data


class ClientOps(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        (ROOT / ".build").mkdir(exist_ok=True)
        temp = tempfile.TemporaryDirectory(dir=ROOT / ".build")
        cls.addClassCleanup(temp.cleanup)
        cls.work = Path(temp.name)
        source = cls.work / "main.vel"
        source.write_text(PROGRAM)
        cls.exe = source.with_suffix("")
        subprocess.run([ROOT / 'vela', 'build', source, '-o', cls.exe], check=True, timeout=180)

    def setUp(self):
        self.dest = self.work / self._testMethodName
        server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Peer)
        self.server = server
        server.requests = []
        server.barrier = threading.Barrier(2)
        self.base = "http://127.0.0.1:%d" % server.server_address[1]
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, args=(.02,), daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.shutdown)

    def invoke(self, mode, path="", arg=None, error=False):
        result = subprocess.run([self.exe, mode, self.base+path, self.dest if arg is None else arg],
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, int(error), (result.stderr, result.stdout[:200]))
        self.assertEqual(list(self.work.glob('.vela-http-*')), [])
        return result.stdout.splitlines()

    def test_submit_binary_overlap(self):
        self.assertEqual(self.invoke("queued", "/pair"), ["AP8AgA==", "AP8AgA==", "true"])

    def test_base64_compatibility_and_empty_upload(self):
        for invalid in ("Zh==", "AAA", "AA=A", "AA==AA=="):
            self.invoke("upload64", "/binary", invalid, error=True)
        self.assertEqual(self.server.requests, [])
        self.assertEqual(self.invoke("upload64", "/binary", ""), ["200", "HTTP/1.1", "", "true"])
        self.assertEqual(self.invoke("upload64", "/binary", "AP8AgA=="),
                         ["200", "HTTP/1.1", "AP8AgA==", "true"])
        empty, image = self.server.requests
        self.assertEqual(empty[2][b"content-type"], b"application/octet-stream")
        self.assertEqual(empty[2][b"content-length"], b"0")
        self.assertEqual(image[2][b"content-type"], b"image/png")
        self.assertEqual(image[2][b"content-length"], b"4")
        self.assertEqual(self.invoke("binaryFailure", "/short"), ["true"])

    def test_client_policy_is_checked_vela(self):
        source = self.work / "main.vel"
        details = json.loads(subprocess.check_output([ROOT / 'vela', 'map', source, '--json']))
        symbols = {item["name"]: item for item in details["symbols"]}
        for name in ("field", "file", "statusCode", "responseHeaders", "responseBody",
                     "responseVersion", "queue", "queueBytes", "wait", "readChunk"):
            self.assertEqual(symbols["http." + name]["file"], "@std/http.vel")
        # Submission validates the request. Retry, redirect and resume
        # decisions run when a worker receives a response.
        for name in ("queue", "queueBytes"):
            calls = symbols["http." + name]["calls"]
            self.assertIn("http.clientFields", calls)
            self.assertIn("http.clientPlan", calls)
            self.assertIn("http." + name + "Native", calls)
            self.assertIn("http.hcQueue", symbols["http." + name + "Native"]["calls"])
        for name in ("http.hcReceive", "http.hcModern"):
            self.assertIn("http.hcNext", symbols[name]["calls"])
            self.assertIn("http.hcValidate", symbols[name]["calls"])
        self.assertIn("http.transferDecision", symbols["http.hcNext"]["calls"])
        self.assertIn("http.hcSchedule", symbols["http.hcNext"]["calls"])
        self.assertIn("http.clientRetryDelay", symbols["http.hcSchedule"]["calls"])
        self.assertIn("http.keepRedirectField", symbols["http.hcRedirectFields"]["calls"])
        self.assertIn("http.resumeDecision", symbols["http.hcValidate"]["calls"])
        self.assertIn("http.clientResponseHead", symbols["http.hcValidate"]["calls"])
        self.assertIn("http.decodeBlob", symbols["http.queue"]["calls"])
        self.assertIn("http.encodeBytes", symbols["http.wait"]["calls"])
        self.assertIn("http.encodeBytes", symbols["http.readChunk"]["calls"])
        self.assertEqual(self.server.requests, [])

    def test_blobs_and_owned_upload(self):
        self.assertEqual(self.invoke("blob", "/binary"),
                         ["422", "HTTP/1.1", "yes", "00ff0080", "200", "", "00ff0080", "00ff0080", "true"])
        for request in self.server.requests[1:]:
            self.assertEqual(request[2][b"content-type"], b"application/octet-stream")

    def test_buffer_destinations(self):
        self.assertEqual(self.invoke("into", "/binary"),
                         ["422", "HTTP/1.1", "4", "00ff008007", "true", "0102", "true"])
        self.assertEqual(self.invoke("empty", "/empty"), ["0", "", "204"])
        self.assertEqual(self.invoke("failed", "/short"), ["true", "02040608", "true"])

    def test_buffers_require_explicit_mutation(self):
        source = self.work / "borrow.vel"
        for call in ('http.readInto("1", data)', 'http.waitInto("1", data)',
                     'http.sendInto(http.request("GET", "http://127.0.0.1/"), data)'):
            with self.subTest(call=call):
                source.write_text("import http\nfn main() {\n    data = [1]\n    " + call + "?\n}\n")
                check = subprocess.run([ROOT / 'vela', 'check', source, '--json'],
                                       capture_output=True, timeout=90)
                self.assertEqual(check.returncode, 1, check.stderr)
                self.assertEqual(json.loads(check.stdout)["code"], "borrow_mode")

    def test_stream_and_small_buffers(self):
        rows = self.invoke("stream", "/large")
        self.assertEqual(rows[:2], ["HTTP/1.1", "true"])
        self.assertEqual(bytes.fromhex("".join(rows[2:-1])), PAYLOAD)
        self.assertEqual(rows[-1], "200")
        first, *rest = self.invoke("mixed", "/binary")
        self.assertEqual(first, "00")
        self.assertEqual(b"".join(map(base64.b64decode, rest)), b"\xff\x00\x80")

    def test_owned_stream_chunks(self):
        rows = self.invoke("rawChunks", "/large")
        self.assertEqual(rows[-3:], ["200", rows[0], "true"])
        self.assertEqual(bytes.fromhex("".join(rows[:-3])), PAYLOAD)
        self.assertTrue(all(0 < len(row) <= 65536 * 2 for row in rows[:-3]))
        self.assertEqual(self.invoke("rawChunks", "/empty"), ["", "204", "", "true"])

    def test_negotiated_version(self):
        self.assertEqual(self.invoke("protocol", "/", "HTTP/1.1"), ["true", "HTTP/1.1", "from origin"])
        self.assertEqual(self.invoke("auto", "/old"), ["HTTP/1.0", "from origin", "299", "legacy", "", "0"])
        self.invoke("protocol", "/old", "HTTP/1.1", error=True)
        self.invoke("protocol", "/", "HTTP/3", error=True)

    def test_final_headers_and_failed_head_release(self):
        self.assertEqual(self.invoke("headPolicy", "/interim"), ["200", "HTTP/1.1", "yes", "true", "ok"])
        for route in ("/bad-key", "/bad-value", "/bad-status"):
            with self.subTest(route=route):
                self.assertEqual(self.invoke("headPolicy", route), ["rejected"])

    def test_conflicting_framing_and_upgrade_are_never_exposed(self):
        self.dest.write_bytes(b"untouched")
        for route in ("/switch", "/cl-te", "/te-cl", "/same-cl", "/other-cl", "/list-cl"):
            with self.subTest(route=route):
                self.assertEqual(self.invoke("headPolicy", route), ["rejected"])
                self.assertEqual(self.invoke("badStream", route), ["true"])
                self.invoke("ordinary", route, error=True)
                self.assertEqual(self.dest.read_bytes(), b"untouched")

    def test_status_like_trailers_cannot_replace_the_final_head(self):
        self.assertEqual(self.invoke("trailer", arg="HTTP/1.1 404 fake: yes"), ["true"])
        # A malformed trailer may fail the transfer but cannot replace the final head.
        self.assertIn(self.invoke("headPolicy", "/status-trailer"),
                      (["200", "HTTP/1.1", "yes", "true", "ok"], ["rejected"]))

    def test_retry_backoff(self):
        # Test the policy directly without waiting for real backoff intervals.
        # A nonzero retry result encodes delay + 1, including immediate retries.
        for value, expected in (("", [251, 4001, 1]), ("0", [251, 4001, 1]),
                                ("0002", [2001, 4001, 0]), ("60", [60001, 60001, 0]),
                                ("61", [0, 0, 0]), ("Wed, 21 Oct 2015 07:28:00 GMT", [0, 0, 0])):
            fields = "Accept: text/plain\r\n"
            if value:
                fields += f"reTRY-after:\t{value} \r\n"
            with self.subTest(value=value):
                self.assertEqual(self.invoke("pause", arg=fields), list(map(str, expected)))
        self.assertEqual(self.server.requests, [])

    def test_retry_requires_time_after_backoff(self):
        for fields in ("", "Retry-After: 0\r\n"):
            with self.subTest(fields=fields):
                self.assertEqual(self.invoke("retryBudget", arg=fields), ["0", "0", "251", "0", "1"])
        self.assertEqual(self.invoke("retryDeadline", "/retry-get"), ["503", "busy"])
        self.assertEqual(len(self.server.requests), 1)

    def test_retry_after_on_retryable_response(self):
        self.assertEqual(self.invoke("retryPolicy", "/delay/0"), ["200", "from origin"])
        self.assertEqual(len(self.server.requests), 2)
        for value in ("9", "61", "18446744073709551616", "duplicate", "bad", "-1"):
            with self.subTest(value=value):
                before = len(self.server.requests)
                self.assertEqual(self.invoke("retryPolicy", "/delay/" + value), ["429", "busy"])
                self.assertEqual(len(self.server.requests), before + 1)

    def test_envelope_offsets_and_version(self):
        for suffix, version in (("", ""), (" 10", "HTTP/1.0"), (" 11", "HTTP/1.1"),
                                (" 20", "HTTP/2"), (" 30", "HTTP/3")):
            with self.subTest(version=version):
                raw = "418" + suffix + "\r\nHTTP-Version: bogus\r\nX-Key: São\r\n\r\n🌊\r\n\r\nnext"
                self.assertEqual(self.invoke("envelope", arg=raw),
                                 ["418", version, "HTTP-Version: bogus", "X-Key: São", "🌊", "", "next", "true"])
                self.assertEqual(self.invoke("envelope", arg="204" + suffix + "\r\n\r\n"),
                                 ["204", version, "", "", "true"])
        for bad in ("2a0", "099", "600", "200 1", "200 12", "200 21", "200 30 ", "200 11\nX"):
            self.assertEqual(self.invoke("envelope", arg=bad + "\r\n\r\nbody"), ["0", "", "", "", "true"])
        self.assertEqual(self.invoke("envelope", arg="200 20\r\nX: truncated"), ["0", "", "", "", "true"])
        self.assertEqual(self.server.requests, [])

    def test_policy_limits_for_text_and_bytes(self):
        for settings in ("300000,3600000,10,5,60000", "1,1,0,0,0", "version HTTP/1.1\nproxy \n"):
            self.assertEqual(self.invoke("settings", arg=settings), ["true", "true"])
        for settings in (
            "300001,1,0,0,0", "1,3600001,0,0,0", "1,1,11,0,0", "1,1,0,6,0", "1,1,0,0,60001",
            "1,0,0,0,0", "0,1,0,0,0", "1,1,0,0", "1,1,0,0,0,", "1,1,0,0,0,0", "1,1,-1,0,0",
            "18446744073709551616,1,0,0,0", "1,1,,0,0", "stream 1,1,1,0,0", "stream 1,1,0,1,0",
            "proxy \nproxy \n", "version HTTP/1.1\nversion HTTP/1.1\n", "unknown x\n", "binary stream ",
        ):
            with self.subTest(settings=settings):
                self.assertEqual(self.invoke("settings", arg=settings), ["false", "false"])
        self.assertEqual(self.server.requests, [])

    def test_request_header_policy_for_text_and_bytes(self):
        for valid in ("X-Empty:\t\r\n", "X: y\r\n" * 128, "X:" + "a" * 65534):
            self.assertEqual(self.invoke("fields", arg=valid), ["true", "true"])
        for key in ("Host", "content-Length", "transfer-encoding", "Connection", "PROXY-AUTHORIZATION",
                    "proxy-connection", "Trailer", "Upgrade", "tE"):
            self.assertEqual(self.invoke("fields", arg=key + ": x"), ["false", "false"])
        for bad in ("X: y\r\n" * 129, "X:" + "a" * 65535, "X: one\nOther: two", "bad name:",
                    "X: a\r", "X: a\r\n\r\n", "X: a\x7f", "authorization:\r\nAuthorization: x",
                    "content-Type: a\r\nCONTENT-TYPE: b"):
            self.assertEqual(self.invoke("fields", arg=bad), ["false", "false"])
        self.assertEqual(self.server.requests, [])

    def test_redirected_binary_upload_then_retry(self):
        self.assertEqual(self.invoke("redirectBytes", "/preserve"), ["200", "ff01"])
        self.assertEqual([request[:2] for request in self.server.requests],
                         [(b"POST", b"/preserve"), (b"POST", b"/see-other"),
                          (b"GET", b"/retry-get"), (b"GET", b"/retry-get")])
        for _, _, headers in self.server.requests[:2]:
            self.assertEqual(headers[b"content-language"], b"pt")
            self.assertEqual(headers[b"content-type"], b"application/octet-stream")
            self.assertEqual(headers[b"digest"], b"old")
            self.assertEqual(headers[b"repr-digest"], b"")
        for _, _, headers in self.server.requests[2:]:
            self.assertFalse(any(key.startswith(b"content-") for key in headers))
            self.assertNotIn(b"digest", headers)
            self.assertNotIn(b"repr-digest", headers)
            self.assertEqual(headers[b"x-digest"], b"keep:yes")

    def test_redirect_methods_and_maximum_hops(self):
        for route, original, final in (("/301", "POST", b"GET"), ("/302", "POST", b"GET"),
                                       ("/303", "HEAD", b"HEAD")):
            with self.subTest(route=route):
                self.assertEqual(self.invoke("redirectMethod", route, original), ["200"])
                self.assertEqual(self.server.requests[-1][:2], (final, b"/resolved"))
                self.assertNotIn(b"content-type", self.server.requests[-1][2])
        self.assertEqual(self.invoke("redirectMethod", "/loop", "GET"), ["308"])
        self.assertEqual(sum(r[1] == b"/loop" for r in self.server.requests), 11)

    def test_h2_prior_knowledge(self):
        result = subprocess.run([self.exe, "protocol", self.base, "HTTP/2"],
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), ["true", "HTTP/2", "h2"])

    def test_proxy_and_tunnel(self):
        for mode in ("proxy", "tunnel"):
            with self.subTest(mode=mode):
                rows = self.invoke(mode)
                self.assertEqual(rows[0], "HTTP/1.1")
                self.assertEqual(rows[-1], "from origin")
                self.assertNotIn("X-Proxy: tunnel", rows)
        plain, connect, tunneled = self.server.requests
        self.assertEqual(plain[1], b"http://127.0.0.1:1/resource")
        self.assertEqual(connect[:2], (b"CONNECT", b"127.0.0.1:1"))
        self.assertNotIn(b"x-origin", connect[2])
        self.assertEqual(tunneled[1], b"/resource")
        self.assertEqual(tunneled[2][b"x-origin"], b"private")

    def test_invalid_settings(self):
        self.assertEqual(self.invoke("invalid"), ["true", "true"])
        self.assertEqual(self.server.requests, [])

    def test_resume_and_full_replacement(self):
        self.assertEqual(self.invoke("initial", "/range/initial"), ["206", '"v1"'])
        self.assertEqual(self.dest.read_bytes(), PAYLOAD[:PREFIX])
        self.assertEqual(self.invoke("resume", "/range"), ["206", '"v1"'])
        self.assertEqual(self.dest.read_bytes(), PAYLOAD)
        headers = self.server.requests[-1][2]
        self.assertEqual(headers[b"range"], b"bytes=65539-")
        self.assertEqual(headers[b"if-range"], b'"v1"')
        self.assertEqual(headers[b"accept-encoding"], b"identity")
        self.dest.write_bytes(PAYLOAD[:PREFIX])
        self.assertEqual(self.invoke("resume", "/range/mixed-case"), ["206", '"v1"'])
        self.assertEqual(self.dest.read_bytes(), PAYLOAD)
        self.assertEqual(self.invoke("resume", "/range/full"), ["200", '"v2"'])
        self.assertEqual(self.dest.read_bytes(), b"updated")

    def test_resume_validation(self):
        self.dest.write_bytes(PAYLOAD[:PREFIX])
        for route in ("tag", "duplicate", "missing", "short", "long", "offset", "partial", "encoded", "large",
                      "repeated", "multipart", "wildcard", "overflow", "whole"):
            with self.subTest(route=route):
                self.invoke("resume", "/range/"+route, error=True)
                self.assertEqual(self.dest.read_bytes(), PAYLOAD[:PREFIX])
        self.invoke("ordinary", "/range", error=True)
        self.assertEqual(self.invoke("resume", "/range/error"), ["416"])
        self.invoke("cancel", "/range")
        self.assertEqual(self.dest.read_bytes(), PAYLOAD[:PREFIX])
        self.invoke("replace", "/range", error=True)
        self.assertEqual(self.dest.read_bytes(), b"changed")

    def test_resume_retry(self):
        self.dest.write_bytes(PAYLOAD[:PREFIX])
        self.assertEqual(self.invoke("retry", "/range/retry"), ["206", '"v1"'])
        self.assertEqual(self.dest.read_bytes(), PAYLOAD)

    def test_resume_conflicts(self):
        self.invoke("resume", "/range", error=True)
        for size in (0, 1 << 30):
            with self.dest.open("wb") as file:
                file.truncate(size)
            self.invoke("resume", "/range", error=True)
            self.assertEqual(self.dest.stat().st_size, size)
        self.dest.write_bytes(PAYLOAD[:PREFIX])
        for mode in ("method", "follow", "conflict"):
            self.invoke(mode, "/range", error=True)
        self.assertEqual(self.server.requests, [])

    def test_exact_tls_versions(self):
        openssl = shutil.which("openssl")
        if not openssl:
            self.skipTest("requires openssl for temporary certificates")
        modern = runpy.run_path(str(Path(__file__).with_name("modern.py")))
        with tempfile.TemporaryDirectory(dir=self.work) as folder:
            d = Path(folder)
            examples = ROOT / "packages/vela-http/examples"
            client = d / "client"
            subprocess.run([ROOT / "vela", "build", examples / "protocol.vel", "-o", client],
                           check=True, timeout=90)
            self.assertEqual(subprocess.check_output([client], timeout=10).strip(), b"true")
            modern["certificates"](openssl, d)
            listener = d / "listener.vel"
            listener.write_text("""
import http
fn handler(req: string) -> Result {
    return http.respond(req, 200, "", http.protocol(req)?)
}
fn main() {
    s = http.listenTls("", 0, arg(1), arg(2))?
    writeFile(arg(3), http.port(s)?)?
    http.run(s, 4, 3, handler)?
}
""")
            subprocess.run([ROOT/"vela", "build", listener, "-o", d/"server"], check=True, timeout=300)
            port = d / "port"
            with subprocess.Popen([d/"server", d/"server.pem", d/"server.key", port]) as server:
                try:
                    deadline = time.monotonic() + 10
                    while not port.exists() or not port.stat().st_size:
                        if server.poll() is not None or time.monotonic() > deadline:
                            self.fail("TLS listener failed to start")
                        time.sleep(.01)
                    url = "https://127.0.0.1:" + port.read_text() + "/"
                    for version in ("HTTP/1.1", "HTTP/2", "HTTP/3"):
                        result = subprocess.run([client, url, version, d/"ca.pem"],
                                                capture_output=True, text=True, timeout=15)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(result.stdout.splitlines(), [version, "200", version])
                    self.assertEqual(server.wait(timeout=15), 0)
                finally:
                    if server.poll() is None:
                        server.kill()

    @unittest.skipUnless(shutil.which("openssl"), "requires openssl for temporary certificates")
    def test_tls_identity(self):
        def openssl(*args):
            cmd = subprocess.run(["openssl", *args], cwd=self.work, capture_output=True, timeout=15)
            self.assertEqual(cmd.returncode, 0, cmd.stderr)

        config = self.work / "tls.cnf"
        config.write_text("""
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
subjectAltName = IP:127.0.0.1
[client]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
""")
        req = ["req", "-config", "tls.cnf", "-new", "-newkey", "ec",
               "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-sha256"]
        openssl(*req, "-subj", "/CN=Private CA", "-keyout", "ca.key", "-out", "ca.pem",
                "-x509", "-extensions", "ca", "-days", "1")
        for i, leaf in enumerate(("server", "client"), 2):
            openssl(*req, "-subj", "/CN="+leaf, "-keyout", leaf+".key", "-out", leaf+".csr")
            openssl("x509", "-req", "-in", leaf+".csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                    "-set_serial", str(i), "-days", "1", "-sha256", "-extfile", "tls.cnf",
                    "-extensions", leaf, "-out", leaf+".pem")

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.work / "server.pem", self.work / "server.key")
        context.load_verify_locations(self.work / "ca.pem")
        context.verify_mode = ssl.CERT_OPTIONAL
        context.set_alpn_protocols(["http/1.1"])
        with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Peer) as tls:
            tls.requests = []
            tls.socket = context.wrap_socket(tls.socket, server_side=True)
            thread = threading.Thread(target=tls.serve_forever, args=(.02,), daemon=True)
            thread.start()

            def invoke(mode, key="client.key", host="127.0.0.1", ca="ca.pem", error=False):
                url = "https://%s:%d/tls" % (host, tls.server_address[1])
                p = subprocess.run([self.exe, mode, url, self.work / ca, self.work / "client.pem",
                                    self.work / key], capture_output=True, text=True, timeout=15)
                self.assertEqual(p.returncode, int(error), (mode, key, p.stderr))
                return p.stdout.splitlines()

            try:
                self.assertEqual(invoke("tls"), ["HTTP/1.1", "anonymous"])
                self.assertEqual(invoke("isolate"), ["HTTP/1.1", "identified", "true", "anonymous"])
                context.verify_mode = ssl.CERT_REQUIRED
                self.assertEqual(invoke("identity"), ["HTTP/1.1", "identified"])
                invoke("tls", error=True)
                invoke("identity", key="missing.key", error=True)
                invoke("identity", key="server.key", error=True)
                invoke("identity", ca="client.pem", error=True)
                invoke("identity", host="localhost", error=True)
                self.assertEqual(len(tls.requests), 4)
            finally:
                tls.shutdown()
                thread.join(5)


if __name__ == "__main__":
    unittest.main(verbosity=2)
