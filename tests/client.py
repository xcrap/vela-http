"""Exercise the actual Vela API with a local HTTP/1.1 peer."""
import base64
import gzip
import json
from pathlib import Path
import sys
import subprocess
import tempfile
import threading
import time
import unittest

# The legacy test file http.py shares its name with the standard library.
sys.path = [p for p in sys.path if Path(p).resolve() != Path(__file__).parent.resolve()]
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = Path(__file__).resolve().parents[3]
VELA = ROOT / "vela"
DENSE = "Açores 🌊".encode() * 8193
PAYLOAD = bytes(range(256)) * 1501 + b"\x00\xff!"

PROGRAM = r'''
import http
import json

fn main() {
    base = arg(1)
    mode = arg(2)
    q = http.request("GET", base + "/echo")
    if mode == "method" {
        q.method = arg(3)
        q.headers = http.addHeader("", "X-Name", "Vela")?
        q.headers = http.bearer(q.headers, "testing")?
        if q.method != "HEAD" && q.method != "GET" && q.method != "OPTIONS" {
            q.body = "Pico 🌊"
        }
        r = http.response(http.send(q)?)
        print(r.status)
        print(http.findHeader(r.headers, "x-test")?)
        print(r.body)
    } else if mode == "error" {
        q.url = base + "/error"
        q.headers = http.basic("", "ana", "a:b")?
        r = http.response(http.send(q)?)
        print(r.status)
        print(json.getString(r.body, "error")?)
        print(http.findHeader(r.headers, "X-Test")?)
        absent = http.findHeader(r.headers, "none")
        print(!absent.ok)
    } else if mode == "json" {
        r = http.response(http.postJson(q.url, "{\"note\":\"Açores\"}")?)
        print(json.getString(r.body, "note")?)
        invalid = http.postJson(q.url, "[1] trailing")
        print(!invalid.ok)
    } else if mode == "sessions" {
        a = http.session()?
        b = http.session()?
        q.session = a
        q.url = base + "/login"
        http.send(q)?
        q.url = base + "/cookie"
        print(http.responseBody(http.send(q)?))
        q.session = b
        print(http.responseBody(http.send(q)?))
        q.session = ""
        print(http.responseBody(http.send(q)?))
        http.clearCookies(a)?
        q.session = a
        id = http.submit(q)?
        busy = http.closeSession(a)
        print(!busy.ok)
        print(http.responseBody(http.wait(id)?))
        http.closeSession(a)?
        http.closeSession(b)?
        stale = http.send(q)
        print(!stale.ok)
    } else if mode == "parallel" {
        q.url = base + "/first"
        a = http.submit(q)?
        q.url = base + "/second"
        b = http.submit(q)?
        print(http.responseBody(http.wait(b)?))
        print(http.responseBody(http.wait(a)?))
        expired = http.wait(a)
        print(!expired.ok)
    } else if mode == "retained" {
        q.method = "PATCH"
        source = heap(262_147)
        for i in 0..source.len { source[i] = i & 255 }
        id = http.submitBytes(q, source)?
        source[0] = 77
        first = http.collectBytes(id)?
        q.url = base + "/big"
        second = http.sendBytes(q)?
        data = first.body
        if data.len != source.len { fail("unexpected echo length") }
        for i in 0..data.len { if data[i] != (i & 255) { fail("changed echo") } }
        other = second.body
        print(other.len)
    } else if mode == "binary" {
        q.method = "PATCH"
        q.kind = "base64"
        data = [0, 0xff, 1, 0, 127]
        q.body = http.encodeBytes(data)?
        r = http.response(http.sendBinary(q)?)
        print(r.body)
        dest = heap(5)
        print(http.decodeInto(r.body, mut dest)?)
        print(http.encodeBytes(dest)?)
        tiny = [99]
        short = http.decodeInto(r.body, mut tiny)
        print(!short.ok && tiny[0] == 99)
        empty = heap(0)
        print(http.decodeInto("", mut empty)?)
        bad = http.send(q)
        print(!bad.ok)
        print(http.decode(http.encode("Faial 🌊")?)?)
        wrong = http.decode("YR==")
        print(!wrong.ok)
    } else if mode == "stream" {
        q.url = base + "/big"
        s = http.stream(q)?
        meta = http.response(http.streamHead(s)?)
        if meta.status != 200 || meta.body != "" { fail("unexpected stream headers") }
        if http.findHeader(meta.headers, "x-test")? != "yes" { fail("missing stream headers") }
        chunk = http.readChunk(s)?
        while chunk != "" {
            print(chunk)
            chunk = http.readChunk(s)?
        }
        reply = http.response(http.wait(s)?)
        print(reply.status)
        body = reply.body
        print(body.len)
    } else if mode == "invalid" {
        bad = http.addHeader("", "X-Test", "a\r\nX-Bad: 1")
        print(!bad.ok)
        q.headers = "Content-Length: 9"
        a = http.send(q)
        print(!a.ok)
        q.headers = "X: foo\nHost: foo"
        b = http.send(q)
        print(!b.ok)
        q.headers = ""
        q.options = http.options(0, 1000, 0, 0, 0)
        c = http.send(q)
        print(!c.ok)
        q.options = ""
        q.method = "GET / HTTP/1.1"
        d = http.send(q)
        print(!d.ok)
        q.method = "GET"
        q.url = "file:///missing"
        e = http.send(q)
        print(!e.ok)
        q.url = "http://user:pass@127.0.0.1/"
        f = http.send(q)
        print(!f.ok)
        forged = http.response("200\r\n")
        print(forged.status)
    } else if mode == "timeoutFile" {
        q.url = base + "/slowBody"
        q.options = http.options(1000, 120, 0, 0, 0)
        q.output = arg(3)
        timed = http.send(q)
        print(!timed.ok)
    } else if mode == "short" {
        q.session = http.session()?
        q.url = base + "/short"
        id = http.stream(q)?
        chunk = http.readChunk(id)
        while chunk.ok && chunk.value != "" {
            chunk = http.readChunk(id)
        }
        print(!chunk.ok)
        http.closeSession(q.session)?
    } else if mode == "poll" {
        q.url = base + "/slow"
        id = http.submit(q)?
        print(http.poll(id, 0)?)
        print(http.poll(id, 2000)?)
        print(http.statusCode(http.wait(id)?))
        q.output = arg(3)
        q.url = base + "/big"
        pending = http.submit(q)?
        print(http.poll(pending, 2000)?)
        http.cancel(pending)?
    } else if mode == "shrink" {
        q.url = base + "/shrink"
        q.options = http.options(1000, 4000, 2, 2, 5)
        first = http.send(q)?
        q.url = base + "/gzip"
        print(http.responseBody(http.send(q)?))
        print(http.statusCode(first))
        print(http.responseBody(first))
    } else if mode == "slots" {
        for i in 0..65 {
            id = http.submit(q)?
            http.cancel(id)?
            stale = http.cancel(id)
            if stale.ok { fail("handle reused") }
        }
        print("ok")
    } else {
        q.url = base + "/" + mode
        q.options = http.options(1000, 4000, 2, 2, 5)
        if mode == "slow" { q.options = http.options(100, 75, 0, 0, 0) }
        if mode == "post" { q.method = "POST" }
        if mode == "see" || mode == "preserve" {
            q.method = "POST"
            q.kind = "json"
            q.headers = http.addHeader("", "X-Name", "Vela")?
            q.body = "[123]"
        }
        if mode == "noFollow" { q.options = "" }
        result = http.send(q)
        if result.ok {
            r = http.response(result.value)
            print(r.status)
            print(r.body)
        } else {
            print("failed")
        }
    }
}
'''


class Peer(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def handle(self):
        try:
            super().handle()
        except ConnectionResetError:
            # Clients under test explicitly cancel or time out.
            pass

    def log_message(self, *args):
        pass

    def serve(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.server.requests.append((self.command, self.path, self.headers, data, self.client_address))
        code = 200
        headers = {}
        payload = data
        if self.path == "/error":
            code, payload = 422, b'{"error":"missing field"}'
        elif self.path == "/login":
            headers["Set-Cookie"] = "sid=one; HttpOnly; Path=/"
        elif self.path == "/cookie":
            payload = self.headers.get("Cookie", "empty").encode()
        elif self.path in ("/first", "/second"):
            # Sequential execution cannot pass this barrier, regardless of wait order.
            try:
                self.server.barrier.wait(timeout=3)
                payload = self.path.encode()
            except threading.BrokenBarrierError:
                code, payload = 409, b"sequential"
        elif self.path == "/big":
            payload = PAYLOAD
        elif self.path == "/slowBody":
            payload = b"partial file must never be published"
        elif self.path in ("/short", "/short-large"):
            self.close_connection = True
            headers["Connection"] = "close"
            payload = DENSE if self.path == "/short-large" else b"unexpected end"
        elif self.path in ("/see", "/preserve"):
            headers["Location"] = "/echo"
            code = 303 if self.path == "/see" else 307
        elif self.path == "/shrink":
            headers["Location"] = "/gzip"
            headers["X-Extra"] = "previous header must not affect the new body"
            code, payload = 302, DENSE
        elif self.path == "/expanded":
            headers["Content-Encoding"] = "gzip"
            payload = gzip.compress(DENSE)
        elif self.path == "/chunked":
            # The first chunk ends inside a multibyte character.
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for chunk in (DENSE[:2], DENSE[2:]):
                self.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n")
            self.wfile.write(b"0\r\n\r\n")
            return
        elif self.path == "/dense-nul":
            payload = DENSE + b"\x00" + DENSE
        elif self.path == "/dense-truncated":
            payload = DENSE[:-1]
        elif self.path == "/gzip":
            headers["Content-Encoding"] = "gzip"
            payload = gzip.compress(b"compressed")
        elif self.path in ("/redirect", "/noFollow", "/loop", "/foreign"):
            code, payload = 302, b"initial"
            headers["Location"] = {"/loop": "/loop", "/foreign": "http://127.0.0.1:1/"}.get(self.path, "/retry")
        elif self.path in ("/retry", "/post"):
            failures = sum(row[1] == self.path for row in self.server.requests)
            code, payload = (503, b"busy") if failures < 3 else (200, b"done")
        elif self.path == "/slow":
            time.sleep(.25)
        try:
            self.send_response(code)
            missing = {"/short": 1, "/short-large": 65536}.get(self.path, 0)
            self.send_header("Content-Length", str(len(payload) + missing))
            self.send_header("X-Test", "yes")
            for key, value in headers.items():
                self.send_header(key, value)
            self.end_headers()
            if self.path == "/slowBody":
                self.wfile.write(payload[:4])
                time.sleep(.35)
                payload = payload[4:]
            if self.command != "HEAD":
                self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            pass

    do_GET = do_HEAD = do_POST = do_DELETE = do_OPTIONS = do_PUT = do_PATCH = serve


class Examples(unittest.TestCase):
    def test_vela_to_vela(self):
        examples = Path(__file__).resolve().parents[1] / "examples"
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            for name in ("server", "client"):
                subprocess.run([VELA, "build", examples / (name + ".vel"), "-o", folder / name],
                               check=True, stdout=subprocess.PIPE, timeout=90)
            url_file = folder / "url"
            with subprocess.Popen([folder / "server", url_file], stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE) as server:
                try:
                    deadline = time.monotonic() + 5
                    url = ""
                    while server.poll() is None and time.monotonic() < deadline:
                        if url_file.exists():
                            url = url_file.read_text()
                            if url.endswith("/island"):
                                break
                        time.sleep(.01)
                    self.assertRegex(url, r"^http://127[.]0[.]0[.]1:[0-9]+/island$")
                    result = subprocess.check_output([folder / "client", url], timeout=10)
                    self.assertEqual(result.decode(), "Hello, São Miguel\n")
                    out, err = server.communicate(timeout=5)
                    self.assertEqual((server.returncode, out.decode(), err), (0, url + "\n", b""))
                finally:
                    if server.poll() is None:
                        server.kill()


class Client(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.source = Path(temp.name) / "main.vel"
        cls.source.write_text(PROGRAM)
        cls.exe = cls.source.with_suffix("")
        subprocess.run([VELA, "build", cls.source, "-o", cls.exe],
                       capture_output=False, check=True, timeout=90)

    def setUp(self):
        self.peer = ThreadingHTTPServer(("127.0.0.1", 0), Peer)
        self.peer.requests = []
        self.peer.barrier = threading.Barrier(2)
        self.addCleanup(self.peer.server_close)
        thread = threading.Thread(target=self.peer.serve_forever, args=(.01,), daemon=True)
        thread.start()
        self.addCleanup(thread.join, 3)
        self.addCleanup(self.peer.shutdown)

    def invoke(self, mode, *args):
        base = "http://%s:%d" % self.peer.server_address
        result = subprocess.run([self.exe, base, mode, *args], capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.decode().splitlines()

    def test_poll_and_discard_completed_download(self):
        with tempfile.TemporaryDirectory() as work:
            dest = Path(work) / "existing"
            dest.write_text("unchanged")
            self.assertEqual(self.invoke("poll", dest), ["0", "1", "200", "1"])
            self.assertEqual(dest.read_text(), "unchanged")
            self.assertEqual(self.invoke("timeoutFile", dest), ["true"])
            self.assertEqual(dest.read_text(), "unchanged")
            self.assertEqual(list(dest.parent.iterdir()), [dest])

    def test_body_semantics_across_redirects(self):
        for mode, verb, payload in [("see", "GET", b""), ("preserve", "POST", b"[123]")]:
            with self.subTest(mode=mode):
                self.assertEqual(self.invoke(mode), ["200", payload.decode()])
                method, path, headers, body, _ = self.peer.requests[-1]
                self.assertEqual((method, path, body), (verb, "/echo", payload))
                self.assertEqual("Content-Type" in headers, verb == "POST")
                self.assertEqual(headers["X-Name"], "Vela")

    def test_failed_stream_releases_session(self):
        self.assertEqual(self.invoke("short"), ["true"])

    def test_api_methods(self):
        for verb in ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"]:
            with self.subTest(verb=verb):
                data = "" if verb in ("GET", "HEAD", "OPTIONS") else "Pico 🌊"
                self.assertEqual(self.invoke("method", verb), ["200", "yes", data])
                actual, _, headers, payload, _ = self.peer.requests[-1]
                self.assertEqual(actual, verb)
                self.assertEqual(headers["X-Name"], "Vela")
                self.assertEqual(headers["Authorization"], "Bearer testing")
                self.assertEqual(payload, data.encode())

    def test_non_success_status_and_basic_auth(self):
        self.assertEqual(self.invoke("error"), ["422", "missing field", "yes", "true"])
        self.assertEqual(self.peer.requests[0][2]["Authorization"], "Basic YW5hOmE6Yg==")

    def test_json_and_compression(self):
        self.assertEqual(self.invoke("json"), ["Açores", "true"])
        self.assertEqual(len(self.peer.requests), 1)
        self.assertEqual(self.peer.requests[0][2]["Content-Type"], "application/json")
        self.assertEqual(self.invoke("gzip"), ["200", "compressed"])

    def test_buffered_response_size_and_text_validation(self):
        self.assertEqual(self.invoke("shrink"), ["compressed", "200", "compressed"])
        for mode in ("expanded", "chunked"):
            with self.subTest(mode=mode):
                self.assertEqual(self.invoke(mode), ["200", DENSE.decode()])
        for mode in ("dense-nul", "dense-truncated"):
            with self.subTest(mode=mode):
                self.assertEqual(self.invoke(mode), ["failed"])

    def test_buffered_ownership_and_premature_eof(self):
        self.assertEqual(self.invoke("retained"), [str(len(PAYLOAD))])
        self.assertEqual(self.invoke("short-large"), ["failed"])

    def test_cookie_and_connection_lifetimes(self):
        self.assertEqual(self.invoke("sessions"), ["sid=one", "empty", "empty", "true", "empty", "true"])
        self.assertEqual(len({r[-1] for r in self.peer.requests}), 1)

    def test_actual_concurrency(self):
        self.assertEqual(self.invoke("parallel"), ["/second", "/first", "true"])

    def test_binary_and_streaming(self):
        self.assertEqual(self.invoke("binary"), ["AP8BAH8=", "5", "AP8BAH8=", "true", "0", "true", "Faial 🌊", "true"])
        self.assertEqual(self.peer.requests[0][3], bytes([0, 255, 1, 0, 127]))
        chunks = self.invoke("stream")
        self.assertEqual(chunks[-2:], ["200", "0"])
        self.assertGreater(len(chunks), 3)
        self.assertTrue(b"".join(base64.b64decode(c, validate=True) for c in chunks[:-2]) == PAYLOAD)

    def test_policy(self):
        self.assertEqual(self.invoke("redirect"), ["200", "done"])
        self.assertEqual([r[1] for r in self.peer.requests], ["/redirect"] + ["/retry"] * 3)
        self.assertEqual(self.invoke("noFollow"), ["302", "initial"])
        self.assertEqual(self.invoke("loop"), ["302", "initial"])
        self.assertEqual(self.invoke("foreign"), ["failed"])
        self.assertEqual(self.invoke("post"), ["503", "busy"])
        self.assertEqual(self.invoke("slow"), ["failed"])
        self.assertEqual(sum(r[1] == "/post" for r in self.peer.requests), 1)
        self.assertEqual(sum(r[1] == "/loop" for r in self.peer.requests), 3)

    def test_invalid_inputs_and_cancel(self):
        self.assertEqual(self.invoke("invalid"), ["true"] * 7 + ["0"])
        self.assertEqual(self.invoke("slots"), ["ok"])
        self.assertEqual(self.peer.requests, [])

    def test_byte_borrows(self):
        for body, code in [
            ('fn main() { b = heap(1)\nhttp.decodeInto("YQ==", b)? }', "borrow_mode"),
            ('fn f(b: u8[]) -> Result { return http.decodeInto("", mut b) }', "read_only"),
            ('fn main() { a = array(1)\nhttp.decodeInto("", mut a)? }', "type_mismatch"),
            ('fn main() { b = heap(1)\nc = move b\nhttp.decodeInto("", mut b)? }', "use_after_move"),
        ]:
            with self.subTest(code=code):
                source = self.source.with_name("invalid.vel")
                source.write_text("import http\n" + body)
                check = subprocess.run([VELA, "check", source, "--json"], capture_output=True)
                self.assertEqual(check.returncode, 1)
                self.assertEqual(json.loads(check.stdout)["code"], code, check.stdout)

    def test_checked_interface_is_offline(self):
        data = json.loads(subprocess.check_output([VELA, "map", self.source, "--json"]))
        symbols = {x["name"]: x for x in data["symbols"]}
        self.assertIn("http.send", symbols["main"]["calls"])
        self.assertEqual(symbols["http.Request"]["file"], "@std/http.vel")
        self.assertEqual(symbols["http.Response"]["fields"][0]["name"], "status")
        self.assertEqual(self.peer.requests, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
