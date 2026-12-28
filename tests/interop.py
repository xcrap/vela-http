"""Loopback HTTP semantics and concurrent curl clients. No throughput measurements."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import os
from pathlib import Path
import runpy
import selectors
import signal
import subprocess
import tempfile
import time
import unittest

modern = runpy.run_path(str(Path(__file__).with_name("modern.py")))
ROOT = modern["ROOT"]
FLAGS = {"1.1": "--http1.1", "2": "--http2", "3": "--http3-only"}
DATA = bytes(range(256)) * 4101 + b"\x00\xff"
PROGRAM = r'''
import http

fn serve(req: string) -> Result {
    target = http.target(req)?
    if target == "/stop" {
        http.shutdown(req)?
        return http.respond(req, 200, "", "stopped")
    }
    if http.protocol(req)? != http.header(req, "X-Expected")? {
        return http.respond(req, 409, "", "wrong protocol")
    }
    if target == "/hold" {
        writeFile(arg(5) + ".entered", "yes")?
        writeFile(arg(5), "release")?
        writeFile(arg(5) + ".released", "yes")?
        return http.respond(req, 200, "", "first")
    }
    if target == "/waiting" {
        released = readFile(arg(5) + ".released")
        if !released.ok { return http.respond(req, 409, "", "overlap") }
        return http.respond(req, 200, "", "next")
    }
    // A GET and HEAD must enter handlers together to open both ends of this pipe.
    if target == "/read" { readFile(arg(5))? }
    if target == "/write" { writeFile(arg(5), "ready")? }
    return http.serveFile(req, arg(4), "application/octet-stream")
}

fn main() {
    listener = http.listenTls("", 0, arg(2), arg(3))?
    writeFile(arg(1), http.port(listener)?)?
    workers = 16
    if arg(6) == "single" { workers = 1 }
    http.run(listener, workers, 0, serve)?
}
'''


class Interop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.curl, cls.http3 = modern["find_curl"]()
        openssl = next(modern["tools"]("openssl"), None)
        if not cls.curl or not openssl:
            raise unittest.SkipTest("requires OpenSSL and curl with TLS and HTTP/2")
        help_text = subprocess.check_output([cls.curl, "--disable", "--help", "all"], timeout=5)
        cls.single = b"--parallel-max-host" in help_text
        (ROOT / ".build").mkdir(exist_ok=True)
        temp = tempfile.TemporaryDirectory(dir=ROOT / ".build")
        cls.addClassCleanup(temp.cleanup)
        d = cls.work = Path(temp.name)
        modern["certificates"](openssl, d)
        (d / "asset").write_bytes(DATA)
        (d / "server.vel").write_text(PROGRAM)
        os.mkfifo(d / "gate", 0o600)
        subprocess.run([ROOT / "vela", "build", d / "server.vel", "-o", d / "server"],
                       check=True, timeout=300)
        cls.server = subprocess.Popen([d / "server", d / "port", d / "server.pem", d / "server.key",
                                       d / "asset", d / "gate"])
        cls.addClassCleanup(cls.stop)
        deadline = time.monotonic() + 10
        while not (d / "port").exists() or not (d / "port").stat().st_size:
            if cls.server.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError("loopback TLS server failed to start")
            time.sleep(.01)
        cls.url = "https://127.0.0.1:" + (d / "port").read_text()

    @classmethod
    def stop(cls):
        try:
            if hasattr(cls, "url"):
                subprocess.run([cls.curl, "--disable", *cls.options("1.1"), "-f", cls.url + "/stop"],
                               check=True, stdout=subprocess.PIPE, timeout=12)
                if cls.server.wait(timeout=12):
                    raise RuntimeError("loopback TLS server failed to exit cleanly")
        finally:
            if cls.server.poll() is None:
                cls.server.kill()
                cls.server.wait()

    @classmethod
    def options(cls, version):
        return ["--silent", "--show-error", "--noproxy", "*", "--max-time", "10",
                FLAGS[version], "--cacert", cls.work / "ca.pem", "-H", "X-Expected: HTTP/" + version]

    def exercise(self, version):
        def request(code, expected=b"", *fields, head=False):
            with tempfile.TemporaryDirectory(dir=self.work) as tmp:
                headers, body = Path(tmp) / "headers", Path(tmp) / "body"
                body.touch()  # curl leaves a 304 destination untouched.
                cmd = [self.curl, "--disable", *self.options(version), "-D", headers, "-o", body,
                       "-w", "%{http_version} %{http_code} %{size_download}", self.url + "/asset"]
                if head:
                    cmd.append("--head")
                for field in fields:
                    cmd.extend(["-H", field])
                r = subprocess.run(cmd, capture_output=True, timeout=12, text=True)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertEqual(r.stdout, f"{version} {code} {len(expected)}", fields)
                # With --head curl writes the header section to the output file.
                if not head:
                    self.assertTrue(body.read_bytes() == expected, fields)
                return {k.lower(): v.strip() for line in headers.read_text().splitlines()
                        if ":" in line for k, v in [line.split(":", 1)]}

        full = request(200, DATA)
        tag, date = full["etag"], full["last-modified"]
        self.assertEqual(full["accept-ranges"], "bytes")
        self.assertEqual(request(200, head=True)["content-length"], str(len(DATA)))
        for head in (False, True):
            self.assertEqual(request(304, b"", "If-None-Match: W/" + tag, head=head)["etag"], tag)
        request(304, b"", "If-Modified-Since: " + date)
        request(412, b"", "If-Match: W/" + tag)
        request(200, DATA, 'If-None-Match: "stale"', "If-Modified-Since: " + date)
        request(200, DATA, 'If-Range: "stale"', "Range: bytes=2-5")
        part = request(206, DATA[7:259], "Range: bytes=7-258", "If-Range: " + tag)
        self.assertEqual(part["content-range"], f"bytes 7-258/{len(DATA)}")
        request(206, DATA[-17:], "Range: bytes=-17")
        bad = request(416, b"", f"Range: bytes={len(DATA)}-")
        self.assertEqual(bad["content-range"], f"bytes */{len(DATA)}")

    def test_http11(self):
        self.exercise("1.1")

    def test_http2(self):
        self.exercise("2")

    def test_http3(self):
        if not self.http3:
            self.skipTest("curl lacks HTTP/3")
        self.exercise("3")

    def batch(self, version, sequence, gate=False, count=4):
        with tempfile.TemporaryDirectory(dir=self.work) as tmp:
            cmd = [self.curl, "--disable", "--parallel", "--parallel-max", str(count)]
            multiplex = self.single and version != "1.1"
            if multiplex:
                cmd.extend(["--parallel-max-host", "1"])
            offset = sequence * 53 % (len(DATA) - 1024)
            for i in range(count):
                if i:
                    cmd.append("--next")
                target = ("/read", "/write")[i] if gate and i < 2 else "/asset"
                cmd.extend([*self.options(version), "-o", Path(tmp) / str(i), "-w",
                            f"{i} %{{http_version}} %{{http_code}} %{{size_download}} %{{local_port}}\n",
                            self.url + target])
                if i % 2:
                    cmd.append("--head")
                else:
                    cmd.extend(["--range", f"{offset+i}-{offset+i+511}"])
            result = subprocess.run(cmd, text=True, capture_output=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr)
            rows = sorted(line.split() for line in result.stdout.splitlines())
            self.assertEqual(len(rows), count, result.stdout)
            # Older curl can multiplex without --parallel-max-host. Require
            # the same client port for every request in the gate test.
            if multiplex or gate:
                self.assertEqual(len({row[-1] for row in rows}), 1, rows)
                self.assertGreater(int(rows[0][-1]), 0, rows)
            for i, row in enumerate(rows):
                expected = ["200", "0"] if i % 2 else ["206", "512"]
                self.assertEqual(row[:-1], [str(i), version, *expected])
                data = (Path(tmp) / str(i)).read_bytes()
                if i % 2:
                    self.assertIn(f"content-length: {len(DATA)}".encode(), data.lower().splitlines())
                else:
                    self.assertEqual(data, DATA[offset+i:offset+i+512])

    def test_multiplexed_get_and_head(self):
        for version in (["2", "3"] if self.http3 else ["2"]):
            with self.subTest(version=version):
                self.batch(version, 0, gate=True)

    def test_eight_http3_streams(self):
        if not self.http3:
            self.skipTest("curl lacks HTTP/3")
        self.batch("3", 1, gate=True, count=8)

    def test_one_worker_across_quic_and_tcp(self):
        if not self.http3:
            self.skipTest("curl lacks HTTP/3")
        for first in ("3", "1.1"):
            with self.subTest(first=first), tempfile.TemporaryDirectory(dir=self.work) as tmp:
                self.one_worker(Path(tmp), first)

    def one_worker(self, tmp, first):
        # A handler blocks on the FIFO until the test opens its read end.
        # Both waiting peers must still receive 100 Continue before then.
        os.mkfifo(tmp / "gate", 0o600)
        with ExitStack() as cleanup:
            def start(cmd):
                proc = cleanup.enter_context(subprocess.Popen(
                    cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True))
                # On assertion failure a handler can still be in open(2)
                # on the FIFO. Clean up the entire private process group.
                def stop():
                    if proc.poll() is None:
                        try:
                            os.killpg(proc.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                cleanup.callback(stop)
                return proc

            def marker(name):
                path = tmp / name
                deadline = time.monotonic() + 5
                while not path.exists() or not path.stat().st_size:
                    self.assertIsNone(server.poll())
                    self.assertLess(time.monotonic(), deadline, name)
                    time.sleep(.01)
                return path.read_text()

            d = self.work
            server = start([d / "server", tmp / "port", d / "server.pem", d / "server.key",
                            d / "asset", tmp / "gate", "single"])
            url = "https://127.0.0.1:" + marker("port")

            def curl(version, path, *options):
                return [self.curl, "--disable", *self.options(version), *options, url + path]

            held = start(curl(first, "/hold", "--fail"))
            self.assertEqual(marker("gate.entered"), "yes")
            waiting = []
            for version in ("3", "1.1"):
                proc = start(curl(version, "/waiting", "--dump-header", "-", "--no-buffer",
                                  "--expect100-timeout", "6", "-H", "Expect: 100-continue", "-d", "x"))
                waiting.append(proc)
                with selectors.DefaultSelector() as selector:
                    selector.register(proc.stdout, selectors.EVENT_READ)
                    received = b""
                    while b"\r\n\r\n" not in received:
                        self.assertTrue(selector.select(4), version)
                        part = os.read(proc.stdout.fileno(), 4096)
                        self.assertTrue(part, received)
                        received += part
                self.assertTrue(received.startswith(f"HTTP/{version} 100".encode()), received)
            # A separate rejected request proves the supervisor still makes
            # progress while the two uploads are queued for the same worker.
            probe = curl("3", "/probe", "-H", "Expect: other", "-d", "x", "-o", os.devnull,
                         "--write-out", "%{http_code}")
            self.assertEqual(subprocess.check_output(probe, timeout=12), b"417")
            for proc in [held, *waiting]:
                self.assertIsNone(proc.poll())
            fd = os.open(tmp / "gate", os.O_RDONLY | os.O_NONBLOCK)
            cleanup.callback(os.close, fd)
            for proc in [held, *waiting]:
                output, err = proc.communicate(timeout=10)
                self.assertEqual(proc.returncode, 0, err)
                self.assertTrue(output.endswith(b"first" if proc is held else b"next"), output)
            self.assertEqual(subprocess.check_output(curl("1.1", "/stop"), timeout=12), b"stopped")
            self.assertEqual(server.wait(timeout=12), 0)

    def test_concurrent_clients(self):
        clients = int(os.getenv("VELA_HTTP_CLIENTS", "3"))
        rounds = int(os.getenv("VELA_HTTP_ROUNDS", "2"))
        # Four transfers per client must fit the listener's 32 request slots.
        if not (1 <= clients <= 8 and 1 <= rounds <= 100):
            self.fail("expected 1–8 clients and 1–100 rounds")
        with ThreadPoolExecutor(max_workers=clients) as workers:
            for version in (["1.1", "2", "3"] if self.http3 else ["1.1", "2"]):
                with self.subTest(version=version):
                    list(workers.map(lambda i: self.batch(version, i), range(clients * rounds)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
