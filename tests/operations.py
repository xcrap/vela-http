"""Observe recovery and graceful shutdown on a real concurrent listener."""
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest

# This directory also contains http.py.
if Path(sys.path[0]).resolve() == Path(__file__).resolve().parent:
    sys.path.pop(0)
import http.client

ROOT = Path(__file__).resolve().parents[3]
PROGRAM = r'''
import http

fn serve(req: string) -> Result {
    path = http.target(req)?
    if path == "/stream" || path == "/exit" {
        http.start(req, 200, "")?
        first = http.bodyChunk(req)?
        http.chunkBytes(req, first)?
        tail = http.bodyChunk(req)?
        // Exit without returning a Result or the normal worker report.
        if path == "/exit" { fail("controlled worker exit") }
        http.chunkBytes(req, tail)?
        return http.finish(req)
    }
    if path == "/stop" { http.shutdown(req)? }
    return http.respond(req, 200, "", http.metrics(req)?)
}

fn main() {
    workers = 1
    if arg(1) == "pair" { workers = 2 }
    server = http.listenConcurrent("127.0.0.1", 0)?
    http.maxConnections(server, workers)?
    http.streaming(server, true)?
    http.readTimeout(server, 15000)?
    http.drainTimeout(server, 15000)?
    writeFile(arg(2), http.port(server)?)?
    http.run(server, workers, 0, serve)?
}
'''


class Operations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        work = tempfile.TemporaryDirectory()
        cls.addClassCleanup(work.cleanup)
        source = Path(work.name) / "main.vel"
        source.write_text(PROGRAM)
        cls.binary = source.with_name("server")
        compiler = ROOT / "vela"
        subprocess.run([compiler, "build", source, "-o", cls.binary], check=True, timeout=300)
        metrics = ROOT / "packages/vela-http/examples/metrics/main.vel"
        cls.exporter = source.with_name("metrics")
        subprocess.run([compiler, "build", metrics, "-o", cls.exporter], check=True, timeout=300)

    def start(self, mode):
        # A file marker works even when the host buffers stdout in a pipe.
        port = self.binary.with_name("port")
        port.unlink(missing_ok=True)
        self.proc = subprocess.Popen([self.binary, mode, port], stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE)
        self.addCleanup(self.cleanup_server)
        deadline = time.monotonic() + 15
        while not port.exists() or not port.stat().st_size:
            if self.proc.poll() is not None:
                self.fail(self.proc.stderr.read())
            self.assertLess(time.monotonic(), deadline, "no listener port")
            time.sleep(.01)
        self.address = ("127.0.0.1", int(port.read_text()))

    def cleanup_server(self):
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.communicate(timeout=10)

    def stopped(self, failures=0):
        out, err = self.proc.communicate(timeout=10)
        self.assertEqual((self.proc.returncode, out), (0, b""), err)
        self.assertEqual(err.splitlines(), [b"controlled worker exit"] * failures)

    def connect(self):
        conn = socket.create_connection(self.address, timeout=8)
        self.addCleanup(conn.close)
        return conn

    def response(self, conn):
        reply = http.client.HTTPResponse(conn)
        self.addCleanup(reply.close)
        reply.begin()
        return reply

    def stats(self, conn, path="/stats"):
        conn.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
        reply = self.response(conn)
        self.assertEqual(reply.status, 200)
        return json.loads(reply.read())

    def hold(self, conn, path):
        # Withhold the final byte until the handler echoes the first. The
        # echo is a barrier: the worker is live and occupies its slot.
        conn.sendall(f"POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\na".encode())
        reply = self.response(conn)
        self.assertEqual((reply.status, reply.chunked, reply.read(1)), (200, True, b"a"))
        return reply

    def test_metrics_snapshot(self):
        self.start("single")
        with self.connect() as conn:
            sample = self.stats(conn, "/stop")
        self.stopped()
        with tempfile.TemporaryDirectory() as work:
            snapshot = Path(work) / "snapshot.json"
            snapshot.write_text(json.dumps(sample))
            lines = subprocess.check_output([self.exporter, snapshot], text=True, timeout=5).splitlines()
            self.assertEqual(len(lines), 14)
            for key, value in sample.items():
                gauge = key in ("active", "connections")
                name = "vela_http_" + key + ("" if gauge else "_total")
                self.assertIn(f"# TYPE {name} " + ("gauge" if gauge else "counter"), lines)
                self.assertIn(f"{name} {value}", lines)
            for bad in [None, -1, 0.1, "1", 2**64]:
                with self.subTest(errors=bad):
                    snapshot.write_text(json.dumps(dict(sample, errors=bad)))
                    result = subprocess.run([self.exporter, snapshot], capture_output=True, timeout=5)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(result.stdout, b"")

    def test_worker_exit_releases_the_only_slot(self):
        self.start("single")
        conn = self.connect()
        for exits in range(3):
            # Each healthy request reuses its connection for a second
            # dispatch. A dead worker must be counted exactly once.
            self.assertEqual(self.stats(conn), {
                "connections": 1, "accepted": exits + 1, "requests": 2 * exits + 1,
                "active": 1, "rejected": exits, "timeouts": 0, "errors": exits,
            })
            if exits == 2:
                break
            reply = self.hold(conn, "/exit")
            with self.connect() as excess:
                self.assertEqual(excess.recv(1), b"")
            conn.sendall(b"b")
            with self.assertRaises(http.client.IncompleteRead) as truncated:
                reply.read()
            self.assertEqual(truncated.exception.partial, b"")
            conn.close()
            conn = self.connect()
        self.stats(conn, "/stop")
        self.stopped(failures=2)

    def test_drain_refuses_new_work_but_finishes_the_stream(self):
        self.start("pair")
        conn = self.connect()
        reply = self.hold(conn, "/stream")
        with self.connect() as control:
            self.assertEqual(self.stats(control, "/stop"), {
                "connections": 2, "accepted": 2, "requests": 2, "active": 2,
                "rejected": 0, "timeouts": 0, "errors": 0,
            })
            # The supervisor closes its descriptor after receiving the
            # worker's shutdown flag. Wait for EOF before probing admission.
            self.assertEqual(control.recv(1), b"")
        with self.connect() as late:
            unavailable = self.response(late)
            self.assertEqual((unavailable.status, unavailable.read()), (503, b""))
        conn.sendall(b"b")
        self.assertEqual(reply.read(), b"b")
        conn.close()
        self.stopped()


if __name__ == "__main__":
    unittest.main(verbosity=2)
