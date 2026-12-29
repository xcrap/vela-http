"""Loopback HTTP/3 resumption through the regular import http API."""
from contextlib import contextmanager
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[3]
PROGRAM = r'''
import http

fn echo(req: string) -> Result {
    path = http.target(req)?
    if path == "/handler" {
        if http.quicEarlyAccepted(req) { return http.respond(req, 200, "", "GET /handler") }
        return http.respond(req, 200, "", "missing early data flag")
    }
    if path == "/" && http.quicEarlyAccepted(req) && arg(2) == "handler" {
        return http.respond(req, 200, "", "unexpected early data flag")
    }
    if path == "/later" || path == "/pollLater" {
        done = readFile("seen" + path + ".txt")
        if !done.ok {
            writeFile("seen" + path + ".txt", "retry")?
            return http.respond(req, 425, "", "too early")
        }
    }
    return http.respond(req, 200, "", http.method(req)? + " " + path)
}

fn main() {
    if arg(1) == "grant" {
        s = http.slotNew(1)
        http.slotPut(s, 1, arg(2))
        http.slotSet(s, 31, 11)
        if http.hqPermit(s, 10) != 0 || http.hqPermit(s, 10) != 1 { fail("delayed ticket reply consumed a grant") }
        return
    }
    if arg(1) == "server" {
        server = http.listenTls("127.0.0.1", 0, "test.pem", "test.key")?
        if arg(2) != "disabled" { http.quicEarlyData(server, true)? }
        if arg(2) == "retry" { http.quicRetry(server, true)? }
        writeFile("port", http.port(server)?)?
        if arg(2) == "shrink" { http.run(server, 2, 2, echo)? }
        else { http.run(server, 2, 0, echo)? }
        return
    }
    http.defaultTrust("test.pem")?
    if arg(1) == "status" { http.revocation("advertised", "")? }
    jar = http.session()?
    if arg(1) != "disabled" { http.quicEarlyData(jar, true)? }
    for i in 0..2 {
        target = "/"
        method = "GET"
        port = arg(2)
        if i == 1 {
            if arg(1) == "later" || arg(1) == "pollLater" { target = "/" + arg(1) }
            if arg(1) == "handler" { target = "/handler" }
            if arg(1) == "query" { target = "/?token=redacted" }
            if arg(1) == "post" { method = "POST" }
            if arg(1) == "clear" { http.clearCookies(jar)? }
            if arg(1) == "other" { port = arg(3) }
        }
        q = http.request(method, "https://127.0.0.1:" + port + target)
        q.session = jar
        if i == 1 && arg(1) == "field" { q.headers = "Authorization: test" }
        q.options = http.version(http.options(2000, 5000, 0, 0, 0), "HTTP/3")?
        job = http.submit(q)?
        if arg(1) == "worker" || arg(1) == "pollLater" { http.poll(job, 5000)? }
        response = http.response(http.wait(job)?)
        if response.body != method + " " + target { fail("unexpected response") }
        if http.quicEarlyAccepted(jar) { print("early") }
        else { print("regular") }
    }
    http.closeSession(jar)?
}
'''


class Early(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = work = Path(temp.name)
        (work / "test.cnf").write_text("""[req]
distinguished_name=dn
[dn]
[leaf]
subjectAltName=IP:127.0.0.1
keyUsage=critical,digitalSignature
basicConstraints=critical,CA:FALSE
""")
        subprocess.run(["openssl", "req", "-new", "-nodes", "-x509", "-newkey", "ec",
                        "-pkeyopt", "ec_paramgen_curve:prime256v1", "-keyout", "test.key",
                        "-out", "test.pem", "-days", "1", "-subj", "/CN=localhost",
                        "-extensions", "leaf", "-config", "test.cnf"], cwd=work, check=True,
                       capture_output=True, env=dict(os.environ, OPENSSL_CONF="test.cnf"))
        (work / "early.vel").write_text(PROGRAM)
        cls.app = work / "early"
        subprocess.run([ROOT / "vela", "build", work / "early.vel", "-o", cls.app], check=True)

    @contextmanager
    def server(self, mode="normal"):
        path = self.work / "port"
        path.unlink(missing_ok=True)
        with subprocess.Popen([self.app, "server", mode], cwd=self.work) as peer:
            try:
                until = time.monotonic() + 6
                while not path.exists() or not path.read_text():
                    self.assertIsNone(peer.poll())
                    self.assertLess(time.monotonic(), until)
                    time.sleep(.01)
                yield path.read_text()
            finally:
                if peer.poll() is None:
                    peer.kill()

    def exchange(self, port, mode, accepted=False, second=""):
        got = subprocess.run([self.app, mode, port, second], cwd=self.work, capture_output=True,
                             text=True, timeout=14)
        self.assertEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertEqual(got.stdout.splitlines(), ["regular", "early" if accepted else "regular"])

    def test_handler_sees_admitted_early_request(self):
        with self.server("handler") as port:
            self.exchange(port, "handler", True)

    def test_direct_and_polled(self):
        with self.server() as port:
            for mode in ("direct", "worker"):
                with self.subTest(mode=mode):
                    self.exchange(port, mode, True)

    def test_no_replay_of_credentials_query_or_body_methods(self):
        with self.server() as port:
            for mode in ("query", "field", "post", "clear", "disabled"):
                with self.subTest(mode=mode):
                    self.exchange(port, mode)

    def test_too_early_retries_without_early_data(self):
        (self.work / "seen").mkdir(exist_ok=True)
        with self.server() as port:
            for mode in ("later", "pollLater"):
                with self.subTest(mode=mode):
                    self.exchange(port, mode)
                    self.assertTrue((self.work / "seen" / (mode + ".txt")).exists())

    def test_late_ticket_reply_does_not_consume_handler_grant(self):
        for late in (bytes(1), bytes(512)):
            tx, rx = socket.socketpair(type=socket.SOCK_DGRAM)
            with self.subTest(size=len(late)), tx, rx:
                tx.send(late)
                tx.send(bytes([1]))
                subprocess.run([self.app, "grant", str(rx.fileno())], cwd=self.work,
                               pass_fds=(rx.fileno(),), check=True, timeout=5)

    def test_different_authority(self):
        with self.server() as first, self.server() as second:
            self.exchange(first, "other", second=second)

    def test_revocation_policy_forces_fresh_certificate(self):
        with self.server() as port:
            self.exchange(port, "status")

    def test_regular_fallback(self):
        for mode in ("disabled", "shrink", "retry"):
            with self.subTest(mode=mode), self.server(mode) as port:
                self.exchange(port, "direct")


if __name__ == "__main__":
    unittest.main()
