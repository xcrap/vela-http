"""Independent TLS 1.3 + HTTP/2 peers. Needs Go 1.16+ and OpenSSL, no modules."""
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import time
import unittest

import client_mux
import modern


PROGRAM = client_mux.PROGRAM + r"""
fn handle(req: string) -> Result {
    if http.protocol(req)? != "HTTP/2" { return failure("wrong protocol") }
    if http.target(req)? == "/0" && http.method(req)? == "GET" {
        http.start(req, 200, "")?
        http.chunk(req, "0")?
        if readFile("release")? != "ok" { return failure("missing sibling") }
        http.chunk(req, "-ok")?
        return http.finish(req)
    }
    if http.target(req)? != "/1" || http.method(req)? != "POST" { return failure("wrong request") }
    body = http.body(req)?
    if body.len != 96000 { return failure("wrong body") }
    writeFile("release", "ok")?
    return http.respond(req, 200, "", body)
}

fn main() {
    if arg(1) != "" {
        multiplex("https://127.0.0.1:" + arg(1) + "/", "HTTP/2", "ca.pem", "muxstream")?
        return
    }
    server = http.listenTls("127.0.0.1", 0, "server.pem", "server.key")?
    writeFile("port", http.port(server)?)?
    http.run(server, 2, 2, handle)?
}
"""


class GoInterop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        go, openssl = shutil.which("go"), shutil.which("openssl")
        if not go or not openssl:
            raise unittest.SkipTest("requires Go and OpenSSL")
        env = dict(os.environ, GO111MODULE="off", GOPROXY="off", GOTOOLCHAIN="local", CGO_ENABLED="0")
        version = subprocess.run([go, "version"], env=env, capture_output=True, timeout=10)
        if not version.stdout.startswith(b"go version go"):
            raise unittest.SkipTest("go on PATH is not a Go compiler")
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = Path(temp.name)
        cls.go = cls.work / "peer"
        cls.vela = cls.work / "app"
        modern.certificates(openssl, cls.work)
        subprocess.run([go, "build", "-o", cls.go, Path(__file__).with_name("go_peer.go").resolve()],
                       cwd=cls.work, env=env, check=True, timeout=180)
        source = cls.work / "app.vel"
        source.write_text(PROGRAM)
        subprocess.run([modern.ROOT / "vela", "build", source, "-o", cls.vela], check=True, timeout=300)

    def exercise(self, server, client):
        port = self.work / "port"
        port.unlink(missing_ok=True)
        with subprocess.Popen([server], cwd=self.work, start_new_session=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                end = time.monotonic() + 10
                while not port.exists() or not port.stat().st_size:
                    if proc.poll() is not None:
                        self.fail(proc.stderr.read())
                    if time.monotonic() >= end:
                        self.fail("server never announced its port")
                    time.sleep(.01)
                result = subprocess.run([client, str(int(port.read_text()))], cwd=self.work,
                                        capture_output=True, timeout=25)
                self.assertEqual(result.returncode, 0, result.stderr)
                output, err = proc.communicate(timeout=10)
                self.assertEqual((proc.returncode, output), (0, b""), err)
            finally:
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGKILL)

    def test_vela_server(self):
        os.mkfifo(self.work / "release", 0o600)
        self.exercise(self.vela, self.go)

    def test_vela_client(self):
        self.exercise(self.go, self.vela)


if __name__ == "__main__":
    unittest.main(verbosity=2)
