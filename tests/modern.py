"""Loopback interop for concurrent Vela handlers over TCP, TLS and QUIC."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import runpy
import select
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[3]
LOCAL = "127.0.0.1"
PROGRAM = r'''
import http
import scan

// User handlers may share a name with a system symbol.
fn pthread_create(req: string) -> Result {
    target = http.target(req)?
    protocol = http.protocol(req)?
    fields = http.addHeader("", "X-Protocol", protocol)?
    if target == "/qpack" {
        fields = http.addHeader(fields, "Content-Type", "application/x-vela")?
    }
    if target == "/error" {
        return failure("private handler details")
    }
    if target == "/rotation" {
        return http.respond(req, 200, "", readFile(arg(1) + ".large")?)
    }
    if target == "/binary" {
        invalid = http.body(req)
        if invalid.ok { return failure("accepted binary data as text") }
        return http.respond64(req, 201, fields, http.body64(req)?)
    }
    if target == "/trailers" {
        if http.header(req, "X-End")? != "" { return failure("trailer in main fields") }
        end = http.findHeader(http.trailers(req)?, "X-End")?
        return http.respond(req, 200, fields, http.body(req)? + "-" + end)
    }
    if target == "/chunks" {
        http.start(req, 200, fields)?
        http.chunk(req, "São")?
        http.chunk64(req, "AP8=")?
        http.chunk(req, " Miguel")?
        return http.finish(req)
    }
    if target == "/abort" || target == "/unfinished" {
        http.start(req, 200, fields)?
        http.chunk(req, "partial")?
        // Wait until the test client has received the start of the response.
        readFile(arg(1) + ".release")?
        if target == "/abort" { return failure("private handler details") }
        return success("")
    }
    if target == "/chat" {
        ws = http.wsUpgrade(req, 5000)?
        message = http.wsRead(ws)?
        http.wsSend(ws, protocol + " " + message)?
        return http.wsClose(ws, 1000, "done")
    }
    if target == "/first" {
        writeFile(arg(1) + ".entered", "yes")?
        // Reading the named pipe blocks until a second handler writes it.
        if readFile(arg(1) + ".release")? != "yes" { return failure("missing signal") }
        return http.respond(req, 200, fields, "first")
    }
    if target == "/second" {
        writeFile(arg(1) + ".release", "yes")?
        return http.respond(req, 200, fields, "second")
    }
    if target == "/nested" {
        // Fill this invocation's session table, issue a client request to
        // another worker, and leave the sessions for the handler cleanup.
        q = http.request("GET", "http://127.0.0.1:" + readFile(arg(1))? + "/child")
        q.session = http.session()?
        for i in 0..31 { http.session()? }
        q.headers = http.addHeader("", "X-Name", q.session)?
        response = http.response(http.send(q)?)
        if response.body != "isolated" { return failure("session escaped") }
        return http.respond(req, 200, fields, response.body)
    }
    if target == "/child" {
        foreign = http.clearCookies(http.header(req, "X-Name")?)
        if foreign.ok { return failure("another handler owns that session") }
        mine = http.session()?
        http.closeSession(mine)?
        return http.respond(req, 200, fields, "isolated")
    }
    if target == "/stop" {
        http.shutdown(req)?
        return http.respond(req, 200, fields, "stopped")
    }
    all = http.headers(req)?
    header = http.header(req, "X-NAME")?
    if header != http.findHeader(all, "x-name")? { return failure("header mismatch") }
    data = http.method(req)? + " " + target + " " + header + " " + http.body(req)?
    return http.respond(req, 200, fields, data)
}

fn listen() -> Result {
    if arg(2) == "plain" { return http.listenConcurrent("", 0) }
    return http.listenTls("", 0, arg(4), arg(5))
}

fn main() {
    if arg(2) == "early" || arg(2) == "rotation" {
        q = http.request("GET", "https://127.0.0.1:" + arg(1) + "/" + arg(2))
        timeout = 4000
        if arg(2) == "rotation" { timeout = 10000 }
        q.options = http.version(http.options(2000, timeout, 0, 0, 0), "HTTP/3")?
        q.options = http.trust(q.options, arg(3))?
        q.headers = http.addHeader("", "X-Name", "Pico")?
        reply = http.response(http.send(q)?)
        print(text(reply.status) + " " + reply.body)
        return
    }
    if arg(2) == "invalid" {
        bad = listen()
        if bad.ok { fail("unexpected TLS listener") }
        print("rejected")
        return
    }
    if arg(2) == "bounds" {
        badPort = http.listenConcurrent("", 65536)
        if badPort.ok { fail("accepted invalid port") }
        idle = http.listenConcurrent("", 0)?
        zero = http.run(idle, 0, 1, pthread_create)
        tooMany = http.run(idle, 33, 1, pthread_create)
        if zero.ok || tooMany.ok { fail("accepted invalid worker count") }
        http.shutdown(idle)?
        stale = http.port(idle)
        retry = http.run(idle, 1, 1, pthread_create)
        if stale.ok || retry.ok { fail("closed listener remained live") }
        return
    }
    server = listen()?
    if arg(6) != "" {
        idleMs = scan.integer(arg(6), 0)
        http.idleTimeout(server, u64(idleMs.value))?
    }
    if arg(2) == "retry" { http.quicRetry(server, true)? }
    limit = scan.integer(arg(3), 0)
    writeFile(arg(1), http.port(server)?)?
    if arg(2) == "direct" {
        for i in 1..u64(limit.value) {
            socket = http.accept(server)?
            pthread_create(socket)?
            writeFile(arg(1) + ".closed" + text(i), "yes")?
        }
        req = http.accept(server)?
        http.respond(req, 200, "", "direct")?
        http.shutdown(server)?
        return
    }
    http.run(server, 4, u64(limit.value), pthread_create)?
    closed = http.port(server)
    reused = http.run(server, 1, 1, pthread_create)
    if closed.ok || reused.ok { fail("listener remained live after run") }
}
'''


def tools(name):
    for directory in (f"/opt/homebrew/opt/{name}/bin", f"/usr/local/opt/{name}/bin", None):
        path = shutil.which(name, path=directory)
        if path:
            yield path


def find_curl():
    fallback = None
    for curl in tools("curl"):
        info = subprocess.check_output([curl, "--disable", "--version"], text=True, timeout=5)
        features = next((line.split() for line in info.splitlines()
                         if line.startswith("Features:")), [])
        if "SSL" in features and "HTTP2" in features:
            if "HTTP3" in features:
                return curl, True
            fallback = curl
    return fallback, False


def rebind_route(first_byte, short, return_to_old):
    # Keep delayed long-header datagrams on the handshake path. Only the
    # second short header starts the probe, even if a handshake ACK follows.
    if first_byte & 128:
        return short, False
    short += 1
    return short, short == 2 or (short > 2 and not return_to_old)


def h2_field(name, value):
    # Short HPACK literals without indexing or Huffman coding.
    return b"\0" + bytes([len(name)]) + name + bytes([len(value)]) + value


def h2_status(block):
    # Our SETTINGS disable the dynamic table. The first field is :status,
    # either a static index or a literal using index 8 for its name. Recognize
    # just the RFC 7541 Appendix B Huffman strings used by these probes.
    if block.startswith(b"\x20"):  # table size update to zero
        block = block[1:]
    if block and 0x88 <= block[0] <= 0x8e:
        return (200, 204, 206, 304, 400, 404, 500)[block[0] - 0x88]
    if block[:1] in (b"\x08", b"\x18", b"\x48"):
        if block[1:2] == b"\x03":
            return int(block[2:5])
        coded = {b"\x82\x08\x01": 100, b"\x83\x68\x2c\xff": 413,
                 b"\x83\x68\x2e\xff": 417, b"\x83\x69\x90\xff": 431}
        for prefix, status in coded.items():
            if block[1:].startswith(prefix):
                return status
    raise AssertionError(f"unrecognized HTTP/2 status in {block!r}")


def build_darwin_pure(source, exe):
    """The standalone driver supplies the hosted ABI, including system calls."""
    if (ROOT / "tools/legacy.sh").is_file() and os.environ.get("VELA_DRIVER") != "legacy":
        subprocess.run([ROOT / "vela", "build", source, "-o", exe],
                       check=True, stdout=subprocess.DEVNULL, timeout=120)
        return
    # Older checkouts and the legacy compiler require the explicit syscall shim.
    runtime = ROOT / "packages/vela/src"
    code = exe.with_suffix(".s")
    subprocess.run([ROOT / "vela", "asm", source, "-o", code],
                   check=True, stdout=subprocess.DEVNULL, timeout=120)
    subprocess.run(["clang", "-I", runtime, code, runtime / "hostsys_darwin.s", "-o", exe],
                   check=True, timeout=120)


def certificates(openssl, directory):
    # The only extra trust anchor exists inside this test's temporary directory.
    (directory / "tls.cnf").write_text("""
[req]
distinguished_name = dn
[dn]
[ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
[leaf]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost,IP:127.0.0.1,IP:::1
""")

    def run(*args):
        process = subprocess.run([openssl, *args], cwd=directory, capture_output=True, timeout=10)
        if process.returncode:
            raise RuntimeError(process.stderr.decode(errors="replace"))

    common = ["req", "-config", "tls.cnf", "-new", "-newkey", "ec",
              "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-sha256"]
    run(*common, "-subj", "/CN=Vela test CA", "-keyout", "ca.key", "-out", "ca.pem",
        "-x509", "-extensions", "ca", "-days", "1")
    run(*common, "-subj", "/CN=localhost", "-keyout", "server.key", "-out", "server.csr")
    run("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
        "-set_serial", "2", "-days", "1", "-sha256", "-extfile", "tls.cnf",
        "-extensions", "leaf", "-out", "server.pem")


class HandlerChecks(unittest.TestCase):
    """Handlers are ordinary checked Vela callback arguments."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.source = Path(temp.name) / "main.vel"

    def test_protocol_policy(self):
        # Exercise the callback directly, including fields that a particular
        # transport might reject before delivering them to the application.
        self.source.write_text(r"""
import http
fn checkField(name: string, value: string, version: u64, trailer: bool) -> Result<u64> {
    state = array(9)
    state[0] = version
    state[1] = 100
    state[2] = 8192
    key = http.textBytes(name)?
    data = http.textBytes(value)?
    return success(http.streamField(key, data, mut state, trailer))
}
fn main() {
    small = array(1)
    name = http.textBytes("localhost")?
    print(http.streamField(name, name, mut small, false))
    print(http.previewHost(name, http.WireField(0, 0, 0, 10), 80))
    for n in 2..4 {
        version = n * 10
        print(checkField("te", "Trailers", version, false)?)
        print(checkField("te", "gzip", version, false)?)
        print(checkField("connection", "close", version, false)?)
        print(checkField("content-length", "100", version, false)?)
        print(checkField("content-length", "101", version, false)?)
        print(checkField("content-length", "18446744073709551616", version, false)?)
        print(checkField("Content-Range", "bytes 0-1/2", version, true)?)
        print(checkField("X-End", "yes", version, true)?)
        print(checkField("x", "a\rb", version, false)?)
        print(checkField("x", "a\nb", version, true)?)
        print(checkField("x", " hello", version, false)?)
        print(checkField("x", "hello\t", version, true)?)
        print(checkField("x", "a\tb", version, false)?)
        print(checkField("x", "", version, true)?)
        print(checkField("bad name", "field", version, false)?)
    }
}
""")
        out = subprocess.check_output([ROOT / "vela", "run", self.source], text=True, timeout=60)
        self.assertEqual(out.splitlines(), ["400", "false"] +
                         ["0", "400", "400", "0", "413", "400", "400", "0",
                          "400", "400", "400", "400", "0", "0", "400"] * 2)

    def test_admission_and_stream_boundaries(self):
        self.source.write_text(r'''
import http
fn main() {
    state = array(9)
    empty = heap(0)
    connect = http.textBytes("CONNECT")?
    print(http.streamPolicy(connect, empty, mut state, 0))
    for workers in 0..34 {
        state[0] = workers
        if http.workerBudget(mut state) == 0 {
            print(text(state[1]) + "/" + text(state[2]))
        } else { print("invalid") }
    }
    host = http.textBytes("EXAMPLE.com:443")?
    authority = http.textBytes("example.com:443")?
    other = http.textBytes("example.com")?
    user = http.textBytes("user@example.com")?
    print(http.streamAuthority(host, authority, 20))
    print(http.streamAuthority(host, other, 30))
    print(http.streamAuthority(empty, authority, 11))
    print(http.streamAuthority(empty, authority, 30))
    print(http.streamAuthority(empty, user, 20))
    progress = array(6)
    progress[0] = 100
    progress[1] = 99
    progress[2] = 2
    print(http.streamProgress(mut progress))
    progress[2] = 1
    progress[3] = 1
    progress[4] = 99
    print(http.streamProgress(mut progress))
    progress[4] = 100
    progress[5] = 1
    progress[2] = 0
    print(http.streamProgress(mut progress))
    progress[2] = 1
    print(http.streamProgress(mut progress))
    print(progress[1])
    progress[0] = 18_446_744_073_709_551_615
    progress[1] = progress[0]
    print(http.streamProgress(mut progress))
    progress[0] = 10
    progress[1] = 11
    progress[2] = 0
    print(http.streamProgress(mut progress))
    progress[0] = 0
    print(http.workerBudget(mut progress))
}
''')
        out = subprocess.check_output([ROOT / 'vela', 'run', self.source], text=True, timeout=60)
        budgets = [f'{max(4, min(32, 2*n))}/{min(4, n)}' for n in range(1, 33)]
        self.assertEqual(out.splitlines(), ['501', 'invalid', *budgets, 'invalid',
                         '0', '400', '400', '0', '400',
                         '413', '400', '400', '0', '100', '413', '413', '1'])

    def test_handler_map(self):
        self.source.with_name("routes.vel").write_text("""
import http
fn handle(req: string) -> Result { return http.respond(req, 200, "", "ok") }
fn serve(s: string) -> Result { return http.run(s, 4, 1, handle) }
""")
        self.source.write_text("""
import http
import routes
fn main() { http.run("", 4, 1, routes.handle)? }
""")
        index = json.loads(subprocess.check_output([ROOT / "vela", "map", self.source, "--json"],
                                                   timeout=90))
        symbols = {item["name"]: item for item in index["symbols"]}
        self.assertEqual(symbols["routes.handle"]["callers"], ["main", "routes.serve"])
        for owner in ("main", "routes.serve"):
            self.assertNotIn("http.run", symbols[owner]["builtins"])
            self.assertEqual(symbols[owner]["calls"], ["http.run", "routes.handle"])
        self.assertIn("http.hsSupervise", symbols["http.run"]["calls"])
        self.assertIn("http.workerBudget", symbols["http.run"]["calls"])
        self.assertIn("http.streamPolicy", symbols["http.hhHeaders"]["calls"])

        messages = [
            {"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
            {"method": "notifications/initialized"},
            {"id": 2, "method": "tools/call", "params": {"name": "vela_symbol",
             "arguments": {"file": "main.vel", "symbol": "routes.handle"}}},
        ]
        lines = "".join(json.dumps({"jsonrpc": "2.0", **msg}) + "\n" for msg in messages)
        response = subprocess.check_output([ROOT / "vela", "agent", "--root", self.source.parent],
                                           input=lines, text=True, timeout=30)
        lookup = json.loads(response.splitlines()[-1])["result"]["structuredContent"]
        self.assertEqual(lookup["impact"], ["main", "routes.serve"])

    def test_qualified_length_name(self):
        # The parser normally interprets .len as a property read.
        self.source.with_name("routes.vel").write_text("""
fn len(req: string) -> Result { return success(req) }
""")
        self.source.write_text("""
import http
import routes
fn main() { http.run("", 4, 1, routes.len)? }
""")
        index = json.loads(subprocess.check_output([ROOT / "vela", "map", self.source, "--json"],
                                                   timeout=90))
        route = next(item for item in index["symbols"] if item["name"] == "routes.len")
        self.assertEqual(route["callers"], ["main"])

    def test_invalid_handlers(self):
        for declaration, handler, code in [
            ("", "missing", "unknown_function"),
            ("", "captured", "callback_type"),
            ("", '"handler"', "callback_type"),
            ('fn f() -> Result { return success("") }', "f", "type_mismatch"),
            ('fn f(req: string, context: string) -> Result { return success(context) }', "f", "type_mismatch"),
            ('fn f(req: u64) -> Result { return success("") }', "f", "type_mismatch"),
            ('fn f(req: string) -> string { return req }', "f", "type_mismatch"),
            ('fn f(req: string) -> Result { return success(req) }', "f(captured)", "callback_type"),
            ("extern fn f(req: string) -> Result", "f", "callback_target"),
        ]:
            for prefix in ('    http.run("São", 4, 1, ', '    http.wsHandoff("São", '):
                with self.subTest(declaration=declaration, handler=handler, prefix=prefix):
                    line = prefix + handler + ')?'
                    self.source.write_text('import http\n' + declaration +
                                           '\nfn main() {\n    captured = arg(1)\n' + line + '\n}\n')
                    check = subprocess.run([ROOT / "vela", "check", self.source, "--json"],
                                           capture_output=True, timeout=90)
                    self.assertEqual(check.returncode, 1, check.stderr)
                    issue = json.loads(check.stdout)
                    self.assertEqual(issue["code"], code, issue)
                    # Darwin may report /private/var for a /var temporary directory.
                    self.assertEqual(Path(issue["file"]).resolve(), self.source.resolve())
                    self.assertEqual((issue["line"], issue["column"]), (5, len(prefix) + 1))
                    if code == "unknown_function":
                        self.assertIn("undefined function 'missing'", issue["message"])
                    elif code == "callback_target":
                        self.assertIn("Vela function", issue["message"])
                    else:
                        self.assertIn("fn(string) -> Result", issue["message"])


class Modern(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.curl, cls.http3 = find_curl()
        if not cls.curl:
            raise unittest.SkipTest("need a curl build with TLS and HTTP/2")
        openssl = next(tools("openssl"), None)
        if not openssl:
            raise unittest.SkipTest("need openssl for temporary loopback certificates")
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = Path(temp.name)
        certificates(openssl, cls.work)
        cls.cert, cls.key = cls.work / "server.pem", cls.work / "server.key"
        cls.ca = cls.work / "ca.pem"
        source = cls.work / "main.vel"
        source.write_text(PROGRAM)
        cls.binary = cls.work / "modern"
        subprocess.run([ROOT / "vela", "build", source, "-o", cls.binary],
                       check=True, stdout=subprocess.PIPE, timeout=300)

    def marker(self, path, process):
        deadline = time.monotonic() + 8
        while not path.exists() or not path.stat().st_size:
            if process.poll() is not None:
                self.fail(f"server exited before {path.name}: {process.stderr.read()!r}")
            if time.monotonic() > deadline:
                self.fail(f"server never reached {path.name}")
            time.sleep(.01)
        return path.read_text()

    @contextmanager
    def server(self, limit, tls=True, retry=False, direct=False, idle_ms=None):
        with tempfile.TemporaryDirectory(dir=self.work) as temp:
            self.port_file = Path(temp) / "port"
            self.tls = tls
            cmd = [self.binary, self.port_file, "direct" if direct else "retry" if retry else "tls" if tls else "plain", str(limit),
                   self.cert, self.key]
            if idle_ms is not None:
                cmd.append(str(idle_ms))
            with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
                try:
                    self.port = int(self.marker(self.port_file, proc))
                    self.assertGreater(self.port, 0)
                    yield proc
                    output, err = proc.communicate(timeout=15)
                    self.assertEqual((proc.returncode, output), (0, b""), err)
                finally:
                    if proc.poll() is None:
                        proc.kill()

    def curl_args(self, version, path):
        flag = {"1.1": "--http1.1", "2": "--http2", "3": "--http3-only"}[version]
        if not self.tls and version == "2":
            flag = "--http2-prior-knowledge"
        scheme = "https" if self.tls else "http"
        cmd = [self.curl, "--disable", "--noproxy", "*", "--silent", "--show-error",
               "--max-time", "8", flag, "--header", "X-Name: Pico",
               "--write-out", "\n%{http_version} %{http_code}", f"{scheme}://{LOCAL}:{self.port}{path}"]
        if self.tls:
            cmd.extend(["--cacert", self.ca])
        return cmd

    def request(self, version, path, data=None, status=200, tls_version=None):
        with tempfile.TemporaryDirectory(dir=self.work) as temp:
            headers = Path(temp) / "headers"
            cmd = self.curl_args(version, path) + ["--dump-header", headers]
            if tls_version:
                cmd.extend(["--tlsv" + tls_version, "--tls-max", tls_version])
            if data is not None:
                cmd.extend(["--request", "PATCH", "--data-binary", "@-"])
            result = subprocess.run(cmd, input=data, capture_output=True, timeout=12)
            self.assertEqual(result.returncode, 0, result.stderr)
            body, _, report = result.stdout.rpartition(b"\n")
            # Catch silent negotiation fallback on either side of the connection.
            self.assertEqual(report, f"{version} {status}".encode(), body[:200])
            if status < 500:
                fields = headers.read_bytes().lower().splitlines()
                self.assertIn(f"x-protocol: http/{version}".encode(), fields)
                if self.tls and version != "3":
                    self.assertIn(f'alt-svc: h3=":{self.port}"; ma=300'.encode(), fields)
                else:
                    self.assertFalse(any(line.startswith(b"alt-svc:") for line in fields), fields)
            return body

    def test_direct_accept_negotiates_only_http1(self):
        for version in ("1.2", "1.3"):
            with self.subTest(version=version), self.server(1, direct=True):
                args = self.curl_args("2", "/direct")
                headers = self.port_file.with_suffix(".headers")
                args.extend(["--tlsv" + version, "--tls-max", version, "--dump-header", headers])
                result = subprocess.run(args, capture_output=True, timeout=12)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, b"direct\n1.1 200")
                self.assertNotIn(b"alt-svc:", headers.read_bytes().lower())

    def test_tls13_retries_for_supported_group(self):
        # Send an unsupported P-521 share first while also advertising X25519.
        # The server must request the latter to finish the handshake.
        with self.server(1):
            cmd = self.curl_args("2", "/retry")
            cmd.extend(["--tlsv1.3", "--curves", "P-521:X25519"])
            result = subprocess.run(cmd, capture_output=True, timeout=12)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, b"GET /retry Pico \n2 200")

    def test_bad_credentials(self):
        for cert, key in [(self.ca, self.key), (self.cert, self.work / "ca.key"),
                          (self.work / "tls.cnf", self.key), (self.cert, self.work / "missing")]:
            with self.subTest(cert=cert.name, key=key.name):
                result = subprocess.run([self.binary, "-", "invalid", "0", cert, key],
                                        capture_output=True, timeout=5)
                self.assertEqual((result.returncode, result.stdout), (0, b"rejected\n"), result.stderr)

    def test_listener_bounds_and_close(self):
        subprocess.run([self.binary, "-", "bounds"], check=True, timeout=5)

    def test_tls_versions_and_hostname(self):
        # TCP and QUIC share the same port and one handler admission limit.
        with self.server(3 if self.http3 else 2):
            # Connect only to loopback, but ask for a name missing from the SAN.
            with socket.create_connection((LOCAL, self.port), timeout=5) as conn:
                ctx = ssl.create_default_context(cafile=self.ca)
                with self.assertRaises(ssl.SSLCertVerificationError):
                    ctx.wrap_socket(conn, server_hostname="wrong.invalid")
            self.assertEqual(self.request("1.1", "/tls", tls_version="1.2"), b"GET /tls Pico ")
            self.assertEqual(self.request("2", "/tls", tls_version="1.3"), b"GET /tls Pico ")
            if self.http3:
                self.assertEqual(self.request("3", "/tls"), b"GET /tls Pico ")

    def exercise(self, version):
        with self.server(4):
            path = "/hello?place=S%C3%A3o"
            data = "Açores 🌊".encode()
            self.assertEqual(self.request(version, path, data), f"PATCH {path} Pico ".encode() + data)
            self.assertEqual(self.request(version, "/chunks"), "São".encode() + b"\0\xff Miguel")
            error = self.request(version, "/error", status=500)
            self.assertNotIn(b"private handler details", error)
            binary = bytes(range(256)) * 300 + b"!"
            self.assertTrue(self.request(version, "/binary", binary, 201) == binary)

    def test_http11(self):
        self.exercise("1.1")

    def test_http2(self):
        self.exercise("2")

    def test_http3_request_before_settings(self):
        # The Vela client sends SETTINGS and the GET in separate 1-RTT
        # packets. Relay the GET first and hold the other short-header
        # packets until the response arrives, including any retransmissions.
        with self.server(1), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as relay:
            relay.bind((LOCAL, 0))
            relay.settimeout(.1)
            server = (LOCAL, self.port)
            cmd = [self.binary, str(relay.getsockname()[1]), "early", self.ca]
            with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as client:
                try:
                    deadline = time.monotonic() + 8
                    peer = None
                    packets = 0
                    held = []
                    while client.poll() is None:
                        self.assertLess(time.monotonic(), deadline)
                        try:
                            data, source = relay.recvfrom(2048)
                        except TimeoutError:
                            continue
                        if source == server:
                            self.assertIsNotNone(peer)
                            relay.sendto(data, peer)
                            continue
                        peer = source
                        if not data[0] & 128:
                            packets += 1
                            if packets != 2:
                                held.append(data)
                                continue
                        relay.sendto(data, server)
                    for packet in held:
                        relay.sendto(packet, server)
                    body, err = client.communicate(timeout=1)
                    self.assertGreaterEqual(packets, 2)
                    self.assertEqual((client.returncode, body), (0, b"200 GET /early Pico \n"), err)
                finally:
                    if client.poll() is None:
                        client.kill()

    def test_http3_nat_rebinding(self):
        self.rebind(False)

    def test_rebind_delayed_handshake(self):
        for return_to_old in (False, True):
            short = 0
            routes = []
            for first in (0xc0, 0x40, 0x40, 0xe0, 0x40):
                short, candidate = rebind_route(first, short, return_to_old)
                routes.append((short, candidate))
            self.assertEqual(routes, [(0, False), (1, False), (2, True),
                                      (2, False), (3, not return_to_old)])

    def test_http3_key_update(self):
        # More than 1024 packets in flight over one connection exercises
        # automatic key rotation and the peer's updated acknowledgment.
        with self.server(1):
            body = b"key update\n" * 110000
            Path(str(self.port_file) + ".large").write_bytes(body)
            client = subprocess.run([self.binary, str(self.port), "rotation", self.ca],
                                    capture_output=True, timeout=12)
            self.assertEqual(client.returncode, 0, client.stderr)
            self.assertTrue(client.stdout == b"200 " + body + b"\n")

    def test_http3_retry(self):
        with self.server(1, retry=True), socket.socket(type=socket.SOCK_DGRAM) as relay, \
                socket.socket(type=socket.SOCK_DGRAM) as other:
            relay.bind((LOCAL, 0))
            relay.settimeout(3)
            server = (LOCAL, self.port)
            cmd = [self.binary, str(relay.getsockname()[1]), "early", self.ca]
            with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as client:
                try:
                    first, peer = relay.recvfrom(2048)
                    relay.sendto(first, server)
                    retry, source = relay.recvfrom(2048)
                    self.assertEqual(source, server)
                    self.assertEqual(retry[0] >> 4, 15)
                    self.assertEqual(retry[6:14], first[15:23])
                    self.assertNotEqual(retry[15:23], first[6:14])
                    relay.sendto(retry[:-1] + bytes([retry[-1] ^ 1]), peer)
                    self.assertFalse(select.select([relay], [], [], .03)[0])
                    relay.sendto(retry, peer)
                    second, sender = relay.recvfrom(2048)
                    self.assertEqual(sender, peer)
                    self.assertEqual(second[6:14], retry[15:23])
                    self.assertEqual(second[15:23], first[15:23])
                    self.assertEqual(second[24:24 + second[23]], retry[23:-16])
                    # The token is bound to the peer port. A corrupted
                    # copy on the correct port also fails validation.
                    other.sendto(second, server)
                    relay.sendto(second[:35] + bytes([second[35] ^ 1]) + second[36:], server)
                    relay.sendto(retry, peer)
                    self.assertFalse(select.select([relay, other], [], [], .03)[0])
                    relay.sendto(second, server)
                    until = time.monotonic() + 6
                    while client.poll() is None:
                        self.assertLess(time.monotonic(), until)
                        if select.select([relay], [], [], .05)[0]:
                            packet, sender = relay.recvfrom(2048)
                            relay.sendto(packet, peer if sender == server else server)
                    body, err = client.communicate(timeout=1)
                    self.assertEqual((client.returncode, body), (0, b"200 GET /early Pico \n"), err)
                finally:
                    if client.poll() is None:
                        client.kill()

    def test_http3_client_recovers_stalled_path(self):
        # Forward the original handshake and SETTINGS. Black-hole the GET
        # and all retries on that socket. Only the same connection using a
        # fresh source port and destination CID can complete the transfer.
        with self.server(1), socket.socket(type=socket.SOCK_DGRAM) as old, \
                socket.socket(type=socket.SOCK_DGRAM) as new:
            old.bind((LOCAL, 0))
            new.bind((LOCAL, 0))
            server = (LOCAL, self.port)
            cmd = [self.binary, str(old.getsockname()[1]), "early", self.ca]
            with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as client:
                try:
                    deadline = time.monotonic() + 8
                    original = replacement = cid = None
                    dropped = 0
                    while client.poll() is None:
                        self.assertLess(time.monotonic(), deadline)
                        for udp in select.select([old, new], [], [], .05)[0]:
                            packet, source = udp.recvfrom(2048)
                            if source == server:
                                old.sendto(packet, original if udp is old else replacement)
                            elif original is None:
                                original = source
                                old.sendto(packet, server)
                            elif source == original:
                                if packet[0] & 128 or cid is None:
                                    if packet[0] < 128:
                                        cid = packet[1:9]
                                    old.sendto(packet, server)
                                else:
                                    dropped += 1
                            else:
                                self.assertLess(packet[0], 128)
                                self.assertNotEqual(cid, packet[1:9])
                                replacement = source
                                new.sendto(packet, server)
                    body, err = client.communicate(timeout=1)
                    self.assertGreaterEqual(dropped, 2)
                    self.assertIsNotNone(replacement)
                    self.assertEqual((client.returncode, body), (0, b"200 GET /early Pico \n"), err)
                finally:
                    if client.poll() is None:
                        client.kill()

    def test_http3_return_to_original_path(self):
        self.rebind(True)

    def rebind(self, return_to_old):
        # Move the GET to another UDP port after SETTINGS. The relay has
        # no traffic keys. Only the Vela endpoints can validate this route.
        with self.server(1), socket.socket(type=socket.SOCK_DGRAM) as old, \
                socket.socket(type=socket.SOCK_DGRAM) as new:
            old.bind((LOCAL, 0))
            new.bind((LOCAL, 0))
            server = (LOCAL, self.port)
            cmd = [self.binary, str(old.getsockname()[1]), "early", self.ca]
            with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as client:
                try:
                    deadline = time.monotonic() + 8
                    peer = None
                    short = pending = responses = 0
                    while client.poll() is None:
                        self.assertLess(time.monotonic(), deadline)
                        for udp in select.select([old, new], [], [], .05)[0]:
                            packet, source = udp.recvfrom(2048)
                            if source != server:
                                peer = source
                                short, candidate = rebind_route(packet[0], short, return_to_old)
                                if not candidate:
                                    old.sendto(packet, server)
                                else:
                                    if short == 2:
                                        # Same CID, invalid authentication. It must not
                                        # cause a route change or a path probe.
                                        new.sendto(packet[:-1] + bytes([packet[-1] ^ 1]), server)
                                        self.assertFalse(select.select([new], [], [], .03)[0])
                                    pending += len(packet) * 3
                                    new.sendto(packet, server)
                            elif udp is new:
                                if not responses:
                                    self.assertLessEqual(len(packet), pending)
                                responses += 1
                                if not return_to_old:
                                    old.sendto(packet, peer)
                            elif return_to_old or short < 2 or len(packet) < 1200:
                                old.sendto(packet, peer)
                    body, err = client.communicate(timeout=1)
                    if return_to_old:
                        # The candidate never returns a PATH_RESPONSE.
                        # Only a single bounded probe may arrive there.
                        self.assertEqual(responses, 1)
                    else:
                        self.assertGreaterEqual(responses, 2)
                    self.assertEqual((client.returncode, body), (0, b"200 GET /early Pico \n"), err)
                finally:
                    if client.poll() is None:
                        client.kill()

    def test_http3(self):
        if not self.http3:
            self.skipTest("curl lacks HTTP/3")
        self.exercise("3")

    def test_parallel_handlers(self):
        cases = [(False, "1.1"), (False, "2"), (True, "2")]
        if self.http3:
            cases.append((True, "3"))
        for tls, version in cases:
            with self.subTest(tls=tls, protocol=version), self.server(2, tls) as server:
                os.mkfifo(self.port_file.with_suffix(".release"), 0o600)
                with ThreadPoolExecutor(max_workers=1) as pool:
                    first = pool.submit(self.request, version, "/first")
                    self.marker(self.port_file.with_suffix(".entered"), server)
                    self.assertEqual(self.request(version, "/second"), b"second")
                    self.assertEqual(first.result(), b"first")

    def test_last_handler_blocks_new_continue(self):
        with self.server(1, tls=False) as server:
            release = self.port_file.with_suffix(".release")
            os.mkfifo(release, 0o600)
            with ThreadPoolExecutor(max_workers=1) as pool:
                first = pool.submit(self.request, "1.1", "/first")
                self.marker(self.port_file.with_suffix(".entered"), server)
                try:
                    with socket.create_connection((LOCAL, self.port), timeout=5) as conn:
                        conn.sendall(b"POST / HTTP/1.1\r\nHost: localhost\r\n"
                                     b"Expect: 100-continue\r\nContent-Length: 4\r\n\r\n")
                        with conn.makefile("rb") as stream:
                            self.assertEqual(stream.readline().split()[:2], [b"HTTP/1.1", b"503"])
                finally:
                    release.write_text("yes")
                self.assertEqual(first.result(), b"first")

    def test_expect_preflight(self):
        versions = ["1.1", "2"] + (["3"] if self.http3 else [])
        for version in versions:
            with self.subTest(version=version), self.server(1):
                args = self.curl_args(version, "/ok")
                invalid = subprocess.check_output(args + ["-H", "Expect: other", "-d", "data"], timeout=12)
                self.assertEqual(invalid.splitlines()[-1], f"{version} 417".encode())
                headers = self.port_file.with_suffix(".headers")
                reply = subprocess.check_output(args + ["-D", str(headers), "--expect100-timeout", "0.5",
                                                         "-H", "Expect: 100-continue", "-d", "data"], timeout=12)
                self.assertEqual(reply, f"POST /ok Pico data\n{version} 200".encode())
                self.assertTrue(headers.read_bytes().startswith(f"HTTP/{version} 100".encode()))

    @contextmanager
    def h2_connection(self, window=65535):
        # A curl timeout can mask a missing 100 by sending DATA anyway.
        # Keep complete control of the stream and never retry a request.
        with socket.create_connection((LOCAL, self.port), timeout=4) as raw:
            sock = raw
            if self.tls:
                ctx = ssl.create_default_context(cafile=self.ca)
                ctx.set_alpn_protocols(["h2"])
                sock = ctx.wrap_socket(raw, server_hostname="localhost")
            with sock, sock.makefile("rb") as reader:
                if self.tls:
                    self.assertEqual(sock.selected_alpn_protocol(), "h2")

                def send(kind, flags, stream, payload=b""):
                    sock.sendall(len(payload).to_bytes(3, "big") + bytes((kind, flags))
                                 + stream.to_bytes(4, "big") + payload)

                def response(stream, status, on_stall=None):
                    # A pair of handlers can send HEADERS and DATA in either
                    # order. Track each stream's credit and completion separately.
                    streams = (stream,) if isinstance(stream, int) else stream
                    bodies = {key: bytearray() for key in streams}
                    headers, finished = set(), set()
                    credit = dict.fromkeys(streams, window)
                    while True:
                        head = reader.read(9)
                        self.assertEqual(len(head), 9, (stream, status))
                        size = int.from_bytes(head[:3], "big")
                        data = reader.read(size)
                        self.assertEqual(len(data), size)
                        kind, flags = head[3:5]
                        if kind == 4 and not flags:
                            send(4, 1, 0)  # SETTINGS ACK
                        if kind == 6 and not flags:
                            send(6, 1, 0, data)  # PING ACK during graceful shutdown
                        if kind == 7:  # graceful GOAWAY may precede the last reply
                            self.assertEqual(data[4:8], bytes(4), data)
                            self.assertGreaterEqual(int.from_bytes(data[:4], "big"), max(streams))
                        self.assertNotEqual(kind, 3, data)  # RST_STREAM
                        if kind not in (0, 1):
                            continue
                        current = int.from_bytes(head[5:], "big")
                        self.assertIn(current, streams)
                        self.assertNotIn(current, finished)
                        if kind == 1:  # HEADERS
                            self.assertNotIn(current, headers)
                            self.assertTrue(flags & 4)  # END_HEADERS
                            self.assertEqual(h2_status(data), status)
                            if status == 100:
                                self.assertFalse(flags & 1)  # no END_STREAM
                                return
                            headers.add(current)
                        else:
                            self.assertIn(current, headers, "DATA before response headers")
                            self.assertLessEqual(len(data), credit[current])
                            credit[current] -= len(data)
                            bodies[current].extend(data)
                            if credit[current] == 0 and not (flags & 1):
                                if on_stall:
                                    on_stall()
                                credit[current] = 65535
                                send(8, 0, current, credit[current].to_bytes(4, "big"))
                        if flags & 1:
                            finished.add(current)
                            if len(finished) == len(streams):
                                if isinstance(stream, int):
                                    return bytes(bodies[stream])
                                return {key: bytes(value) for key, value in bodies.items()}

                sock.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
                # Disable dynamic HPACK and set each stream's initial response window.
                send(4, 0, 0, b"\x00\x01" + bytes(4) + b"\x00\x04" + window.to_bytes(4, "big"))
                # HPACK indexed POST and scheme, literal :authority and :path.
                prefix = (b"\x83\x87" if self.tls else b"\x83\x86") + b"\x01\x09localhost\x04"

                def post(path=b"/ok"):
                    return prefix + bytes([len(path)]) + path + h2_field(b"x-name", b"Pico")

                yield send, response, post

    def test_h2_reuse_after_slow_handler(self):
        for tls in (False, True):
            with self.subTest(tls=tls), self.server(3, tls, idle_ms=400) as server, self.h2_connection() as wire:
                send, response, post = wire
                # Consume the initial SETTINGS before starting the slow request.
                send(1, 5, 1, post())
                self.assertEqual(response(1, 200), b"POST /ok Pico ")
                release = self.port_file.with_suffix(".release")
                os.mkfifo(release, 0o600)
                send(1, 5, 3, post(b"/first"))
                self.marker(self.port_file.with_suffix(".entered"), server)
                time.sleep(0.6)
                with os.fdopen(os.open(release, os.O_WRONLY | os.O_NONBLOCK), "wb") as gate:
                    gate.write(b"yes")
                self.assertEqual(response(3, 200), b"first")
                # The connection only became idle when the handler finished.
                time.sleep(0.05)
                send(1, 5, 5, post())
                self.assertEqual(response(5, 200), b"POST /ok Pico ")

    def test_h2_expect_continue(self):
        expect = h2_field(b"expect", b"100-continue")
        length = h2_field(b"content-length", b"4")
        for tls in (False, True):
            with self.subTest(tls=tls), self.server(5, tls), self.h2_connection() as wire:
                send, response, post = wire
                send(1, 4, 1, post() + expect + length)
                response(1, 100)  # no DATA whatsoever has been sent yet

                # A normal sibling stream can finish while the upload waits.
                send(1, 4, 3, post() + length)
                send(0, 1, 3, b"next")
                self.assertEqual(response(3, 200), b"POST /ok Pico next")
                send(0, 1, 1, b"data")
                self.assertEqual(response(1, 200), b"POST /ok Pico data")

                send(1, 5, 5, post() + expect)  # END_STREAM on HEADERS
                self.assertEqual(response(5, 200), b"POST /ok Pico ")
                send(1, 4, 7, post() + expect + h2_field(b"content-length", b"0"))
                send(0, 1, 7)
                self.assertEqual(response(7, 200), b"POST /ok Pico ")

                send(1, 4, 9, post(b"/trailers") + expect)
                response(9, 100)
                send(0, 0, 9, b"hi")
                send(1, 5, 9, h2_field(b"x-end", b"yes"))
                self.assertEqual(response(9, 200), b"hi-yes")

    def test_h2_expect_rejected_before_body(self):
        expect = h2_field(b"expect", b"100-continue")
        cases = [(h2_field(b"expect", b"other"), 417),
                 (expect + expect, 417),
                 (expect + h2_field(b"content-length", b"16777217"), 413),
                 (expect + h2_field(b"x", b"a") * 100, 431)]
        for tls in (False, True):
            with self.subTest(tls=tls), self.server(1, tls):
                for fields, status in cases:
                    with self.subTest(status=status), self.h2_connection() as wire:
                        send, response, post = wire
                        send(1, 4, 1, post() + fields)
                        response(1, status)  # no interim response and no upload
                self.assertEqual(self.request("2", "/ok"), b"GET /ok Pico ")

    def test_h2_reset_pending_upload(self):
        # Both streams are admitted, but only the completed upload should
        # consume the listener's single allowed handler invocation.
        for tls in (False, True):
            with self.subTest(tls=tls), self.server(1, tls), self.h2_connection() as wire:
                send, response, post = wire
                fields = post() + h2_field(b"expect", b"100-continue") + h2_field(b"content-length", b"4")
                for stream in (1, 3):
                    send(1, 4, stream, fields)
                    response(stream, 100)
                send(3, 0, 1, b"\x00\x00\x00\x08")  # RST_STREAM CANCEL before DATA
                send(0, 1, 3, b"live")
                self.assertEqual(response(3, 200), b"POST /ok Pico live")

    def test_h2_response_window(self):
        for tls in (False, True):
            with self.subTest(tls=tls), self.server(2, tls), self.h2_connection(window=2) as wire:
                send, response, post = wire

                def sibling():
                    # Stream 1 has exhausted its two bytes. Stream 3 must
                    # finish before we grant stream 1 any more credit.
                    send(1, 5, 3, post(b"/other"))
                    self.assertEqual(response(3, 200), b"POST /other Pico ")

                send(1, 5, 1, post())
                self.assertEqual(response(1, 200, on_stall=sibling), b"POST /ok Pico ")

    def test_tls_disconnect_during_handler(self):
        # The first client exits before its handler is allowed to write.
        # Neither the late response nor TLS shutdown may terminate the server.
        for version in ("1.1", "2"):
            with self.subTest(protocol=version), self.server(0) as server:
                os.mkfifo(self.port_file.with_suffix(".release"), 0o600)
                with subprocess.Popen(self.curl_args(version, "/first"),
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE) as client:
                    try:
                        self.marker(self.port_file.with_suffix(".entered"), server)
                        self.assertIsNone(client.poll())
                    finally:
                        client.kill()
                        client.communicate(timeout=5)
                self.assertEqual(self.request(version, "/second"), b"second")
                self.assertEqual(self.request(version, "/stop"), b"stopped")

    def test_multiplexed_handlers(self):
        # Both endpoints use the same FIFO. The first cannot finish unless
        # the second handler runs concurrently on the same connection.
        with self.subTest(protocol="2"), self.server(2), self.h2_connection() as wire:
            os.mkfifo(self.port_file.with_suffix(".release"), 0o600)
            send, response, _ = wire
            for stream, path in ((1, b"/first"), (3, b"/second")):
                # Indexed GET and https, followed by literal authority and path.
                fields = b"\x82\x87\x01\x09localhost\x04" + bytes([len(path)]) + path
                send(1, 5, stream, fields)
            self.assertEqual(response((1, 3), 200), {1: b"first", 3: b"second"})

        if self.http3:
            with self.subTest(protocol="3"), self.server(2):
                os.mkfifo(self.port_file.with_suffix(".release"), 0o600)
                url = f"https://{LOCAL}:{self.port}"
                trace = self.work / "streams.trace"
                cmd = [self.curl, "--disable", "--noproxy", "*", "--silent", "--show-error",
                       "--parallel", "--parallel-max", "2", "--max-time", "8",
                       "--trace-ids", "--trace-ascii", trace,
                       "--cacert", self.ca, "--http3-only", "--write-out",
                       "%{http_version} %{http_code} %{num_connects}\n"]
                help_text = subprocess.check_output([self.curl, "--disable", "--help", "all"], timeout=5)
                if b"--parallel-max-host" in help_text:
                    cmd.extend(["--parallel-max-host", "1"])
                for name in ("first", "second"):
                    cmd.extend(["--output", self.work / name, f"{url}/{name}"])
                result = subprocess.run(cmd, cwd=self.work, capture_output=True, timeout=12)
                self.assertEqual(result.returncode, 0, result.stderr)
                lines = result.stdout.decode().splitlines()
                self.assertEqual(len(lines), 2)
                for line in lines:
                    self.assertRegex(line, r"^3 200 [01]$")
                self.assertEqual(sum(int(line.split()[-1]) for line in lines), 1)
                # Curl 8.14 can release the connection before --write-out.
                # Verify both [transfer-connection] IDs during delivery.
                ids = re.findall(rb"^\[(\d+)-(\d+)\] <= Recv data, [1-9]", trace.read_bytes(), re.M)
                self.assertEqual(len({transfer for transfer, _ in ids}), 2, ids)
                self.assertEqual(len({connection for _, connection in ids}), 1, ids)
                for name in ("first", "second"):
                    self.assertEqual((self.work / name).read_text(), name)

    def test_worker_client_isolation_and_cleanup(self):
        # Issue more requests than workers. Each handler leaves its cookie
        # handles open so the next request must get an independent session table.
        with self.server(12, tls=False):
            for _ in range(6):
                self.assertEqual(self.request("2", "/nested"), b"isolated")

    def test_handler_shutdown_without_limit(self):
        with self.server(0):
            self.assertEqual(self.request("2", "/stop"), b"stopped")

    def test_incomplete_streams_fail_the_transfer(self):
        versions = ("1.1", "2", "3") if self.http3 else ("1.1", "2")
        for version in versions:
            for path in ("/abort", "/unfinished"):
                with self.subTest(protocol=version, path=path), self.server(3):
                    os.mkfifo(self.port_file.with_suffix(".release"), 0o600)
                    partial = self.port_file.with_suffix(".partial")
                    cmd = self.curl_args(version, path) + ["--no-buffer", "--output", partial]
                    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as client:
                        try:
                            self.assertEqual(self.marker(partial, client), "partial")
                            self.assertEqual(self.request(version, "/second"), b"second")
                            report, err = client.communicate(timeout=10)
                        finally:
                            if client.poll() is None:
                                client.kill()
                    self.assertEqual(report.strip(), f"{version} 200".encode(), err)
                    # Incomplete body, receive error, HTTP/2 or HTTP/3 stream reset.
                    # Curl timeouts and connection failures must never satisfy this test.
                    self.assertIn(client.returncode, {16, 18, 56, 92, 95}, err)
                    self.assertEqual(partial.read_bytes(), b"partial")
                    self.assertEqual(self.request(version, "/ok"), b"GET /ok Pico ")

    def test_bad_request_does_not_consume_handler_limit(self):
        with self.server(1, tls=False):
            for fields, code in [(b"", 400), (b"Host: localhost\r\nBad Header: x\r\n", 400),
                                 (b"Host: localhost\r\nExpect: other\r\n", 417),
                                 (b"Host: localhost\r\nContent-Length: 16777217\r\n", 413)]:
                with socket.create_connection((LOCAL, self.port), timeout=5) as conn:
                    conn.sendall(b"POST / HTTP/1.1\r\n" + fields + b"\r\n")
                    with conn.makefile("rb") as stream:
                        self.assertEqual(stream.readline().split()[:2], [b"HTTP/1.1", str(code).encode()])
            self.assertEqual(self.request("1.1", "/ok"), b"GET /ok Pico ")

    def test_request_trailers(self):
        with self.server(1, tls=False), socket.create_connection((LOCAL, self.port), timeout=5) as conn:
            conn.sendall(b"POST /trailers HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
                         b"Transfer-Encoding: chunked\r\nTrailer: X-End\r\n\r\n"
                         b"2\r\nhi\r\n0\r\nX-End: yes\r\n\r\n")
            with conn.makefile("rb") as stream:
                reply = runpy.run_path(str(Path(__file__).with_name("server.py")))["reply"]
                status, fields, body = reply(stream)
                self.assertEqual((status, fields[b"x-protocol"], body), (200, b"HTTP/1.1", b"hi-yes"))

    def test_http10_ignores_continue(self):
        with self.server(1, tls=False), socket.create_connection((LOCAL, self.port), timeout=5) as conn:
            conn.sendall(b"POST /ok HTTP/1.0\r\nExpect: 100-continue\r\nContent-Length: 4\r\n"
                         b"X-Name: Pico\r\n\r\ndata")
            with conn.makefile("rb") as stream:
                reply = runpy.run_path(str(Path(__file__).with_name("server.py")))["reply"]
                status, _, body = reply(stream)
                self.assertEqual((status, body), (200, b"POST /ok Pico data"))

    def websocket_exchange(self, alpn=True):
        wire = runpy.run_path(str(Path(__file__).with_name("websocket.py")))
        ctx = ssl.create_default_context(cafile=self.ca)
        if alpn:
            ctx.set_alpn_protocols(["http/1.1"])
        with socket.create_connection((LOCAL, self.port), timeout=5) as conn:
            with ctx.wrap_socket(conn, server_hostname="localhost") as tls, tls.makefile("rb") as stream:
                self.assertEqual(tls.selected_alpn_protocol(), "http/1.1" if alpn else None)
                tls.sendall(b"GET /chat HTTP/1.1\r\nHost: localhost:" + str(self.port).encode() +
                            b"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: "
                            + wire["KEY"] + b"\r\nSec-WebSocket-Version: 13\r\n\r\n")
                line, headers = wire["headers"](stream)
                self.assertEqual(line.split()[:2], [b"HTTP/1.1", b"101"])
                self.assertEqual(headers[b"sec-websocket-accept"], wire["ACCEPT"])
                tls.sendall(wire["frame"](1, b"hello", masked=True))
                self.assertEqual(wire["receive"](stream, masked=False), (1, b"HTTP/1.1 hello"))
                self.assertEqual(wire["receive"](stream, masked=False), (8, b"\x03\xe8done"))
                tls.sendall(wire["frame"](8, b"\x03\xe8", masked=True))

    def test_secure_websocket(self):
        with self.server(1):
            self.websocket_exchange()

    def test_direct_wss_reaps_each_relay(self):
        with self.server(4, direct=True) as server:
            proc = Path("/proc") / str(server.pid)
            children = proc / "task" / str(server.pid) / "children"
            descriptors = proc / "fd"
            baseline = len(list(descriptors.iterdir())) if descriptors.is_dir() else None
            for i in range(1, 4):
                self.websocket_exchange(alpn=i != 2)
                self.marker(self.port_file.with_suffix(f".closed{i}"), server)
                if children.is_file():
                    self.assertFalse(children.read_text().strip())
                elif os.uname().sysname == "Darwin":
                    parents = subprocess.check_output(["ps", "-ax", "-o", "ppid="], text=True, timeout=5)
                    self.assertEqual(parents.split().count(str(server.pid)), 0)
                if baseline is not None:
                    self.assertEqual(len(list(descriptors.iterdir())), baseline)
            self.assertEqual(subprocess.check_output(self.curl_args("1.1", "/direct"), timeout=12),
                             b"direct\n1.1 200")


if __name__ == "__main__":
    unittest.main(verbosity=2)
