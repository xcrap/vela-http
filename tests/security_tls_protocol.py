"""Loopback regression tests for the TLS record, relay and handshake rules.

Every peer is Python's ssl module or the openssl command. Certificates are
created for the run. Quiet connections are measured together, so the whole
file takes about a minute.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import hmac
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import unittest

HTTP = Path(__file__).resolve().parents[1]
ROOT = HTTP.parents[1]
LOCAL = "127.0.0.1"
QUIET = 32  # The relays used to give up after 30 seconds.
V12, V13 = ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3
PROGRAM = r'''
import http

fn answer(req: string) -> Result {
    target = http.target(req)?
    if contains(target, "/wait") {
        // Reading a named pipe blocks until the test writes to it.
        return http.respond(req, 200, "", readFile("." + target)?)
    }
    if target == "/chat" {
        ws = http.wsUpgrade(req, 60000)?
        message = http.wsRead(ws)?
        http.wsSend(ws, "echo " + message)?
        return http.wsClose(ws, 1000, "done")
    }
    return http.respond(req, 200, "", target)
}

fn main() {
    if arg(1) == "serve" {
        s = http.listenTls("127.0.0.1", 0, arg(3), arg(4))?
        http.idleTimeout(s, 60000)?
        if arg(5) != "" { http.clientCA(s, arg(5))? }
        writeFile(arg(2), http.port(s)?)?
        http.run(s, 6, 0, answer)?
        return
    }
    q = http.request("GET", arg(2))
    q.options = http.version(http.options(5000, 50000, 0, 0, 0), arg(4))?
    q.options = http.trust(q.options, arg(3))?
    reply = http.response(http.send(q)?)
    writeFile(arg(5), text(reply.status) + " " + reply.body)?
    if arg(6) != "" { print(readFile(arg(6))?) }
}
'''

# Writes this process' writable memory to $DUMP.PID on SIGUSR1. Memory that
# the program has freed is part of it, which the language itself never shows.
DUMPER = r'''
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
static char stack[65536], base[512];
static void dump(int unused) {
    char part[600], done[600];
    snprintf(part, 600, "%s.%d.part", base, getpid());
    snprintf(done, 600, "%s.%d", base, getpid());
    int out = open(part, O_CREAT | O_TRUNC | O_WRONLY, 0600);
    mach_vm_address_t at = 0;
    mach_vm_size_t size = 0;
    natural_t depth = 0;
    for (;; at += size) {
        struct vm_region_submap_info_64 info;
        mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
        if (mach_vm_region_recurse(mach_task_self(), &at, &size, &depth, (vm_region_recurse_info_t)&info, &count)) break;
        if (info.is_submap) { depth++; size = 0; continue; }
        if ((info.protection & 3) != 3 || size > 1u << 28 || info.pages_dirtied + info.pages_swapped_out == 0) continue;
        for (mach_vm_size_t sent = 0; sent < size;) {
            ssize_t n = write(out, (char *)at + sent, size - sent);
            if (n <= 0) break;
            sent += n;
        }
    }
    close(out);
    rename(part, done);
}
__attribute__((constructor)) static void begin(void) {
    const char *name = getenv("DUMP");
    if (!name) return;
    snprintf(base, 512, "%s", name);
    stack_t alternate = {.ss_sp = stack, .ss_size = sizeof stack};
    sigaltstack(&alternate, 0);
    struct sigaction action = {.sa_handler = dump, .sa_flags = SA_ONSTACK | SA_RESTART};
    sigaction(SIGUSR1, &action, 0);
}
'''

CONFIG = """[req]
distinguished_name=dn
prompt=no
[dn]
CN=localhost
[ca]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign
[server]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=IP:127.0.0.1,DNS:localhost
[client]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
"""


def request(path="/ok", close=True):
    end = "Connection: close\r\n\r\n" if close else "\r\n"
    return f"GET {path} HTTP/1.1\r\nHost: localhost\r\n{end}".encode()


def descendants(pid):
    table = [tuple(map(int, line.split())) for line in
             subprocess.check_output(["ps", "-axo", "pid=,ppid="], text=True).splitlines()]
    found = [pid]
    for parent in found:
        found += [child for child, owner in table if owner == parent]
    return found


def alive(pid):
    state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout
    return bool(state.strip()) and not state.startswith("Z")


def compact(memory):
    """Shorten long runs of untouched pages, more than a TLS state apart."""
    page, blank, kept, run = 16384, bytes(16384), [], 0
    for at in range(0, len(memory), page):
        part = memory[at:at + page]
        run = run + 1 if part == blank else 0
        if run <= 8:
            kept.append(part)
    return b"".join(kept)


def expand(secret, label, size):
    label = b"tls13 " + label
    info = struct.pack(">HB", size, len(label)) + label + b"\0\1"
    return hmac.new(secret, info, hashlib.sha256).digest()[:size]


class TLSProtocol(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.folder = Path(temp.name).resolve()
        cls.app = cls.build(PROGRAM)
        (cls.folder / "test.cnf").write_text(CONFIG)
        cls.issue("ca", "ca")
        cls.issue("server", "server", "ca")

    @classmethod
    def build(cls, source, *options, tree="app"):
        folder = cls.folder / tree
        folder.mkdir(exist_ok=True)
        (folder / "main.vel").write_text(source)
        result = subprocess.run([ROOT / "vela", "build", folder / "main.vel", *options, "-o", folder / "main"],
                                capture_output=True, text=True, timeout=300)
        if result.returncode:
            raise AssertionError(result.stderr + result.stdout)
        return folder / "main"

    @classmethod
    def issue(cls, name, kind, ca=None, curve="prime256v1"):
        def openssl(*args):
            subprocess.run(["openssl", *args], cwd=cls.folder, capture_output=True, check=True, timeout=30)
        openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:" + curve, "-out", name + ".key")
        args = ["req", "-new", "-config", "test.cnf", "-key", name + ".key", "-subj", "/CN=" + name]
        if not ca:
            openssl(*args, "-x509", "-days", "2", "-extensions", kind, "-out", name + ".pem")
            return
        openssl(*args, "-out", name + ".csr")
        openssl("x509", "-req", "-in", name + ".csr", "-CA", ca + ".pem", "-CAkey", ca + ".key",
                "-set_serial", "7", "-days", "2", "-extfile", "test.cnf", "-extensions", kind, "-out", name + ".pem")

    @contextmanager
    def serve(self, ca="", env=None, identity="server"):
        with tempfile.TemporaryDirectory(dir=self.folder) as name:
            work = Path(name)
            log = (work / "log").open("wb")
            process = subprocess.Popen([self.app, "serve", "port", f"../{identity}.pem", f"../{identity}.key", ca], cwd=work,
                                       stdout=log, stderr=log, env=dict(os.environ, **(env or {})))
            try:
                until = time.monotonic() + 15
                while not (work / "port").exists() or not (work / "port").read_text():
                    self.assertIsNone(process.poll(), (work / "log").read_text())
                    self.assertLess(time.monotonic(), until, "server did not start")
                    time.sleep(.02)
                yield int((work / "port").read_text()), process, work
            finally:
                for pid in reversed(descendants(process.pid)):
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                process.wait()
                log.close()

    def context(self, version, alpn=None, identity=None):
        context = ssl.create_default_context(cafile=str(self.folder / "ca.pem"))
        context.minimum_version = context.maximum_version = version
        if alpn:
            context.set_alpn_protocols(alpn)
        if identity:
            context.load_cert_chain(self.folder / (identity + ".pem"), self.folder / (identity + ".key"))
        return context

    @staticmethod
    def connect(context, port, timeout=10):
        raw = socket.create_connection((LOCAL, port), timeout=timeout)
        try:
            return context.wrap_socket(raw, server_hostname="localhost")
        except BaseException:
            raw.close()
            raise

    def fetch(self, context, port, path="/ok"):
        with self.connect(context, port) as peer:
            peer.sendall(request(path))
            return peer.makefile("rb").read()

    # Records and relay limits, in the freestanding modules themselves.
    @unittest.skipUnless(platform.system() == "Darwin", "Linux runs these through tests/pure.py")
    def test_record_limits(self):
        work = self.folder / "pure"
        for source in (HTTP / "pure").glob("*.vel"):
            if not source.stem.startswith("test_") and not source.stem.endswith("example"):
                target = work / "packages" / source.stem
                target.mkdir(parents=True)
                shutil.copy(source, target)
        subprocess.run(["clang", "-arch", "arm64", "-c", ROOT / "packages/vela/src/hostsys_darwin.s",
                        "-o", work / "host.o"], check=True, timeout=60)
        (work / "host.link").write_text("input host.o\n")
        for name in ("test_tlsio", "test_tls12", "test_helloread", "test_tls"):
            with self.subTest(name=name):
                program = self.build((HTTP / "pure" / (name + ".vel")).read_text(),
                                     "--native", work / "host.link", tree="pure")
                result = subprocess.run([program], capture_output=True, text=True, timeout=60)
                self.assertEqual((result.returncode, result.stderr), (0, ""), result.stdout)

    def test_alpn_mismatch(self):
        with self.serve() as (port, _, _):
            for version in (V13, V12):
                for names in (["ftp"], ["h3"], ["http/1.0"], ["imap", "postgresql"]):
                    with self.subTest(version=version, names=names):
                        with self.assertRaises(ssl.SSLError) as error:
                            self.fetch(self.context(version, names), port)
                        self.assertIn("no application protocol", str(error.exception).replace("_", " ").lower())
                for names in (None, ["http/1.1"], ["ftp", "http/1.1"]):
                    with self.subTest(version=version, names=names):
                        self.assertTrue(self.fetch(self.context(version, names), port).startswith(b"HTTP/1.1 200"))
                with self.connect(self.context(version, ["http/1.1", "h2"]), port) as peer:
                    self.assertEqual(peer.selected_alpn_protocol(), "h2")
            # Unsupported groups cannot be rescued by fallback or ALPN.
            for names in (["ftp"], ["http/1.1"], None):
                context = self.context(V13, names)
                context.set_ecdh_curve("secp521r1")
                with self.subTest(curve="P-521", names=names), self.assertRaises(ssl.SSLError) as error:
                    self.fetch(context, port)
                self.assertIn("handshake failure", str(error.exception).replace("_", " ").lower())

    def test_nist_groups(self):
        # Before TLS 1.3, OpenSSL also checks the signing certificate's
        # curve against supported_groups. Match signing and ECDHE groups.
        self.issue("server384", "server", "ca", "secp384r1")
        for curve, identity in (("prime256v1", "server"), ("secp384r1", "server384")):
            with self.serve(identity=identity) as (port, _, _):
                for version in (V12, V13):
                    with self.subTest(version=version, curve=curve):
                        context = self.context(version, ["http/1.1"])
                        context.set_ecdh_curve(curve)
                        self.assertTrue(self.fetch(context, port).startswith(b"HTTP/1.1 200"))

    @contextmanager
    def foreign_ticket(self, limit):
        """A real session, with early data allowed, from another server."""
        server = subprocess.Popen(["openssl", "s_server", "-accept", LOCAL + ":0", "-tls1_3", "-cert", "server.pem",
                                   "-key", "server.key", "-alpn", "http/1.1", "-early_data", "-max_early_data",
                                   str(limit)], cwd=self.folder, stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        path = self.folder / f"session.{limit}"
        reader = threading.Thread(target=server.stdout.read)
        try:
            port = None
            while port is None:
                line = server.stdout.readline()
                self.assertTrue(line, "s_server did not start")
                found = re.match(rb"ACCEPT .*:(\d+)", line)
                port = found and int(found[1])
            reader.start()
            client = subprocess.Popen(["openssl", "s_client", "-connect", f"{LOCAL}:{port}", "-tls1_3", "-alpn",
                                       "http/1.1", "-servername", "localhost", "-CAfile", "ca.pem", "-sess_out", path],
                                      cwd=self.folder, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                      stderr=subprocess.DEVNULL)
            until = time.monotonic() + 10
            while not path.exists() or b"END SSL" not in path.read_bytes():
                self.assertLess(time.monotonic(), until, "no ticket")
                time.sleep(.02)
            client.kill()
            client.communicate()
            yield path
        finally:
            server.kill()
            server.wait()
            server.stdin.close()
            if reader.ident:
                reader.join()
            server.stdout.close()

    def resume(self, port, session, early=None):
        args = ["openssl", "s_client", "-connect", f"{LOCAL}:{port}", "-tls1_3", "-alpn", "http/1.1", "-servername",
                "localhost", "-CAfile", "ca.pem", "-verify_return_error", "-ign_eof", "-sess_in", session]
        if early:
            (self.folder / "early").write_bytes(early)
            args += ["-early_data", "early"]
        return subprocess.run(args, cwd=self.folder, input=request("/after"), capture_output=True, timeout=20)

    def test_unknown_ticket(self):
        with self.serve() as (port, _, _), self.foreign_ticket(16384) as session:
            for early in (None, request("/early", False), request("/" + "e" * 12000, False)):
                with self.subTest(early=early and len(early)):
                    result = self.resume(port, session, early)
                    output = result.stdout + result.stderr
                    self.assertIn(b"HTTP/1.1 200", output, output[-600:])
                    self.assertIn(b"\r\n\r\n/after", output)
                    self.assertNotIn(b"/early", output)
                    self.assertIn(b"New, TLSv1.3", output)
                    if early:
                        self.assertIn(b"Early data was rejected", output)
        # The allowance is finite. A server that promised more is not ours.
        with self.serve() as (port, _, _), self.foreign_ticket(60000) as session:
            result = self.resume(port, session, b"x" * 40000)
            output = result.stdout + result.stderr
            self.assertIn(b"Early data was rejected", output)
            self.assertNotIn(b"HTTP/1.1 200", output)
            # The listener is unaffected.
            self.assertIn(b"/ok", self.fetch(self.context(V13), port))

    def test_garbage_without_early_data(self):
        """Trial decryption is only for a client that offered early data."""
        with self.serve() as (port, _, _), socket.create_connection((LOCAL, port), timeout=10) as raw:
            incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
            peer = self.context(V13).wrap_bio(incoming, outgoing, server_hostname="localhost")
            with self.assertRaises(ssl.SSLWantReadError):
                peer.do_handshake()
            raw.sendall(outgoing.read())
            while True:
                data = raw.recv(65536)
                self.assertTrue(data)
                incoming.write(data)
                try:
                    peer.do_handshake()
                    break
                except ssl.SSLWantReadError:
                    self.assertFalse(outgoing.pending)
            raw.sendall(b"\x17\x03\x03\0\x30" + bytes(48))
            with self.assertRaises(ssl.SSLError) as error:
                while True:
                    data = raw.recv(65536)
                    self.assertTrue(data, "no alert")
                    incoming.write(data)
                    try:
                        peer.read(1)
                    except ssl.SSLWantReadError:
                        pass
            self.assertIn("bad record mac", str(error.exception).replace("_", " ").lower())

    def test_p384_client_certificate(self):
        self.issue("other", "ca")
        self.issue("client256", "client", "ca")
        self.issue("client384", "client", "ca", "secp384r1")
        self.issue("stranger384", "client", "other", "secp384r1")
        with self.serve(ca="../ca.pem") as (port, _, _):
            for version in (V12, V13):
                for name in ("client256", "client384"):
                    with self.subTest(version=version, name=name):
                        reply = self.fetch(self.context(version, identity=name), port)
                        self.assertTrue(reply.startswith(b"HTTP/1.1 200"), reply)
                for name in ("stranger384", None):
                    with self.subTest(version=version, name=name):
                        try:
                            reply = self.fetch(self.context(version, identity=name), port)
                        except (ssl.SSLError, ConnectionError):
                            reply = b""
                        self.assertEqual(reply, b"")
            # Everything up to CertificateVerify is in the clear in TLS 1.2.
            # Stop after it, so that only the signature can be the reason.
            for damaged in (False, True):
                with self.subTest(damaged=damaged):
                    self.assertEqual(self.verify_only(port, damaged), b"\x15\x03\x03\0\2\2\x33" if damaged else b"")

    def verify_only(self, port, damaged):
        with socket.create_connection((LOCAL, port), timeout=10) as raw:
            incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
            peer = self.context(V12, identity="client384").wrap_bio(incoming, outgoing, server_hostname="localhost")
            flight = b""
            while b"\x14\x03\x03\0\1\1" not in flight:
                try:
                    peer.do_handshake()
                except ssl.SSLWantReadError:
                    flight = outgoing.read()
                    if b"\x14\x03\x03\0\1\1" not in flight:
                        raw.sendall(flight)
                        incoming.write(raw.recv(65536))
            records, at = [], 0
            while at < len(flight):
                end = at + 5 + int.from_bytes(flight[at + 3:at + 5], "big")
                if flight[at] != 22:
                    break
                records.append(bytearray(flight[at:end]))
                at = end
            # ECDSA with SHA-256, although the key is on P-384.
            self.assertIn(b"\4\3", records[-1])
            if damaged:
                records[-1][-1] ^= 1
            raw.sendall(b"".join(records))
            raw.settimeout(10 if damaged else .5)
            try:
                return raw.recv(64)
            except socket.timeout:
                return b""

    def test_quiet_connections(self):
        """Silence longer than the old limit, on every kind of connection."""
        # A TLS record boundary may separate the headers and body. Drain
        # the complete first response while keeping the connection open.
        def first_response(peer):
            response = bytearray()
            while not response.endswith(b"\r\n\r\n/one"):
                chunk = peer.recv(4096 - len(response))
                self.assertTrue(chunk, bytes(response))
                response.extend(chunk)
                self.assertLess(len(response), 4096)
            return bytes(response)

        def slow(port, work, version):
            name = f"wait{version.value}"
            os.mkfifo(work / name)
            with self.connect(self.context(version), port, 50) as peer:
                peer.sendall(request("/" + name))
                time.sleep(QUIET)
                # The handler reads this. Without a reader, do not block here.
                pipe = os.open(work / name, os.O_WRONLY | os.O_NONBLOCK)
                os.write(pipe, b"late")
                os.close(pipe)
                return peer.makefile("rb").read()

        def reused(port, work, version):
            with self.connect(self.context(version), port, 50) as peer:
                peer.sendall(request("/one", False))
                first = first_response(peer)
                time.sleep(QUIET)
                peer.sendall(request("/two"))
                return first + peer.makefile("rb").read()

        def chat(port, work, version):
            with self.connect(self.context(version), port, 50) as peer:
                peer.sendall(b"GET /chat HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                             b"Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\nSec-WebSocket-Version: 13\r\n\r\n")
                head = peer.recv(4096)
                time.sleep(QUIET)
                peer.sendall(b"\x81\x83\0\0\0\0hey")
                return head + peer.recv(4096)

        def client(port, work, version):
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = context.maximum_version = version
            reply = work / f"reply{version.value}"
            context.load_cert_chain(self.folder / "server.pem", self.folder / "server.key")
            with socket.create_server((LOCAL, 0)) as listener:
                listener.settimeout(10)
                process = subprocess.Popen([self.app, "get", f"https://localhost:{listener.getsockname()[1]}/",
                                            self.folder / "ca.pem", "HTTP/1.1", reply],
                                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                raw, _ = listener.accept()
                raw.settimeout(50)
                with context.wrap_socket(raw, server_side=True) as peer:
                    peer.recv(4096)
                    time.sleep(QUIET)
                    try:
                        peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nlate")
                        peer.recv(1)
                    except OSError:
                        pass
                output = process.communicate(timeout=20)[0]
                return reply.read_bytes() if reply.exists() else output

        expected = {slow: b"\r\n\r\nlate", reused: b"\r\n\r\n/two", chat: b"\x81\x08echo hey", client: b"200 late"}
        with self.serve() as (port, process, work), ThreadPoolExecutor(8) as pool:
            idle = len(descendants(process.pid))
            jobs = {(kind.__name__, version.name): (expected[kind], pool.submit(kind, port, work, version))
                    for kind in expected for version in (V13, V12)}
            # One more stays open, to be orphaned below.
            orphan = self.connect(self.context(V13), port, 50)
            orphan.sendall(request("/one", False))
            self.assertIn(b"/one", first_response(orphan))
            for name, (end, job) in jobs.items():
                with self.subTest(name=name):
                    try:
                        reply = job.result()
                    except OSError as error:
                        reply = repr(error).encode()
                    self.assertTrue(reply.endswith(end) or end in reply, reply[-300:])
            # A relay ends with its application, also when it has slept long.
            until = time.monotonic() + 5
            while len(descendants(process.pid)) > idle + 1 and time.monotonic() < until:
                time.sleep(.05)
            family = descendants(process.pid)
            self.assertLessEqual(len(family), idle + 1)
            process.kill()
            until = time.monotonic() + 5
            while any(alive(pid) for pid in family[1:]) and time.monotonic() < until:
                time.sleep(.05)
            self.assertEqual([pid for pid in family[1:] if alive(pid)], [])
            orphan.close()

    # Secrets in memory. A closed connection leaves none of its keys behind.
    def dump(self, pid, base):
        if platform.system() == "Linux":
            memory = []
            with open(f"/proc/{pid}/mem", "rb", 0) as source:
                for line in Path(f"/proc/{pid}/maps").read_text().splitlines():
                    span, mode = line.split()[:2]
                    if mode.startswith("rw"):
                        start, stop = (int(part, 16) for part in span.split("-"))
                        try:
                            source.seek(start)
                            memory.append(source.read(stop - start))
                        except (OSError, ValueError):
                            pass
            return compact(b"".join(memory))
        path = Path(f"{base}.{pid}")
        os.kill(pid, signal.SIGUSR1)
        until = time.monotonic() + 20
        while not path.exists():
            self.assertLess(time.monotonic(), until, "no memory dump")
            time.sleep(.02)
        data = path.read_bytes()
        path.unlink()
        return compact(data)

    def tracing(self, base):
        if platform.system() == "Linux":
            return {}
        library = self.folder / "dump.dylib"
        if not library.exists():
            (self.folder / "dump.c").write_text(DUMPER)
            subprocess.run(["clang", "-O1", "-dynamiclib", "dump.c", "-o", library], cwd=self.folder,
                           check=True, timeout=60)
        return {"DYLD_INSERT_LIBRARIES": str(library), "DUMP": str(base)}

    def leaks(self, memory, keylog):
        """Names of the logged secrets that occur, plainly or inside HMAC."""
        def words(data):
            return b"".join(data[i:i + 4][::-1] + bytes(4) for i in range(0, len(data), 4))
        found = set()
        for line in keylog.read_text().splitlines():
            if not line or line.startswith("#"):
                continue
            name, _, value = line.split()
            # The exporter secret is not derived by Vela.
            secret = bytes.fromhex(value)[:32]
            for pad in (0, 0x36, 0x5c):
                data = bytes(byte ^ pad for byte in secret)
                if data in memory or words(data) in memory:
                    found.add(name)
        return found

    def test_server_erases_secrets(self):
        base = self.folder / "memory-server"
        with self.serve(env=self.tracing(base)) as (port, process, _):
            time.sleep(.2)
            quiet = len(descendants(process.pid))
            for version in (V13, V12):
                keylog = self.folder / f"server-keys-{version.value}"
                context = self.context(version)
                context.keylog_filename = str(keylog)
                self.assertIn(b"/ok", self.fetch(context, port))
                until = time.monotonic() + 5
                while len(descendants(process.pid)) > quiet and time.monotonic() < until:
                    time.sleep(.05)
                self.assertTrue(keylog.read_text())
                for pid in descendants(process.pid):
                    memory = self.dump(pid, base)
                    # A control: the scan does see this process' data.
                    self.assertIn(b"server.pem", memory)
                    with self.subTest(version=version, pid=pid):
                        self.assertEqual(self.leaks(memory, keylog), set())

    @contextmanager
    def holding(self, url, version, base):
        """A client whose request is complete and which is still running."""
        pipe, done = self.folder / (base.name + ".pipe"), self.folder / (base.name + ".done")
        os.mkfifo(pipe)
        process = subprocess.Popen([self.app, "get", url, "ca.pem", version, done, pipe], cwd=self.folder,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   env=dict(os.environ, **self.tracing(base)))
        try:
            yield process, done
        finally:
            process.kill()
            process.communicate()

    def finished(self, process, done):
        until = time.monotonic() + 20
        while not done.exists() or not done.read_bytes():
            if process.poll() is not None:
                self.fail(process.stdout.read())
            self.assertLess(time.monotonic(), until, "no reply")
            time.sleep(.02)

    def test_client_erases_secrets(self):
        base, keylog = self.folder / "memory-client", self.folder / "client-keys"
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.folder / "server.pem", self.folder / "server.key")
        context.keylog_filename = str(keylog)
        with socket.create_server((LOCAL, 0)) as listener:
            listener.settimeout(10)
            url = f"https://localhost:{listener.getsockname()[1]}/marker"
            with self.holding(url, "HTTP/1.1", base) as (process, done):
                raw, _ = listener.accept()
                raw.settimeout(10)
                with context.wrap_socket(raw, server_side=True) as peer:
                    peer.recv(4096)
                    peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                self.finished(process, done)
                memory = self.dump(process.pid, base)
                self.assertIn(b"/marker", memory)
                self.assertTrue(keylog.read_text())
                self.assertEqual(self.leaks(memory, keylog), set())

    @staticmethod
    def quic_secrets(memory):
        """Traffic secrets and packet keys of the QUIC connections in memory."""
        # No peer logs these keys, so look for them by their relation: the
        # traffic secret, the next one and the packet key made from the first.
        lanes, found = struct.unpack(f"<{len(memory) // 8}Q", memory[:len(memory) // 8 * 8]), set()
        for at in range(len(lanes) - 20):
            if lanes[at] and lanes[at + 3] and lanes[at + 8] and lanes[at + 9]:
                near = memory[at * 8:at * 8 + 160]
                if expand(near[:32], b"quic key", 16) == near[64:80]:
                    found |= {near[:32], near[32:64], near[64:80], near[112:128]}
        return found

    def test_http3_client_erases_secrets(self):
        base = self.folder / "memory-http3"
        with self.serve() as (port, _, _), \
                self.holding(f"https://localhost:{port}/marker", "HTTP/3", base) as (process, done):
            self.finished(process, done)
            self.assertEqual(done.read_bytes(), b"200 /marker")
            memory = self.dump(process.pid, base)
        self.assertIn(b"/marker", memory)
        self.assertEqual(self.quic_secrets(memory), set(), "traffic secret in memory")
        # The TLS state starts with the ClientHello and keeps its phase and
        # secrets behind the transcript.
        for found in re.finditer(rb"\x01\0..\x03\x03", memory, re.S):
            state = memory[found.start() + 129920:found.start() + 129920 + 224]
            if len(state) == 224 and state[0] in range(2, 8) and state[1] == 0:
                self.assertFalse(any(state[32:]), "handshake secrets in memory")

    def test_http3_server_erases_secrets(self):
        """Neither a handler nor the process waiting for it keeps the keys."""
        base = self.folder / "memory-quic"
        with self.serve(env=self.tracing(base)) as (port, process, work):
            time.sleep(.2)
            idle = set(descendants(process.pid))
            os.mkfifo(work / "waiting")
            client = subprocess.Popen([self.app, "get", f"https://localhost:{port}/waiting", "ca.pem", "HTTP/3",
                                       "unused"], cwd=self.folder, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                until, family = time.monotonic() + 10, []
                while len(family) < 2:
                    self.assertLess(time.monotonic(), until, "the handler did not start")
                    time.sleep(.05)
                    family = [pid for pid in descendants(process.pid) if pid not in idle]
                connection, handler = family
                # A control: the connection still needs its keys, and the scan
                # finds them there.
                secrets = self.quic_secrets(self.dump(connection, base))
                self.assertGreaterEqual(len(secrets), 4)
                memory = self.dump(handler, base)
                self.assertIn(b"/waiting", memory)
                self.assertEqual([value.hex() for value in secrets if value in memory], [], "keys in the handler")
            finally:
                client.kill()
                client.wait()
            # The client is gone and the handler still works. The connection
            # ends by its own deadline of 10 seconds and then has no keys.
            until, left = time.monotonic() + 20, secrets
            while left and time.monotonic() < until:
                time.sleep(.2)
                memory = self.dump(connection, base)
                left = [value.hex() for value in secrets if value in memory]
            self.assertEqual(left, [], "keys of a closed connection")
            self.assertTrue(alive(handler), "the handler was ended")
            with open(work / "waiting", "w") as pipe:
                pipe.write("late")


if __name__ == "__main__":
    unittest.main(verbosity=2)
