"""QUIC admission under forged, abandoned and idle peers, over loopback.

Anyone can send an Initial from a forged address. These tests check that
such peers keep to their own small limit, that every HTTP version stays
available, and that ordinary clients see no difference on a quiet server.
"""
from contextlib import contextmanager
import os
from pathlib import Path
import platform
import runpy
import select
import signal
import socket
import subprocess
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[3]
LOCAL = "127.0.0.1"
TOOLS = runpy.run_path(str(Path(__file__).with_name("modern.py")))
UNPROVEN = 4  # peers that may connect without a Retry token
PROGRAM = r'''
import http
import scan

fn handle(req: string) -> Result {
    target = http.target(req)?
    if target == "/wait" {
        writeFile(arg(1) + ".entered", "yes")?
        // Reading the named pipe blocks until the test writes it.
        return http.respond(req, 200, "", readFile(arg(1) + ".release")?)
    }
    if target == "/large" { return http.respond(req, 200, "", readFile(arg(1) + ".large")?) }
    return http.respond(req, 200, "", http.protocol(req)?)
}

fn main() {
    if arg(1) == "client" {
        q = http.request("GET", arg(2))
        limit = scan.integer(arg(5), 0)
        q.options = http.version(http.options(2000, u64(limit.value), 0, 0, 0), arg(3))?
        q.options = http.trust(q.options, arg(4))?
        reply = http.response(http.send(q)?)
        body = reply.body
        print(text(reply.status) + " " + text(body.len) + " " + body)
        return
    }
    server = http.listenTls("", 0, arg(2), arg(3))?
    if arg(4) == "retry" { http.quicRetry(server, true)? }
    if arg(4) == "small" { http.maxConnections(server, 2)? }
    http.drainOnSignal(server, true)?
    http.drainTimeout(server, 6000)?
    writeFile(arg(1), http.port(server)?)?
    http.run(server, 4, 0, handle)?
}
'''


def junk():
    """A well-formed Initial header with random IDs and a random payload."""
    return (b"\xc3\0\0\0\1\x08" + os.urandom(8) + b"\x08" + os.urandom(8) +
            b"\0\x44\x90" + os.urandom(1200 - 26))


def children(process):
    out = subprocess.run(["pgrep", "-P", str(process.pid)], capture_output=True, text=True, timeout=10)
    return {int(line) for line in out.stdout.split()}


class Relay:
    """Forward one client's datagrams and record the QUIC packet types."""

    def __init__(self, port, hold=False):
        self.front = socket.socket(type=socket.SOCK_DGRAM)
        self.front.bind((LOCAL, 0))
        self.back = socket.socket(type=socket.SOCK_DGRAM)
        self.back.connect((LOCAL, port))
        self.port = self.front.getsockname()[1]
        self.hold = hold  # keep 1-RTT packets from the server
        self.sent, self.received = [], []
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        peer = None
        while not self.stop.is_set():
            for ready in select.select([self.front, self.back], [], [], .05)[0]:
                try:
                    if ready is self.front:
                        data, peer = self.front.recvfrom(4096)
                        self.sent.append(data)
                        if data[0] >= 128 or not self.hold:
                            self.back.send(data)
                    elif peer:
                        data = self.back.recv(4096)
                        self.received.append(data)
                        self.front.sendto(data, peer)
                except OSError:
                    pass

    def retried(self):
        return any(data[0] & 0xf0 == 0xf0 for data in self.received)

    def close(self):
        self.stop.set()
        self.thread.join()
        self.front.close()
        self.back.close()


class Admission(unittest.TestCase):
    marker = TOOLS["Modern"].marker

    @classmethod
    def setUpClass(cls):
        cls.curl, cls.http3 = TOOLS["find_curl"]()
        openssl = next(TOOLS["tools"]("openssl"), None)
        if not openssl or not cls.curl:
            raise unittest.SkipTest("need openssl and a curl build with TLS and HTTP/2")
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = Path(temp.name)
        TOOLS["certificates"](openssl, cls.work)
        cls.ca = cls.work / "ca.pem"
        source = cls.work / "main.vel"
        source.write_text(PROGRAM)
        cls.binary = cls.work / "admission"
        subprocess.run([ROOT / "vela", "build", source, "-o", cls.binary],
                       check=True, stdout=subprocess.PIPE, timeout=300)

    def setUp(self):
        self.sockets = []
        self.addCleanup(lambda: [udp.close() for udp in self.sockets])

    @contextmanager
    def server(self, mode="normal"):
        with tempfile.TemporaryDirectory(dir=self.work) as temp:
            self.port_file = Path(temp) / "port"
            args = [self.binary, self.port_file, self.work / "server.pem", self.work / "server.key", mode]
            with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
                try:
                    self.port = int(self.marker(self.port_file, process))
                    yield process
                    if process.returncode is None:
                        self.assertIsNone(process.poll(), "the listener ended early")
                finally:
                    # Forked peers follow their supervisor.
                    process.kill()

    @contextmanager
    def relay(self, **options):
        relay = Relay(self.port, **options)
        try:
            yield relay
        finally:
            relay.close()

    def client(self, port=None, path="/", timeout=8000):
        url = f"https://{LOCAL}:{port or self.port}{path}"
        client = subprocess.Popen([self.binary, "client", url, "HTTP/3", self.ca, str(timeout)],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.addCleanup(self.end, client)
        return client

    def freeze(self, process):
        """Stop the current peer processes and end them after the test."""
        stuck = children(process)
        for pid in stuck:
            os.kill(pid, signal.SIGSTOP)
            self.addCleanup(self.thaw, pid)
        return stuck

    def thaw(self, pid):
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    def end(self, client):
        if client.returncode is None:
            client.kill()
            client.communicate()

    def finish(self, client, body=b"HTTP/3"):
        with client:
            out, err = client.communicate(timeout=20)
        self.assertEqual((client.returncode, out), (0, b"200 %d %s\n" % (len(body), body)), err)

    def get(self, flag, port=None):
        """One request from an independent client on a fresh connection."""
        url = f"https://{LOCAL}:{port or self.port}/"
        result = subprocess.run([self.curl, "--disable", "--noproxy", "*", "--silent", "--show-error", flag,
                                 "--max-time", "8", "--cacert", self.ca, "--write-out", " %{http_code}", url],
                                capture_output=True, timeout=12)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def tcp(self, count=3):
        for _ in range(count):
            self.assertEqual(self.get("--http1.1"), b"HTTP/1.1 200")
        self.assertEqual(self.get("--http2"), b"HTTP/2 200")

    def wait(self, condition, message, limit=8):
        end = time.monotonic() + limit
        while not condition():
            if time.monotonic() > end:
                self.fail(message)
            time.sleep(.02)

    def send(self, packet):
        udp = socket.socket(type=socket.SOCK_DGRAM)
        self.sockets.append(udp)
        udp.sendto(packet, (LOCAL, self.port))
        return udp

    def initial(self):
        """The first datagram of a real client that never hears back."""
        with socket.socket(type=socket.SOCK_DGRAM) as sink:
            sink.bind((LOCAL, 0))
            sink.settimeout(8)
            client = self.client(port=sink.getsockname()[1])
            try:
                return sink.recv(4096)
            finally:
                self.end(client)

    def available(self, retry):
        """Every HTTP version answers, and Retry appears only when expected."""
        self.tcp()
        with self.relay() as relay:
            self.finish(self.client(port=relay.port))
            self.assertEqual(relay.retried(), retry)

    def abandoned(self, packets):
        with self.server() as process:
            self.available(retry=False)
            self.wait(lambda: not children(process), "peers of finished requests remain")
            for packet in packets:
                self.send(packet)
            self.wait(lambda: len(children(process)) >= UNPROVEN, "peers did not start")
            self.available(retry=True)
            self.wait(lambda: len(children(process)) <= UNPROVEN, "abandoned peers exceed their limit")

    def test_junk_initials(self):
        self.abandoned([junk() for _ in range(40)])

    def test_valid_initials_without_follow_up(self):
        # Initial keys derive from public bytes, so these need no secret.
        self.abandoned([self.initial()] * 40)

    def test_idle_peers_leave_tcp_budget(self):
        # Nine finished handshakes exceed the TCP request budget of eight.
        with self.server():
            relays = []
            try:
                for _ in range(9):
                    relays.append(Relay(self.port, hold=True))
                    self.client(port=relays[-1].port)
                for relay in relays:
                    # The server uses 1-RTT packets after the client Finished.
                    self.wait(lambda: any(data[0] < 128 for data in relay.received), "no handshake")
                self.tcp()
                self.finish(self.client())
            finally:
                for relay in relays:
                    relay.close()

    def test_full_table(self):
        with self.server("small") as process:
            packet = self.initial()
            for _ in range(2):
                self.send(packet)
            self.wait(lambda: len(children(process)) == 2, "peers did not start")
            # A proven peer replaces one that never answered.
            with self.relay() as relay:
                self.finish(self.client(port=relay.port, timeout=6000))
                self.assertTrue(relay.retried())

    def test_finished_peers_are_not_replaced(self):
        with self.server("small") as process, self.relay(hold=True) as one, self.relay(hold=True) as two:
            clients = [self.client(port=relay.port) for relay in (one, two)]
            for relay in (one, two):
                self.wait(lambda: any(data[0] < 128 for data in relay.received), "no handshake")
            peers = children(process)
            for packet in [junk(), self.initial()]:
                self.send(packet)
            self.tcp(1)
            self.assertLessEqual(peers, children(process))
            self.assertEqual(len(peers), 2)
            # Both still answer once their requests get through.
            one.hold = two.hold = False
            for client in clients:
                self.finish(client)

    def test_transfer_during_flood(self):
        with self.server() as process:
            body = b"0123456789abcdef" * 8000
            self.port_file.with_name("port.large").write_bytes(body)
            stop = threading.Event()

            def flood():
                with socket.socket(type=socket.SOCK_DGRAM) as udp:
                    while not stop.wait(.005):
                        for _ in range(10):
                            udp.sendto(junk(), (LOCAL, self.port))

            thread = threading.Thread(target=flood)
            thread.start()
            try:
                self.wait(lambda: len(children(process)) >= UNPROVEN, "flood did not arrive")
                transfers = [self.client(path="/large") for _ in range(3)]
                self.tcp(10)
                for transfer in transfers:
                    self.finish(transfer, body)
            finally:
                stop.set()
                thread.join()

    def test_drain_waits_for_requests_only(self):
        with self.server() as process:
            os.mkfifo(self.port_file.with_name("port.release"))
            packet = self.initial()
            for _ in range(UNPROVEN):
                self.send(packet)
            self.wait(lambda: len(children(process)) == UNPROVEN, "peers did not start")
            # Nor may the supervisor wait for a peer process that is stuck.
            self.freeze(process)
            client = self.client(path="/wait")
            self.marker(self.port_file.with_name("port.entered"), process)
            process.send_signal(signal.SIGTERM)

            def draining():
                with socket.create_connection((LOCAL, self.port), timeout=5) as conn:
                    conn.settimeout(.2)
                    try:
                        return conn.recv(100).startswith(b"HTTP/1.1 503")
                    except socket.timeout:
                        return False

            self.wait(draining, "shutdown did not start")
            self.assertIsNone(process.poll(), "shutdown abandoned an HTTP/3 request")
            with open(self.port_file.with_name("port.release"), "w") as pipe:
                pipe.write("done")
            self.finish(client, b"done")
            out, err = process.communicate(timeout=15)
            self.assertEqual((process.returncode, out), (0, b""), err)

    def test_stuck_peers_are_ended(self):
        # A peer process ends its own handshake after ten seconds. One that
        # cannot must still give its place back.
        with self.server() as process:
            for _ in range(UNPROVEN):
                self.send(junk())
            self.wait(lambda: len(children(process)) == UNPROVEN, "peers did not start")
            stuck = self.freeze(process)

            def ended():
                self.finish(self.client())
                return not stuck & children(process)

            self.wait(ended, "stopped peer processes remain", 25)
            self.available(retry=False)

    def test_required_retry(self):
        with self.server("retry") as process:
            self.send(junk())
            self.available(retry=True)
            self.wait(lambda: not children(process), "an unproven peer started a process")

    def test_two_packet_hello(self):
        # A hybrid key share makes ClientHello span two Initial datagrams.
        if not self.http3:
            self.skipTest("need curl with HTTP/3")
        for crowded in (False, True):
            with self.subTest(crowded=crowded), self.server() as process, self.relay() as relay:
                if crowded:
                    for _ in range(UNPROVEN):
                        self.send(junk())
                    self.wait(lambda: len(children(process)) == UNPROVEN, "peers did not start")
                self.assertEqual(self.get("--http3-only", relay.port), b"HTTP/3 200")
                self.assertEqual(relay.retried(), crowded)
                # Both datagrams of the first flight precede any other packet.
                self.assertTrue(all(len(data) >= 1200 and data[0] & 0xf0 == 0xc0 for data in relay.sent[:2]))

    def test_pure_admission(self):
        # Token binding, lifetime and the integrity tag. Linux runs this
        # through pure.py. Here link it with the Darwin system calls.
        source = ROOT / "packages/vela-http/pure/test_qretry.vel"
        subprocess.run([ROOT / "vela", "build", source, "--target", "aarch64-linux-freestanding",
                        "-o", self.work / "linux"], check=True, stdout=subprocess.PIPE, timeout=120)
        if platform.system() != "Darwin":
            return
        runtime = ROOT / "packages/vela/src"
        subprocess.run([ROOT / "vela", "asm", source, "-o", self.work / "retry.s"],
                       check=True, stdout=subprocess.PIPE, timeout=120)
        subprocess.run(["clang", "-I", runtime, self.work / "retry.s", runtime / "hostsys_darwin.s",
                        "-o", self.work / "retry"], check=True, timeout=120)
        result = subprocess.run([self.work / "retry"], capture_output=True, timeout=30)
        self.assertEqual((result.returncode, result.stdout), (0, b""), result.stderr)


if __name__ == "__main__":
    unittest.main()
