#!/usr/bin/env python3
"""One HTTP/3 stream must not decide the fate of its connection.

Every case sends the hostile stream next to an ordinary one over loopback.
Run with aioquic installed in the test interpreter. It is used as a frame
level peer, so most requests here are written byte by byte.
"""
from contextlib import contextmanager
import errno
import os
from pathlib import Path
import select
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest

try:
    import pylsqpack
    from aioquic import tls
    from aioquic.buffer import Buffer, encode_uint_var
    from aioquic.quic import events
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.connection import QuicConnection
    from aioquic.quic.packet import QuicPacketType, QuicProtocolVersion, pull_quic_header
    from aioquic.tls import CipherSuite
except ImportError:
    raise SystemExit("skipped: aioquic is not installed") from None

import modern

ROOT = modern.ROOT
PROGRAM = r'''
import http
import scan

fn gate(name: string) -> Result {
    writeFile(arg(1) + "." + name + ".entered", "x")?
    opened = readFile(arg(1) + "." + name)?
    return success(opened)
}

fn size(req: string) -> Result<u64> {
    n = 0
    if arg(5) != "stream" {
        data = http.bodyBytes(req)?
        return success(data.len)
    }
    reading = true
    while reading {
        piece = http.bodyChunk(req)?
        n = n + piece.len
        if piece.len == 0 { reading = false }
    }
    return success(n)
}

fn handle(req: string) -> Result {
    target = http.target(req)?
    if target == "/cookie" { return http.respond(req, 200, "", http.header(req, "cookie")? + "|" + http.headers(req)?) }
    if target == "/deny" { return http.respond(req, 401, "", "denied") }
    if target == "/drip" {
        http.start(req, 200, "")?
        for i in 0..2000 { http.chunk(req, "0123456789abcdef0123456789abcdef\n")? }
        return http.finish(req)
    }
    if target == "/after" {
        done = http.respond(req, 200, "", "replied")
        gate("after")?
        writeFile(arg(1) + ".after.finished", "x")?
        return done
    }
    if target == "/hold" {
        gate("hold")?
        n = size(req)
        writeFile(arg(1) + ".hold.finished", text(n.value))?
        if !n.ok { return http.respond(req, 400, "", "truncated") }
        return http.respond(req, 200, "", "held " + text(n.value))
    }
    n = size(req)?
    return http.respond(req, 200, "", http.method(req)? + " " + text(n))
}

fn main() {
    if arg(1) == "client" || arg(1) == "client6" {
        host = "127.0.0.1"
        if arg(1) == "client6" { host = "[::1]" }
        origin = "https://" + host + ":" + arg(2)
        q = http.request("POST", origin + "/up")
        q.options = http.version(http.options(2000, 6000, 0, 0, 0), "HTTP/3")?
        q.options = http.trust(q.options, arg(3))?
        if arg(4) != "" {
            q.session = http.session()?
            port = scan.integer(arg(5), 0)
            if arg(6) == "other" { origin = "https://localhost:" + arg(2) }
            http.quicPreferredAddress(q.session, origin, arg(4), u64(port.value))?
            if arg(6) == "revoke" { http.quicPreferredAddress(q.session, "", "", 0)? }
        }
        data = heap(300000)
        for mut b in data { b = 'x' }
        q.body = http.bytesText(data)?
        reply = http.response(http.send(q)?)
        print(text(reply.status) + " " + reply.body)
        return
    }
    server = http.listenTls("", 0, arg(2), arg(3))?
    if arg(5) == "stream" { http.streaming(server, true)? }
    workers = scan.integer(arg(4), 0)
    streams = scan.integer(arg(6), 0)
    limit = scan.integer(arg(7), 0)
    http.maxStreams(server, u64(streams.value))?
    idle = scan.integer(arg(8), 0)
    http.idleTimeout(server, u64(idle.value))?
    read = scan.integer(arg(10), 0)
    if read.value != 0 { http.readTimeout(server, u64(read.value))? }
    connections = scan.integer(arg(9), 0)
    if connections.value != 0 { http.maxConnections(server, u64(connections.value))? }
    writeFile(arg(1), http.port(server)?)?
    http.run(server, u64(workers.value), u64(limit.value), handle)?
}
'''

GREASE = 0x21
SETTINGS = b"\x00\x04\x00"  # control stream type and an empty SETTINGS frame


def frame(kind, payload):
    return encode_uint_var(kind) + encode_uint_var(len(payload)) + payload


def section(fields):
    return pylsqpack.Encoder().encode(0, fields)[1]


def head(path=b"/", method=b"GET", *extra):
    return frame(1, section([(b":method", method), (b":scheme", b"https"), (b":authority", b"localhost"),
                             (b":path", path), *extra]))


def length(n):
    return b"content-length", str(n).encode()


def configuration(work, client):
    conf = QuicConfiguration(is_client=client, alpn_protocols=["h3"], server_name="localhost" if client else None,
                             cipher_suites=[CipherSuite.AES_128_GCM_SHA256],
                             supported_versions=[QuicProtocolVersion.VERSION_1])
    if client:
        conf.load_verify_locations(cafile=str(work / "ca.pem"))
    else:
        conf.load_cert_chain(work / "server.pem", work / "server.key")
    return conf


class Wire:
    """The parts that both roles share: one UDP socket and raw streams."""

    def __init__(self):
        self.udp = socket.socket(type=socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", 0))
        self.quic = self.closed = None
        self.ready = False
        self.streams, self.ended, self.resets, self.stops = {}, set(), {}, {}

    def flush(self):
        timer = self.quic.get_timer()
        if timer is not None and timer <= time.monotonic():
            self.quic.handle_timer(now=time.monotonic())
        for data, addr in self.quic.datagrams_to_send(now=time.monotonic()):
            self.udp.sendto(data, addr)

    def step(self):
        if self.quic:
            self.flush()
        if select.select([self.udp], [], [], .005)[0]:
            try:
                data, addr = self.udp.recvfrom(4096)
            except OSError:
                return
            if self.quic is None:
                self.accept(data)
            self.quic.receive_datagram(data, addr, now=time.monotonic())
        if self.quic is None:
            return
        while (event := self.quic.next_event()) is not None:
            if isinstance(event, events.HandshakeCompleted):
                self.ready = True
            elif isinstance(event, events.ConnectionTerminated):
                self.closed = event
            elif isinstance(event, events.StreamReset):
                self.resets[event.stream_id] = event.error_code
            elif isinstance(event, events.StopSendingReceived):
                self.stops[event.stream_id] = event.error_code
            elif isinstance(event, events.StreamDataReceived):
                self.streams.setdefault(event.stream_id, bytearray()).extend(event.data)
                if event.end_stream:
                    self.ended.add(event.stream_id)

    def wait(self, until, seconds=6):
        end = time.monotonic() + seconds
        while not until() and time.monotonic() < end:
            self.step()
        self.flush()
        return bool(until())

    def frames(self, stream, skip=0):
        data, at, found = bytes(self.streams.get(stream, b"")), skip, []
        while at < len(data):
            buf = Buffer(data=data[at:])
            kind, size = buf.pull_uint_var(), buf.pull_uint_var()
            at += buf.tell()
            if size > len(data) - at:
                break
            found.append((kind, data[at:at + size]))
            at += size
        return found


class Peer(Wire):
    def __init__(self, work, port, setup=True):
        super().__init__()
        self.quic = QuicConnection(configuration=configuration(work, True))
        self.quic.connect(("127.0.0.1", port), now=time.monotonic())
        self.opened = set()
        if not self.wait(lambda: self.ready):
            raise AssertionError("no QUIC handshake")
        if setup:
            self.send(2, SETTINGS)

    def open(self, stream):
        # aioquic wants streams of one kind to be created in order.
        for number in range(stream % 4, stream + 1, 4):
            if number not in self.opened:
                self.opened.add(number)
                self.quic._get_or_create_stream_for_send(number)

    def send(self, stream, data, fin=False):
        self.open(stream)
        self.quic.send_stream_data(stream, data, fin)
        self.flush()

    def inject(self, data):
        """Send raw frame bytes alone in one authenticated packet."""
        write = self.quic._write_application

        def once(builder, network_path, now):
            self.quic._write_application = write
            builder.start_packet(QuicPacketType.ONE_RTT, self.quic._cryptos[tls.Epoch.ONE_RTT])
            builder.start_frame(data[0]).push_bytes(data[1:])

        self.quic._write_application = once
        self.flush()

    def statuses(self, stream):
        return [int(dict(pylsqpack.Decoder(0, 0).feed_header(stream, data)[1])[b":status"])
                for kind, data in self.frames(stream) if kind == 1]

    def reply(self, stream):
        """The final status and body of a response with a clean end."""
        if stream not in self.ended:
            return None
        body = b"".join(data for kind, data in self.frames(stream) if kind == 0)
        return self.statuses(stream)[-1], body


class Streams(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = Path(temp.name)
        modern.certificates(next(modern.tools("openssl")), cls.work)
        (cls.work / "main.vel").write_text(PROGRAM)
        cls.binary = cls.work / "streams"
        subprocess.run([ROOT / "vela", "build", cls.work / "main.vel", "-o", cls.binary],
                       check=True, stdout=subprocess.PIPE, timeout=300)

    @contextmanager
    def server(self, mode="buffer", workers=16, streams=16, limit=0, idle=5000, connections=0, read=0):
        with tempfile.TemporaryDirectory(dir=self.work) as temp:
            self.port_file = Path(temp) / "port"
            self.done = threading.Event()
            for name in ("hold", "after"):
                os.mkfifo(self.at(name))
            args = [self.binary, self.port_file, self.work / "server.pem", self.work / "server.key",
                    str(workers), mode, str(streams), str(limit), str(idle), str(connections), str(read)]
            proc = subprocess.Popen(args, stderr=subprocess.PIPE, start_new_session=True)
            try:
                self.until(lambda: self.port_file.exists() and self.port_file.read_text(), "listen")
                proc.port = int(self.port_file.read_text())
                yield proc
            finally:
                self.done.set()
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.stderr.close()
                proc.wait()

    def peer(self, server):
        peer = Peer(self.work, server.port)
        self.addCleanup(peer.udp.close)
        return peer

    def at(self, name):
        return Path(f"{self.port_file}.{name}")

    def until(self, check, what, seconds=8):
        end = time.monotonic() + seconds
        while not check():
            self.assertLess(time.monotonic(), end, f"never did {what}")
            time.sleep(.01)

    def open_gate(self, name):
        """Release the handlers that wait at one gate, now and later. This
        fails if none does, because they were killed there."""
        self.until(lambda: self.push(name), f"wait at the {name} gate")

        def keep(done, path):
            while not done.wait(.02):
                self.push(name, path)

        # A FIFO writer can leave before every blocked reader has woken up.
        threading.Thread(target=keep, args=(self.done, self.at(name)), daemon=True).start()

    def push(self, name, path=None):
        try:
            gate = os.open(path or self.at(name), os.O_WRONLY | os.O_NONBLOCK)
        except OSError as error:
            if error.errno not in (errno.ENXIO, errno.ENOENT):
                raise
            return False
        try:
            os.write(gate, b"go")
        except BrokenPipeError:
            pass
        os.close(gate)
        return True

    def cpu(self, proc):
        """CPU seconds used so far by each process of one server."""
        used = {}
        for line in subprocess.check_output(["ps", "-axo", "pgid=,pid=,time="], text=True).splitlines():
            group, pid, spent = line.split()
            if int(group) == proc.pid:
                seconds = 0
                for part in spent.replace("-", ":").split(":"):
                    seconds = seconds * 60 + float(part)
                used[int(pid)] = seconds
        return used

    def busiest(self, proc, peer=None, window=1.5):
        """The share of one core that the busiest process takes meanwhile.
        A peer keeps its connection awake with about 100 pings a second."""
        before, start = self.cpu(proc), time.monotonic()
        while time.monotonic() < start + window:
            if peer:
                peer.quic.send_ping(0)
                pause = time.monotonic() + .01
                peer.wait(lambda: time.monotonic() > pause)
            else:
                time.sleep(.05)
        after, spent = self.cpu(proc), time.monotonic() - start
        return max(after[pid] - before.get(pid, 0) for pid in after) / spent

    def ordinary(self, peer, stream):
        """A complete exchange on a stream that shares the connection."""
        peer.send(stream, head(b"/", b"POST", length(5)) + frame(0, b"hello"), True)
        self.assertTrue(peer.wait(lambda: stream in peer.ended or peer.closed),
                        f"no reply on stream {stream}")
        self.assertIsNone(peer.closed)
        self.assertEqual(peer.reply(stream), (200, b"POST 5"))

    # http3-2: RESET_STREAM and STOP_SENDING end one stream.

    def test_reset_of_an_upload(self):
        for mode in ("buffer", "stream"):
            with self.subTest(mode=mode), self.server(mode) as server:
                peer = self.peer(server)
                peer.send(4, head(b"/", b"POST", length(9)) + frame(0, b"part")[:3])
                peer.send(0, head(b"/", b"POST", length(9)) + frame(0, b"part"))
                self.ordinary(peer, 8)
                peer.quic.reset_stream(0, 0x10c)
                if mode == "buffer":
                    self.assertTrue(peer.wait(lambda: 0 in peer.resets))
                    self.assertEqual(peer.resets[0], 0x10d)  # H3_REQUEST_INCOMPLETE
                self.ordinary(peer, 12)
                peer.send(4, frame(0, b"part")[3:] + frame(0, b" more"), True)
                self.assertTrue(peer.wait(lambda: 4 in peer.ended))
                self.assertEqual(peer.reply(4), (200, b"POST 9"))

    def test_reset_before_any_byte(self):
        with self.server() as server:
            peer = self.peer(server)
            peer.send(4, head(b"/", b"POST"))
            self.ordinary(peer, 8)
            peer.quic.reset_stream(0, 0x10c)
            self.ordinary(peer, 12)
            self.assertTrue(peer.wait(lambda: 0 in peer.resets))

    def test_cancelled_response(self):
        # The peer drops one response while its handler runs. The stream is
        # reset with the same code and the handler completes its work.
        with self.server() as server:
            peer = self.peer(server)
            peer.send(4, head(b"/", b"POST"))
            peer.send(0, head(b"/hold"), True)
            self.assertTrue(peer.wait(self.at("hold.entered").exists))
            peer.quic.stop_stream(0, 0x10c)
            self.assertTrue(peer.wait(lambda: 0 in peer.resets))
            self.assertEqual(peer.resets[0], 0x10c)
            self.ordinary(peer, 8)
            self.open_gate("hold")
            self.assertTrue(peer.wait(self.at("hold.finished").exists))
            self.ordinary(peer, 12)
            peer.send(4, b"", True)
            self.assertTrue(peer.wait(lambda: 4 in peer.ended))
            self.assertEqual(peer.reply(4), (200, b"POST 0"))

    def test_cancelled_while_waiting(self):
        # A request that is cancelled before its permit arrives must hand
        # the permit back, or the listener would lose a handler for good.
        with self.server(workers=2) as server:
            first = self.peer(server)
            for stream in (0, 4):
                first.send(stream, head(b"/hold"), True)
            self.until(lambda: first.step() or len(self.cpu(server)) == 4, "start two handlers")
            peer = self.peer(server)
            peer.send(0, head(), True)
            peer.send(4, head(b"/", b"POST"))
            peer.wait(lambda: False, .1)
            self.assertNotIn(0, peer.ended)
            peer.quic.stop_stream(0, 0x10c)
            self.assertTrue(peer.wait(lambda: 0 in peer.resets))
            self.open_gate("hold")
            last = self.peer(server)
            for stream in (0, 4):
                last.send(stream, head(b"/after"), True)
            # The open upload keeps the first connection and its permits.
            self.assertTrue(last.wait(lambda: peer.step() or {0, 4} <= last.ended, 4), "a permit was lost")
            self.open_gate("after")
            peer.send(4, b"", True)
            self.assertTrue(peer.wait(lambda: 4 in peer.ended))
            self.assertEqual(peer.reply(4), (200, b"POST 0"))

    def test_impossible_resets(self):
        # These cannot be blamed on one stream, and the server says why.
        # aioquic would not send most of them, so they travel as raw frames.
        def reset(stream, size):
            return b"\x04" + encode_uint_var(stream) + b"\x00" + encode_uint_var(size)

        cases = {
            "below the bytes received": (6, reset(0, 3)),  # FINAL_SIZE_ERROR
            "above the window": (3, reset(0, 1 << 40)),  # FLOW_CONTROL_ERROR
            "stream beyond the limit": (4, reset(400, 0)),  # STREAM_LIMIT_ERROR
            "stream of the server": (5, reset(3, 0)),  # STREAM_STATE_ERROR
            "control stream": (0x104, reset(2, len(SETTINGS))),
            "stop on the server's control stream": (0x104, b"\x05\x03\x00"),
            "cut short": (7, reset(0, 700)[:-1]),  # FRAME_ENCODING_ERROR
        }
        with self.server() as server:
            for name, (code, data) in cases.items():
                with self.subTest(name):
                    peer = self.peer(server)
                    peer.send(0, head(b"/", b"POST") + frame(0, b"x" * 500))
                    self.ordinary(peer, 4)
                    peer.inject(data)
                    self.assertTrue(peer.wait(lambda: peer.closed, 3), "the connection ended in silence")
                    self.assertEqual(peer.closed.error_code, code)

    # http3-x2 and http3-x3: handlers and their connection.

    def test_handler_survives_its_connection(self):
        with self.server() as server:
            peer = self.peer(server)
            peer.send(0, head(b"/hold"), True)
            self.assertTrue(peer.wait(self.at("hold.entered").exists))
            peer.quic.close(0x100)
            peer.flush()
            other = self.peer(server)
            self.ordinary(other, 0)
            self.open_gate("hold")
            self.until(self.at("hold.finished").exists, "finish after a disconnect")

    def test_slow_exit_after_the_reply(self):
        with self.server() as server:
            peer = self.peer(server)
            peer.send(0, head(b"/after"), True)
            self.assertTrue(peer.wait(lambda: 0 in peer.ended))
            self.assertEqual(peer.reply(0), (200, b"replied"))
            self.assertTrue(peer.wait(self.at("after.entered").exists))
            other = self.peer(server)
            other.send(0, head(b"/after"), True)
            other.send(4, head(b"/", b"POST"))
            self.assertTrue(other.wait(lambda: 0 in other.ended))
            for stream in (8, 12):
                self.ordinary(other, stream)
            self.open_gate("after")
            self.until(self.at("after.finished").exists, "finish after its reply")

    # http3-3: the end of a connection.

    def test_open_upload_is_not_idle(self):
        with self.server() as server:
            peer = self.peer(server)
            peer.send(0, head(b"/", b"POST") + frame(0, b"first"))
            self.ordinary(peer, 4)
            start = time.monotonic()
            peer.wait(lambda: peer.closed or time.monotonic() > start + .8)
            self.assertIsNone(peer.closed)
            peer.send(0, frame(0, b"second"), True)
            self.assertTrue(peer.wait(lambda: 0 in peer.ended))
            self.assertEqual(peer.reply(0), (200, b"POST 11"))

    def test_close_is_announced(self):
        for streams, last in ((16, 4), (2, 8)):
            with self.subTest(streams=streams), self.server(streams=streams, idle=300) as server:
                peer = self.peer(server)
                self.ordinary(peer, 0)
                if streams == 2:
                    self.ordinary(peer, 4)
                self.assertTrue(peer.wait(lambda: peer.closed, 5), "the connection ended in silence")
                self.assertEqual(peer.closed.error_code, 0x100)  # H3_NO_ERROR
                self.assertEqual(peer.frames(3, 1)[-1], (7, encode_uint_var(last)))

    def test_idle_connection_is_reused(self):
        with self.server(idle=6000) as server:
            peer = self.peer(server)
            for stream in (0, 4, 8):
                self.ordinary(peer, stream)
                # A pause between requests must not end the connection.
                self.assertFalse(peer.wait(lambda: peer.closed, 1), "closed while the client paused")

    def test_shutdown_ends_idle_connections(self):
        # The third request is the last one that this listener serves.
        with self.server(limit=3, idle=9000) as server:
            idle, silent, last = (self.peer(server) for _ in range(3))
            for peer in (idle, last):
                self.ordinary(peer, 0)
            self.assertFalse(idle.wait(lambda: idle.closed, .5))
            start = time.monotonic()
            self.ordinary(last, 4)
            peers = (idle, silent, last)
            # Measure the server and the authenticated close on the wire.
            # aioquic emits ConnectionTerminated only *after* its own three
            # PTO draining interval, which can exceed four seconds here.
            def stopped():
                received = [peer.wait(lambda: peer.quic._close_event is not None, .02) for peer in peers]
                return all(received) and server.poll() is not None

            self.until(stopped, "end idle connections", seconds=4)
            self.assertLess(time.monotonic() - start, 4, "shutdown waited for idle connections")
            self.assertEqual(server.wait(timeout=5), 0)
            for peer in peers:
                self.assertEqual(peer.quic._close_event.error_code, 0x100)  # H3_NO_ERROR
            self.until(lambda: all([peer.wait(lambda: peer.closed, .02) for peer in peers]), "drain idle connections")
            for peer in peers:
                self.assertEqual(peer.closed.error_code, 0x100)

    def test_idle_connections_make_room(self):
        with self.server(workers=2, connections=2, idle=9000) as server:
            idle, busy = self.peer(server), self.peer(server)
            self.ordinary(idle, 0)
            busy.send(0, head(b"/hold"), True)
            self.assertTrue(busy.wait(self.at("hold.entered").exists))
            self.assertFalse(idle.wait(lambda: idle.closed, .3))
            # Both places are taken. Only the idle connection gives its own up.
            self.ordinary(self.peer(server), 0)
            self.assertTrue(idle.wait(lambda: idle.closed, 3))
            self.assertEqual(idle.closed.error_code, 0x100)
            self.assertFalse(busy.wait(lambda: busy.closed, .3))
            self.open_gate("hold")
            self.assertTrue(busy.wait(lambda: 0 in busy.ended))
            self.assertEqual(busy.reply(0), (200, b"held 0"))

    # http3-4: uploads wait for their handler without holding up others.

    def test_slow_reader(self):
        with self.server("stream") as server:
            peer = self.peer(server)
            size = 200000
            peer.send(0, head(b"/hold", b"POST", length(size)) + frame(0, b"x" * size), True)
            self.assertTrue(peer.wait(self.at("hold.entered").exists))
            start = time.monotonic()
            for stream in (4, 8):
                self.ordinary(peer, stream)
            self.assertFalse(self.at("hold.finished").exists())
            self.assertLess(self.busiest(server, peer, 1), .5)
            self.assertLess(time.monotonic(), start + 7, "the machine is too busy for this case")
            self.open_gate("hold")
            self.assertTrue(peer.wait(lambda: 0 in peer.ended))
            self.assertEqual(peer.reply(0), (200, b"held 200000"))

    def test_reply_without_reading(self):
        with self.server("stream") as server:
            peer = self.peer(server)
            peer.send(4, head(b"/", b"POST"))
            peer.send(0, head(b"/deny", b"POST", length(400000)) + frame(0, b"x" * 400000)[:200000])
            self.assertTrue(peer.wait(lambda: 0 in peer.ended))
            self.assertEqual(peer.reply(0), (401, b"denied"))
            self.assertTrue(peer.wait(lambda: 0 in peer.stops))
            self.assertEqual(peer.stops[0], 0x100)
            self.ordinary(peer, 8)
            peer.send(4, b"", True)
            self.assertTrue(peer.wait(lambda: 4 in peer.ended))
            self.assertEqual(peer.reply(4), (200, b"POST 0"))

    # http3-5: unknown frames and streams are ignored, misplaced ones are not.

    def test_unknown_extensions(self):
        for fin in (False, True):
            with self.subTest(fin=fin), self.server() as server:
                peer = self.peer(server)
                peer.send(6, encode_uint_var(GREASE) + b"anything", fin)
                peer.send(4, head(b"/", b"POST"))
                self.ordinary(peer, 8)
                noise = frame(GREASE, b"") + frame(GREASE, b"n" * 300)
                data = noise + head(b"/", b"POST", length(4)) + noise + frame(0, b"body") + noise
                for i in range(0, len(data), 97):
                    peer.send(0, data[i:i + 97])
                    peer.step()
                peer.send(0, b"", True)
                self.assertTrue(peer.wait(lambda: 0 in peer.ended))
                self.assertEqual(peer.reply(0), (200, b"POST 4"))

    def test_connection_errors_are_named(self):
        cases = {
            "DATA before HEADERS": (0x105, lambda peer: peer.send(0, frame(0, b"x") + head())),
            "SETTINGS on a request": (0x105, lambda peer: peer.send(0, head() + frame(4, b""))),
            "cut frame": (0x106, lambda peer: peer.send(0, head() + b"\x00\x05ab", True)),
            "second control stream": (0x103, lambda peer: peer.send(6, SETTINGS)),
            "closed control stream": (0x104, lambda peer: peer.send(2, b"", True)),
            "QPACK": (0x200, lambda peer: peer.send(0, frame(1, b"\0\0\xff\xff\xff\xff\xff\xff\xff\xff"))),
        }
        with self.server() as server:
            for name, (code, act) in cases.items():
                with self.subTest(name):
                    peer = self.peer(server)
                    act(peer)
                    self.assertTrue(peer.wait(lambda: peer.closed, 3), "the connection ended in silence")
                    self.assertEqual(peer.closed.error_code, code)
            self.ordinary(self.peer(server), 0)

    # http3-6 and http3-x1: waiting costs no CPU time.

    def test_waiting_requests_are_idle(self):
        with self.server(workers=4) as server:
            first = self.peer(server)
            for stream in range(0, 16, 4):
                first.send(stream, head(b"/hold"), True)
            first.wait(self.at("hold.entered").exists)
            # The listener, one connection and all four handlers are alive.
            self.until(lambda: len(self.cpu(server)) == 6, "start four handlers")
            peer = self.peer(server)
            for stream in (0, 4, 8):
                peer.send(stream, head(b"/", b"POST", length(500000)) + frame(0, b"x" * 500000), True)
            peer.send(12, head(b"/", b"POST", *[(b"x-%d" % i, b"value") for i in range(80)]))
            senders = [peer.quic._streams[stream].sender for stream in range(0, 16, 4)]
            self.assertTrue(peer.wait(lambda: all(s._buffer_start == s._buffer_stop for s in senders), 15))
            used = self.busiest(server, peer, 1)
            self.assertLess(used, .2)
            self.open_gate("hold")
            self.assertTrue(peer.wait(lambda: {0, 4, 8} <= peer.ended))
            for stream in (0, 4, 8):
                self.assertEqual(peer.reply(stream), (200, b"POST 500000"))

    def test_refused_requests_use_no_permit(self):
        # The listener serves four requests and offers as many streams. Two
        # refused ones leave all four for later.
        with self.server(limit=4) as server:
            peer = self.peer(server)
            for stream in (0, 4):
                peer.send(stream, head(b"/", b"POST", length(5)) + frame(0, b"abc"), True)
            self.assertTrue(peer.wait(lambda: {0, 4} <= peer.ended))
            self.assertEqual([peer.reply(stream)[0] for stream in (0, 4)], [400] * 2)
            self.ordinary(peer, 8)
            self.ordinary(peer, 12)
            peer = self.peer(server)
            self.ordinary(peer, 0)
            self.ordinary(peer, 4)
            self.until(lambda: server.poll() is not None, "stop after four requests")
            self.assertEqual(server.returncode, 0)

    def test_withheld_acknowledgements(self):
        with self.server() as server:
            peer = self.peer(server)
            peer.send(0, head(b"/drip"), True)
            self.until(lambda: select.select([peer.udp], [], [], 0)[0], "start the reply")
            self.assertLess(self.busiest(server), .4)
            self.assertTrue(peer.wait(lambda: 0 in peer.ended, 8))
            self.assertEqual(peer.reply(0), (200, b"0123456789abcdef0123456789abcdef\n" * 2000))

    # http3-7: one Cookie header, however the client splits it.

    def test_split_cookies(self):
        crumbs = [(b"cookie", b"a=1"), (b"x-other", b"y"), (b"cookie", b"b=2"), (b"cookie", b"c=3")]
        with self.server() as server:
            peer = self.peer(server)
            peer.send(0, head(b"/cookie", b"GET", *crumbs), True)
            peer.send(4, head(b"/cookie", b"GET", (b"cookie", b"a=1; b=2")), True)
            self.assertTrue(peer.wait(lambda: {0, 4} <= peer.ended))
            for stream, value in ((0, b"a=1; b=2; c=3"), (4, b"a=1; b=2")):
                status, body = peer.reply(stream)
                self.assertEqual((status, body.split(b"|")[0]), (200, value))
                self.assertEqual(body.lower().count(b"cookie:"), 1)
            # The separators count toward the header limit too.
            peer = self.peer(server)
            peer.send(0, head(b"/cookie", b"GET", *[(b"cookie", b"z=%d" % i) for i in range(101)]), True)
            peer.send(4, head(b"/cookie", b"GET", *[(b"cookie", b"z=%d" % i) for i in range(50)]), True)
            self.assertTrue(peer.wait(lambda: {0, 4} <= peer.ended))
            self.assertEqual((peer.reply(0)[0], peer.reply(4)[0]), (431, 200))

    def test_split_cookies_over_http2(self):
        # Both protocols build the request in the same place.
        def item(kind, flags, stream, payload=b""):
            return len(payload).to_bytes(3, "big") + bytes((kind, flags)) + stream.to_bytes(4, "big") + payload

        ctx = ssl.create_default_context(cafile=self.work / "ca.pem")
        ctx.set_alpn_protocols(["h2"])
        fields = [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"localhost"),
                  (b":path", b"/cookie"), (b"cookie", b"a=1"), (b"cookie", b"b=2")]
        block = b"".join(modern.h2_field(name, value) for name, value in fields)
        with self.server() as server, socket.create_connection(("127.0.0.1", server.port), timeout=6) as raw, \
                ctx.wrap_socket(raw, server_hostname="localhost") as wire, wire.makefile("rb") as reader:
            wire.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + item(4, 0, 0) + item(1, 5, 1, block))
            body, ended = b"", False
            while not ended:
                top = reader.read(9)
                self.assertEqual(len(top), 9, "the connection ended early")
                data = reader.read(int.from_bytes(top[:3], "big"))
                if top[3] < 2 and top[8] == 1:
                    ended = top[4] & 1
                    body += data if top[3] == 0 else b""
        self.assertEqual(body.split(b"|")[0], b"a=1; b=2")
        self.assertEqual(body.lower().count(b"cookie:"), 1)

    # http3-8 and http3-x4: a bad message is refused on its own stream.

    def test_malformed_bodies(self):
        for mode in ("buffer", "stream"):
            with self.subTest(mode=mode), self.server(mode) as server:
                peer = self.peer(server)
                peer.send(20, head(b"/", b"POST"))
                bad = {0: head(b"/", b"POST", length(5)) + frame(0, b"abc"),
                       4: head(b"/", b"POST", length(2)) + frame(0, b"abc"),
                       8: head(b"/", b"POST") + frame(0, b"abc") + frame(1, section([(b":path", b"/")]))}
                for stream, data in bad.items():
                    peer.send(stream, data, True)
                self.assertTrue(peer.wait(lambda: all(s in peer.ended or s in peer.resets for s in bad)))
                self.assertIsNone(peer.closed)
                for stream in bad:
                    if mode == "buffer" or stream in peer.ended:
                        self.assertEqual(peer.reply(stream)[0], 400)
                    else:
                        self.assertEqual(peer.resets[stream], 0x10e)  # H3_MESSAGE_ERROR
                good = head(b"/", b"POST") + frame(0, b"abc") + frame(1, section([(b"x-sum", b"6")]))
                peer.send(12, good, True)
                self.assertTrue(peer.wait(lambda: 12 in peer.ended))
                self.assertEqual(peer.reply(12), (200, b"POST 3"))
                peer.send(16, b"", True)
                self.assertTrue(peer.wait(lambda: 16 in peer.resets))
                self.ordinary(peer, 24)
                peer.send(20, b"", True)
                self.assertTrue(peer.wait(lambda: 20 in peer.ended))

    def test_oversized_header(self):
        with self.server() as server:
            peer = self.peer(server)
            peer.send(16, head(b"/", b"POST"))
            big = {0: (b"x-packed", b"a" * 9000),  # shrinks below 8192 in transit
                   4: (b"x-plain", b"~" * 9000), 8: (b"n" * 300, b"v")}
            for stream, field in big.items():
                peer.send(stream, head(b"/", b"GET", field), True)
            self.assertTrue(peer.wait(lambda: set(big) <= peer.ended))
            self.assertEqual([peer.statuses(stream) for stream in big], [[431]] * 3)
            peer.send(12, head(b"/", b"POST", (b"x-large", b"~" * 5000)), True)
            self.assertTrue(peer.wait(lambda: 12 in peer.ended))
            self.assertEqual(peer.reply(12), (200, b"POST 0"))
            peer.send(16, b"", True)
            self.assertTrue(peer.wait(lambda: 16 in peer.ended))

    # http3-2 and http3-5 for the client.

    def client(self, respond, early=False):
        """Run one Vela upload against replies written by respond(wire)."""
        wire, conf = Wire(), configuration(self.work, False)

        def accept(data):
            cid = pull_quic_header(Buffer(data=data), host_cid_length=8).destination_cid
            wire.quic = QuicConnection(configuration=conf, original_destination_connection_id=cid)

        wire.accept = accept
        port = wire.udp.getsockname()[1]
        with subprocess.Popen([self.binary, "client", str(port), self.work / "ca.pem"],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                arrived = (lambda: len(wire.streams.get(0, b"")) > 1000) if early else (lambda: 0 in wire.ended)
                self.assertTrue(wire.wait(arrived), "no request")
                respond(wire)
                wire.wait(lambda: proc.poll() is not None, 9)
                self.assertIsNotNone(proc.poll(), "the client did not finish")
                return proc.communicate(timeout=5)[0]
            finally:
                proc.kill()
                wire.udp.close()

    def test_client_accepts_an_early_answer(self):
        answer = frame(1, section([(b":status", b"413"), length(6)])) + frame(0, b"enough")

        def respond(wire, stop=False):
            wire.quic.send_stream_data(3, SETTINGS)
            if stop:
                wire.quic.stop_stream(0, 0x100)
            wire.quic.send_stream_data(0, answer, True)

        self.assertEqual(self.client(respond), b"413 enough\n")
        self.assertEqual(self.client(lambda wire: respond(wire, True), early=True), b"413 enough\n")

    def test_client_reports_a_reset(self):
        def respond(wire):
            wire.quic.send_stream_data(3, SETTINGS)
            wire.quic.send_stream_data(0, frame(1, section([(b":status", b"200"), length(9)])) + frame(0, b"part"))
            wire.wait(lambda: False, .1)
            wire.quic.reset_stream(0, 0x102)

        start = time.monotonic()
        self.assertEqual(self.client(respond), b"")
        self.assertLess(time.monotonic() - start, 5)

    def test_client_ignores_extensions(self):
        noise = frame(GREASE, b"n" * 40)
        answer = noise + frame(1, section([(b":status", b"200"), length(2)])) + noise + frame(0, b"ok")
        for fin in (False, True):
            def respond(wire):
                wire.quic.send_stream_data(3, SETTINGS)
                wire.quic.send_stream_data(7, encode_uint_var(GREASE) + b"anything", fin)
                wire.quic.send_stream_data(0, answer, True)

            with self.subTest(fin=fin):
                self.assertEqual(self.client(respond), b"200 ok\n")


if __name__ == "__main__":
    unittest.main()
