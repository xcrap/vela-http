"""Serve healthy clients while hostile peers misbehave, all over loopback.

One HTTPS server (HTTP/1.1, HTTP/2 and HTTP/3 on one port) and one plaintext
server run for the whole suite with four workers and a low descriptor limit.
Healthy clients in processes of their own keep making requests while each
scenario attacks. A scenario passes when

- every healthy request succeeds within BOUND seconds,
- both servers are still the processes that were started, and
- once the attackers leave, the servers are back to one process each, with the
  descriptors and memory they had before.

    python3 hostile.py                  run everything, about two minutes
    python3 hostile.py resets silent    run scenarios by name
    python3 hostile.py --list           describe the scenarios

The first scenario, control, has no attacker. If it fails, the machine or the
ordinary server is at fault and the other results mean little.

Needs Python 3.9 or later with TLS 1.3 and aioquic, which only the test peers use.
"""
from contextlib import contextmanager
import inspect
import itertools
import json
import os
from pathlib import Path
import runpy
import select
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback

# This directory also contains a script called http.py.
if Path(sys.path[0]).resolve() == Path(__file__).resolve().parent:
    sys.path.pop(0)
try:
    from aioquic.buffer import encode_uint_var
    from aioquic.h3.connection import H3Connection
    from aioquic.h3.events import DataReceived, HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.connection import QuicConnection
    from aioquic.quic.events import HandshakeCompleted, StreamReset
    from aioquic.quic.packet import QuicProtocolVersion
    from aioquic.tls import CipherSuite, Epoch
except ImportError as missing:
    raise SystemExit(f"hostile.py needs aioquic in this Python ({missing}). Nothing was tested.")
if not ssl.HAS_TLSv1_3:
    raise SystemExit(f"hostile.py needs TLS 1.3, which {ssl.OPENSSL_VERSION} lacks. Nothing was tested.")

ROOT = Path(__file__).resolve().parents[3]
LOCAL = "127.0.0.1"
BOUND = 5.0         # Longest a healthy request may take, connection and handshake included.
WORKERS = 4
READ = WRITE = 2.0  # Listener timeouts in seconds, well inside BOUND.
DRAIN = 2.0
CONNECTIONS = 64    # The documented default, stated here because attacks exceed it.
# An odd and an even limit. Most descriptors are allocated in pairs, so the
# table fills completely under one parity and leaves one free under the other.
DESCRIPTORS = {"https": 255, "http": 256}
PAGE = b"".join(b"%07d\n" % i for i in range(7500))
BIG = 3_000_000     # Far more than the socket buffers hold.
CLIENTS = {"h1s": "HTTP/1.1 over TLS", "h2s": "HTTP/2 over TLS", "h3": "HTTP/3",
           "h1": "plain HTTP/1.1", "h2": "plain HTTP/2"}

PROGRAM = r'''
import http

// Handlers that wait read a named pipe, which the test opens and closes.
fn gate(req: string) -> Result {
    return success(arg(4) + "/" + http.header(req, "X-Gate")?)
}

fn handle(req: string) -> Result {
    target = http.target(req)?
    if target == "/page" { return http.respond(req, 200, "", readFile(arg(4) + "/page")?) }
    if target == "/big" {
        data = heap(3_000_000)
        return http.respondBytes(req, 200, "", data)
    }
    if target == "/echo" {
        data = http.bodyBytes(req)?
        return http.respondBytes(req, 200, "", data)
    }
    if target == "/hold" {
        path = gate(req)?
        readFile(path)?
        writeFile(path + ".done", "yes")?
        return http.respond(req, 200, "", "released")
    }
    if target == "/after" {
        // Reply first and then keep working.
        path = gate(req)?
        sent = http.respond(req, 200, "", "replied")
        readFile(path)?
        writeFile(path + ".done", "yes")?
        return sent
    }
    if target == "/count" {
        readFile(gate(req)?)?
        count = 0
        reading = true
        while reading {
            piece = http.bodyChunk(req)?
            if piece.len == 0 { reading = false }
            else { count = count + piece.len }
        }
        return http.respond(req, 200, "", text(count))
    }
    if target == "/deny" { return http.respond(req, 401, "", "denied") }
    return http.respond(req, 200, "Content-Type: text/plain", "ok " + http.protocol(req)?)
}

fn listen() -> Result {
    if arg(2) == "" { return http.listenConcurrent("", 0) }
    return http.listenTls("", 0, arg(2), arg(3))
}

fn main() {
    server = listen()?
    http.readTimeout(server, 2000)?
    http.writeTimeout(server, 2000)?
    http.idleTimeout(server, 4000)?
    http.drainTimeout(server, 2000)?
    http.drainOnSignal(server, true)?
    http.maxConnections(server, 64)?
    if arg(5) == "streaming" { http.streaming(server, true)? }
    writeFile(arg(1), http.port(server)?)?
    http.run(server, 4, 0, handle)?
}
'''


class Problem(Exception):
    """A server did something this suite does not accept."""


class Broken(Problem):
    """A server exited or a healthy client failed, so the scenario cannot go on."""


def left(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise socket.timeout("timed out")
    return remaining


def wait_for(condition, seconds, pause=.01):
    end = time.monotonic() + seconds
    while not (value := condition()) and time.monotonic() < end:
        time.sleep(pause)
    return value


# ---- Protocol clients, used by both the healthy and the hostile peers ----

def tls_context(ca, alpn, version=None):
    context = ssl.create_default_context(cafile=str(ca))
    context.set_alpn_protocols([alpn])
    if version:
        context.minimum_version = context.maximum_version = version
    return context


def connect(port, deadline, ca=None, alpn="http/1.1", version=None, buffer=None):
    raw = socket.socket()
    try:
        if buffer:  # Only a size chosen before connecting limits the window.
            raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, buffer)
        raw.settimeout(left(deadline))
        raw.connect((LOCAL, port))
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if ca is None:
            return raw
        raw.settimeout(left(deadline))
        return tls_context(ca, alpn, version).wrap_socket(raw, server_hostname="localhost")
    except BaseException:
        raw.close()
        raise


def h1_request(path, body=None, close=False, gate=None):
    lines = [f"{'GET' if body is None else 'POST'} {path} HTTP/1.1", "Host: localhost"]
    if body is not None:
        lines.append(f"Content-Length: {len(body)}")
    if close:
        lines.append("Connection: close")
    if gate:
        lines.append(f"X-Gate: {gate}")
    return "\r\n".join(lines).encode() + b"\r\n\r\n" + (body or b"")


def h1_response(sock, deadline):
    """Read one response with a declared length. Return status, body and reuse."""
    data = b""
    while b"\r\n\r\n" not in data:
        sock.settimeout(left(deadline))
        part = sock.recv(65536)
        if not part:
            raise ConnectionError(f"connection closed after {len(data)} bytes of the response head")
        data += part
    head, body = data.split(b"\r\n\r\n", 1)
    lines = head.decode("latin-1").split("\r\n")
    fields = {name.lower(): value.strip() for name, value in (line.split(":", 1) for line in lines[1:])}
    size = int(fields["content-length"])
    parts, have = [body], len(body)
    while have < size:
        sock.settimeout(left(deadline))
        part = sock.recv(65536)
        if not part:
            raise ConnectionError(f"connection closed after {have} of {size} body bytes")
        parts.append(part)
        have += len(part)
    return int(lines[0].split()[1]), b"".join(parts), fields.get("connection", "").lower() != "close"


PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
DATA, HEADERS, PRIORITY, RST, SETTINGS, _, PING, GOAWAY, WINDOW, CONTINUATION = range(10)
END_STREAM, END_HEADERS, ACK = 1, 4, 1


def frame(kind, flags=0, stream=0, data=b""):
    return len(data).to_bytes(3, "big") + bytes([kind, flags]) + stream.to_bytes(4, "big") + data


def setting(key, value):
    return key.to_bytes(2, "big") + value.to_bytes(4, "big")


def number(value):
    return value.to_bytes(4, "big")


def request_fields(path, body=False, scheme="https", gate=None, length=None):
    fields = [(b":method", b"POST" if body else b"GET"), (b":scheme", scheme.encode()),
              (b":authority", b"localhost"), (b":path", path.encode())]
    if length is not None:
        fields.append((b"content-length", str(length).encode()))
    if gate:
        fields.append((b"x-gate", gate.encode()))
    return fields


def hpack(fields):
    # Literals that never touch the dynamic table (RFC 7541 section 6.2.2).
    return b"".join(b"\0" + bytes([len(n)]) + n + bytes([len(v)]) + v for n, v in fields)


def h2_status(block):
    """Read the leading :status. SETTINGS below disable the dynamic table."""
    while block and block[0] & 0xe0 == 0x20:  # table size update
        block = block[1:]
    if 0x88 <= block[0] <= 0x8e:
        return (200, 204, 206, 304, 400, 404, 500)[block[0] - 0x88]
    if block[0] in (0x08, 0x18, 0x48):
        size, value = block[1] & 127, block[2:2 + (block[1] & 127)]
        if block[1] < 128:
            return int(value)
        # RFC 7541 appendix B gives 0 to 2 five bits and 3 to 9 six bits.
        bits, digits = "".join(f"{b:08b}" for b in value[:size]), ""
        while len(digits) < 3:
            wide = bits[:5] not in ("00000", "00001", "00010")
            digits += str(int(bits[:6], 2) - 22 if wide else int(bits[:5], 2))
            bits = bits[6 if wide else 5:]
        return int(digits)
    raise ConnectionError(f"unrecognized HTTP/2 status in {block[:16].hex()}")


class Refused(ConnectionError):
    """The server did not process this request, so a client may send it again."""


class H2:
    """A small HTTP/2 client. With credit=False it never grants more window."""

    def __init__(self, sock, window=65535, credit=True):
        self.sock, self.credit = sock, credit
        self.scheme = "https" if isinstance(sock, ssl.SSLSocket) else "http"
        self.data = bytearray()
        self.next, self.room = 1, 65535
        self.status, self.body, self.ended, self.reset = {}, {}, set(), {}
        self.goaway = None
        sock.sendall(PREFACE + frame(SETTINGS, data=setting(1, 0) + setting(4, window)))

    def send(self, data, deadline):
        self.sock.settimeout(left(deadline))
        self.sock.sendall(data)

    def request(self, path, deadline, body=None, gate=None, finish=True):
        stream, self.next = self.next, self.next + 2
        block = hpack(request_fields(path, body is not None, self.scheme, gate))
        self.body[stream] = bytearray()
        flags = END_HEADERS | (END_STREAM if body is None and finish else 0)
        self.send(frame(HEADERS, flags, stream, block), deadline)
        # Healthy bodies fit the initial stream window. Only the connection
        # window needs credit from earlier uploads.
        for at in range(0, len(body or b""), 8192):
            part = body[at:at + 8192]
            while self.room < len(part):
                self.step(deadline)
            self.room -= len(part)
            last = finish and at + len(part) == len(body)
            self.send(frame(DATA, END_STREAM if last else 0, stream, part), deadline)
        return stream

    def step(self, deadline):
        """Handle one frame."""
        while len(self.data) < 9 or len(self.data) < 9 + int.from_bytes(self.data[:3], "big"):
            self.sock.settimeout(left(deadline))
            part = self.sock.recv(65536)
            if not part:
                raise ConnectionError("connection closed")
            self.data += part
        size = int.from_bytes(self.data[:3], "big")
        kind, flags = self.data[3], self.data[4]
        stream = int.from_bytes(self.data[5:9], "big") & 0x7fffffff
        data = bytes(self.data[9:9 + size])
        del self.data[:9 + size]
        if kind == SETTINGS and not flags & ACK:
            self.send(frame(SETTINGS, ACK), deadline)
        elif kind == PING and not flags & ACK:
            self.send(frame(PING, ACK, 0, data), deadline)
        elif kind == WINDOW and stream == 0:
            self.room += int.from_bytes(data, "big")
        elif kind == GOAWAY:
            self.goaway = int.from_bytes(data[:4], "big"), int.from_bytes(data[4:8], "big")
        elif kind == RST:
            self.reset[stream] = int.from_bytes(data, "big")
        elif kind == HEADERS and h2_status(data) != 100:
            self.status[stream] = h2_status(data)
        elif kind == DATA:
            self.body[stream] += data
            if self.credit and data:
                more = frame(WINDOW, 0, 0, number(len(data)))
                if not flags & END_STREAM:
                    more += frame(WINDOW, 0, stream, number(len(data)))
                self.send(more, deadline)
        if kind in (DATA, HEADERS) and flags & END_STREAM:
            self.ended.add(stream)

    def finish(self, stream, deadline):
        """Wait for a whole response. RFC 9113 section 8.7 defines what may be retried."""
        while stream not in self.ended:
            if self.reset.get(stream) == 7 or (self.goaway and self.goaway[0] < stream):
                raise Refused(f"HTTP/2 stream refused, reset={self.reset.get(stream)} goaway={self.goaway}")
            if stream in self.reset:
                raise ConnectionError(f"HTTP/2 stream reset with code {self.reset[stream]}")
            self.step(deadline)
        return self.status[stream], bytes(self.body[stream])


class H3:
    """An aioquic client with access to its socket and packet protection."""

    def __init__(self, port, ca):
        config = QuicConfiguration(is_client=True, alpn_protocols=["h3"], server_name="localhost",
                                   cipher_suites=[CipherSuite.AES_128_GCM_SHA256],
                                   supported_versions=[QuicProtocolVersion.VERSION_1])
        config.load_verify_locations(cafile=str(ca))
        self.quic = QuicConnection(configuration=config)
        self.udp = socket.socket(type=socket.SOCK_DGRAM)
        self.udp.bind((LOCAL, 0))
        self.remote = LOCAL, port
        self.http = self.closed = None
        self.status, self.body, self.ended, self.reset = {}, {}, set(), {}
        self.captured = None
        self.quic.connect(self.remote, now=time.monotonic())

    def flush(self):
        timer = self.quic.get_timer()
        if timer is not None and timer <= time.monotonic():
            self.quic.handle_timer(now=time.monotonic())
        for packet, _ in self.quic.datagrams_to_send(now=time.monotonic()):
            if packet[0] < 128:
                self.captured = packet
            self.udp.sendto(packet, self.remote)

    def receive(self):
        try:
            packet, source = self.udp.recvfrom(65536, socket.MSG_DONTWAIT)
        except OSError:
            return
        self.quic.receive_datagram(packet, source, now=time.monotonic())
        while (event := self.quic.next_event()) is not None:
            if isinstance(event, HandshakeCompleted):
                self.http = H3Connection(self.quic)
            elif isinstance(event, StreamReset):
                self.reset[event.stream_id] = event.error_code
            for part in self.http.handle_event(event) if self.http else ():
                if isinstance(part, HeadersReceived):
                    status = int(dict(part.headers).get(b":status", b"0"))
                    if status != 100:
                        self.status[part.stream_id] = status
                elif isinstance(part, DataReceived):
                    self.body.setdefault(part.stream_id, bytearray()).extend(part.data)
                if getattr(part, "stream_ended", False):
                    self.ended.add(part.stream_id)
        # aioquic reports the end only after its draining period.
        if self.quic._close_event:
            self.closed = self.quic._close_event.error_code

    def pump(self, until, seconds):
        return pump([self], until, seconds)

    def ready(self, seconds=BOUND):
        """Wait for confirmation too, after which only 1-RTT keys are in use."""
        if not self.pump(lambda: self.http and self.quic._handshake_confirmed, seconds):
            raise Problem(f"an HTTP/3 handshake did not finish in {seconds:g} s, closed={self.closed}")
        return self

    def request(self, path, body=None, gate=None, finish=True, length=None):
        stream = self.quic.get_next_available_stream_id()
        self.http.send_headers(stream, request_fields(path, body is not None, gate=gate, length=length),
                               end_stream=body is None and finish)
        if body is not None:
            self.http.send_data(stream, body, end_stream=finish)
        self.flush()
        return stream

    def answered(self, stream, seconds=BOUND):
        return self.pump(lambda: stream in self.ended or stream in self.reset, seconds) and \
            stream in self.ended and self.status.get(stream) == 200

    def raw(self, frames):
        """Send any frames in an authentic 1-RTT packet, unless the server has closed."""
        if self.closed is not None:
            return
        quic = self.quic
        n, quic._packet_number = quic._packet_number, quic._packet_number + 1
        quic._spaces[Epoch.ONE_RTT].largest_sent_packet = n     # Lets aioquic accept its ACK.
        pair = quic._cryptos[Epoch.ONE_RTT]
        head = bytes([0x41 | pair.key_phase << 2]) + quic._peer_cid.cid + (n & 0xffff).to_bytes(2, "big")
        self.udp.sendto(pair.encrypt_packet(head, frames.ljust(4, b"\0"), n), self.remote)

    def close(self):
        try:
            self.quic.close(error_code=0x100)
            self.flush()
        except OSError:
            pass
        self.udp.close()


def pump(peers, until, seconds):
    """Run several HTTP/3 clients until a condition holds."""
    end = time.monotonic() + seconds
    while True:
        for peer in peers:
            peer.flush()
        if until():
            return True
        if time.monotonic() >= end:
            return False
        for udp in select.select([peer.udp for peer in peers], [], [], .005)[0]:
            next(peer for peer in peers if peer.udp is udp).receive()


# ---- Healthy clients ----

class Healthy:
    """One ordinary client. It runs in its own process, away from the attackers."""

    def __init__(self, kind, port, ca):
        self.kind, self.port, self.ca = kind, port, ca if kind[-1] == "s" or kind == "h3" else None
        self.kept = None
        self.stage = ""

    def drop(self):
        if self.kept:
            (self.kept.sock if isinstance(self.kept, H2) else self.kept).close()
        self.kept = None

    def once(self, n, deadline):
        path, body, expected = [("/", None, None), ("/echo", bytes(range(256)) * 12, bytes(range(256)) * 12),
                                ("/", None, None), ("/page", None, PAGE)][n % 4]
        self.stage = f"{path}: connecting"
        status, data = getattr(self, self.kind[:2])(n, path, body, deadline)
        if status != 200:
            raise ConnectionError(f"status {status}")
        if data != expected and not (expected is None and data.startswith(b"ok HTTP/")):
            raise ConnectionError(f"wrong body of {len(data)} bytes")

    def open(self, alpn, deadline):
        sock = connect(self.port, deadline, self.ca, alpn)
        if self.ca and sock.selected_alpn_protocol() != alpn:
            raise ConnectionError(f"ALPN selected {sock.selected_alpn_protocol()}")
        return sock

    def h1(self, n, path, body, deadline):
        # Alternate between a new connection and one kept for the whole run.
        fresh = n % 2 == 0
        sock = None if fresh else self.kept
        kept = sock is not None
        sock = sock or self.open("http/1.1", deadline)
        try:
            self.stage = f"{path} on {'an established' if kept else 'a new'} connection"
            sock.settimeout(left(deadline))
            sock.sendall(h1_request(path, body, close=fresh))
            status, data, reuse = h1_response(sock, deadline)
        except BaseException:
            sock.close()
            if not fresh:
                self.kept = None
            raise
        if fresh or not reuse:
            sock.close()
        if not fresh:
            self.kept = sock if reuse else None
        return status, data

    def h2(self, n, path, body, deadline):
        while True:
            fresh = n % 4 == 2
            peer = None if fresh else self.kept
            kept = peer is not None
            try:
                peer = peer or H2(self.open("h2", deadline))
                if not fresh:
                    self.kept = peer
                self.stage = f"{path} on {'an established' if kept else 'a new'} connection"
                result = peer.finish(peer.request(path, deadline, body), deadline)
                if peer.goaway and not fresh:
                    self.drop()
                return result
            except Refused:
                if peer.goaway:
                    self.drop()
                time.sleep(min(.05, left(deadline)))
            except BaseException:
                if not fresh:
                    self.drop()
                raise
            finally:
                if fresh and peer:
                    peer.sock.close()

    def h3(self, n, path, body, deadline):
        # Two requests share each connection. aioquic answers a Retry itself.
        peer = H3(self.port, self.ca)
        try:
            self.stage = f"{path}: QUIC handshake"
            if not peer.pump(lambda: peer.http or peer.closed is not None, left(deadline)) or not peer.http:
                raise ConnectionError(f"no handshake, closed={peer.closed}")
            self.stage = f"{path} on a new connection"
            wanted, other = peer.request(path, body), peer.request("/")
            both = {wanted, other}
            if not peer.pump(lambda: both <= peer.ended or peer.reset or peer.closed is not None, left(deadline)):
                raise socket.timeout("timed out")
            if not both <= peer.ended:
                raise ConnectionError(f"reset={peer.reset} closed={peer.closed}")
            if peer.status[other] != 200:
                raise ConnectionError(f"status {peer.status[other]} for the second request")
            return peer.status[wanted], bytes(peer.body.get(wanted, b""))
        finally:
            peer.close()


def healthy(kind, port, ca):
    """Report one JSON line per request. Lines on stdin say go or rest, and EOF ends."""
    client, resting = Healthy(kind, int(port), ca), True
    for n in itertools.count():
        while resting or select.select([sys.stdin], [], [], 0)[0]:
            line = sys.stdin.readline()
            if not line:
                return
            resting = line == "rest\n"
            if resting:
                client.drop()
                print(json.dumps({"resting": True}), flush=True)
        start, error = time.monotonic(), None
        try:
            client.once(n, start + BOUND)
        except Exception as problem:
            error = f"{problem or type(problem).__name__} ({client.stage})"
        print(json.dumps({"start": start, "end": time.monotonic(), "error": error}), flush=True)
        time.sleep(.05)


class Client:
    """The parent's end of a healthy client process."""

    def __init__(self, kind, port, ca):
        self.kind, self.results, self.rests = kind, [], 0
        self.process = subprocess.Popen([sys.executable, "-B", __file__, "_healthy", kind, str(port), str(ca)],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        threading.Thread(target=self.read, daemon=True).start()

    def read(self):
        for line in self.process.stdout:
            result = json.loads(line)
            if "resting" in result:
                self.rests += 1
            else:
                self.results.append(result)

    def tell(self, word):
        self.process.stdin.write(word + "\n")
        self.process.stdin.flush()

    def since(self, mark):
        """Requests that were in progress at or after this moment."""
        return [r for r in self.results if r["end"] > mark]

    def close(self):
        self.process.kill()
        self.process.wait()


# ---- Servers ----

def seconds(value):
    total = 0.0
    for part in value.replace("-", ":").split(":"):
        total = total * 60 + float(part)
    return total


def open_descriptors(pid):
    if sys.platform != "darwin":
        return len(os.listdir(f"/proc/{pid}/fd"))
    import ctypes
    room = ctypes.create_string_buffer(8 * 4096)
    return ctypes.CDLL("/usr/lib/libproc.dylib").proc_pidinfo(pid, 1, ctypes.c_uint64(0), room, len(room)) // 8


class Server:
    def __init__(self, world, kind, option=""):
        self.kind, self.closed = kind, False
        folder = Path(tempfile.mkdtemp(prefix=kind, dir=world.folder))
        port, self.errors = folder / "port", folder / "stderr"
        names = [world.folder / "server.pem", world.folder / "server.key"] if kind == "https" else ["", ""]
        with self.errors.open("wb") as errors:
            # A group of its own makes every descendant easy to find and stop.
            self.process = subprocess.Popen(
                ["/bin/sh", "-c", 'ulimit -n "$1"; shift; exec "$@"', "sh", str(DESCRIPTORS[kind]),
                 world.binary, port, *names, world.folder, option],
                stdin=subprocess.DEVNULL, stdout=errors, stderr=errors, start_new_session=True)
        self.pid = self.process.pid
        world.made.append(self)
        if not wait_for(lambda: self.gone() or (port.exists() and port.read_text()), 10) or self.gone():
            raise Problem(f"the {kind} server did not start: {self.gone()}")
        self.port = int(port.read_text())
        self.idle = None

    def gone(self):
        if self.process.poll() is None:
            return ""
        said = self.errors.read_text(errors="replace").strip()
        return f"the {self.kind} server exited with status {self.process.returncode}: {said!r}"

    def group(self):
        """Resident KiB and CPU seconds of every process, zombies included."""
        out = subprocess.run(["ps", "-axo", "pid=,pgid=,rss=,time="], capture_output=True, text=True).stdout
        rows = (line.split() for line in out.splitlines())
        return {int(row[0]): (int(row[2]), seconds(row[3])) for row in rows if row[1] == str(self.pid)}

    def usage(self):
        group = self.group()
        return len(group), open_descriptors(self.pid), group.get(self.pid, (0, 0))[0] // 1024

    def close(self):
        if self.closed:
            return
        self.closed = True
        try:
            os.killpg(self.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass    # macOS reports the latter for a group that has already exited.
        self.process.wait()


class World:
    """Both servers and their healthy clients. A failure replaces all of them."""

    def __init__(self, folder):
        self.folder, self.binary = Path(folder), Path(folder) / "server"
        source = self.folder / "server.vel"
        source.write_text(PROGRAM)
        (self.folder / "page").write_bytes(PAGE)
        tools = runpy.run_path(str(Path(__file__).with_name("modern.py")))
        tools["certificates"](next(tools["tools"]("openssl")), self.folder)
        subprocess.run([ROOT / "vela", "build", source, "-o", self.binary], check=True,
                       stdout=subprocess.DEVNULL, timeout=300)
        self.ca = self.folder / "ca.pem"
        self.servers, self.clients, self.made = {}, [], []
        self.started = 0

    def start(self):
        self.started += 1
        for kind in ("https", "http"):
            self.servers[kind] = Server(self, kind)
        self.clients = [Client(kind, self.servers["http" if kind in ("h1", "h2") else "https"].port, self.ca)
                        for kind in CLIENTS]
        # Resources are compared with a server that has already done its work once.
        self.go()
        self.progress(time.monotonic(), 4)
        self.rest()
        for server in self.servers.values():
            wait_for(lambda: server.usage()[0] == 1, 5, .05)
            server.idle = server.usage()

    def stop(self):
        for item in [*self.clients, *self.servers.values()]:
            item.close()
        self.servers, self.clients = {}, []

    def go(self):
        for client in self.clients:
            client.tell("go")

    def rest(self):
        """Let each client finish its request and close its connections."""
        before = [client.rests for client in self.clients]
        for client in self.clients:
            client.tell("rest")
        if not wait_for(lambda: all(c.rests > n for c, n in zip(self.clients, before)), BOUND + 5):
            raise Problem("a healthy client process stopped responding")

    def progress(self, mark, count=1):
        """Wait until every client has finished requests that began after a moment."""
        def done():
            self.check(mark)
            return all(sum(r["start"] >= mark for r in c.results) >= count for c in self.clients)
        if not wait_for(done, 2 * BOUND + count):
            raise Problem("a healthy client made no progress")

    def check(self, mark):
        if any(server.gone() for server in self.servers.values()):
            time.sleep(.5)      # The other server may be about to exit as well.
            raise Broken("\n".join(server.gone() for server in self.servers.values() if server.gone()))
        if any(r["error"] for c in self.clients for r in c.since(mark)):
            # Clients that were stuck at the same moment report within a second.
            time.sleep(1)
            lines = []
            for client in self.clients:
                results = client.since(mark)
                failed = [r for r in results if r["error"]]
                if failed:
                    lines.append(f"healthy {CLIENTS[client.kind]}: {len(failed)} of {len(results)} requests failed, "
                                 f"the first after {failed[0]['end'] - failed[0]['start']:.1f} s, begun "
                                 f"{failed[0]['start'] - mark:+.1f} s from the attack: {failed[0]['error']}")
            raise Broken("\n".join(lines + [s.gone() for s in self.servers.values() if s.gone()]))

    def settled(self, seconds):
        """Require one process per server and its earlier descriptors and memory."""
        for server in self.servers.values():
            _, descriptors, memory = server.idle

            def close():
                now = server.usage()
                return now[0] == 1 and now[1] <= descriptors + 2 and now[2] <= memory + 24
            if not wait_for(close, seconds, .1):
                now = server.usage()
                raise Problem(f"{seconds:g} s after the attackers left, the {server.kind} server holds "
                              f"{now[0]} processes, {now[1]} descriptors and {now[2]} MiB. "
                              f"It began with 1, {descriptors} and {memory}.")


# ---- Scenarios ----

class Gate:
    """Hold one handler at a named pipe and find out where it is."""

    def __init__(self, attack):
        self.name = f"gate{next(attack.names)}"
        self.path = attack.world.folder / self.name
        self.fd = None
        os.mkfifo(self.path)

    def entered(self, turn=None, wait=BOUND):
        def opened():
            if turn:
                turn()
            try:
                self.fd = os.open(self.path, os.O_WRONLY | os.O_NONBLOCK)
            except OSError:  # No handler is reading yet.
                return False
            return True
        if not wait_for(opened, wait):
            raise Problem("a request was not dispatched to its handler")
        return self

    def release(self):
        if self.fd is not None:
            os.close(self.fd)
        self.fd = None

    def finished(self, wait=BOUND):
        return wait_for(self.path.with_name(self.name + ".done").exists, wait)


class Attack:
    """What a scenario works with. Everything it opens is closed when it ends."""
    names = itertools.count()

    def __init__(self, world, servers=None):
        self.world, self.servers = world, servers or world.servers
        self.kept, self.stopping = [], threading.Event()
        self.mark = time.monotonic()
        self.shared = servers is None
        self.problems = []

    @property
    def https(self):
        return self.servers["https"].port

    def keep(self, item):
        self.kept.append(item)
        return item

    def tcp(self, kind="https", **options):
        return self.keep(connect(self.servers[kind].port, time.monotonic() + BOUND, **options))

    def tls(self, kind="https", alpn="http/1.1", **options):
        """Finish TLS against the HTTPS server. The plaintext server needs none."""
        return self.tcp(kind, ca=self.world.ca if kind == "https" else None, alpn=alpn, **options)

    def h2(self, kind="https", window=65535, credit=True, **options):
        return H2(self.tls(kind, alpn="h2", **options), window, credit)

    def h3(self):
        return self.keep(H3(self.https, self.world.ca)).ready()

    def gate(self):
        return self.keep(Gate(self))

    def thread(self, work, *args):
        def run():
            try:
                work(*args)
            except (OSError, ValueError):  # Refusing or dropping an attacker is fine.
                pass
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        return thread

    def hold(self, duration, turn=None):
        """Keep the attack in place while the healthy clients work."""
        end = time.monotonic() + duration
        while time.monotonic() < end:
            if self.shared:
                self.world.check(self.mark)
            else:
                self.expect(not self.servers["https"].gone(), self.servers["https"].gone())
            if turn:
                turn()
            else:
                time.sleep(.05)

    def expect(self, condition, text):
        if not condition:
            raise Problem(text)

    @contextmanager
    def part(self):
        """Record a problem and go on, because the next part does not depend on this one."""
        try:
            yield
        except Broken:
            raise
        except Problem as problem:
            self.problems.append(str(problem))

    def close(self):
        self.stopping.set()
        for item in reversed(self.kept):
            try:
                item.release() if isinstance(item, Gate) else item.close()
            except OSError:
                pass


SCENARIOS = {}


def scenario(name, settle=6, private=None):
    """Register a scenario. A private one gets an HTTPS server of its own."""
    def register(function):
        function.settle, function.private = settle, private
        SCENARIOS[name] = function
        return function
    return register


def reset(sock):
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    sock.close()


def ended(sock, seconds):
    """Read until the peer ends the connection. Return the bytes seen, or None."""
    count, end = 0, time.monotonic() + seconds
    try:
        while True:
            sock.settimeout(left(end))
            data = sock.recv(65536)
            if not data:
                return count
            count += len(data)
    except socket.timeout:
        return None
    except OSError:
        return count


def client_hello(ca, version=None):
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = tls_context(ca, "http/1.1", version).wrap_bio(incoming, outgoing, server_hostname="localhost")
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        return outgoing.read()


@scenario("control")
def control(attack):
    """Healthy clients alone, without any attacker."""
    attack.hold(3)


@scenario("resets")
def resets(attack):
    """TCP connections reset before accept and at each later stage."""
    hello, now = client_hello(attack.world.ca), time.monotonic
    stages = {"https": [b"", hello[:40], hello], "http": [b"", b"GET /pa", h1_request("/page")]}

    def abandon(kind, n):
        try:
            sock = connect(attack.servers[kind].port, now() + BOUND)
            sock.sendall(stages[kind][n % 3])
            reset(sock)
        except OSError:     # The server may drop such a peer first.
            pass
    # Stop each server so that these resets certainly come before accept.
    for kind, server in attack.servers.items():
        os.kill(server.pid, signal.SIGSTOP)
        try:
            for n in range(24):
                abandon(kind, n)
        finally:
            os.kill(server.pid, signal.SIGCONT)
    time.sleep(.5)      # Long enough for both to exit, so that both are reported.
    for kind in attack.servers:
        for n in range(150):
            abandon(kind, n)
            if n % 25 == 0:
                attack.hold(.05)
        for _ in range(4):  # Leave in the middle of a response.
            sock = attack.tls(kind)
            sock.sendall(h1_request("/page"))
            sock.settimeout(BOUND)
            sock.recv(10)
            reset(sock)
            peer = attack.h2(kind)
            peer.request("/page", now() + BOUND)
            peer.step(now() + BOUND)
            reset(peer.sock)
    attack.hold(1)


@scenario("silent")
def silent(attack):
    """Silent, dripping and half-finished TLS handshakes, more than the connection table holds."""
    ca, stop = attack.world.ca, attack.stopping
    hellos = [client_hello(ca), client_hello(ca, ssl.TLSVersion.TLSv1_2)]

    def drip(sock, data):
        for byte in data:
            sock.sendall(bytes([byte]))
            if stop.wait(.1):
                return

    def stall(sock, data):
        try:
            sock.sendall(data)  # The server's flight arrives and nothing follows.
        except OSError:         # The server may already have made room for others.
            pass

    def add(n):
        sock = attack.tcp()
        sock.settimeout(1)
        if n % 4 == 1:
            attack.thread(drip, sock, hellos[n // 4 % 2])
        elif n % 4 == 2:
            stall(sock, hellos[n // 4 % 2])
        elif n % 4 == 3:
            stall(sock, hellos[0][:100])
        if n < 24:              # Plaintext peers that never finish a request head.
            stall(attack.tcp("http"), [b"", b"GET / HT", PREFACE[:9], PREFACE][n % 4])
    for n in range(40):
        add(n)
    attack.hold(1)
    for n in range(40, CONNECTIONS + 32):
        add(n)
        attack.hold(.03)
    attack.hold(BOUND)


@scenario("broken-record")
def broken_record(attack):
    """A connection that fails must end at once, even while newer connections are open."""
    victims = []
    for version in (ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_2):
        sock = attack.tls(version=version)
        # Work on the raw descriptor, past the TLS object, for the bad record.
        victims.append((version.name, attack.keep(socket.socket(fileno=os.dup(sock.fileno())))))
    newer = [attack.tls() for _ in range(3)]

    def working():
        for sock in newer:
            sock.sendall(h1_request("/"))
            attack.expect(h1_response(sock, time.monotonic() + BOUND)[0] == 200, "a newer connection stopped working")
    for name, raw in victims:
        working()
        with attack.part():
            raw.settimeout(BOUND)
            raw.sendall(b"\x17\x03\x03\x00\x20" + bytes(32))
            attack.expect(ended(raw, 2) is not None,
                          f"2 s after a corrupt {name} record its connection is still open while newer ones exist")
    working()
    attack.hold(.5)


@scenario("unread", settle=8)
def unread(attack):
    """Clients that ask for a large response and stop reading, or read a trickle."""
    silent_readers, now = [], time.monotonic
    for kind in attack.servers:
        first = attack.tls(kind, buffer=4096)
        first.sendall(h1_request("/big", close=True))
        # A large window lets the server send DATA until its socket is full.
        second = attack.h2(kind, window=0x7fffffff, credit=False, buffer=4096)
        second.send(frame(WINDOW, 0, 0, number(0x7fff0000 - 65535)), now() + BOUND)
        second.request("/big", now() + BOUND)
        silent_readers += [(kind, "HTTP/1.1", first), (kind, "HTTP/2", second.sock)]

        def trickle(sock):
            sock.sendall(h1_request("/big"))
            while not attack.stopping.wait(.1):
                sock.recv(512)
        slow = {"version": ssl.TLSVersion.TLSv1_2} if kind == "https" else {}
        attack.thread(trickle, attack.tls(kind, buffer=4096, **slow))
    attack.hold(WRITE + BOUND + 1.5)
    # The write timeout is long past. Whatever was in flight may still arrive,
    # but the whole response would mean the client held its worker all along.
    for kind, protocol, sock in silent_readers:
        got = ended(sock, 3)
        attack.expect(got is not None, f"the {kind} server kept an unread {protocol} response open past its timeouts")
        attack.expect(got < BIG, f"the {kind} server delivered a whole {protocol} response after its write timeout")


@scenario("h2-floods", settle=8)
def h2_floods(attack):
    """HTTP/2 floods of PING, SETTINGS and other cheap frames without reading the replies."""
    def flood(sock, start, batch):
        sock.settimeout(1)
        sock.sendall(PREFACE + frame(SETTINGS) + start)
        while not attack.stopping.is_set():
            sock.sendall(batch)
    get = lambda n, flags: frame(HEADERS, flags, n, hpack(request_fields("/echo", True, "http")))
    batches = [
        (b"", frame(PING, data=b"pingpong") * 900),
        (b"", frame(SETTINGS) * 1700),
        # Legal but useless: credit, priorities, unknown frames and empty DATA.
        (get(1, END_HEADERS), (frame(WINDOW, data=number(1)) + frame(PRIORITY, 0, 3, bytes(5)) +
                               frame(0xbb, data=b"grease") + frame(DATA, 0, 1)) * 300),
        # A header block that never ends.
        (get(1, 0), (frame(CONTINUATION, 0, 1, hpack([(b"x", b"y" * 100)]))) * 100)]
    for kind in attack.servers:
        for start, batch in batches:
            attack.thread(flood, attack.tls(kind, alpn="h2", buffer=4096), start, batch)
    memory = {kind: server.idle[2] for kind, server in attack.servers.items()}
    for _ in range(int(BOUND) + 2):
        attack.hold(1)
        for kind, server in attack.servers.items():
            used = max(rss for rss, _ in server.group().values()) // 1024
            attack.expect(used < memory[kind] + 64, f"a {kind} process grew to {used} MiB during the floods")


@scenario("zero-window")
def zero_window(attack):
    """HTTP/2 clients that grant no flow-control credit, or one byte at a time."""
    now = time.monotonic
    ping = frame(PING, data=b"pingpong")

    def drain(peer):
        try:
            while True:
                peer.step(now() + .02)
        except socket.timeout:
            pass
        except OSError:     # The server may end the connection.
            return False
        return True

    # A slow but honest client comes first. It must receive its whole body.
    for kind in attack.servers:
        peer = attack.h2(kind, window=0)
        stream = peer.request("/page", now() + BOUND)
        attack.hold(WRITE / 4, lambda: drain(peer))
        peer.send(frame(WINDOW, 0, stream, number(len(PAGE))), now() + BOUND)
        attack.expect(peer.finish(stream, now() + BOUND) == (200, PAGE),
                      f"a client that granted credit after {WRITE / 4:g} s lost its {kind} response")
    # As many stalled responses as there are workers, kept alive with PINGs.
    peers = [attack.h2(kind, window=0, credit=False) for kind in attack.servers]
    for peer in peers:
        for _ in range(WORKERS):
            peer.request("/", now() + BOUND)

    def alive(extra=lambda peer: b""):
        for peer in list(peers):
            try:
                peer.send(ping + extra(peer), now() + 1)
            except OSError:
                peers.remove(peer)
                continue
            if not drain(peer):
                peers.remove(peer)
        time.sleep(.1)
    attack.hold(BOUND + 1.5, alive)
    # Tiny grants are progress of a kind, but must not extend the hold.
    peers = [attack.h2(kind, window=0, credit=False) for kind in attack.servers]
    streams = [[peer.request("/page", now() + BOUND) for _ in range(WORKERS - 1)] for peer in peers]
    attack.hold(3, lambda: alive(lambda peer: b"".join(frame(WINDOW, 0, s, number(1)) for s in streams[0])))


@scenario("uploads", settle=12)
def uploads(attack):
    """Unfinished uploads on every protocol, beyond the descriptor limit."""
    now = time.monotonic
    dripping, quic, enough = [], [], threading.Event()
    before = {kind: server.group()[server.pid][1] for kind, server in attack.servers.items()}
    start = now()

    def drip(sock):
        while not enough.wait(.2) and not attack.stopping.is_set():
            sock.sendall(b"x")
    for kind in attack.servers:
        for n in range(10):
            sock = attack.tls(kind)
            sock.sendall(h1_request("/echo", b"")[:-4].replace(b"Length: 0", b"Length: 5000") + b"\r\n\r\n")
            if n < 2:
                dripping.append((kind, sock, attack.thread(drip, sock)))
    for _ in range(6):
        quic.append(attack.h3())
        for _ in range(WORKERS - 1):
            quic[-1].request("/echo", b"x", finish=False, length=5000)
    turn = lambda: pump(quic, lambda: False, .02)
    # Each stream costs the server descriptors. Ten connections would need
    # 640, while the limit is about 256. The server may refuse any of them.
    for n in range(10):
        for kind in attack.servers:
            try:
                peer = attack.h2(kind)
                for _ in range(32):
                    peer.request("/echo", now() + 1, b"x", finish=False)
            except OSError:
                pass
        attack.hold(.05, turn)
    attack.hold(BOUND, turn)
    # Waiting for descriptors must not turn into a busy loop.
    for kind, server in attack.servers.items():
        used = (server.group()[server.pid][1] - before[kind]) / (now() - start)
        attack.expect(used < .7, f"the {kind} supervisor used {used:.0%} of a core while uploads stalled")
    enough.set()
    for kind, sock, thread in dripping:
        thread.join(BOUND)      # One TLS object cannot serve two threads.
        attack.expect(ended(sock, 2) is not None, f"the {kind} server let an upload drip for "
                      f"{now() - start:.0f} s, past its {READ:g} s read timeout")


def junk_initial():
    """A QUIC v1 Initial header that is valid, followed by random bytes."""
    head = b"\xc0\0\0\0\1\x08" + os.urandom(8) + b"\x08" + os.urandom(8) + b"\0"
    return head + (0x4000 | 1198 - len(head)).to_bytes(2, "big") + os.urandom(1198 - len(head))


@scenario("quic-junk", settle=14)
def quic_junk(attack):
    """Junk datagrams and Initial packets from many addresses, never followed up."""
    target = LOCAL, attack.https

    def fresh(data):    # Each source port stands for another, possibly spoofed, peer.
        with socket.socket(type=socket.SOCK_DGRAM) as udp:
            udp.sendto(data, target)
    for n in range(64):
        fresh(junk_initial())
        time.sleep(.002)
    attack.hold(1)
    for n in range(40):
        peer = attack.keep(H3(attack.https, attack.world.ca))
        peer.flush()    # A genuine ClientHello. Any answer is ignored.
        peer.udp.close()
        time.sleep(.002)
    attack.hold(1)
    other_version = b"\xc0\xba\xba\xba\xba\x08" + bytes(8) + b"\0" + bytes(1200)
    small = [b"", b"\0", b"\x40", b"\xc0\0\0\0\1", os.urandom(20), os.urandom(1200), junk_initial()[:600],
             b"\xc0\0\0\0\1\xff" + os.urandom(1194), other_version, b"\x41" + os.urandom(1400)]
    with socket.socket(type=socket.SOCK_DGRAM) as udp:
        end = time.monotonic() + BOUND + 1
        for n in itertools.count():
            try:
                udp.sendto(small[n % len(small)], target)
            except OSError:     # The send buffer can fill up.
                pass
            if n % 50 == 0:
                fresh(junk_initial())
                attack.hold(.02)
            if time.monotonic() > end:
                break


@scenario("quic-idle", settle=12)
def quic_idle(attack):
    """Finished HTTP/3 handshakes that never send a request."""
    peers = [attack.h3() for _ in range(3 * WORKERS)]
    attack.hold(2.5, lambda: pump(peers, lambda: False, .05))


@scenario("quic-forged")
def quic_forged(attack):
    """Forged datagrams aimed at an established HTTP/3 connection."""
    def long(kind, token=b"", version=b"\0\0\0\1", source=None):
        source = source or client
        return (bytes([kind]) + version + bytes([len(server)]) + server + bytes([len(source)]) + source +
                token + b"\x14" + os.urandom(20))
    forged = {
        "a Handshake packet with a trailing 00 01": lambda: long(0xe0) + b"\0\1",
        "an Initial packet with a trailing 00 01": lambda: long(0xc0, b"\0") + b"\0\1",
        "a Handshake packet with trailing junk": lambda: long(0xe0) + b"\x41\1\2",
        "a Handshake packet from another connection ID": lambda: long(0xe0, source=os.urandom(8)) + b"\0\1",
        "a Retry": lambda: long(0xf0),
        "a Version Negotiation packet": lambda: long(0x80, version=bytes(4)),
        "a short header with junk": lambda: b"\x41" + server + os.urandom(40),
        "a truncated short header": lambda: b"\x41" + server[:4],
        "an empty datagram": lambda: b"",
        "a single byte": lambda: b"\xff",
        "an oversized datagram": lambda: b"\x41" + server + os.urandom(1500),
        "a repeated packet": lambda: peer.captured,
        "a damaged packet": lambda: peer.captured[:-1] + bytes([peer.captured[-1] ^ 1]),
        "a stateless reset": lambda: b"\x41" + os.urandom(40),
    }
    peer = gate = None
    with socket.socket(type=socket.SOCK_DGRAM) as other:
        for name, data in forged.items():
            if peer is None:
                peer, gate = attack.h3(), attack.gate()
                held = peer.request("/hold", gate=gate.name)    # Keeps the connection in use.
                gate.entered(lambda: pump([peer], lambda: False, .01))
                server, client = peer.quic._peer_cid.cid, peer.quic.host_cid
            packet = data()
            for udp in (other, peer.udp):   # Another address, then the client's own.
                udp.sendto(packet, peer.remote)
            peer.quic.send_ping(0)
            with attack.part():
                alive = peer.pump(lambda: not peer.quic._loss.bytes_in_flight, 2) and peer.closed is None
                if not alive:       # Test the remaining datagrams on a new connection.
                    gate.release()
                    peer = None
                attack.expect(alive, f"{name} ended an established HTTP/3 connection")
    attack.expect(peer, "the last forged datagram ended its connection")
    attack.expect(peer.answered(peer.request("/")), "a request after the forged datagrams was not answered")
    gate.release()
    attack.expect(peer.answered(held), "the request in progress during the forged datagrams was lost")
    attack.hold(.3)


def stream_frame(stream, offset, data):
    return b"\x0e" + b"".join(map(encode_uint_var, (stream, offset, len(data)))) + data


@scenario("h3-sparse", settle=12)
def h3_sparse(attack):
    """One byte per memory page across the whole HTTP/3 receive window."""
    # An ordinary upload larger than any sensible first window still works.
    peer = attack.h3()
    body = os.urandom(400_000)
    stream = peer.request("/echo", body)
    attack.expect(peer.answered(stream, 9) and bytes(peer.body[stream]) == body,
                  f"an ordinary 400 kB HTTP/3 upload failed: status={peer.status.get(stream)} closed={peer.closed}")
    server = attack.servers["https"]
    before = set(server.group())
    peer = attack.h3()
    window = peer.quic._remote_max_stream_data_bidi_remote
    step, sent, batch = max(os.sysconf("SC_PAGE_SIZE"), window // 1024), 0, b""
    for stream in range(0, 4 * WORKERS, 4):
        for offset in range(step - 1, window, step):
            batch += stream_frame(stream, offset, b"\0")
            if len(batch) > 1000:
                peer.raw(batch)
                sent, batch = sent + len(batch), b""
                peer.pump(lambda: False, .01)
    if batch:
        peer.raw(batch)
    peer.pump(lambda: False, .3)
    used = max((rss for pid, (rss, _) in server.group().items() if pid not in before), default=0) // 1024
    with attack.part():
        attack.expect(used < 40, f"{sent + len(batch)} bytes of sparse STREAM frames grew one process to {used} MiB")
    # RFC 9000 section 4.1: data past the advertised limit closes the connection.
    if peer.closed is None:
        peer.raw(stream_frame(0, window + 16384, b"\0"))
    # Section 11 also allows a more general code, so accept any.
    attack.expect(peer.pump(lambda: peer.closed is not None, 2),
                  f"no CONNECTION_CLOSE followed data past the {window}-byte stream limit")
    attack.hold(.3)


@scenario("no-acks", settle=12)
def no_acks(attack):
    """An HTTP/3 client that asks for more than one flight and never acknowledges it."""
    server = attack.servers["https"]
    before = set(server.group())
    peer = attack.h3()
    peer.request("/page")
    attack.hold(.3)
    peer.request("/")
    attack.hold(.3)
    first, start = server.group(), time.monotonic()
    attack.hold(2)
    last, took = server.group(), time.monotonic() - start
    used = max((last[pid][1] - cpu for pid, (_, cpu) in first.items() if pid in last and pid not in before),
               default=0) / took
    attack.expect(used < .2, f"the connection process used {used:.0%} of a core while waiting for ACKs")


@scenario("paused-upload")
def paused_upload(attack):
    """An HTTP/3 upload that pauses while another request on its connection finishes."""
    peer = attack.h3()
    body = bytes(range(250)) * 80
    upload = peer.request("/echo", body[:9000], finish=False, length=len(body))
    attack.expect(peer.answered(peer.request("/")), "a small request beside an unfinished upload was not answered")
    attack.hold(.6, lambda: pump([peer], lambda: False, .05))
    peer.http.send_data(upload, body[9000:], end_stream=True)
    attack.expect(peer.answered(upload) and bytes(peer.body[upload]) == body,
                  f"the server dropped an upload that paused for 0.6 s, closed={peer.closed}")


@scenario("stream-resets", settle=8)
def stream_resets(attack):
    """Reset and stopped streams on HTTP/2 and HTTP/3 must not disturb other streams."""
    now = time.monotonic
    for kind in attack.servers:
        with attack.part():
            peer = attack.h2(kind)
            kept, cancelled = attack.gate(), attack.gate()
            stays = peer.request("/hold", now() + BOUND, gate=kept.name)
            goes = peer.request("/hold", now() + BOUND, gate=cancelled.name)
            kept.entered()
            cancelled.entered()
            peer.send(frame(RST, 0, goes, number(8)), now() + BOUND)
            attack.expect(peer.finish(peer.request("/", now() + BOUND), now() + BOUND)[0] == 200,
                          f"a reset HTTP/2 stream on the {kind} server stopped the others")
            kept.release()
            attack.expect(peer.finish(stays, now() + BOUND) == (200, b"released"),
                          f"a reset HTTP/2 stream on the {kind} server lost another's reply")
            cancelled.release()
            attack.expect(cancelled.finished(), f"a {kind} handler was killed when its HTTP/2 stream was reset")
        # Open and cancel requests quickly. No handler ever starts for them.
        # The server may tolerate this or end the connection.
        peer = attack.h2(kind)
        try:
            for n in range(1500):
                stream = peer.request("/echo", now() + 1, finish=False)
                peer.send(frame(RST, 0, stream, number(8)), now() + 1)
                if n % 100 == 0:
                    attack.hold(.01)
        except OSError:
            pass
    for how in ("RESET_STREAM", "STOP_SENDING"):
        with attack.part():
            peer = attack.h3()
            kept, cancelled = attack.gate(), attack.gate()
            turn = lambda: pump([peer], lambda: False, .01)
            stays = peer.request("/hold", gate=kept.name)
            kept.entered(turn)
            if how == "STOP_SENDING":
                goes = peer.request("/hold", gate=cancelled.name)
                cancelled.entered(turn)
                peer.quic.stop_stream(goes, 0x10c)
            else:
                goes = peer.request("/echo", b"x", finish=False)
                pump([peer], lambda: False, .1)
                peer.quic.reset_stream(goes, 0x10c)
            pump([peer], lambda: False, .2)
            with attack.part():
                attack.expect(peer.answered(peer.request("/")),
                              f"{how} on one HTTP/3 stream stopped the others, closed={peer.closed}")
                kept.release()
                attack.expect(peer.answered(stays), f"{how} on one HTTP/3 stream lost another's reply")
            if how == "STOP_SENDING":
                cancelled.release()
                attack.expect(cancelled.finished(), "a handler was killed when its HTTP/3 stream was stopped")
    attack.hold(.3)


@scenario("slow-handlers", settle=12)
def slow_handlers(attack):
    """Slow handlers, handlers that work on after replying, and clients that leave them."""
    now = time.monotonic
    # Three of the four workers stay busy. Their connections remain usable.
    for kind in attack.servers:
        peer, gates = attack.h2(kind), [attack.gate() for _ in range(WORKERS - 1)]
        streams = [peer.request("/hold", now() + BOUND, gate=gate.name) for gate in gates]
        for gate in gates:
            gate.entered()
        attack.hold(1)
        attack.expect(peer.finish(peer.request("/", now() + BOUND), now() + BOUND)[0] == 200,
                      f"a stream beside slow handlers failed on the {kind} server")
        for gate in gates:
            gate.release()
        for stream in streams:
            attack.expect(peer.finish(stream, now() + BOUND) == (200, b"released"), "a slow HTTP/2 reply was lost")
    with attack.part():     # A handler that already replied may still be busy.
        peer, gate = attack.h3(), attack.gate()
        first = peer.request("/after", gate=gate.name)
        gate.entered(lambda: pump([peer], lambda: False, .01))
        attack.expect(peer.answered(first), "a reply was withheld until its HTTP/3 handler returned")
        attack.expect(peer.answered(peer.request("/")),
                      "an HTTP/3 connection stopped while a handler worked on after its reply")
        gate.release()
        attack.expect(gate.finished(), "a handler was killed after its HTTP/3 reply")
    # Leaving must not kill a handler partway through its work.
    for protocol in ("HTTP/1.1", "HTTP/2", "HTTP/3"):
        with attack.part():
            gate = attack.gate()
            if protocol == "HTTP/3":
                peer = attack.h3()
                peer.request("/hold", gate=gate.name)
                gate.entered(lambda: pump([peer], lambda: False, .01))
            elif protocol == "HTTP/2":
                peer = attack.h2()
                peer.request("/hold", now() + BOUND, gate=gate.name)
                gate.entered()
            else:
                peer = attack.tls()
                peer.sendall(h1_request("/hold", gate=gate.name))
                gate.entered()
            (peer.sock if protocol == "HTTP/2" else peer).close()
            attack.hold(.5)
            gate.release()
            attack.expect(gate.finished(), f"a handler was killed when its {protocol} client left")


@scenario("streamed-uploads", private="streaming")
def streamed_uploads(attack):
    """HTTP/3 uploads that a streaming handler rejects early or is slow to read."""
    with attack.part():
        peer = attack.h3()
        denied = peer.request("/deny", bytes(150_000), length=150_000)
        peer.pump(lambda: denied in peer.ended, BOUND)
        attack.expect(peer.status.get(denied) == 401, f"an early rejection was lost, closed={peer.closed}")
        attack.expect(peer.answered(peer.request("/")), "rejecting one upload early ended the HTTP/3 connection")
    peer, gate = attack.h3(), attack.gate()
    upload = peer.request("/count", bytes(150_000), gate=gate.name, length=150_000)
    gate.entered(lambda: pump([peer], lambda: False, .01))
    peer.pump(lambda: False, .3)
    attack.expect(peer.answered(peer.request("/"), 3), "a handler slow to read its upload blocked another stream")
    gate.release()
    attack.expect(peer.answered(upload) and bytes(peer.body[upload]) == b"150000", "a slowly read upload was lost")


@scenario("shutdown", private="")
def shutdown(attack):
    """SIGTERM must finish on time with silent and unread connections open."""
    server = attack.servers["https"]
    stuck = attack.tls(buffer=4096)
    stuck.sendall(h1_request("/big"))
    active, gate = attack.tls(), attack.gate()
    active.sendall(h1_request("/hold", gate=gate.name))
    gate.entered()
    attack.tcp()
    attack.tcp().sendall(client_hello(attack.world.ca)[:100])
    attack.hold(.5)
    server.process.terminate()
    start = time.monotonic()
    time.sleep(.3)
    gate.release()
    attack.expect(h1_response(active, time.monotonic() + BOUND)[:2] == (200, b"released"),
                  "a request in progress was lost during shutdown")
    done = wait_for(server.gone, DRAIN + 3)
    attack.expect(done, f"the server still runs {time.monotonic() - start:.0f} s after SIGTERM, "
                        f"with a drain timeout of {DRAIN:g} s")
    attack.expect(wait_for(lambda: not server.group(), 2), f"processes outlived the server: {server.group()}")


@scenario("slow-reply", private="")
def slow_reply(attack):
    """A reply that takes over 30 s must arrive, and a silent handshake must end by its deadline."""
    now = time.monotonic
    start = now()
    first, second = attack.tls(), attack.h2()
    gates = [attack.gate(), attack.gate()]
    first.sendall(h1_request("/hold", gate=gates[0].name))
    stream = second.request("/hold", now() + BOUND, gate=gates[1].name)
    for gate in gates:
        gate.entered()
    quiet = attack.tcp()
    attack.expect(ended(quiet, 20) is not None, "a silent connection outlived the 15 s handshake deadline")
    attack.hold(32 - (now() - start))
    for gate in gates:
        gate.release()
    lost = []
    for name, read in (("HTTP/1.1", lambda: h1_response(first, now() + BOUND)[:2]),
                       ("HTTP/2", lambda: second.finish(stream, now() + BOUND))):
        try:
            if read() != (200, b"released"):
                lost.append(f"a wrong {name} reply arrived after 32 s")
        except OSError as error:
            lost.append(f"an {name} connection was dropped while its handler worked for 32 s: {error}")
    attack.expect(not lost, "\n".join(lost))


# ---- Runner ----

class Failures(list):
    def report(self, name, began, problem="", note=""):
        if problem:
            self.append(name)
        print(f"{'FAIL' if problem else 'ok':5} {name:17} {time.monotonic() - began:5.1f} s  {note}", flush=True)
        for line in problem.splitlines():
            print(f"      {line}", flush=True)


def attempt(work, attacks):
    """Return every reason for a failure, or nothing."""
    problem = blame(work)
    return "\n".join([text for attack in attacks for text in attack.problems] + [problem] * bool(problem))


def blame(work):
    try:
        work()
    except Problem as problem:
        return str(problem)
    except Exception as error:
        where = traceback.extract_tb(error.__traceback__)
        line = next((f.lineno for f in where if f.name.replace("_", "-") in SCENARIOS), where[-1].lineno)
        return f"the scenario could not go on after line {line}: {type(error).__name__}: {error}"
    return ""


def run_private(world, name, failures):
    began = time.monotonic()
    function, attacks = SCENARIOS[name], []

    def work():
        server = Server(world, "https", function.private)
        attacks.append(Attack(world, {"https": server}))
        function(attacks[0])
    problem = attempt(work, attacks)
    for attack in attacks:
        attack.close()
        attack.servers["https"].close()
    failures.report(name, began, problem)


def run_shared(world, name, failures):
    began, function, attacks = time.monotonic(), SCENARIOS[name], []
    count = slowest = 0

    def work():
        nonlocal count, slowest
        if not world.servers:
            world.start()
        world.go()
        world.progress(time.monotonic())
        attack = Attack(world)
        attacks.append(attack)
        try:
            function(attack)
        except Broken:
            raise
        except Exception:
            # What the healthy clients saw is the better explanation, so give
            # a request that is already stuck the time to say so.
            attack.hold(BOUND + .5)
            raise
        finally:
            attack.close()
        # Service must still be there once the attackers have gone.
        world.progress(time.monotonic())
        world.rest()
        world.check(attack.mark)
        results = [r for client in world.clients for r in client.since(attack.mark)]
        count, slowest = len(results), max(r["end"] - r["start"] for r in results)
        world.settled(function.settle)
    problem = attempt(work, attacks)
    if problem:
        world.stop()
    failures.report(name, began, problem, f"{count} healthy requests, slowest {slowest:.2f} s" if count else "")


@contextmanager
def world():
    with tempfile.TemporaryDirectory(prefix="hostile") as folder:
        made = World(folder)
        try:
            yield made
        finally:
            made.stop()
            for server in made.made:
                server.close()


def main(names):
    if names == ["--list"]:
        for name, function in SCENARIOS.items():
            print(f"{name:17} {inspect.getdoc(function)}")
        return 0
    unknown = [name for name in names if name not in SCENARIOS]
    if unknown:
        raise SystemExit(f"unknown scenario {', '.join(unknown)}. Choose from {', '.join(SCENARIOS)}.")
    names = [name for name in SCENARIOS if name in names or not names]
    failures, began = Failures(), time.monotonic()
    with world() as made:
        # The longest wait has a server of its own, so it can run beside the rest.
        beside = [threading.Thread(target=run_private, args=(made, name, failures))
                  for name in names if name == "slow-reply"]
        for thread in beside:
            thread.start()
        shared = [name for name in names if SCENARIOS[name].private is None]
        for name in shared:
            run_shared(made, name, failures)
        if shared and not failures and made.started == 1:
            last = time.monotonic()
            memory = " and ".join(f"{s.idle[2]} to {s.usage()[2]} MiB" for s in made.servers.values())
            for server in made.servers.values():
                server.process.terminate()
            done = wait_for(lambda: all(s.gone() for s in made.servers.values()), DRAIN + 3)
            clean = done and all(s.process.returncode == 0 for s in made.servers.values())
            failures.report("same-process", last, "" if clean else "a server did not shut down cleanly at the end",
                            f"one https and one http process served the whole run, {memory}")
        for name in names:
            if SCENARIOS[name].private is not None and name != "slow-reply":
                run_private(made, name, failures)
        for thread in beside:
            thread.join()
    print(f"{len(names) - len(set(failures) & set(names))} of {len(names)} scenarios passed "
          f"in {time.monotonic() - began:.0f} s" + (f". Failed: {', '.join(failures)}" if failures else ""))
    return 1 if failures else 0


if __name__ == "__main__":
    if sys.argv[1:2] == ["_healthy"]:
        healthy(*sys.argv[2:])
    else:
        # A terminated run must not leave its servers behind.
        signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
        raise SystemExit(main(sys.argv[1:]))
