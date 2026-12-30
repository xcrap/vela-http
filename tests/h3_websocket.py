"""RFC 9220 extended CONNECT alongside ordinary HTTP/3 requests."""
from pathlib import Path
import io
import subprocess
import tempfile
import unittest

import security_h3_streams as wire
import websocket
from aioquic.h3.connection import parse_settings
from aioquic.buffer import BufferReadError


PROGRAM = r'''
import http
import scan

fn handle(req: string) -> Result {
    if http.protocol(req)? != "HTTP/3" { return failure("wrong protocol") }
    if http.method(req)? != "CONNECT" { return http.respond(req, 200, "", "ordinary") }
    path = http.target(req)?
    if path == "/deny" { return http.respond(req, 403, "", "denied") }
    bypass = http.respond(req, 200, "", "")
    if bypass.ok { return failure("CONNECT bypassed WebSocket handshake") }
    body = http.bodyBytes(req)
    if body.ok { return failure("read HTTP body on CONNECT") }
    part = http.bodyChunk(req)
    if part.ok { return failure("HTTP body reader on CONNECT") }
    protocols = ""
    if path == "/chat" { protocols = "chat" }
    opened = http.wsAccept(req, 8000, protocols, false)
    if !opened.ok { return http.respond(req, 400, "", "invalid") }
    id = opened.value
    stale = http.method(req)
    if stale.ok || http.wsProtocol(id)? != protocols { return failure("upgrade failed") }
    if path == "/hold" {
        writeFile(arg(1) + ".hold.entered", "x")?
        readFile(arg(1) + ".hold")?
    }
    while true {
        message = http.wsReadBlob(id)
        if !message.ok { break }
        if http.wsBinary(id)? == "1" { http.wsSendBytes(id, message.value)? }
        else { http.wsSend(id, scan.asText(message.value)?)? }
    }
    return success("")
}

fn main() {
    server = http.listenTls("", 0, arg(2), arg(3))?
    if arg(5) == "stream" { http.streaming(server, true)? }
    http.maxStreams(server, 2)?
    http.maxBody(server, 512)?
    writeFile(arg(1), http.port(server)?)?
    http.run(server, 2, 0, handle)?
}
'''


PROTOCOL = (b":protocol", b"websocket")
VERSION = (b"sec-websocket-version", b"13")
CLOSE = b"\x03\xe8bye"


def connect(path=b"/", *headers):
    return wire.head(path, b"CONNECT", PROTOCOL, VERSION, *headers)


def data(payload):
    return wire.frame(0, payload)


class WebSocket(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = Path(temp.name)
        wire.modern.certificates(next(wire.modern.tools("openssl")), cls.work)
        source = cls.work / "main.vel"
        source.write_text(PROGRAM)
        cls.binary = cls.work / "server"
        subprocess.run([wire.ROOT / "vela", "build", source, "-o", cls.binary],
                       check=True, stdout=subprocess.PIPE, timeout=300)

    def setUp(self):
        self.fixture = wire.Streams()
        self.fixture.work = self.work
        self.fixture.binary = self.binary
        self.addCleanup(self.fixture.doCleanups)

    def peer(self, server):
        peer = self.fixture.peer(server)
        self.assertTrue(peer.wait(lambda: peer.frames(3, 1)))
        self.assertEqual(peer.streams[3][0], 0)
        kind, payload = peer.frames(3, 1)[0]
        self.assertEqual(kind, 4)
        self.assertEqual(parse_settings(payload)[8], 1)
        return peer

    def upgrade(self, peer, sid, path=b"/", *extra):
        peer.send(sid, connect(path, *extra))
        self.assertTrue(peer.wait(lambda: peer.closed or peer.frames(sid)))
        self.assertIsNone(peer.closed)
        self.assertNotIn(sid, peer.ended)
        self.assertEqual(peer.statuses(sid), [200])
        block = peer.frames(sid)[0][1]
        return dict(wire.pylsqpack.Decoder(0, 0).feed_header(sid, block)[1])

    def ordinary(self, peer, sid):
        peer.send(sid, wire.head(), True)
        self.assertTrue(peer.wait(lambda: peer.closed or sid in peer.ended))
        self.assertIsNone(peer.closed)
        self.assertEqual(peer.reply(sid), (200, b"ordinary"))

    def ended(self, peer, sid):
        self.assertTrue(peer.wait(lambda: peer.closed or sid in peer.ended, seconds=12))
        self.assertIsNone(peer.closed)
        self.assertNotIn(sid, peer.resets)
        return peer.reply(sid)

    def test_fragmentation_ping_binary_and_close(self):
        with self.fixture.server() as server:
            peer = self.peer(server)
            fields = self.upgrade(peer, 0, b"/chat", (b"sec-websocket-protocol", b"other, chat"))
            self.assertEqual(fields, {b":status": b"200", b"sec-websocket-protocol": b"chat"})
            start = websocket.frame(1, b"hi ", masked=True, final=False)
            peer.send(0, data(start[:1]) + data(start[1:]) + data(websocket.frame(9, b"p", masked=True)))
            self.ordinary(peer, 4)
            binary = b"\x00\xffA"
            end = (websocket.frame(0, "São".encode(), masked=True) +
                   websocket.frame(2, binary, masked=True) + websocket.frame(8, CLOSE, masked=True))
            peer.send(0, data(end), True)
            want = (websocket.frame(10, b"p") + websocket.frame(1, "hi São".encode()) +
                    websocket.frame(2, binary) + websocket.frame(8, CLOSE))
            self.assertEqual(self.ended(peer, 0), (200, want))
            self.ordinary(peer, 8)

    def test_tunnel_slides_without_blocking_http(self):
        for mode in ("buffer", "stream"):
            with self.subTest(mode), self.fixture.server(mode) as server:
                peer = self.peer(server)
                self.assertEqual(self.upgrade(peer, 0, b"/hold"), {b":status": b"200"})
                self.assertTrue(peer.wait(self.fixture.at("hold.entered").exists))
                payload = bytes(range(256)) * 1300
                peer.send(0, data(websocket.frame(2, payload, masked=True)))
                self.ordinary(peer, 4)
                self.fixture.open_gate("hold")
                peer.send(0, data(websocket.frame(8, CLOSE, masked=True)), True)
                want = websocket.frame(2, payload) + websocket.frame(8, CLOSE)
                self.assertEqual(self.ended(peer, 0), (200, want))
                self.ordinary(peer, 8)

    def test_reject_invalid_or_declined_handshakes(self):
        with self.fixture.server() as server:
            peer = self.peer(server)
            cases = [
                (wire.head(b"/", b"GET", PROTOCOL, VERSION), False, 400),
                (wire.head(b"/", b"CONNECT", PROTOCOL, PROTOCOL, VERSION), False, 400),
                (wire.head(b"/", b"CONNECT", PROTOCOL), False, 400),
                (connect(b"/", wire.length(0)), False, 400),
                (connect(b"/", (b"sec-websocket-key", b"ignored")), False, 400),
                (connect(), True, 400),
                (connect(b"/deny"), False, 403),
            ]
            for i, (head, fin, status) in enumerate(cases):
                sid = i * 4
                peer.send(sid, head, fin)
                self.assertEqual(self.ended(peer, sid)[0], status)
            self.ordinary(peer, len(cases) * 4)

    def test_trailers_reset_only_this_tunnel(self):
        with self.fixture.server() as server:
            peer = self.peer(server)
            self.upgrade(peer, 0)
            peer.send(0, wire.frame(1, wire.section([(b"x-end", b"yes")])), True)
            self.assertTrue(peer.wait(lambda: peer.closed or 0 in peer.resets))
            self.assertIsNone(peer.closed)
            self.assertEqual(peer.resets[0], 0x10e)
            self.ordinary(peer, 4)

    def test_reset_releases_one_of_two_websocket_workers(self):
        with self.fixture.server() as server:
            peer = self.peer(server)
            self.upgrade(peer, 0)
            self.upgrade(peer, 4)
            peer.quic.reset_stream(0, 0x10c)
            self.assertTrue(peer.wait(lambda: peer.closed or 0 in peer.resets))
            self.assertIsNone(peer.closed)
            self.assertEqual(peer.resets[0], 0x10d)
            # There are only two workers and two lanes. The surviving
            # WebSocket remains usable after the first lane is reclaimed.
            self.ordinary(peer, 8)
            peer.send(4, data(websocket.frame(1, b"still open", masked=True) +
                              websocket.frame(8, CLOSE, masked=True)), True)
            want = websocket.frame(1, b"still open") + websocket.frame(8, CLOSE)
            self.assertEqual(self.ended(peer, 4), (200, want))
            self.ordinary(peer, 12)


CLIENT = r'''
import http

fn main() {
    http.defaultTrust(arg(1))?
    url = "wss://127.0.0.1:" + arg(2) + "/tunnel"
    opened = http.wsDialVersion(url, http.wsOptions(), "HTTP/3")
    if !opened.ok {
        print("declined")
        return
    }
    id = opened.value
    message = http.wsReadBlob(id)?
    if http.wsBinary(id)? != "1" { fail("missing binary message") }
    http.wsSendBytes(id, message)?
    http.wsClose(id, 1000, "ok")?
    print(message.len)
}
'''


class Outbound(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = Path(temp.name)
        wire.modern.certificates(next(wire.modern.tools("openssl")), cls.work)
        source = cls.work / "client.vel"
        source.write_text(CLIENT)
        cls.binary = cls.work / "client"
        subprocess.run([wire.ROOT / "vela", "build", source, "-o", cls.binary],
                       check=True, stdout=subprocess.PIPE, timeout=300)

    def start(self):
        peer = wire.Wire()
        self.addCleanup(peer.udp.close)
        config = wire.configuration(self.work, False)
        config.max_stream_data = 16384

        def accept(packet):
            cid = wire.pull_quic_header(wire.Buffer(data=packet), host_cid_length=8).destination_cid
            peer.quic = wire.QuicConnection(configuration=config, original_destination_connection_id=cid)

        peer.accept = accept
        client = subprocess.Popen([self.binary, self.work / "ca.pem", str(peer.udp.getsockname()[1])],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.addCleanup(client.communicate)
        self.addCleanup(client.kill)
        self.assertTrue(peer.wait(lambda: 2 in peer.streams))
        self.assertNotIn(0, peer.streams)
        return peer, client

    def test_requires_live_enable_connect(self):
        for settings in (b"", b"\x08\x00"):
            with self.subTest(settings=settings):
                peer, client = self.start()
                peer.quic.send_stream_data(3, b"\x00" + wire.frame(4, settings))
                self.assertTrue(peer.wait(lambda: client.poll() is not None, seconds=3))
                self.assertEqual(client.communicate(), (b"declined\n", b""))
                self.assertEqual(client.returncode, 0)
                self.assertNotIn(0, peer.streams)

    def test_client_flow_control_and_close(self):
        peer, client = self.start()
        settings = b"\x00" + wire.frame(4, b"\x08\x01")
        peer.quic.send_stream_data(3, settings[:-1])
        self.assertFalse(peer.wait(lambda: 0 in peer.streams, seconds=.1))
        peer.quic.send_stream_data(3, settings[-1:])
        self.assertTrue(peer.wait(lambda: peer.frames(0)))
        self.assertNotIn(0, peer.ended)
        kind, block = peer.frames(0)[0]
        self.assertEqual(kind, 1)
        fields = wire.pylsqpack.Decoder(0, 0).feed_header(0, block)[1]
        self.assertEqual(dict(fields), {
            b":method": b"CONNECT", b":scheme": b"https", b":path": b"/tunnel",
            b":authority": f"127.0.0.1:{peer.udp.getsockname()[1]}".encode(),
            b":protocol": b"websocket", b"sec-websocket-version": b"13",
        })
        self.assertEqual(len(fields), 6)
        payload = bytes(range(256)) * 1440
        # A long unknown frame must release consumed receive credit even
        # before the tunnel is accepted. An interim reply cannot open it.
        interim = wire.frame(1, wire.section([(b":status", b"103")]))
        extension = wire.frame(wire.GREASE, b"x" * 280000)
        response = interim + extension + wire.frame(1, wire.section([(b":status", b"200")]))
        peer.quic.send_stream_data(0, response + data(websocket.frame(2, payload)))

        def sent():
            try:
                # Masked binary (14-byte prefix), then a masked CLOSE
                # carrying the two-byte code and the two-byte reason.
                return len(peer.streams[0]) > len(payload) and sum(
                    len(chunk) for tag, chunk in peer.frames(0) if tag == 0) >= len(payload) + 24
            except BufferReadError:
                return False

        self.assertTrue(peer.wait(sent, seconds=10))
        stream = io.BytesIO(b"".join(chunk for tag, chunk in peer.frames(0) if tag == 0))
        self.assertEqual(websocket.receive(stream, masked=True), (2, payload))
        close = b"\x03\xe8ok"
        self.assertEqual(websocket.receive(stream, masked=True), (8, close))
        self.assertEqual(stream.read(), b"")
        peer.quic.send_stream_data(0, data(websocket.frame(8, close)), True)
        self.assertTrue(peer.wait(lambda: 0 in peer.ended))
        self.assertTrue(peer.wait(lambda: client.poll() is not None))
        self.assertEqual(client.communicate(), (f"{len(payload)}\n".encode(), b""))
        self.assertEqual(client.returncode, 0)


if __name__ == "__main__":
    unittest.main()
