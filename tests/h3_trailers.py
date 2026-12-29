"""HTTP/3 request trailers through buffered and streaming import http handlers."""
from pathlib import Path
import subprocess
import tempfile
import unittest

import security_h3_streams as wire


PROGRAM = r'''
import http

fn collect(req: string) -> Result<u64> {
    if arg(5) != "stream" {
        data = http.bodyBytes(req)?
        return success(data.len)
    }
    if http.target(req)? == "/hold" {
        writeFile(arg(1) + ".hold.entered", "x")?
        readFile(arg(1) + ".hold")?
    }
    n = 0
    while true {
        early = http.trailers(req)
        if early.ok { return failure("trailers before EOF") }
        part = http.bodyChunk(req)?
        if part.len == 0 { break }
        n = n + part.len
    }
    again = http.bodyChunk(req)?
    if again.len != 0 { return failure("DATA after EOF") }
    return success(n)
}

fn handle(req: string) -> Result {
    count = collect(req)?
    first = http.header(req, "x-source")?
    fields = http.trailers(req)?
    if fields != http.trailers(req)? { return failure("trailers changed after EOF") }
    return http.respond(req, 200, "", text(count) + "/" + first + "/" + fields)
}

fn main() {
    server = http.listenTls("", 0, arg(2), arg(3))?
    if arg(5) == "stream" { http.streaming(server, true)? }
    http.maxStreams(server, 2)?
    writeFile(arg(1), http.port(server)?)?
    http.run(server, 2, 0, handle)?
}
'''


def request(n, path=b"/"):
    return wire.head(path, b"POST", wire.length(n), (b"x-source", b"before"))


def trailers(*fields):
    return wire.frame(1, wire.section(list(fields)))


class Trailers(unittest.TestCase):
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

    def reply(self, peer, sid, expected):
        self.assertTrue(peer.wait(lambda: peer.closed or sid in peer.ended))
        self.assertIsNone(peer.closed)
        self.assertEqual(peer.reply(sid), expected)

    def test_fragmented_trailers_wait_for_fin(self):
        for mode in ("buffer", "stream"):
            with self.subTest(mode), self.fixture.server(mode) as server:
                peer = self.fixture.peer(server)
                end = trailers((b"x-source", b"after"), (b"x-end", b"one"), (b"x-end", b"two"))
                peer.send(0, request(3) + wire.frame(0, b"abc") + end[:-1])
                peer.send(4, request(0), True)
                self.reply(peer, 4, (200, b"0/before/"))
                peer.send(0, end[-1:])
                peer.send(8, request(0) + trailers((b"x-end", b"empty")), True)
                self.reply(peer, 8, (200, b"0/before/x-end: empty"))
                self.assertNotIn(0, peer.ended)
                peer.send(0, wire.frame(wire.GREASE, b"ignored"), True)
                self.reply(peer, 0, (200, b"3/before/x-source: after\r\nx-end: one\r\nx-end: two"))
                peer.send(12, request(0), True)
                self.reply(peer, 12, (200, b"0/before/"))

    def test_blocked_trailers_acknowledged_before_fin(self):
        with self.fixture.server("stream") as server:
            peer = self.fixture.peer(server)
            encoder = wire.pylsqpack.Encoder()
            peer.send(6, b"\x02" + encoder.apply_settings(4096, 16))
            fields = [(b"x-end", b"dynamic")]
            # Prime the encoder's repetition policy, then hold back the
            # insert instruction referenced by stream 0's trailer section.
            first, _ = encoder.encode(4, fields)
            self.assertFalse(first)
            insert, section = encoder.encode(0, fields)
            self.assertTrue(insert and section[0])
            peer.send(0, request(1) + wire.frame(0, b"x") + wire.frame(1, section))
            peer.send(4, request(0), True)
            self.reply(peer, 4, (200, b"0/before/"))
            peer.send(6, insert)
            # Stream 11 is the server decoder. Acknowledge the section
            # promptly, even though applications cannot read it until FIN.
            self.assertTrue(peer.wait(lambda: 0x80 in peer.streams.get(11, b"")))
            self.assertNotIn(0, peer.ended)
            peer.send(0, b"", True)
            self.reply(peer, 0, (200, b"1/before/x-end: dynamic"))

    def test_paused_reader_and_independent_lane(self):
        with self.fixture.server("stream") as server:
            peer = self.fixture.peer(server)
            data = b"x" * 300000
            value = b"v" * 7000
            peer.send(0, request(len(data), b"/hold") + wire.frame(0, data) +
                      trailers((b"x-result", value)), True)
            self.assertTrue(peer.wait(self.fixture.at("hold.entered").exists))
            peer.send(4, request(2) + wire.frame(0, b"ok") + trailers((b"x-end", b"fast")), True)
            self.reply(peer, 4, (200, b"2/before/x-end: fast"))
            self.fixture.open_gate("hold")
            self.reply(peer, 0, (200, b"300000/before/x-result: " + value))

    def test_field_policy_and_reuse(self):
        for mode in ("buffer", "stream"):
            with self.subTest(mode), self.fixture.server(mode) as server:
                peer = self.fixture.peer(server)
                peer.send(0, request(0) + trailers((b"content-length", b"0")), True)
                self.reply(peer, 0, (400, b""))
                # The initial fields and trailers share the 100-field budget.
                peer.send(4, request(0) + trailers(*[(b"x-end", b"ok")] * 99), True)
                self.reply(peer, 4, (431, b""))
                peer.send(8, request(0) + trailers((b"x-ok", b"yes")), True)
                self.reply(peer, 8, (200, b"0/before/x-ok: yes"))


if __name__ == "__main__":
    unittest.main()
