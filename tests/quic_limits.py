"""Loopback HTTP/3 stream reuse and timeout checks with an independent peer."""
import socket
import time
import unittest

import security_h3_streams as wire
import qpack_interop


class Limits(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        wire.Streams.setUpClass()
        cls.addClassCleanup(wire.Streams.doClassCleanups)

    def setUp(self):
        self.fixture = wire.Streams()
        self.addCleanup(self.fixture.doCleanups)

    def test_control_stream_windows(self):
        with self.fixture.server() as server:
            peer = self.fixture.peer(server)
            # A large extension and a parallel QPACK stream both span
            # multiple receive windows. The 64-byte table holds one entry,
            # so every Duplicate evicts the preceding x:v.
            peer.send(2, wire.frame(0x21, bytes(70001)))
            peer.send(6, b"\x02\x3f\x21\x41x\x01v" + bytes(70000))
            for sid in (2, 6):
                stream = peer.quic._streams[sid]
                self.assertTrue(peer.wait(lambda: peer.closed or stream.max_stream_data_remote > 70010))
                self.assertIsNone(peer.closed)
            self.fixture.ordinary(peer, 0)
            # A completed extension must not occupy the last credit slot
            # needed to open the peer's QPACK decoder.
            peer.send(10, b"\x21", True)
            self.assertTrue(peer.wait(lambda: peer.closed or peer.quic._remote_max_streams_uni >= 4))
            self.assertIsNone(peer.closed)
            peer.send(14, b"\x03")
            self.fixture.ordinary(peer, 4)

    def test_all_32_lanes_then_recycle(self):
        # Leave 31 uploads open. Stream 124 cannot finish on a 16-lane
        # listener because none of the earlier streams has sent FIN.
        with self.fixture.server(workers=32, streams=32) as server:
            peer = self.fixture.peer(server)
            self.assertEqual(peer.quic._remote_max_streams_bidi, 32)
            for sid in range(0, 124, 4):
                peer.send(sid, wire.head(b"/", b"POST", wire.length(1)))
            self.fixture.ordinary(peer, 124)
            for sid in reversed(range(0, 124, 4)):
                peer.send(sid, wire.frame(0, b"x"), True)
            self.assertTrue(peer.wait(lambda: peer.closed or len(peer.ended) >= 32, 8))
            self.assertIsNone(peer.closed)
            for sid in range(0, 124, 4):
                self.assertEqual(peer.reply(sid), (200, b"POST 1"))
            self.fixture.ordinary(peer, 128)

    def test_one_lane_reuses_credit(self):
        # Repeated bodies consume more than the initial connection credit,
        # and a later request also needs fresh per-stream credit.
        with self.fixture.server(workers=1, streams=1, idle=800) as server:
            peer = self.fixture.peer(server)
            for i in range(40):
                n = 300000 if i == 17 else 10000 + i
                stream = i * 4
                peer.send(stream, wire.head(b"/", b"POST", wire.length(n)) + wire.frame(0, b"x" * n), True)
                self.assertTrue(peer.wait(lambda: peer.closed or stream in peer.ended, 3))
                self.assertEqual(peer.reply(stream), (200, f"POST {n}".encode()), (stream, peer.closed))
            self.assertTrue(peer.wait(lambda: peer.closed, 3))
            self.assertEqual(peer.frames(3, 1)[-1], (7, wire.encode_uint_var(160)))

    def test_reuse_while_first_stream_is_busy(self):
        with self.fixture.server(workers=2, streams=2) as server:
            peer = self.fixture.peer(server)
            peer.send(0, wire.head(b"/hold"), True)
            self.assertTrue(peer.wait(self.fixture.at("hold.entered").exists))
            for stream in range(4, 88, 4):
                self.fixture.ordinary(peer, stream)
            self.fixture.open_gate("hold")
            self.assertTrue(peer.wait(lambda: 0 in peer.ended))
            self.assertEqual(peer.reply(0), (200, b"held 0"))
            self.fixture.ordinary(peer, 88)

    def test_reset_and_cancel_on_reused_lane(self):
        with self.fixture.server(workers=1, streams=1) as server:
            peer = self.fixture.peer(server)
            for stream in range(0, 80, 4):
                self.fixture.ordinary(peer, stream)
            peer.send(80, wire.head(b"/", b"POST", wire.length(7)) + wire.frame(0, b"part"))
            peer.quic.reset_stream(80, 0x10C)
            self.assertTrue(peer.wait(lambda: 80 in peer.resets))
            self.assertEqual(peer.resets[80], 0x10D)
            peer.send(84, wire.head(b"/hold"), True)
            self.assertTrue(peer.wait(self.fixture.at("hold.entered").exists))
            peer.quic.stop_stream(84, 0x10C)
            self.assertTrue(peer.wait(lambda: 84 in peer.resets))
            self.assertEqual(peer.resets[84], 0x10C)
            self.fixture.open_gate("hold")
            self.assertTrue(peer.wait(self.fixture.at("hold.finished").exists))
            self.fixture.ordinary(peer, 88)

    def test_streaming_windows_advance_independently(self):
        # A blocked handler must keep its unread data while the other lane
        # rolls its receive window repeatedly, finishes and gets reused.
        with self.fixture.server(mode="stream", workers=2, streams=2) as server:
            peer = self.fixture.peer(server)
            n = 1048577
            peer.send(0, wire.head(b"/hold", b"POST", wire.length(n)) + wire.frame(0, b"x" * n), True)
            self.assertTrue(peer.wait(self.fixture.at("hold.entered").exists))
            for stream in (4, 8, 12):
                size = n + stream
                first = wire.frame(0, b"a" * 131050)
                second = wire.frame(0, b"b" * (size - 131050))
                extension = wire.frame(31, b"e" * 280000) if stream == 8 else b""
                peer.send(stream, extension + wire.head(b"/", b"POST", wire.length(size)) + first + second, True)
                self.assertTrue(peer.wait(lambda: peer.closed or stream in peer.ended, 5))
                self.assertEqual(peer.reply(stream), (200, f"POST {size}".encode()), (stream, peer.closed))
            self.fixture.open_gate("hold")
            self.assertTrue(peer.wait(lambda: 0 in peer.ended, 5))
            self.assertEqual(peer.reply(0), (200, f"held {n}".encode()))

    def test_slow_reader_keeps_queued_body_and_times_out_missing_input(self):
        with self.fixture.server(mode="stream", workers=2, streams=2, read=300) as server:
            peer = self.fixture.peer(server)
            # Finish the upload before the handler reads its local queue.
            # Another lane remains usable while the handler is paused.
            request = wire.head(b"/hold", b"POST", wire.length(7))
            peer.send(0, request + wire.frame(0, b"example"), True)
            self.assertTrue(peer.wait(self.fixture.at("hold.entered").exists))
            self.fixture.ordinary(peer, 4)
            self.assertFalse(peer.wait(lambda: peer.closed, .5))
            self.fixture.open_gate("hold")
            self.assertTrue(peer.wait(lambda: 0 in peer.ended, 2))
            self.assertEqual(peer.reply(0), (200, b"held 7"))

            # A different stream with no queued DATA still hits its read
            # deadline. Do not send a FIN that could end the read early.
            start = time.monotonic()
            peer.send(8, request)
            self.assertTrue(peer.wait(lambda: 8 in peer.ended, 2))
            self.assertGreaterEqual(time.monotonic() - start, .25)
            self.assertEqual(peer.reply(8), (400, b"truncated"))

    def test_progress_outlives_handshake_deadline(self):
        with self.fixture.server(idle=3000) as server:
            peer = self.fixture.peer(server)
            start = time.monotonic()
            for stream in range(0, 28, 4):
                self.fixture.ordinary(peer, stream)
                if stream < 24:
                    self.assertFalse(peer.wait(lambda: peer.closed, 1.8))
            self.assertGreater(time.monotonic() - start, 10)

    def test_dynamic_fields_after_lane_reuse(self):
        # Both endpoints reference their dynamic tables on streams that
        # need multiple bytes in QUIC and QPACK. Keep a single connection
        # until the listener's request budget is exhausted.
        self.addCleanup(wire.modern.Modern.doClassCleanups)
        wire.modern.Modern.setUpClass()
        fixture = wire.modern.Modern()
        headers = [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", b"localhost"),
                   (b":path", b"/qpack"), (b"x-name", b"repeated")]
        stream = -4
        feedback = bytearray()
        responses = {}
        limit = 260
        with fixture.server(limit), socket.socket(type=socket.SOCK_DGRAM) as udp:
            udp.bind(("127.0.0.1", 0))
            for quic, http, event, parts in qpack_interop.packets(udp, fixture, True):
                if isinstance(event, wire.events.StreamDataReceived):
                    if event.stream_id == 11:
                        feedback.extend(event.data)
                    if event.stream_id % 4 == 0:
                        responses.setdefault(event.stream_id, bytearray()).extend(event.data)
                if http.received_settings is None:
                    continue
                complete = False
                for part in parts:
                    if isinstance(part, qpack_interop.HeadersReceived):
                        self.assertEqual(dict(part.headers)[b"content-type"], b"application/x-vela")
                    if getattr(part, "stream_ended", False):
                        self.assertEqual(part.stream_id, stream)
                        complete = True
                if stream < 0 or complete:
                    stream += 4
                    if stream == limit * 4:
                        break
                    http.send_headers(stream, headers, end_stream=True)
            self.assertEqual(len(responses), limit)
            self.assertNotEqual(responses[1024][2], 0, "dynamic response table lost on reuse")
            self.assertIn(b"\xff\x01", feedback)  # Section acknowledgment for stream 128.
            quic.close(error_code=0x100)
            qpack_interop.flush(udp, quic)


if __name__ == "__main__":
    unittest.main()
