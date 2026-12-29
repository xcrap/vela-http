"""Verify sequential and simultaneous import http requests against a QUIC peer."""
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest

import client_mux
import security_h3_streams as peer
from qpack_interop import flush


PROGRAM = client_mux.PROGRAM + r'''

fn main() {
    root = "https://127.0.0.1:" + arg(1) + "/"
    mode = arg(2)
    options = http.version(http.options(2000, 6000, 0, 0, 0), "HTTP/3")?
    if muxMode(mode) {
        multiplex(root, "HTTP/3", "ca.pem", mode)?
        return
    }
    if mode == "cancelcredit" {
        q = http.request("GET", root + "0")
        q.session = http.session()?
        // A's natural expiry cannot release credit before B's deadline.
        q.options = muxOptions("HTTP/3", "ca.pem", 12000)?
        first = http.submit(q)?
        if http.poll(first, 0)? != "0" { fail("unexpected first response") }
        q.url = root + "1"
        q.options = http.trust(options, "ca.pem")?
        second = http.submit(q)?
        blocked = readFile("parked")
        while !blocked.ok {
            if http.poll(second, 50)? != "0" { fail("second job ended before cancellation") }
            blocked = readFile("parked")
        }
        http.cancel(first)?
        muxWait(second, 1)?
        http.closeSession(q.session)?
        return
    }
    a = http.session()?
    b = http.session()?
    count = 3
    if mode == "rotate" { count = 40 }
    if mode == "overflow" || mode == "overflow-direct" { count = 1 }
    for i in 0..count {
        q = http.request("GET", root + text(i))
        q.options = http.trust(options, "ca.pem")?
        if mode != "overflow-direct" { q.session = a }
        if i == 1 {
            if mode == "separate" { q.session = b }
            if mode == "clear" { http.clearCookies(a)? }
            if mode == "head" { q.method = "HEAD" }
            if mode == "idle" || mode == "drain" {
                writeFile("parked", "yes")?
                readFile("release")?
            }
        }
        if mode == "credit" || (mode == "reset" && i == 1) {
            data = heap(90001)
            for mut byte in data { byte = 'a' + i }
            q.method = "POST"
            q.body = http.bytesText(data)?
        }
        id = http.submit(q)?
        if mode == "poll" {
            while http.poll(id, 500)? == "0" { }
        }
        result = http.wait(id)
        if mode == "overflow" || mode == "overflow-direct" {
            if result.ok { fail("unexpected oversized response") }
            print(result.error)
        } else if mode == "reset" && i == 1 {
            if result.ok { fail("reset reported success") }
            print("reset")
        } else {
            if !result.ok { fail(result.error) }
            response = http.response(result.value)
            value = http.findHeader(response.headers, "x-test")?
            if response.status != 200 || value != "dynamic response" { fail("unexpected fields") }
            body = response.body
            print(body.len)
        }
    }
    http.closeSession(b)?
    http.closeSession(a)?
}
'''


class CreditPeer(peer.QuicConnection):
    """Observe STREAMS_BLOCKED_BIDI, which has no public aioquic event."""
    blocked = False

    def _handle_streams_blocked_frame(self, context, frame_type, buf):
        super()._handle_streams_blocked_frame(context, frame_type, buf)
        if frame_type == 0x16:
            self.blocked = True


class DelayedCredit(CreditPeer):
    """Hold the next stream grant until 120 ms after STREAMS_BLOCKED."""
    release = None

    def _write_connection_limits(self, builder, space):
        if self.blocked and self.release is None:
            self.release = time.monotonic() + 0.12
        if self.release is not None and time.monotonic() >= self.release:
            return super()._write_connection_limits(builder, space)
        limit = self._local_max_streams_bidi
        value = limit.value
        limit.value = limit.sent
        try:
            super()._write_connection_limits(builder, space)
        finally:
            limit.value = value


class Connection:
    def __init__(self, work, data, mode):
        config = peer.configuration(work, False)
        if mode in ("credit", "muxpost"):
            config.max_data = 32768
            config.max_stream_data = 32768
        if mode == "tiny":
            config.max_data = 8
            config.max_stream_data = 3
        if mode == "idle":
            config.idle_timeout = .6
        cid = peer.pull_quic_header(peer.Buffer(data=data), host_cid_length=8).destination_cid
        implementation = CreditPeer if mode == "cancelcredit" else peer.QuicConnection
        if mode == "delayedcredit":
            implementation = DelayedCredit
        self.quic = implementation(configuration=config, original_destination_connection_id=cid)
        self.capped = mode == "muxcredit"
        self.finished = 0
        self.stopped = {}
        if mode in ("credit", "cancelcredit", "delayedcredit") or self.capped:
            # MAX_STREAMS is cumulative. Each closed stream gives aioquic
            # one more stream to advertise after the initial allowance.
            limit = self.quic._local_max_streams_bidi
            limit.sent = limit.value = 2 if self.capped else 1
        self.incoming = {}
        self.encoder = peer.pylsqpack.Encoder()
        self.decoder = peer.pylsqpack.Decoder(0, 0)
        self.feedback = bytearray()
        self.accepted = []

    def receive(self, data, address):
        granted = self.quic._local_max_streams_bidi.sent
        if self.capped and granted > self.finished + 2:
            raise AssertionError(f"peer granted {granted} streams after only {self.finished} replies")
        self.quic.receive_datagram(data, address, now=time.monotonic())
        while (event := self.quic.next_event()) is not None:
            if isinstance(event, peer.events.StopSendingReceived):
                self.stopped[event.stream_id] = event.error_code
            if self.capped and isinstance(event, peer.events.ConnectionTerminated) and event.error_code == 4:
                raise AssertionError("QUIC STREAM_LIMIT_ERROR: client exceeded MAX_STREAMS")
            if isinstance(event, peer.events.HandshakeCompleted):
                self.quic.send_stream_data(3, peer.SETTINGS)
                self.quic.send_stream_data(7, b"\x02" + self.encoder.apply_settings(4096, 16))
                self.quic.send_stream_data(11, b"\x03")
            if isinstance(event, peer.events.StreamDataReceived):
                sid = event.stream_id
                if sid == 10:
                    first = 0 if self.feedback else 1
                    self.feedback.extend(event.data)
                    if len(event.data) > first:
                        self.encoder.feed_decoder(event.data[first:])
                if sid % 4 == 0:
                    if self.capped and sid // 4 >= granted:
                        raise AssertionError(f"stream {sid} exceeded MAX_STREAMS {granted}")
                    self.incoming.setdefault(sid, bytearray()).extend(event.data)
                    if event.end_stream:
                        self.accepted.append(sid)
                        buf = peer.Buffer(data=bytes(self.incoming.pop(sid)))
                        assert buf.pull_uint_var() == 1
                        raw = buf.pull_bytes(buf.pull_uint_var())
                        _, headers = self.decoder.feed_header(sid, raw)
                        body = bytearray()
                        while not buf.eof():
                            assert buf.pull_uint_var() == 0
                            body.extend(buf.pull_bytes(buf.pull_uint_var()))
                        yield sid, dict(headers), body

    def goaway(self):
        self.quic.send_stream_data(3, peer.frame(7, peer.encode_uint_var(self.accepted[-1] + 4)))

    def reply(self, sid, size, head):
        headers = [(b":status", b"200"), (b"x-test", b"dynamic response"), peer.length(size)]
        if not sid:
            headers.append((b"set-cookie", b"token=one; Path=/"))
        changes, block = self.encoder.encode(sid, headers)
        if changes:
            self.quic.send_stream_data(7, changes)
        answer = peer.frame(1, block)
        if not head:
            answer += peer.frame(0, b"x" * size)
            changes, trailer = self.encoder.encode(sid, [(b"x-end", b"complete")])
            if changes:
                self.quic.send_stream_data(7, changes)
            answer += peer.frame(1, trailer)
        self.quic.send_stream_data(sid, answer, end_stream=True)


class Session(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = Path(temp.name)
        peer.modern.certificates(next(peer.modern.tools("openssl")), cls.work)
        cls.binary = cls.work / "client"
        path = cls.work / "client.vel"
        path.write_text(PROGRAM)
        subprocess.run([peer.ROOT / "vela", "build", path, "-o", cls.binary], check=True, timeout=300)
        os.mkfifo(cls.work / "release")

    def exercise(self, mode, expected):
        connections = {}
        responses = []
        mux = client_mux.Exchange(mode) if mode.startswith("mux") else None
        parked = self.work / "parked"
        parked.unlink(missing_ok=True)
        if mode in ("drain", "idle"):
            release = os.fdopen(os.open(self.work / "release", os.O_RDWR | os.O_NONBLOCK), "wb")
            self.addCleanup(release.close)
        resume = None
        with socket.socket(type=socket.SOCK_DGRAM) as udp:
            udp.bind(("127.0.0.1", 0))
            udp.settimeout(.005)
            cmd = [self.binary, str(udp.getsockname()[1]), mode]
            with subprocess.Popen(cmd, cwd=self.work, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as client:
                try:
                    until = time.monotonic() + 15
                    while client.poll() is None and time.monotonic() < until:
                        if mode in ("drain", "idle") and resume is None and parked.exists():
                            if mode == "drain":
                                next(iter(connections.values())).goaway()
                            resume = time.monotonic() + .45
                        if resume and time.monotonic() > resume:
                            release.write(b"go")
                            release.close()
                            resume = 0
                        for item in connections.values():
                            flush(udp, item.quic)
                        try:
                            data, address = udp.recvfrom(4096)
                        except socket.timeout:
                            continue
                        if address not in connections:
                            connections[address] = Connection(self.work, data, mode)
                        conn = connections[address]
                        for sid, headers, body in conn.receive(data, address):
                            if mode == "cancelcredit":
                                self.assertEqual(len(connections), 1)
                                self.assertEqual((headers[b":method"], body), (b"GET", b""))
                                self.assertEqual(headers[b":path"], f"/{sid // 4}".encode())
                                if sid == 0:
                                    # Keep A open. Only STOP_SENDING can cause
                                    # aioquic to reset it and issue MAX_STREAMS.
                                    continue
                                self.assertEqual(sid, 4)
                                self.assertEqual(conn.stopped, {0: 0x10C})
                                fields = peer.frame(1, peer.section([(b":status", b"200")]))
                                conn.quic.send_stream_data(sid, fields + peer.frame(0, b"1-ok"), True)
                                continue
                            if mux:
                                self.assertEqual(len(connections), 1, "extra QUIC connection")
                                self.assertEqual(headers[b":method"], b"POST" if mode == "muxpost" else b"GET")
                                for stream, head, part, end in mux.receive(sid, headers[b":path"], body):
                                    answer = b""
                                    if head:
                                        answer = peer.frame(1, peer.section([(b":status", b"200")]))
                                    conn.quic.send_stream_data(stream, answer + peer.frame(0, part), end)
                                    if end:
                                        conn.finished += 1
                                continue
                            index = len(responses)
                            self.assertEqual(headers[b":path"], f"/{index}".encode())
                            if mode in ("overflow", "overflow-direct"):
                                # An open response with no Content-Length. Its
                                # first DATA header exceeds the buffered limit.
                                fields = peer.frame(1, peer.section([(b":status", b"200")]))
                                data = b"\x00" + peer.encode_uint_var(16777217)
                                conn.quic.send_stream_data(sid, fields + data)
                                responses.append("HTTP/3 response too large")
                                continue
                            if sid:
                                self.assertEqual(headers.get(b"cookie"), b"token=one")
                            if mode == "credit" or (mode == "reset" and index == 1):
                                self.assertEqual(headers[b":method"], b"POST")
                                self.assertTrue(body == bytes([97 + index]) * 90001)
                            if mode == "reset" and index == 1:
                                conn.quic.reset_stream(sid, 0x10C)
                                responses.append("reset")
                            else:
                                if mode == "goaway" and not index:
                                    conn.goaway()
                                head = mode == "head" and index == 1
                                self.assertEqual(headers[b":method"] == b"HEAD", head)
                                size = 180000 if mode == "credit" else index + 10
                                conn.reply(sid, size, head)
                                responses.append(str(0 if head else size))
                        if mode == "cancelcredit" and conn.accepted == [0] and conn.quic.blocked:
                            # The owner has seen B's command, so the cancellation
                            # must make progress past an already queued request.
                            if not parked.exists():
                                parked.write_text("blocked")
                    output, err = client.communicate(timeout=2)
                    self.assertEqual(client.returncode, 0, err)
                    self.assertEqual(output.decode().splitlines(), responses)
                    actual = [item.accepted for item in connections.values()]
                    if mux:
                        # QUIC may deliver requests out of stream ID order.
                        actual = [sorted(ids) for ids in actual]
                    self.assertEqual(actual, expected)
                finally:
                    if client.poll() is None:
                        client.kill()
        return list(connections.values())

    def test_dynamic_headers_trailers_and_poll(self):
        conn, = self.exercise("poll", [[0, 4, 8]])
        # Both dynamically compressed sections on the second request need
        # a Section Acknowledgment carrying the second wire stream ID.
        self.assertEqual(conn.feedback.count(0x84), 2)

    def test_connection_and_stream_credit(self):
        self.exercise("credit", [[0, 4, 8]])

    def test_idle_probe_waits_for_delayed_stream_credit(self):
        connections = self.exercise("delayedcredit", [[0, 4, 8]])
        self.assertIsNotNone(connections[0].quic.release)

    def test_fragmented_settings_and_request_credit(self):
        self.exercise("tiny", [[0, 4, 8]])

    def test_oversized_data_without_content_length(self):
        for mode in ("overflow", "overflow-direct"):
            with self.subTest(mode=mode):
                self.exercise(mode, [[0]])

    def test_cancel_releases_credit_for_queued_request(self):
        self.exercise("cancelcredit", [[0, 4]])

    def test_head(self):
        self.exercise("head", [[0, 4, 8]])

    def test_idle_goaway_and_clear(self):
        for mode in ("goaway", "drain", "idle", "clear"):
            with self.subTest(mode=mode):
                self.exercise(mode, [[0], [0, 4]])

    def test_session_isolation(self):
        self.exercise("separate", [[0, 4], [0]])

    def test_reset_does_not_repeat_post(self):
        self.exercise("reset", [[0, 4, 8]])

    def test_reuse_past_one_byte_qpack_stream_ids(self):
        self.exercise("rotate", [list(range(0, 160, 4))])

    def test_sequential_to_concurrent(self):
        self.exercise("muxwarm", [[0, 4, 8]])

    def test_late_submission_while_waiting_on_first_job(self):
        self.exercise("muxlate", [[0, 4]])

    def test_download_waits_for_publication(self):
        self.exercise("muxfile", [[0, 4]])

    def test_submit_interleaved_responses(self):
        self.exercise("mux", [[0, 4, 8, 12]])

    def test_cancel_one_live_stream_preserves_siblings(self):
        self.exercise("muxcancel", [[0, 4, 8, 12]])

    def test_timeout_preserves_sibling_and_next_request(self):
        self.exercise("muxtimeout", [[0, 4, 8, 12]])

    def test_concurrent_buffered_posts(self):
        self.exercise("muxpost", [[0, 4]])

    def test_incremental_and_submitted_requests_share_connection(self):
        self.exercise("muxstream", [[0, 4, 8, 12]])

    def test_32_jobs_waited_in_reverse(self):
        self.exercise("muxmany", [list(range(0, 128, 4))])

    def test_32_jobs_with_two_streams_of_credit(self):
        self.exercise("muxcredit", [list(range(0, 128, 4))])


if __name__ == "__main__":
    unittest.main(verbosity=2)
