"""Public HTTP/2 streaming and session behavior against a loopback peer."""
from contextlib import contextmanager
from pathlib import Path
import re
import select
import socket
import ssl
import subprocess
import tempfile
import time
import unittest

from h2_pure import PREFACE, exact, frame, receive, setting
import client_mux
import modern


ROOT = Path(__file__).resolve().parents[3]
PROGRAM = client_mux.PROGRAM + r'''

fn checkLane(id: string, index: u64) -> Result {
    response = http.response(http.wait(id)?)
    lane = http.findHeader(response.headers, "x-lane")?
    body = response.body
    if response.status != 200 || lane != text(index) || body.len != 65567 + index {
        return failure("wrong lane header or length for " + text(index))
    }
    for i in 0..body.len {
        if body[i] != 'a' + index * 13 + i % 13 { return failure("wrong lane data at " + text(i)) }
    }
    return success("")
}

fn main() {
    q = http.request("GET", arg(1))
    timeout = 15000
    if arg(2) == "poll" || arg(2) == "download" || arg(2) == "upload" { timeout = 45000 }
    q.options = http.version(http.options(2000, timeout, 0, 0, 0), "HTTP/2")?
    if arg(3) != "" { q.options = http.trust(q.options, arg(3))? }
    if arg(2) == "lanes" {
        q.session = http.session()?
        q.url = arg(1) + "0"
        first = http.submit(q)?
        q.url = arg(1) + "1"
        second = http.submit(q)?
        checkLane(second, 1)?
        checkLane(first, 0)?
        http.closeSession(q.session)?
        return
    }
    if arg(2) == "follow" {
        q.session = http.session()?
        q.options = http.version(http.options(2000, 5000, 1, 1, 20), "HTTP/2")?
        q.url = arg(1) + "0"
        first = http.submit(q)?
        q.url = arg(1) + "1"
        second = http.submit(q)?
        muxWait(first, 0)?
        muxWait(second, 1)?
        http.closeSession(q.session)?
        return
    }
    if muxMode(arg(2)) {
        multiplex(q.url, "HTTP/2", arg(3), arg(2))?
        return
    }
    if arg(2) == "download" {
        q.output = "download.bin"
        id = http.submit(q)?
        while http.poll(id, 500)? == "0" { }
        if readFile(q.output)? != "before" { fail("published before wait") }
        print(http.statusCode(http.wait(id)?))
        return
    }
    if arg(2) == "upload" || arg(2) == "empty" || arg(2) == "again" || arg(2) == "duplex" {
        q.session = http.session()?
        if arg(2) == "again" { print(http.responseBody(http.send(q)?)) }
        q.method = "PUT"
        q.kind = "upload"
        q.body = "upload.bin"
        if arg(2) != "duplex" {
            print(http.responseBody(http.send(q)?))
            http.closeSession(q.session)?
            return
        }
    }
    if arg(2) == "reuse" || arg(2) == "retire" || arg(2) == "credit" {
        q.session = http.session()?
        body = http.responseBody(http.send(q)?)
        if arg(2) == "credit" { print(body.len) }
        else { print(body) }
        if arg(2) == "reuse" {
            q.method = "POST"
            q.body = "abcde"
        }
        print(http.responseBody(http.send(q)?))
        http.closeSession(q.session)?
        return
    }
    id = http.stream(q)?
    if arg(2) == "poll" {
        while http.poll(id, 500)? == "0" { }
    }
    head = http.streamHead(id)?
    writeFile("head", text(http.statusCode(head)))?
    if arg(2) == "drain" {
        http.wait(id)?
        return
    }
    first = http.readChunkBytes(id)?
    if first.len != 1 || first[0] != 'a' { fail("unexpected first chunk") }
    writeFile("first", "a")?
    if arg(2) == "cancel" {
        http.cancel(id)?
        return
    }
    data = heap(8192)
    total = first.len
    n = http.readInto(id, mut data)?
    while n > 0 {
        if data[0] != 'b' || data[n - 1] != 'b' { fail("unexpected DATA") }
        total = total + n
        n = http.readInto(id, mut data)?
    }
    http.wait(id)?
    if q.session != "" { http.closeSession(q.session)? }
    print(total)
}
'''


class Client(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = Path(temp.name)
        cls.exe = cls.work / 'client'
        source = cls.work / 'client.vel'
        source.write_text(PROGRAM)
        subprocess.run([ROOT / 'vela', 'build', source, '-o', cls.exe], check=True, timeout=300)

    @contextmanager
    def connect(self, mode, context=None):
        for marker in ('head', 'first'):
            (self.work / marker).unlink(missing_ok=True)
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen(2)
            listener.settimeout(4)
            scheme = 'https' if context else 'http'
            url = f'{scheme}://127.0.0.1:{listener.getsockname()[1]}/'
            args = [self.exe, url, mode, 'ca.pem' if context else '']
            with subprocess.Popen(args, cwd=self.work, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as self.child:
                try:
                    sock, _ = listener.accept()
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    if context:
                        sock.settimeout(5)
                        sock = context.wrap_socket(sock, server_side=True)
                        self.assertEqual(sock.selected_alpn_protocol(), 'h2')
                    with sock:
                        uploading = mode in ('upload', 'duplex', 'muxpost')
                        self.first_headers = self.preface(sock, uploading)
                        yield sock, listener
                finally:
                    if self.child.poll() is None:
                        self.child.kill()

    def preface(self, sock, uploading=False):
        sock.settimeout(5)
        self.assertEqual(exact(sock, 24), PREFACE)
        self.assertEqual(receive(sock)[:3], (4, 0, 0))
        headers = receive(sock)
        self.assertEqual(headers[:3], (1, 4 if uploading else 5, 1))
        return headers[3]

    def marker(self, name, value):
        path = self.work / name
        until = time.monotonic() + 3
        while self.child.poll() is None and time.monotonic() < until:
            if path.exists() and path.read_bytes() == value:
                return
            time.sleep(.005)
        self.assertTrue(path.exists() and path.read_bytes() == value, f'waiting for {name} before FIN')

    def check(self, expected=b''):
        out, err = self.child.communicate(timeout=6)
        if expected is None:
            self.assertEqual(self.child.returncode, 1, err)
            self.assertIn(b'HTTP/2 response failed', err)
            self.assertEqual(out, b'')
        else:
            self.assertEqual(self.child.returncode, 0, err)
            self.assertEqual(out, expected)

    def test_head_then_padded_body_before_end(self):
        with self.connect('read') as (sock, _):
            # An informational response is not the final head.
            sock.sendall(frame(4) + frame(1, 4, 1, b'\x08\x03103') +
                         frame(1, 4, 1, b'\x88\x0f\x0d\x012'))
            self.marker('head', b'200')
            sock.sendall(frame(0, 8, 1, b'\x02a!!'))
            self.marker('first', b'a')
            sock.sendall(frame(0, 0, 1, b'b') + frame(1, 5, 1, b'\x00\x01x\x01y'))
            self.check(b'2\n')

    def large_reply(self, mode):
        with self.connect(mode) as (sock, _):
            size = 1 + (16 << 20)
            raw = str(size).encode()
            head = b'\x88\x0f\x0d' + bytes([len(raw)]) + raw
            sock.sendall(frame(4) + frame(1, 4, 1, head) + frame(0, 0, 1, b'a'))
            if mode == 'poll':
                self.marker('first', b'a')
            # Keep both windows within the credit actually granted by the client.
            credit = [65534, 65534]
            for i in range(1024):
                while min(credit) < 16384:
                    kind, flags, stream, payload = receive(sock)
                    if kind == 4:
                        self.assertEqual(flags, 1)
                        continue
                    self.assertEqual(kind, 8)
                    credit[stream] += int.from_bytes(payload, 'big')
                sock.sendall(frame(0, int(i == 1023), 1, b'b' * 16384))
                credit = [n - 16384 for n in credit]
            self.check(f'{size}\n'.encode() if mode == 'poll' else b'200\n')

    def test_stream_larger_than_buffered_limit(self):
        self.large_reply('poll')

    def test_download_publishes_only_after_wait(self):
        path = self.work / 'download.bin'
        path.write_bytes(b'before')
        self.large_reply('download')
        with path.open('rb') as file:
            self.assertEqual(file.read(1), b'a')
            for _ in range(1024):
                self.assertEqual(file.read(16384), b'b' * 16384)
            self.assertEqual(file.read(1), b'')

    def test_download_preserves_destination_on_reset(self):
        path = self.work / 'download.bin'
        path.write_bytes(b'before')
        prior = set(self.work.iterdir()) - {self.work / 'head', self.work / 'first'}
        with self.connect('download') as (sock, _):
            sock.sendall(frame(4) + frame(1, 4, 1, b'\x88') +
                         frame(0, 0, 1, b'partial') + frame(3, 0, 1, bytes(4)))
            self.check(None)
        self.assertEqual(path.read_bytes(), b'before')
        self.assertEqual(set(self.work.iterdir()), prior)

    def test_late_errors_are_not_eof(self):
        for mode, last in [('read', frame(0, 1, 1)), ('drain', frame(3, 0, 1, bytes(4))),
                           ('read', frame(1, 5, 1, b'\x88'))]:
            with self.subTest(mode=mode, last=last), self.connect(mode) as (sock, _):
                sock.sendall(frame(4) + frame(1, 4, 1, b'\x88\x0f\x0d\x012') + frame(0, 0, 1, b'a'))
                self.marker('head' if mode == 'drain' else 'first', b'200' if mode == 'drain' else b'a')
                sock.sendall(last)
                self.check(None)

    def test_cancel_without_end(self):
        with self.connect('cancel') as (sock, _):
            sock.sendall(frame(4) + frame(1, 4, 1, b'\x88') + frame(0, 0, 1, b'a'))
            self.check()
            self.assertEqual(receive(sock), (4, 1, 0, b''))
            self.assertEqual(sock.recv(1), b'')

    def mux_requests(self, sock, exchange):
        post = exchange.mode == 'muxpost'
        pending = {}
        expected = 1
        while len(exchange.streams) < exchange.count:
            if expected == 1:
                kind, flags, sid, block = 1, 4 if post else 5, 1, self.first_headers
            else:
                kind, flags, sid, block = receive(sock)
            if kind == 4:
                self.assertEqual((flags, sid, block), (1, 0, b''))
                continue
            if kind == 8:
                self.assertEqual(len(block), 4)
                continue
            if kind == 3:
                self.assertIn(exchange.mode, ('muxcancel', 'muxtimeout'))
                self.assertEqual(sid, exchange.streams[0])
                continue
            if kind == 1:
                self.assertEqual((flags, sid), (4 if post else 5, expected))
                self.assertEqual(block[:1], b'\x83' if post else b'\x82')
                expected += 2
                # Vela emits :path as an unindexed raw literal, static name 4.
                match = re.search(rb'\x04[\x02\x03](/\d{1,2})', block)
                self.assertIsNotNone(match, block)
                pending[sid] = (match[1], bytearray())
            else:
                self.assertEqual(kind, 0)
                self.assertIn(sid, pending)
                self.assertIn(flags, (0, 1))
                self.assertLessEqual(len(block), 16384)
                pending[sid][1].extend(block)
                if block:
                    # The 90 KiB bodies each exceed the initial window.
                    grant = len(block).to_bytes(4, 'big')
                    update = frame(8, 0, 0, grant)
                    if not flags:
                        update += frame(8, 0, sid, grant)
                    sock.sendall(update)
            if flags & 1:
                path, body = pending.pop(sid)
                yield sid, path, body

    def multiplex(self, mode, context=None):
        exchange = client_mux.Exchange(mode)
        with self.connect(mode, context) as (sock, listener):
            settings = setting(3, 2) if mode == 'muxcredit' else b''
            sock.sendall(frame(4, payload=settings) + frame(4, 1))
            for sid, path, body in self.mux_requests(sock, exchange):
                reply = bytearray()
                for stream, head, data, end in exchange.receive(sid, path, body):
                    if head:
                        reply.extend(frame(1, 4, stream, b'\x88'))
                    reply.extend(frame(0, int(end), stream, data))
                if reply:
                    if mode == 'muxcredit':
                        # Both slots are occupied. A PING lets the client
                        # process its queue before we free the older slot.
                        # Extra HEADERS before its ACK violate the limit.
                        challenge = sid.to_bytes(8, 'big')
                        sock.sendall(frame(6, payload=challenge))
                        ack = receive(sock)
                        if ack == (4, 1, 0, b''):
                            ack = receive(sock)
                        self.assertEqual(ack, (6, 1, 0, challenge),
                                         'expected PING ACK with two streams still active')
                    sock.sendall(reply)
            self.check()
            self.assertFalse(select.select([listener], [], [], 0)[0], "extra TCP connection")

    def test_sequential_to_concurrent(self):
        self.multiplex("muxwarm")

    def test_late_submission_while_waiting_on_first_job(self):
        self.multiplex("muxlate")

    def test_download_waits_for_publication(self):
        self.multiplex("muxfile")

    def test_wait_drives_sibling_redirect_and_retry(self):
        with self.connect('follow') as (sock, _):
            sock.sendall(frame(4) + frame(4, 1))
            self.assertEqual(receive(sock), (4, 1, 0, b''))
            _, _, sid, fields = receive(sock)
            self.assertEqual(sid, 3)
            first, second = (1, 3) if b'/0' in self.first_headers else (3, 1)
            sock.sendall(frame(1, 5, second, b'\x08\x03302\x00\x08location\x02/2'))
            for stream in (5, 7):
                headers = receive(sock)
                self.assertEqual(headers[:3], (1, 5, stream))
                self.assertIn(b'/2', headers[3])
                if stream == 5:
                    sock.sendall(frame(1, 5, stream, b'\x08\x03503'))
            sock.sendall(frame(1, 4, 7, b'\x88') + frame(0, 1, 7, b'1-ok') +
                         frame(1, 4, first, b'\x88') + frame(0, 1, first, b'0-ok'))
            self.check()

    def test_submit_interleaved_responses(self):
        self.multiplex('mux')

    def test_buffered_lane_offsets_across_report_packets(self):
        # Keep both lanes live through the 64 KiB local packet boundary.
        with self.connect('lanes') as (sock, listener):
            sock.sendall(frame(4) + frame(4, 1))
            second = receive(sock)
            if second == (4, 1, 0, b''):
                second = receive(sock)
            self.assertEqual(second[:3], (1, 5, 3))
            bodies = {}
            for sid, headers in ((1, self.first_headers), (3, second[3])):
                path = re.search(rb'\x04\x02/([01])', headers)
                self.assertIsNotNone(path, headers)
                index = int(path[1])
                pattern = (b'abcdefghijklm', b'nopqrstuvwxyz')[index]
                size = 65567 + index
                bodies[sid] = (pattern * (size // len(pattern) + 1))[:size]
                sock.sendall(frame(1, 4, sid, b'\x88\x00\x06x-lane\x01' + path[1]))
            self.assertNotEqual(bodies[1], bodies[3])
            credit = {0: 65535, 1: 65535, 3: 65535}
            for offset in range(0, max(map(len, bodies.values())), 16384):
                for sid in (3, 1):
                    data = bodies[sid][offset:offset + 16384]
                    while min(credit[0], credit[sid]) < len(data):
                        kind, flags, stream, payload = receive(sock)
                        if kind == 4:
                            self.assertEqual((flags, stream, payload), (1, 0, b''))
                            continue
                        self.assertEqual(kind, 8)
                        credit[stream] += int.from_bytes(payload, 'big')
                    credit[0] -= len(data)
                    credit[sid] -= len(data)
                    end = offset + len(data) == len(bodies[sid])
                    sock.sendall(frame(0, int(end), sid, data))
            self.check()
            self.assertFalse(select.select([listener], [], [], 0)[0], "extra TCP connection")

    def test_cancel_one_live_stream_preserves_siblings(self):
        self.multiplex('muxcancel')

    def test_timeout_preserves_sibling_and_next_request(self):
        self.multiplex('muxtimeout')

    def test_concurrent_buffered_posts(self):
        self.multiplex('muxpost')

    def test_incremental_and_submitted_requests_share_connection(self):
        self.multiplex('muxstream')

    def test_32_jobs_waited_in_reverse(self):
        self.multiplex('muxmany')

    def test_32_jobs_with_two_streams_of_credit(self):
        self.multiplex('muxcredit')

    def test_40_sequential_requests_share_connection(self):
        self.multiplex('muxserial')

    def test_session_keeps_peer_settings_and_uses_next_stream(self):
        with self.connect('reuse') as (sock, _):
            sock.sendall(frame(4, payload=setting(4, 2)) + frame(4, 1) +
                         frame(1, 4, 1, b'\x88') + frame(0, 1, 1, b'one'))
            self.assertEqual(receive(sock), (4, 1, 0, b''))
            self.assertEqual(receive(sock)[:3], (1, 4, 3))
            self.assertEqual(receive(sock), (0, 0, 3, b'ab'))
            sock.sendall(frame(8, 0, 3, (3).to_bytes(4, 'big')))
            self.assertEqual(receive(sock), (0, 1, 3, b'cde'))
            sock.sendall(frame(1, 4, 3, b'\x88') + frame(0, 1, 3, b'two'))
            self.check(b'one\ntwo\n')

    def tls_context(self):
        modern.certificates(next(modern.tools('openssl')), self.work)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.work / 'server.pem', self.work / 'server.key')
        ctx.set_alpn_protocols(['h2'])
        return ctx

    @unittest.skipUnless(ssl.HAS_TLSv1_3, 'requires Python with TLS 1.3')
    def test_tls_submit_interleaved_responses(self):
        self.multiplex('mux', self.tls_context())

    @unittest.skipUnless(ssl.HAS_TLSv1_3, 'requires Python with TLS 1.3')
    def test_tls_reuses_connection_and_restores_receive_credit(self):
        with self.connect('credit', self.tls_context()) as (sock, _):
            block = b'a' * 16384
            sock.sendall(frame(4) + frame(4, 1) + frame(1, 4, 1, b'\x88') +
                         frame(0, 0, 1, block) + frame(0, 1, 1, block))
            self.assertEqual(receive(sock), (4, 1, 0, b''))
            self.assertEqual(receive(sock)[:3], (1, 5, 3))
            self.assertEqual(receive(sock), (8, 0, 0, (32768).to_bytes(4, 'big')))
            # A reset and window update for the completed stream are independent.
            sock.sendall(frame(3, 0, 1, bytes(4)) + frame(8, 0, 1, (12).to_bytes(4, 'big')) +
                         frame(1, 4, 3, b'\x88') + frame(0, 1, 3, b'two'))
            self.check(b'32768\ntwo\n')

    def test_stream_limit_checks_declared_size_before_exposing_head(self):
        with self.connect('read') as (sock, _):
            raw = b'1073741825'
            sock.sendall(frame(4) + frame(1, 4, 1, b'\x88\x0f\x0d' + bytes([len(raw)]) + raw))
            self.check(None)
            self.assertFalse((self.work / 'head').exists())

    def test_file_upload_obeys_both_windows(self):
        source = self.work / 'upload.bin'
        block = bytes(range(256)) * 256
        for mode, count in [('upload', 256), ('again', 1)]:
            with source.open('wb') as file:
                for _ in range(count):
                    file.write(block)
                file.write(b'end')
            size = source.stat().st_size
            with self.subTest(mode=mode), self.connect(mode) as (sock, _):
                stream = 1
                sock.sendall(frame(4))
                if mode == 'again':
                    self.assertEqual(receive(sock), (4, 1, 0, b''))
                    sock.sendall(frame(1, 4, 1, b'\x88') + frame(0, 1, 1, b'first'))
                    stream = 3
                    self.assertEqual(receive(sock)[:3], (1, 4, stream))
                credit = 65535
                total = 0
                while total < size:
                    kind, flags, sid, data = receive(sock)
                    if kind == 4:
                        self.assertEqual((flags, sid, data), (1, 0, b''))
                        continue
                    self.assertEqual((kind, sid), (0, stream))
                    self.assertTrue(0 < len(data) <= min(credit, 16384))
                    regular = min(len(data), max(0, size - 3 - total))
                    start = total % 256
                    tail = max(0, total - (size - 3))
                    expect = block[start:start + regular] + b'end'[tail:tail + len(data) - regular]
                    total += len(data)
                    self.assertEqual(data, expect)
                    self.assertEqual(flags, int(total == size))
                    credit -= len(data)
                    if credit == 0:
                        credit = 1 << 20
                        grant = credit.to_bytes(4, 'big')
                        sock.sendall(frame(8, 0, 0, grant) + frame(8, 0, stream, grant))
                sock.sendall(frame(1, 4, stream, b'\x88') + frame(0, 1, stream, b'stored'))
                self.check(b'first\nstored\n' if mode == 'again' else b'stored\n')

    def test_empty_file_ends_at_headers(self):
        (self.work / 'upload.bin').write_bytes(b'')
        with self.connect('empty') as (sock, _):
            sock.sendall(frame(4) + frame(1, 4, 1, b'\x88') + frame(0, 1, 1, b'stored'))
            self.check(b'stored\n')

    def test_receive_during_an_upload_waiting_for_credit(self):
        source = self.work / 'upload.bin'
        block = bytes(range(256)) * 64
        source.write_bytes(block + b'last')
        with self.connect('duplex') as (sock, _):
            sock.sendall(frame(4, payload=setting(4, len(block))))
            self.assertEqual(receive(sock), (0, 0, 1, block))
            self.assertEqual(receive(sock), (4, 1, 0, b''))
            sock.sendall(frame(1, 4, 1, b'\x88') + frame(0, 0, 1, b'a'))
            self.marker('first', b'a')
            sock.sendall(frame(8, 0, 1, (4).to_bytes(4, 'big')))
            self.assertEqual(receive(sock), (0, 1, 1, b'last'))
            sock.sendall(frame(0, 1, 1, b'b'))
            self.check(b'2\n')

    def test_upload_truncated_before_window_grant(self):
        source = self.work / 'upload.bin'
        source.write_bytes(b'x' * 16385)
        with self.connect('upload') as (sock, _):
            sock.sendall(frame(4, payload=setting(4, 16384)))
            self.assertEqual(receive(sock), (0, 0, 1, b'x' * 16384))
            self.assertEqual(receive(sock), (4, 1, 0, b''))
            source.write_bytes(b'')
            sock.sendall(frame(8, 0, 1, (1).to_bytes(4, 'big')))
            self.check(None)
            self.assertEqual(sock.recv(1), b'')

    def test_goaway_or_no_new_streams_retires_session_connection(self):
        for notice in [frame(7, payload=b'\0\0\0\1' + bytes(4)), frame(4, payload=setting(3, 0))]:
            with self.subTest(notice=notice), self.connect('retire') as (sock, listener):
                sock.sendall(frame(4) + notice + frame(1, 4, 1, b'\x88') + frame(0, 1, 1, b'one'))
                second, _ = listener.accept()
                with second:
                    self.preface(second)
                    second.sendall(frame(4) + frame(1, 4, 1, b'\x88') + frame(0, 1, 1, b'two'))
                    self.check(b'one\ntwo\n')


if __name__ == '__main__':
    unittest.main(verbosity=2)
