"""Exercise the direct HTTP listener on loopback with bounded streaming."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import sys
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest

sys.path = [p for p in sys.path if Path(p).resolve() != Path(__file__).parent.resolve()]
import http.client

ROOT = Path(__file__).resolve().parents[3]
PROGRAM = r'''
import http

fn consume(req: string) -> Result {
    count = 0
    data = http.bodyChunk(req)?
    if data.len > 0 { writeFile(arg(3), "read")? }
    while data.len != 0 {
        count = count + data.len
        data = http.bodyChunk(req)?
    }
    return http.respond(req, 200, "", text(count) + "/" + http.trailers(req)?)
}

fn main() {
    server = http.listen("", 0)?
    huge = http.maxBody(server, 16777217)
    large = http.maxHeaders(server, 65537)
    bad = http.maxConnections(server, 0)
    if huge.ok || large.ok || bad.ok { fail("accepted invalid settings") }
    if arg(2) == "sparse" {
        http.maxConnections(server, 1024)?
    } else {
        http.maxConnections(server, 120)?
    }
    http.maxHeaders(server, 16384)?
    http.readTimeout(server, 10000)?
    http.writeTimeout(server, 5000)?
    http.idleTimeout(server, 2000)?
    if arg(2) == "stream" {
        http.maxHeaders(server, 65536)?
        http.streaming(server, true)?
        http.maxBody(server, 20000000)?
    } else {
        http.maxBody(server, 4096)?
    }
    writeFile(arg(1), http.port(server)?)?
    running = true
    while running {
        req = http.accept(server)?
        late = http.maxBody(server, 1)
        if late.ok { fail("late configuration") }
        target = http.target(req)?
        if target == "/stop" {
            http.respond(req, 200, "", http.metrics(server)?)?
            running = false
        } else if target == "/duplex" {
            http.start(req, 200, "")?
            part = http.bodyChunk(req)?
            while part.len > 0 {
                http.chunkBytes(req, part)?
                part = http.bodyChunk(req)?
            }
            http.finish(req)?
        } else if target == "/reject" {
            http.respond(req, 403, "", "")?
        } else if target == "/access?secret=hidden" {
            info = http.access(req)?
            http.respond(req, 200, "", http.logEntry(info, 200))?
            http.logAccess(info, 200)
        } else if target == "/events" {
            invalid = http.eventText("a\nb", "no", "id")
            if invalid.ok { fail("invalid name accepted") }
            http.beginEvents(req)?
            http.retryEvents(req, 500)?
            http.heartbeat(req)?
            http.event(req, "note", "Olá\r\nnext\rend\n", "45")?
            http.finish(req)?
        } else if arg(2) == "stream" {
            buffered = http.bodyBytes(req)
            if buffered.ok { fail("stream leaked as buffered") }
            result = consume(req)
            if !result.ok { print(result.error) }
        } else {
            data = http.bodyBytes(req)?
            if target == "/chunks" {
                http.start(req, 200, "")?
                http.chunkBytes(req, data)?
                http.finish(req)?
            } else {
                http.respondBytes(req, 200, "", data)?
            }
        }
    }
    http.shutdown(server)?
}
'''

class Direct(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        td = tempfile.TemporaryDirectory()
        cls.addClassCleanup(td.cleanup)
        cls.root = Path(td.name)
        main = cls.root / 'main.vel'
        main.write_text(PROGRAM)
        cls.exe = cls.root / 'serve'
        subprocess.run(['./vela', 'build', main, '-o', cls.exe], cwd=ROOT, check=True)

    @contextmanager
    def serve(self, mode):
        url, self.progress = self.root / 'port', self.root / 'progress'
        for f in [url, self.progress]:
            f.unlink(missing_ok=True)
        cmd = [self.exe, url, mode, self.progress]
        if mode == 'sparse':
            # Constrain only this child. On Linux, poll counts even fd=-1
            # entries against the process's descriptor limit.
            cmd = [sys.executable, '-c', """
import os, resource, sys
soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
resource.setrlimit(resource.RLIMIT_NOFILE, (64, hard))
os.execv(sys.argv[1], sys.argv[1:])
""", *cmd]
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as p:
            try:
                for _ in range(300):
                    if url.exists() and url.read_text():
                        break
                    if p.poll() is not None:
                        self.fail(p.communicate())
                    time.sleep(.01)
                self.port = int(url.read_text())
                yield
                self.counts = json.loads(self.call('/stop')[1])
                self.log, errors = p.communicate(timeout=5)
                self.assertEqual(p.returncode, 0, errors)
            finally:
                if p.poll() is None:
                    p.terminate()

    def connect(self):
        return socket.create_connection(('127.0.0.1', self.port), timeout=5)

    def call(self, path, body=b'', headers=None):
        c = http.client.HTTPConnection('127.0.0.1', self.port, timeout=10)
        try:
            c.request('POST', path, body, headers or {})
            r = c.getresponse()
            return r.status, r.read()
        finally:
            c.close()

    def test_direct_listener_settings(self):
        source = self.root / 'settings.vel'
        source.write_text(r'''
import http
fn main() {
    server = http.listen("", 0)?
    http.configure(server, "maxHeaders", "65536")?
    http.configure(server, "readTimeout", "2147483647")?
    streams = http.maxStreams(server, 1)
    count = http.maxConnections(server, 1025)
    padded = http.configure(server, "maxBody", "01")
    timeout = http.configure(server, "readTimeout", "2147483648")
    overflow = http.configure(server, "readTimeout", "18446744073709551617")
    flag = http.configure(server, "streaming", "2")
    if streams.ok || count.ok || padded.ok || timeout.ok || overflow.ok || flag.ok { fail("settings") }
    http.streaming(server, true)?
    http.maxBody(server, 1099511627776)?
    tooBig = http.maxBody(server, 1099511627777)
    unsafe = http.streaming(server, false)
    if tooBig.ok || unsafe.ok { fail("stream limits") }
    http.shutdown(server)?
}
''')
        subprocess.run([ROOT / 'vela', 'run', source], check=True, timeout=60)

    def test_sparse_listener_under_low_descriptor_limit(self):
        with self.serve('sparse'), self.connect() as partial:
            partial.sendall(b'GET / HTTP/1.1\r\n')
            self.assertEqual(self.call('/', b'first'), (200, b'first'))
            partial.sendall(b'Host: localhost\r\nConnection: close\r\n\r\n')
            with partial.makefile('rb') as stream:
                self.assertIn(b'200 OK', stream.readline())

    def test_duplex(self):
        with self.serve('stream'), self.connect() as c:
            c.sendall(b'POST /duplex HTTP/1.1\r\nHost: localhost\r\nContent-Length: 6\r\n\r\nabc')
            with c.makefile('rb') as f:
                self.assertIn(b'200 OK', f.readline())
                while f.readline() not in (b'\r\n', b''):
                    pass
                self.assertEqual(f.read(8), b'3\r\nabc\r\n')
                c.sendall(b'x\0z')
                self.assertEqual(f.read(), b'3\r\nx\0z\r\n0\r\n\r\n')

    def test_field_and_form_boundaries(self):
        source = self.root / 'fields.vel'
        source.write_text(r'''
import http
fn main() {
    list = http.addHeader("X-ID: a\t \r\n", "x-id", "b")?
    print(http.findHeader(list, "x-ID")?)
    print(http.addHeader("X: one", "Y", "")?)
    malformed = http.findHeader("X: allowed\r\ninvalid", "x")
    short = http.findHeader("Very-Long: test", "v")
    empty = http.findHeader("X: \t", "X")
    bad = http.addHeader("X: bad\n", "Y", "val")
    split = http.addHeader("", "NÁME", "test")
    if bad.ok || malformed.ok || short.ok || split.ok || !empty.ok { fail("headers") }
    if http.form("prev=2", "", "é😀+" )? != "prev=2&=%C3%A9%F0%9F%98%80%2B" { fail("form") }
    prefix = "A: "
    for i in 0..15 { prefix = prefix + prefix }
    tooLong = http.addHeader(prefix, "Y", "test")
    if tooLong.ok { fail("limit") }
    print("ok")
}
''')
        self.assertEqual(subprocess.check_output(['./vela', 'run', source], cwd=ROOT, timeout=30),
                         b'a\nX: one\r\nY: \nok\n')

    def test_buffers_logging_and_sse(self):
        with self.serve('buffer'):
            blob = bytes(range(256)) * 16
            self.assertEqual(self.call('/', blob, {'X-Test': 'z'*9000}), (200, blob))
            self.assertEqual(self.call('/chunks', blob), (200, blob))
            self.assertEqual(self.call('/', blob+b'x')[0], 413)
            line = json.loads(self.call('/access?secret=hidden')[1])
            self.assertEqual(line['peer'], '127.0.0.1')
            self.assertEqual(line['path'], '/access')
            self.assertTrue(line['trace'])
            self.assertEqual(self.call('/events'), (200, (
                'retry: 500\n\n: keep-alive\n\nid: 45\nevent: note\ndata: Olá\n'
                'data: next\ndata: end\ndata: \n\n').encode()))
        self.assertNotIn(b'hidden', self.log)
        self.assertEqual(self.counts['rejected'], 1)
        self.assertEqual(self.counts['active'], 1)

    def test_stream_before_upload_finishes_and_reuse(self):
        with self.serve('stream'), self.connect() as c:
            c.sendall(b'POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n3\r\na')
            for _ in range(200):
                if self.progress.exists():
                    break
                time.sleep(.01)
            self.assertTrue(self.progress.exists(), 'handler waited for the full upload')
            c.sendall(b'\0b\r\n2;ok=yes\r\nxy\r\n0\r\nX-End: yes\r\n\r\n'
                      b'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')
            wire = c.makefile('rb').read()
            self.assertEqual(wire.count(b'200 OK'), 2)
            self.assertIn(b'5/X-End: yes', wire)
            self.assertTrue(wire.endswith(b'0/'))

    def test_multiread_sections_and_pipelined_length(self):
        # Each section spans at least four 16 KiB receive buffers. Keep the
        # first trailer intact while the second one is still being assembled.
        def padded(prefix, suffix):
            return prefix + b'a' * (65536 - len(prefix) - len(suffix)) + suffix

        head = padded(b'POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\nX: ', b'\r\n\r\n')
        size = padded(b'4;label="', b'"\r\n')
        trailers = padded(b'X-First: yes\r\nX-Long: ', b'\r\n\r\n')
        following = (b'POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n'
                     b'Connection: close\r\n\r\nxyz')
        with self.serve('stream'), self.connect() as c, c.makefile('rb') as stream:
            c.sendall(head + size + b'a\0\r\n\r\n0\r\n' + trailers + following)
            wire = stream.read()
            self.assertEqual(wire.count(b'200 OK'), 2)
            self.assertIn(b'4/' + trailers[:-4], wire)
            self.assertTrue(wire.endswith(b'3/'))

    def test_fragment_and_deadline_policy(self):
        # Feed exact split points without depending on OS packet boundaries.
        source = self.root / 'fragments.vel'
        source.write_text(r"""
import http
fn main() {
    head = http.textBytes("GET / HTTP/1.1\r\nHost: x\r\n\r\n")?
    for i in 1..head.len {
        flow = array(20)
        flow[7] = head.len
        prefix = snapshot(head, 0, i)?
        suffix = snapshot(head, i, head.len - i)?
        if http.wireInput(prefix, mut flow) != 3 || flow[11] != i || flow[14] != 408 {
            fail("partial head")
        }
        if http.wireInput(suffix, mut flow) != 4 || flow[12] != i || flow[11] != head.len - i {
            fail("split head")
        }
    }

    short = array(20)
    short[7] = 8192
    crEnd = http.textBytes("GET / HTTP/1.1\r")?
    bare = http.textBytes("X")?
    if http.wireInput(crEnd, mut short) != 3 { fail("CR can be split") }
    if http.wireInput(bare, mut short) != 400 { fail("bare CR") }

    largeHead = array(414)
    largeReply = array(10)
    largeControl = array(2)
    dest = bytes(160)
    if http.directPolicy(head, mut largeHead, 0) != 400 { fail("head state width") }
    if http.directPolicy(head, mut largeReply, 3) != 400 { fail("reply state width") }
    if http.directWrite(head, mut dest, largeControl, 1) != 0 { fail("control state width") }
    if http.directWrite(head, mut dest, largeControl, 2) != 0 { fail("chunk state width") }

    flow = array(20)
    flow[0] = 4
    flow[6] = 1048574
    flow[7] = 8192
    cr = http.textBytes("\r")?
    lf = http.textBytes("\n")?
    if http.wireInput(cr, mut flow) != 5 || flow[0] != 4 { fail("partial CRLF") }
    if http.wireInput(lf, mut flow) != 5 || flow[0] != 2 { fail("complete CRLF") }
    if http.wireInput(cr, mut flow) != 413 { fail("metadata budget") }
    flow[3] = 65535
    flow[8] = 1048576
    hex = http.textBytes("A")?
    if http.wireSize(hex, mut flow) != 0 || flow[1] != 10 { fail("last allowed chunk") }
    if http.wireSize(hex, mut flow) != 413 { fail("chunk count") }

    state = array(6)
    state[0] = 1
    state[4] = 100
    state[5] = 500
    if http.wireRestart(mut state) != 100 || state[0] != 0 { fail("new connection") }
    state[0] = 1
    state[1] = 1
    state[2] = 1
    if http.wireRestart(mut state) != 500 || state[0] != 100 { fail("idle deadline") }
    state[0] = 1
    state[3] = 4
    if http.wireRestart(mut state) != 100 || state[0] != 0 { fail("pipelined deadline") }
    if http.wireRestart(mut state) != 0 { fail("failed reply reused") }
    state[0] = 1
    state[1] = 0
    if http.wireRestart(mut state) != 0 { fail("reused after close") }
}
""")
        subprocess.run([ROOT / 'vela', 'run', source], check=True, timeout=60)

    def test_large_and_rejected_streams(self):
        with self.serve('stream'):
            self.assertEqual(self.call('/', b'\xff' * 17000000), (200, b'17000000/'))
            with self.connect() as c:
                c.sendall(b'POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n2000000\r\n')
                self.assertIn(b'413', c.recv(1024))
            with self.connect() as c:
                c.sendall(b'POST /reject HTTP/1.1\r\nHost: x\r\nContent-Length: 99\r\n\r\n'
                          b'GET / HTTP/1.1\r\nHost: x\r\n\r\n')
                response = c.makefile('rb').read()
                self.assertIn(b'403', response)
                self.assertIn(b'Connection: close', response)
                self.assertNotIn(b'200 OK', response)

    def test_concurrent_loopback(self):
        with self.serve('buffer'), ThreadPoolExecutor(12) as workers:
            cases = [i.to_bytes(3, 'little') * 100 for i in range(150)]
            replies = list(workers.map(lambda b: self.call('/chunks', b), cases))
            self.assertEqual(replies, [(200, b) for b in cases])
        self.assertEqual(self.counts['requests'], 151)

if __name__ == '__main__':
    unittest.main(verbosity=2)
