"""HTTP/1 stream polling across incomplete chunk boundaries and long bodies."""
from contextlib import contextmanager
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[3]
HEAD = b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n'
PROGRAM = r'''
import http

fn gate(id: string, marker: string) -> Result {
    if http.poll(id, 40)? != "0" || http.poll(id, 0)? != "0" {
        return failure("chunk framing reported as payload: " + marker)
    }
    writeFile(marker, "ready")?
    return success("")
}

fn single(id: string, value: string) -> Result {
    if http.poll(id, 3000)? != "1" { return failure("missing body or EOF") }
    data = http.readChunkBytes(id)?
    if http.bytesText(data)? != value { return failure("unexpected payload") }
    return success("")
}

fn main() {
    q = http.request("GET", arg(1))
    q.options = http.options(2000, 30000, 0, 0, 0)
    mode = arg(2)
    if mode == "download" {
        q.output = "download.bin"
        print(http.statusCode(http.send(q)?))
        return
    }
    id = http.stream(q)?
    if mode == "aggregate" {
        size = 0
        data = bytes(83)
        n = http.readInto(id, mut data)?
        while n > 0 {
            size = size + n
            n = http.readInto(id, mut data)?
        }
        print(size)
    } else if mode == "fragments" || mode == "initial" {
        if mode == "fragments" { http.streamHead(id)? }
        gate(id, "size")?
        single(id, "a")?
        gate(id, "crlf")?
        single(id, "b")?
        gate(id, "trailer")?
        single(id, "")?
    } else if mode == "partial" {
        http.streamHead(id)?
        gate(id, "size")?
        // The partial chunk line must survive the transition to a
        // blocking read. A short readInto leaves the rest pollable.
        data = bytes(1)
        if http.readInto(id, mut data)? != 1 || data[0] != 'a' { fail("missing first byte") }
        single(id, "b")?
        single(id, "")?
    } else if mode == "broken" {
        http.streamHead(id)?
        if http.poll(id, 3000)? != "1" { fail("error not ready") }
        bad = http.readChunkBytes(id)
        if bad.ok { fail("malformed framing became EOF") }
        stale = http.cancel(id)
        if stale.ok { fail("read error left the job alive") }
        return
    } else {
        single(id, "a")?
        single(id, "")?
    }
    http.wait(id)?
}
'''


class H1Incremental(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        source = Path(temp.name) / 'main.vel'
        source.write_text(PROGRAM)
        cls.binary = source.with_suffix('')
        subprocess.run([ROOT / 'vela', 'build', source, '-o', cls.binary], check=True, timeout=300)

    @contextmanager
    def client(self, mode, expected=b''):
        with tempfile.TemporaryDirectory() as work, socket.socket() as listener:
            self.work = Path(work)
            listener.bind(('127.0.0.1', 0))
            listener.listen()
            listener.settimeout(5)
            url = f'http://127.0.0.1:{listener.getsockname()[1]}/'
            with subprocess.Popen([self.binary, url, mode], cwd=work,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) as self.child:
                try:
                    sock, _ = listener.accept()
                    with sock:
                        sock.settimeout(10)
                        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                        request = b''
                        while b'\r\n\r\n' not in request:
                            part = sock.recv(4096)
                            self.assertTrue(part)
                            request += part
                        yield sock
                        out, err = self.child.communicate(timeout=10)
                        self.assertEqual(self.child.returncode, 0, err)
                        self.assertEqual(out, expected)
                        if mode == 'download':
                            self.assertEqual((self.work / 'download.bin').read_bytes(), b'x' * 2_560_000)
                finally:
                    if self.child.poll() is None:
                        self.child.kill()

    def gate(self, name):
        path = self.work / name
        deadline = time.monotonic() + 4
        while time.monotonic() < deadline:
            if path.exists() and path.read_bytes() == b'ready':
                return
            if self.child.poll() is not None:
                self.fail(self.child.communicate())
            time.sleep(.005)
        self.fail(f'poll waited for payload at {name}')

    def test_metadata_is_not_payload(self):
        for mode in ('initial', 'fragments'):
            with self.subTest(mode=mode), self.client(mode) as peer:
                peer.sendall(HEAD + b'1;name="x"\r\n')
                self.gate('size')
                peer.sendall(b'a\r')
                self.gate('crlf')
                fields = (b'X: ' + b'x' * 5600 + b'\r\n') * 4
                peer.sendall(b'\n1\r\nb\r\n0\r\n' + fields + b'Y: partial')
                self.gate('trailer')
                peer.sendall(b'\r\n\r\n')

    def test_partial_size_then_blocking_read(self):
        with self.client('partial') as peer:
            peer.sendall(HEAD + b'2;name="pa')
            self.gate('size')
            peer.sendall(b'rt"\r\nab\r\n0\r\n\r\n')

    def test_ordinary_framing_can_exceed_64_kib(self):
        # 10,000 ordinary chunks, 70,000 framing bytes.
        group = (b'100\r\n' + b'x' * 256 + b'\r\n') * 100
        for mode, expected in [('aggregate', b'2560000\n'), ('download', b'200\n')]:
            with self.subTest(mode=mode), self.client(mode, expected) as peer:
                peer.sendall(HEAD)
                for _ in range(100):
                    peer.sendall(group)
                peer.sendall(b'0\r\n\r\n')

    def test_error_or_incomplete_suffix_is_terminal(self):
        for wire in (b'0\r\nX: unfinished', b'1;=invalid\r\n',
                     b'0\r\n' + (b'X: ' + b'x' * 7200 + b'\r\n') * 10 + b'\r\n'):
            with self.subTest(size=len(wire)), self.client('broken') as peer:
                peer.sendall(HEAD + wire)
                if wire.endswith(b"unfinished"):
                    peer.shutdown(socket.SHUT_WR)

    def test_poll_reads_content_length_and_close_delimited_data(self):
        for header in (b'Content-Length: 1', b'Connection: close'):
            with self.subTest(header=header), self.client('plain') as peer:
                peer.sendall(b'HTTP/1.1 200 OK\r\n' + header + b'\r\n\r\na')
                if header == b'Connection: close':
                    peer.shutdown(socket.SHUT_WR)


if __name__ == '__main__':
    unittest.main(verbosity=2)
