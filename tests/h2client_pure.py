"""One-exchange prior-knowledge client against both a scripted peer and Vela."""
import contextlib
import os
import socket
import subprocess
import unittest

from h2_pure import EXE, HELLO, PREFACE, exact, frame, listener, receive, request, setting

CLIENT = os.environ.get("PURE_H2CLIENT")
BINARY = b"\x00\xffA\r\n"


@unittest.skipUnless(CLIENT, "set PURE_H2CLIENT to the built h2client_example")
class PureH2Client(unittest.TestCase):
    @unittest.skipUnless(EXE, "set PURE_H2 for end-to-end exchanges")
    def test_vela_server(self):
        with listener(3) as (probe, port):
            probe.close()
            for method, expected in (("0", HELLO), ("1", BINARY)):
                result = subprocess.run([CLIENT, str(port), method], capture_output=True, timeout=7)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, expected)

    @contextlib.contextmanager
    def peer(self, post=False):
        with socket.socket() as server:
            server.bind(("127.0.0.1", 0))
            server.listen(1)
            server.settimeout(5)
            with subprocess.Popen([CLIENT, str(server.getsockname()[1]), str(int(post))],
                                  stdout=subprocess.PIPE) as proc:
                try:
                    peer, _ = server.accept()
                    with peer:
                        peer.settimeout(5)
                        self.assertEqual(exact(peer, 24), PREFACE)
                        options = setting(1, 0) + setting(2, 0) + setting(6, 8192)
                        self.assertEqual(receive(peer), (4, 0, 0, options))
                        if post:
                            block = request(b"POST", b"/echo", len(BINARY))
                            self.assertEqual(receive(peer), (1, 4, 1, block))
                            self.assertEqual(receive(peer), (0, 1, 1, BINARY))
                        else:
                            self.assertEqual(receive(peer), (1, 5, 1, request()))
                        yield peer, proc
                finally:
                    if proc.poll() is None:
                        proc.kill()

    def finish(self, proc, expected=b"", code=0):
        result, _ = proc.communicate(timeout=6)
        self.assertEqual(proc.returncode, code)
        self.assertEqual(result, expected)

    def test_controls_continuation_padding_and_informational(self):
        with self.peer(True) as (peer, proc):
            peer.sendall(frame(4) + frame(4, 1) + frame(6, payload=b"12345678"))
            self.assertEqual(receive(peer), (4, 1, 0, b""))
            self.assertEqual(receive(peer), (6, 1, 0, b"12345678"))
            peer.sendall(frame(1, 4, 1, b"\x08\x03103") + frame(1, 0, 1, b"\x20\x88") +
                         frame(9, 4, 1, b"\x0f\x0d\x015") + frame(0, 8, 1, b"\x01\x00\xff!") +
                         frame(0, 1, 1, BINARY[2:]))
            self.finish(proc, BINARY)

    def test_body_limit_and_error_status(self):
        body = bytes(range(256)) * 64
        with self.peer() as (peer, proc):
            peer.sendall(frame(4) + frame(1, 4, 1, b"\x8d") + frame(0, 1, 1, body))
            self.finish(proc, body)

    def test_invalid_responses_expose_no_partial_body(self):
        start = frame(1, 4, 1, b"\x88")
        invalid = [
            frame(4, 1), frame(4, payload=setting(5, 42)), frame(6, payload=b"bad"),
            frame(4) + frame(4, 1) * 2, frame(4) + frame(0, 1, 1, b"a"),
            frame(4) + frame(3, 0, 1, bytes(4)), frame(4) + frame(1, 5, 3, b"\x88"),
            frame(4) + frame(1, 5, 1, b"\xbe"), frame(4) + frame(1, 5, 1, b"\x88\x88"),
            frame(4) + frame(1, 5, 1, b"\x88\x00\x0aconnection\x05close"),
            frame(4) + frame(1, 4, 1, b"\x88\x0f\x0d\x012") + frame(0, 1, 1, b"a"),
            frame(4) + start + frame(0, 9, 1, b"\x01"),
            frame(4) + start + frame(0, 0, 1, bytes(16384)) + frame(0, 1, 1, b"x"),
            frame(4) + start + frame(0, 1, 1, b"missing")[:-1],
        ]
        for index, packet in enumerate(invalid):
            with self.subTest(case=index), self.peer() as (peer, proc):
                peer.sendall(packet)
                peer.shutdown(socket.SHUT_WR)
                self.finish(proc, code=2)


if __name__ == "__main__":
    unittest.main()
