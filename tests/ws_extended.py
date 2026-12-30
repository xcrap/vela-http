"""Client API, exact negotiation, TLS identity and bidirectional WebSocket traffic."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time
import unittest

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import DataReceived, RequestReceived
from h2.settings import SettingCodes

import modern

ROOT = Path(__file__).resolve().parents[3]
PROGRAM = r'''
import http

fn echo(req: string) -> Result {
    if http.target(req)? != "/chat" || http.header(req, "Origin")? != "https://example.test" {
        return http.respond(req, 403, "", "")
    }
    options = http.wsOptions()
    options.protocols = "chat"
    options.deflate = true
    key = http.wsHandshake(req, options)?
    if http.wsCompressed(key)? != "1" { fail("missing deflate") }
    while true {
        value = http.wsReadBlob(key)
        if !value.ok { break }
        if http.wsBinary(key)? == "1" { http.wsSendBytes(key, value.value)? }
        else { http.wsSend(key, http.bytesText(value.value)?)? }
    }
    return success("")
}

fn main() {
    if arg(1) == "listen" {
        if arg(3) != "" {
            server = http.listenTls("", 0, arg(3), arg(4))?
            writeFile(arg(2), http.port(server)?)?
            http.run(server, 4, 0, echo)?
            return
        }
        server = http.listenConcurrent("", 0)?
        writeFile(arg(2), http.port(server)?)?
        http.run(server, 4, 0, echo)?
        return
    }
    http.defaultTrust(arg(3))?
    opts = http.wsOptions()
    opts.protocols = "other, chat"
    opts.deflate = true
    opts.headers = "Origin: https://example.test"
    opts.timeoutMs = 8000
    if arg(4) == "reject" { opts.timeoutMs = 700 }
    opened = http.wsDialVersion(arg(2), opts, arg(1))
    if arg(4) == "reject" {
        if opened.ok { fail("accepted invalid handshake") }
        print("rejected")
        return
    }
    if !opened.ok { fail(opened.error) }
    key = opened.value
    if http.wsProtocol(key)? != "chat" { fail("incorrect subprotocol") }
    if arg(4) == "peer" {
        http.wsSend(key, "hello")?
        print(http.wsRead(key)?)
        http.wsAbort(key)?
        return
    }
    if http.wsCompressed(key)? != "1" { fail("compression disabled") }
    http.wsPing(key, "ping")?
    http.wsSend(key, "São Miguel")?
    if http.wsRead(key)? != "São Miguel" || http.wsBinary(key)? != "0" { fail("text mismatch") }
    data = heap(360000)
    x = 1
    for i in 0..data.len {
        x = x * 6364136223846793005 + 1
        data[i] = x >> 56
    }
    http.wsQueueBytes(key, data)?
    if http.wsFlush(key, 8000)? != "1" { fail("not flushed") }
    value = http.wsReadBlob(key)?
    if value.len != data.len || http.wsBinary(key)? != "1" { fail("wrong binary length") }
    for i in 0..value.len { if value[i] != data[i] { fail("binary mismatch") } }
    http.wsClose(key, 1000, "done")?
    print("ok")
}
'''


class Client(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.work = Path(temp.name)
        modern.certificates(next(modern.tools("openssl")), cls.work)
        cls.exe = cls.work / "ws"
        source = cls.work / "ws.vel"
        source.write_text(PROGRAM)
        subprocess.run([ROOT / "vela", "build", source, "-o", cls.exe], check=True, timeout=240)

    @contextmanager
    def server(self, tls):
        with tempfile.TemporaryDirectory(dir=self.work) as tmp:
            marker = Path(tmp) / "port"
            cert = [self.work / "server.pem", self.work / "server.key"] if tls else []
            proc = subprocess.Popen([self.exe, "listen", marker, *cert], start_new_session=True)
            try:
                for _ in range(500):
                    if marker.is_file() and marker.read_text():
                        break
                    if proc.poll() is not None:
                        self.fail("listener exited")
                    time.sleep(.01)
                yield ("wss" if tls else "ws") + "://127.0.0.1:" + marker.read_text() + "/chat"
            finally:
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGTERM)
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
                    proc.wait()

    def dial(self, version, url, mode="", trust=True):
        ca = str(self.work / "ca.pem") if trust else ""
        proc = subprocess.run([self.exe, version, url, ca, mode], timeout=25, text=True, capture_output=True)
        self.assertEqual(proc.returncode, 0, (url, proc.stdout, proc.stderr))
        return proc.stdout.strip()

    def test_prior_knowledge(self):
        with self.server(False) as url:
            self.assertEqual(self.dial("HTTP/2", url), "ok")
            self.assertEqual(self.dial("HTTP/3", url, "reject"), "rejected")

    def test_tls_versions(self):
        with self.server(True) as url:
            for version in ("HTTP/2", "HTTP/3"):
                with self.subTest(version=version):
                    self.assertEqual(self.dial(version, url), "ok")
                    self.assertEqual(self.dial(version, url, "reject", trust=False), "rejected")
                    self.assertEqual(self.dial(version, url + "/denied", "reject"), "rejected")

    def peer(self, listener, mode):
        conn, _ = listener.accept()
        with conn:
            conn.settimeout(4)
            h2 = H2Connection(config=H2Configuration(client_side=False))
            h2.initiate_connection()
            if mode != "disabled":
                h2.update_settings({SettingCodes.ENABLE_CONNECT_PROTOCOL: 1})
            if mode == "peer":
                h2.update_settings({SettingCodes.INITIAL_WINDOW_SIZE: 2})
            buf = bytearray()
            conn.sendall(h2.data_to_send())
            while True:
                data = conn.recv(65536)
                if not data:
                    self.assertEqual(mode, "disabled")
                    return
                for ev in h2.receive_data(data):
                    if isinstance(ev, RequestReceived):
                        self.assertNotEqual(mode, "disabled")
                        headers = dict(ev.headers)
                        self.assertEqual(headers[b":method"], b"CONNECT")
                        self.assertEqual(headers[b":protocol"], b"websocket")
                        self.assertEqual(headers[b"sec-websocket-version"], b"13")
                        for name in (b"connection", b"upgrade", b"sec-websocket-key", b"content-length"):
                            self.assertNotIn(name, headers)
                        protocol = b"unknown" if mode == "mismatch" else b"chat"
                        reply = [(b":status", b"200"), (b"sec-websocket-protocol", protocol)]
                        if mode == "accept":
                            reply.append((b"sec-websocket-accept", b"forbidden"))
                        h2.send_headers(ev.stream_id, reply)
                        conn.sendall(h2.data_to_send())
                        if mode != "peer":
                            return
                    if isinstance(ev, DataReceived):
                        buf.extend(ev.data)
                        if len(buf) < 11:
                            h2.increment_flow_control_window(3, stream_id=ev.stream_id)
                            continue
                        self.assertEqual(buf[:2], b"\x81\x85")
                        self.assertEqual(bytes(v ^ buf[2 + i % 4] for i, v in enumerate(buf[6:])), b"hello")
                        h2.send_data(ev.stream_id, b"\x81")
                        h2.send_data(ev.stream_id, b"\x05world")
                        conn.sendall(h2.data_to_send())
                        return
                conn.sendall(h2.data_to_send())

    def test_independent_h2_peer(self):
        with socket.socket() as listener, ThreadPoolExecutor(1) as pool:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(5)
            url = f"ws://127.0.0.1:{listener.getsockname()[1]}/chat"
            for mode in ("disabled", "mismatch", "accept", "peer"):
                with self.subTest(mode=mode):
                    result = pool.submit(self.peer, listener, mode)
                    got = self.dial("HTTP/2", url, "peer" if mode == "peer" else "reject")
                    result.result(timeout=6)
                    self.assertEqual(got, "world" if mode == "peer" else "rejected")


if __name__ == "__main__":
    unittest.main(verbosity=2)
