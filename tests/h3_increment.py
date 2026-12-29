"""HTTP/3 stream delivery through import http on a loopback QUIC listener."""
import os
from pathlib import Path
import select
import signal
import subprocess
import tempfile
import time
import unittest

import modern


PROGRAM = r'''
import http

fn handle(req: string) -> Result {
    path = http.target(req)?
    if path == "/upload" || path == "/duplex" || path == "/changed" {
        total = 0
        part = http.bodyChunk(req)?
        if part.len > 0 && path == "/duplex" { return http.respond(req, 413, "", "enough") }
        if part.len > 0 && path == "/changed" { writeFile("upload.bin", "changed")? }
        while part.len != 0 {
            for i in 0..part.len {
                if part[i] != (total + i) / 1_048_576 { return failure("unexpected request byte") }
            }
            total = total + part.len
            part = http.bodyChunk(req)?
        }
        return http.respond(req, 200, "", text(total))
    }
    if path == "/fast" || path == "/retry" {
        if path == "/retry" {
            done = readFile("retried")
            if !done.ok {
                writeFile("retried", "yes")?
                return http.respond(req, 425, "", "discarded")
            }
        }
        return http.respond(req, 200, "", "accepted")
    }
    http.start(req, 200, "X-Test: streamed")?
    if path == "/large" || path == "/file" {
        block = heap(1_048_576)
        for i in 0..17 {
            for mut byte in block { byte = i }
            http.chunkBytes(req, block)?
            if i == 0 && path == "/file" {
                writeFile("offered", "one")?
                readFile("file.gate")?
            }
        }
    } else {
        // The client has to read the head, then one chunk. Neither can
        // depend on a following DATA frame or on the end of the stream.
        readFile("head.gate")?
        http.chunk(req, "first")?
        readFile("body.gate")?
        if path == "/abort" { return failure("interrupted") }
        http.chunk(req, "last")?
    }
    return http.finish(req)
}

fn main() {
    if arg(1) == "server" {
        s = http.listenTls("", 0, "server.pem", "server.key")?
        if arg(2) == "/upload" || arg(2) == "/duplex" || arg(2) == "/changed" {
            http.streaming(s, true)?
            http.maxBody(s, 1_073_741_824)?
            http.readTimeout(s, 60000)?
        }
        http.quicEarlyData(s, true)?
        http.writeTimeout(s, 60000)?
        writeFile("port", http.port(s)?)?
        http.run(s, 1, 0, handle)?
        return
    }
    q = http.request("GET", "https://127.0.0.1:" + arg(2) + arg(1))
    timeout = 5000
    if arg(1) == "/large" || arg(1) == "/file" || arg(1) == "/upload" { timeout = 60000 }
    q.options = http.version(http.options(2000, timeout, 0, 0, 0), "HTTP/3")?
    q.options = http.trust(q.options, "ca.pem")?
    if arg(1) == "/upload" || arg(1) == "/duplex" || arg(1) == "/changed" {
        q.kind = "upload"
        q.method = "POST"
        q.body = "upload.bin"
        if arg(1) == "/duplex" {
            stream = http.stream(q)?
            if http.statusCode(http.streamHead(stream)?) != 413 { fail("missing early response") }
            chunk = http.readChunkBytes(stream)?
            if http.bytesText(chunk)? != "enough" { fail("partial response") }
            http.wait(stream)?
            return
        }
        transfer = http.submit(q)?
        if http.poll(transfer, 60000)? != "1" { fail("upload timed out") }
        if arg(1) == "/changed" {
            finished = http.wait(transfer)
            if finished.ok { fail("changed file was accepted") }
            return
        }
        reply = http.wait(transfer)?
        if http.statusCode(reply) != 200 { fail("upload failed") }
        print(http.responseBody(reply))
        return
    }
    if arg(1) == "/file" {
        q.output = "download"
        writeFile(q.output, "old")?
        transfer = http.submit(q)?
        ready = readFile("offered")
        while !ready.ok {
            if http.poll(transfer, 50)? != "0" { fail("download ended at the gate") }
            ready = readFile("offered")
        }
        if http.poll(transfer, 0)? != "0" || readFile(q.output)? != "old" {
            fail("partial download published")
        }
        writeFile("file.gate", "ok")?
        if http.poll(transfer, 60000)? != "1" || readFile(q.output)? != "old" {
            fail("poll must leave the original in place")
        }
        if http.statusCode(http.wait(transfer)?) != 200 { fail("download failed") }
        return
    }
    if arg(1) == "/fast" {
        q.session = http.session()?
        http.quicEarlyData(q.session, true)?
        for i in 0..3 {
            if i == 2 { q.url = "https://127.0.0.1:" + arg(2) + "/retry" }
            stream = http.stream(q)?
            if http.statusCode(http.streamHead(stream)?) != 200 { fail("unexpected response") }
            chunk = http.readChunkBytes(stream)?
            if http.bytesText(chunk)? != "accepted" { fail("unexpected early response body") }
            http.wait(stream)?
            if http.quicEarlyAccepted(q.session) != (i == 1) { fail("early data state") }
        }
        http.closeSession(q.session)?
        return
    }
    if arg(3) == "session" { q.session = http.session()? }
    job = http.stream(q)?
    head = http.response(http.streamHead(job)?)
    if head.status != 200 || http.findHeader(head.headers, "x-test")? != "streamed" {
        fail("missing final response fields")
    }
    if arg(1) == "/large" {
        total = 0
        data = heap(32768)
        n = http.readInto(job, mut data)?
        while n > 0 {
            for i in 0..n {
                if data[i] != (total + i) / 1_048_576 { fail("unexpected byte") }
            }
            total = total + n
            n = http.readInto(job, mut data)?
        }
        if total != 17 * 1_048_576 { fail("truncated stream") }
    } else {
        writeFile("head.gate", "ok")?
        if http.poll(job, 3000)? != "1" { fail("first data not ready") }
        first = http.readChunkBytes(job)?
        if http.bytesText(first)? != "first" { fail("first data") }
        writeFile("body.gate", "ok")?
        if arg(1) == "/abort" {
            broken = http.readChunkBytes(job)
            if broken.ok { fail("reset appeared as clean EOF") }
            return
        }
        last = http.readChunkBytes(job)?
        if http.bytesText(last)? != "last" { fail("last data") }
        end = http.readChunkBytes(job)?
        if end.len != 0 { fail("extra data before EOF") }
    }
    http.wait(job)?
    if q.session != "" { http.closeSession(q.session)? }
}
'''


class Incremental(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        scratch = tempfile.TemporaryDirectory()
        cls.addClassCleanup(scratch.cleanup)
        cls.work = work = Path(scratch.name)
        modern.certificates(next(modern.tools("openssl")), work)
        source = work / "main.vel"
        source.write_text(PROGRAM)
        cls.binary = work / "app"
        subprocess.run([modern.ROOT / "vela", "build", source, "-o", cls.binary], check=True)
        for name in ("head", "body", "file"):
            os.mkfifo(work / (name + ".gate"))

    def exchange(self, target, *options):
        port = self.work / "port"
        port.unlink(missing_ok=True)
        with subprocess.Popen([self.binary, "server", target], cwd=self.work, start_new_session=True) as server:
            try:
                until = time.monotonic() + 6
                while not port.exists() or not port.read_text():
                    self.assertIsNone(server.poll())
                    self.assertLess(time.monotonic(), until)
                    time.sleep(.01)
                result = subprocess.run([self.binary, target, port.read_text(), *options], cwd=self.work,
                                        text=True, capture_output=True,
                                        timeout=65 if target in ("/large", "/file", "/upload") else 10)
                self.assertEqual(result.returncode, 0, result.stderr)
                return result.stdout.strip()
            finally:
                if server.poll() is None:
                    os.killpg(server.pid, signal.SIGKILL)

    def test_receive_before_finish(self):
        self.exchange("/wait")

    def test_partial_data_frame_with_trailers(self):
        try:
            import security_h3_streams as peer
        except SystemExit as exc:
            if "aioquic" in str(exc):
                self.skipTest("aioquic peer unavailable")
            raise
        wire = peer.Wire()
        self.addCleanup(wire.udp.close)
        config = peer.configuration(self.work, False)

        def accept(data):
            cid = peer.pull_quic_header(peer.Buffer(data=data), host_cid_length=8).destination_cid
            wire.quic = peer.QuicConnection(configuration=config, original_destination_connection_id=cid)

        def gate(name):
            fd = os.open(self.work / (name + ".gate"), os.O_RDWR | os.O_NONBLOCK)
            self.addCleanup(os.close, fd)
            return fd

        def observe(fd):
            self.assertTrue(wire.wait(lambda: select.select([fd], [], [], 0)[0]))
            self.assertEqual(os.read(fd, 2), b"ok")

        wire.accept = accept
        head, body = gate("head"), gate("body")
        port = str(wire.udp.getsockname()[1])
        with subprocess.Popen([self.binary, "/wait", port], cwd=self.work, stderr=subprocess.PIPE) as client:
            try:
                self.assertTrue(wire.wait(lambda: 0 in wire.ended))
                wire.quic.send_stream_data(3, peer.SETTINGS)
                early = peer.section([(b":status", b"103"), (b"x-test", b"discarded")])
                fields = peer.section([(b":status", b"200"), (b"x-test", b"streamed"), peer.length(9)])
                noise = peer.frame(peer.GREASE, b"z" * 300000)
                wire.quic.send_stream_data(0, peer.frame(1, early) + noise + peer.frame(1, fields))
                observe(head)
                # The two pieces share a single nine-byte DATA frame.
                data = peer.frame(0, b"firstlast")
                wire.quic.send_stream_data(0, data[:-4])
                observe(body)
                trailer = peer.frame(1, peer.section([(b"x-end", b"yes")]))
                wire.quic.send_stream_data(0, data[-4:] + trailer, True)
                self.assertTrue(wire.wait(lambda: client.poll() is not None))
                self.assertEqual(client.returncode, 0, client.stderr.read())
            finally:
                if client.poll() is None:
                    client.kill()

    def test_reset_after_data(self):
        self.exchange("/abort")

    def test_stream_over_16_mib(self):
        self.exchange("/large")

    def test_multiplexed_stream_over_16_mib(self):
        self.exchange("/large", "session")

    def test_file_upload_over_16_mib(self):
        source = self.work / "upload.bin"
        with source.open("wb") as stream:
            for i in range(17):
                stream.write(bytes([i]) * (1 << 20))
            stream.write(b"\x11" * 23)
        self.assertEqual(self.exchange("/upload"), str(source.stat().st_size))
        source.write_bytes(b"")
        self.assertEqual(self.exchange("/upload"), "0")

    def test_file_upload_early_response(self):
        (self.work / "upload.bin").write_bytes(b"\0" * (1 << 20))
        self.exchange("/duplex")

    def test_upload_file_changes_while_sending(self):
        source = self.work / "upload.bin"
        source.write_bytes(b"\0" * (1 << 20))
        self.exchange("/changed")
        self.assertEqual(source.stat().st_size, len(b"changed"))

    def test_file_wait_publishes_over_16_mib(self):
        self.exchange("/file")
        with (self.work / "download").open("rb") as stream:
            for i in range(17):
                self.assertTrue(stream.read(1 << 20) == bytes([i]) * (1 << 20), f"block {i}")
            self.assertEqual(stream.read(1), b"")

    def test_ticket_and_retry_before_exposing_head(self):
        self.exchange("/fast")
        self.assertEqual((self.work / "retried").read_text(), "yes")


if __name__ == "__main__":
    unittest.main()
