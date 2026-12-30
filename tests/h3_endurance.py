"""Sustained Linux HTTP/3 duplex loopback with an independent aioquic client.

Run python3 -B packages/vela-http/tests/h3_endurance.py with aioquic and
OpenSSL available. Set VELA_HTTP3_ENDURANCE to the POST count (default 256,
minimum 8). Each connection handles up to 64 requests, four at a time.
VELA_HTTP_RECOVERY controls the separate reset and peer-close test.
"""
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import time
import unittest

import endurance
import modern
import qpack_interop as peer
from aioquic.quic.events import StopSendingReceived, StreamReset


PROGRAM = r'''
import http

fn handle(req: string) -> Result {
    target = http.target(req)?
    if http.protocol(req)? != "HTTP/3" { return failure("unexpected protocol") }
    if target == "/stats" { return http.respond(req, 200, "", http.metrics(req)?) }
    if http.method(req)? != "POST" { return failure("unexpected method") }
    http.start(req, 200, http.addHeader("", "X-Target", target)?)?
    while true {
        part = http.bodyChunk(req)?
        if part.len == 0 { break }
        http.chunkBytes(req, part)?
    }
    end = http.findHeader(http.trailers(req)?, "x-end")?
    http.chunk(req, end)?
    return http.finish(req)
}

fn main() {
    server = http.listenTls("127.0.0.1", 0, arg(2), arg(3))?
    http.streaming(server, true)?
    http.maxConnections(server, 1)?
    http.maxStreams(server, 4)?
    http.drainOnSignal(server, true)?
    http.drainTimeout(server, 5000)?
    writeFile(arg(1), http.port(server)?)?
    http.run(server, 4, 0, handle)?
}
'''


def descriptors(pid):
    return len(os.listdir(f"/proc/{pid}/fd"))


@unittest.skipUnless(sys.platform == "linux" and Path("/proc/self/fd").is_dir(), "requires Linux procfs")
class Endurance(unittest.TestCase):
    def idle(self, pid, baseline, limit, completed):
        deadline = time.monotonic() + 3
        while True:
            self.assertIsNone(self.process.poll())
            children = endurance.worker_pids(pid)
            fds = descriptors(pid)
            self.assertLessEqual(len(children), limit)
            self.assertLessEqual(fds, baseline + 2 * limit)
            if not children and fds == baseline:
                return
            if time.monotonic() >= deadline:
                self.fail(f"PID {pid} after {completed} requests: {fds} descriptors "
                          f"(initially {baseline}), children {children}")
            time.sleep(.01)

    def group(self, packets, quic, http, numbers, pid, baseline, action=""):
        paths, bodies, replies = {}, {}, {}
        stats = not numbers
        for number in numbers or [None]:
            sid = quic.get_next_available_stream_id()
            path = b"/stats" if stats else f"/echo/{number}".encode()
            paths[sid] = path
            headers = [(b":method", b"GET" if stats else b"POST"), (b":scheme", b"https"),
                       (b":authority", b"localhost"), (b":path", path)]
            if not stats:
                payload = path + bytes(range(256)) * (1 + number % 8)
                bodies[sid] = payload
                headers.append((b"content-length", str(len(payload)).encode()))
            http.send_headers(sid, headers, end_stream=stats)

        # Hold every upload open until every response head arrives. A
        # serialized implementation cannot satisfy this barrier. The same
        # barrier lets procfs observe all live workers without sampling races.
        sent = stats
        pending = set(paths)
        cancelled = set()
        while pending:
            _, _, event, parts = next(packets)
            if isinstance(event, (StreamReset, StopSendingReceived)):
                self.assertIn(event.stream_id, cancelled, f"stream failed: {event}")
                if isinstance(event, StreamReset):
                    self.assertEqual(event.error_code, 0x10c)
                    pending.remove(event.stream_id)
                # aioquic can also surface this reset as an H3 event.
                continue
            for part in parts:
                sid = part.stream_id
                self.assertIn(sid, pending)
                if isinstance(part, peer.HeadersReceived):
                    fields = dict(part.headers)
                    self.assertEqual(fields[b":status"], b"200")
                    self.assertNotIn(sid, replies)
                    if not stats:
                        self.assertEqual(fields[b"x-target"], paths[sid])
                    replies[sid] = bytearray()
                else:
                    self.assertIsInstance(part, peer.DataReceived)
                    replies[sid].extend(part.data)
                if part.stream_ended:
                    self.assertTrue(sent)
                    self.assertNotIn(sid, cancelled, "expected RESET_STREAM, got a clean end")
                    pending.remove(sid)
            if not sent and len(replies) == len(paths):
                workers = endurance.worker_pids(pid)
                self.assertEqual(len(workers), len(paths))
                # One data socket and one exit channel per live handler.
                self.assertEqual(descriptors(pid), baseline + 2 * len(paths))
                self.assertEqual(descriptors(self.process.pid), self.baseline + 2)
                self.peak = max(self.peak, len(workers))
                if action:
                    self.busy.check(numbers.stop, workers | {pid, self.process.pid})
                if action == "close":
                    # The caller sends CONNECTION_CLOSE with all four handlers
                    # still blocked. Check these PIDs even after their parent exits.
                    return workers
                if action == "reset":
                    cancelled.update(list(paths)[:2])
                for sid in reversed(paths):
                    if sid in cancelled:
                        quic.stop_stream(sid, 0x10c)
                        quic.reset_stream(sid, 0x10c)
                        continue
                    http.send_data(sid, bodies[sid], end_stream=False)
                    http.send_headers(sid, [(b"x-end", paths[sid])], end_stream=True)
                sent = True
        if stats:
            counts = json.loads(replies[0])
            # This new connection inherits all earlier permit grants,
            # before the grant for its own metrics request.
            self.assertEqual(counts["requests"], self.total)
            self.assertEqual((counts["errors"], counts["timeouts"], counts["rejected"]), (0, 0, 0))
        else:
            for sid, path in paths.items():
                if sid not in cancelled:
                    self.assertEqual(replies[sid], bodies[sid] + path)

    def connection(self, start, stop, recovery=False):
        closing = set()
        with socket.socket(type=socket.SOCK_DGRAM) as udp:
            udp.bind((modern.LOCAL, 0))
            packets = peer.packets(udp, self, True)
            for quic, http, event, _ in packets:
                if isinstance(event, peer.HandshakeCompleted):
                    self.assertEqual(event.alpn_protocol, "h3")
                    self.assertEqual(quic._remote_max_streams_bidi, 4)
                if http.received_settings is not None:
                    break
            peers = endurance.worker_pids(self.process.pid)
            self.assertEqual(len(peers), 1)
            pid = peers.pop()
            baseline = descriptors(pid)
            memory = endurance.IdleMemory(pid, limit_mib=32)
            # The peer replaces the listener's two network descriptors
            # with a datagram endpoint and a worker-grant endpoint.
            self.assertEqual(baseline, self.baseline)
            if start == stop:
                self.group(packets, quic, http, (), pid, baseline)
            for first in range(start, stop, 4):
                last = min(first + 4, stop)
                action = ("reset", "complete", "close")[(first - start) // 4] if recovery else ""
                workers = self.group(packets, quic, http, range(first, last), pid, baseline, action)
                if action == "close":
                    closing = workers
                    break
                peer.flush(udp, quic)
                self.idle(pid, baseline, 4, last)
                memory.check(last - start)
                self.peer_growth = max(self.peer_growth, memory.peak_growth)
            quic.close(error_code=0x100)
            peer.flush(udp, quic)
        self.idle(self.process.pid, self.baseline, 1, stop)
        for worker in closing:
            self.assertFalse(Path(f"/proc/{worker}").exists(), f"orphaned HTTP/3 handler {worker}")
        self.memory.check(stop)

    def exercise(self, total, recovery=False):
        batch = 12 if recovery else 64
        self.total = total
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            modern.certificates(next(modern.tools("openssl")), folder)
            self.ca = folder / "ca.pem"
            with endurance.listener(self, folder, PROGRAM, folder / "server.pem", folder / "server.key") as server:
                self.process, self.port = server
                self.assertFalse(endurance.worker_pids(self.process.pid))
                self.baseline = descriptors(self.process.pid)
                self.memory = endurance.IdleMemory(self.process.pid)
                self.busy = endurance.BusyMemory()
                self.peer_growth = 0
                self.peak = 0
                connections = 0
                for start in range(0, total, batch):
                    self.connection(start, min(start + batch, total), recovery)
                    connections += 1
                if recovery:
                    # A clean final connection must recover every permit held
                    # at the time of the last CONNECTION_CLOSE.
                    self.connection(total, total + 4)
                    self.total += 4
                self.connection(self.total, self.total)
                self.assertEqual(self.peak, 4)
        if recovery:
            print(f"{connections} rounds, {2 * connections} stream resets, "
                  f"{4 * connections} uploads interrupted by peer close, "
                  f"{6 * connections + 4} complete uploads, {self.busy}", flush=True)
            connections += 1
        print(f"{self.total} HTTP/3 POSTs, {connections} load connections, {self.baseline} idle FDs, "
              f"peak {self.peak} concurrent handlers, max idle RSS growth "
              f"{self.memory.peak_growth} KiB listener / {self.peer_growth} KiB peer", flush=True)

    def test_duplex_and_turnover(self):
        total = int(os.environ.get("VELA_HTTP3_ENDURANCE", "256"))
        self.assertGreaterEqual(total, 8)
        self.exercise(total)

    def test_disconnect_and_recovery(self):
        rounds = int(os.environ.get("VELA_HTTP_RECOVERY", "8"))
        self.assertGreaterEqual(rounds, 2)
        self.exercise(rounds * 12, recovery=True)


if __name__ == "__main__":
    unittest.main()
