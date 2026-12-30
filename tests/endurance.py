"""Linux loopback. VELA_HTTP_ENDURANCE sets requests, VELA_HTTP_RECOVERY sets reset rounds."""
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import contextmanager, ExitStack
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest

from h2_pure import PREFACE, frame, receive, request
import modern
from server import reply

# This directory also contains http.py.
_path = sys.path[:]
sys.path[:] = [p for p in sys.path if Path(p).resolve() != Path(__file__).resolve().parent]
try:
    from http.client import HTTPResponse
finally:
    sys.path[:] = _path


ROOT = Path(__file__).resolve().parents[3]
PROGRAM = r'''
import http

fn handle(req: string) -> Result {
    target = http.target(req)?
    if target == "/stats" { return http.respond(req, 200, "", http.metrics(req)?) }
    if target == "/hold" {
        http.start(req, 200, "")?
        while true {
            chunk = http.bodyChunk(req)?
            if chunk.len == 0 { break }
            http.chunkBytes(req, chunk)?
        }
        return http.finish(req)
    }
    return http.respond(req, 200, "", target + http.body(req)?)
}

fn main() {
    server = http.listenConcurrent("127.0.0.1", 0)?
    http.maxConnections(server, 16)?
    http.maxStreams(server, 4)?
    if arg(2) == "stream" { http.streaming(server, true)? }
    http.drainOnSignal(server, true)?
    http.drainTimeout(server, 5000)?
    writeFile(arg(1), http.port(server)?)?
    http.run(server, 8, 0, handle)?
}
'''


def worker_pids(pid):
    try:
        return {int(p) for p in Path(f"/proc/{pid}/task/{pid}/children").read_bytes().split()}
    except FileNotFoundError:
        # CONFIG_PROC_CHILDREN is optional. Snapshot PIDs once, then look
        # at recent entries first so short-lived children are still visible.
        children = set()
        parent = str(pid).encode()
        for name in reversed(os.listdir("/proc")):
            if name.isdecimal():
                try:
                    stat = Path("/proc", name, "stat").read_bytes()
                except (FileNotFoundError, ProcessLookupError, PermissionError):
                    continue
                fields = stat.rpartition(b")")[2].split()
                if len(fields) >= 2 and fields[1] == parent:
                    children.add(int(name))
        return children


class IdleMemory:
    """Track one process between batches, after its workers have exited."""

    def __init__(self, pid, limit_mib=64):
        self.pid = pid
        self.initial = self.resident_kib()
        self.limit = limit_mib * 1024
        self.warm = None
        self.peak_growth = 0

    def resident_kib(self):
        # Virtual size includes untouched arena pages and QEMU reservations.
        # VmRSS measures resident pages, including shared pages, for this PID.
        for line in Path(f"/proc/{self.pid}/status").read_bytes().splitlines():
            if line.startswith(b"VmRSS:"):
                return int(line.split()[1])
        raise AssertionError(f"missing VmRSS for PID {self.pid}")

    def check(self, requests):
        growth = self.resident_kib() - self.initial
        self.peak_growth = max(self.peak_growth, growth)
        # Native listeners first touch about 38 MiB by 1,024 requests.
        # Allow lazy initialization and QEMU code generation, then check
        # against a fixed warm baseline. Neither budget grows with the run.
        budget = self.limit
        if requests >= 1024:
            if self.warm is None:
                self.warm = growth
            budget = min(budget, self.warm + 16 * 1024)
        if growth > budget:
            raise AssertionError(f"PID {self.pid} idle RSS grew {growth} KiB from "
                                 f"{self.initial} KiB after {requests} requests "
                                 f"(budget {budget} KiB)")


class BusyMemory:
    """At the full-worker barrier count shared pages proportionally across the tree."""

    def __init__(self):
        self.peak = 0
        self.warm = None
        self.growth = 0

    def check(self, requests, pids):
        total = 0
        for pid in pids:
            for line in Path(f"/proc/{pid}/smaps_rollup").read_bytes().splitlines():
                if line.startswith(b"Pss:"):
                    total += int(line.split()[1])
                    break
            else:
                raise AssertionError(f"missing Pss for PID {pid}")
        self.peak = max(self.peak, total)
        if requests >= 1024:
            if self.warm is None:
                self.warm = total
            self.growth = max(self.growth, total - self.warm)
        if total > 128 * 1024 or self.growth > 16 * 1024:
            raise AssertionError(f"after {requests} uploads: busy tree PSS {total} KiB, "
                                 f"warm sample {self.warm} KiB")

    def __str__(self):
        extra = f"{self.growth} KiB" if self.warm is not None else "not sampled"
        return f"max busy tree PSS {self.peak} KiB, post-warmup growth {extra}"


@contextmanager
def listener(case, folder, program, *args):
    """Start a fresh hosted listener and verify that SIGTERM drains its process group."""
    source, binary, port = (folder / item for item in ("main.vel", "server", "port"))
    source.write_text(program)
    subprocess.run([ROOT / "vela", "build", source, "-o", binary],
                   check=True, stdout=subprocess.PIPE, timeout=300)
    with subprocess.Popen([binary, port, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          start_new_session=True) as proc:
        try:
            yield proc, int(modern.Modern.marker(case, port, proc))
            proc.terminate()
            out, err = proc.communicate(timeout=8)
            case.assertEqual((proc.returncode, out, err), (0, b"", b""))
            with case.assertRaises(ProcessLookupError):
                os.killpg(proc.pid, 0)
        except BaseException:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    pass
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            raise


@unittest.skipUnless(sys.platform == "linux" and Path("/proc/self/fd").is_dir(), "requires Linux procfs")
class Endurance(unittest.TestCase):
    def http1(self, target, payload=b""):
        with socket.create_connection(self.address, timeout=8) as sock:
            sock.sendall(b"POST %s HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
                         b"Content-Length: %d\r\n\r\n" % (target, len(payload)) + payload)
            with sock.makefile("rb") as reader:
                status, _, body = reply(reader)
                self.assertEqual(status, 200)
                return body

    def reconnect(self, numbers):
        for number in numbers:
            target = f"/fresh/{number}".encode()
            payload = f"item{number}:".encode() * (1 + number % 128)
            self.assertEqual(self.http1(target, payload), target + payload)

    def multiplex(self, numbers):
        # Reuse a single h2c connection for up to eight groups. Put all four
        # streams on the wire before reading any reply. Completion order varies.
        with socket.create_connection(self.address, timeout=8) as sock:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.sendall(PREFACE + frame(4))
            for offset in range(0, len(numbers), 4):
                pending = {1 + 2 * (offset + i): f"/shared/{n}".encode()
                           for i, n in enumerate(numbers[offset:offset + 4])}
                sock.sendall(b"".join(frame(1, 5, sid, request(path=path))
                                      for sid, path in pending.items()))
                bodies = {}
                while pending:
                    kind, flags, sid, data = receive(sock)
                    if kind == 4:
                        if not flags & 1:
                            sock.sendall(frame(4, 1))
                        continue
                    if kind == 8:
                        continue
                    self.assertIn(sid, pending)
                    if kind == 1:
                        self.assertNotIn(sid, bodies)
                        self.assertEqual(modern.h2_status(data), 200, f"stream {sid} in group {offset // 4 + 1}")
                        bodies[sid] = bytearray()
                    else:
                        self.assertEqual(kind, 0)
                        bodies[sid].extend(data)
                    if flags & 1:
                        self.assertEqual(bodies.pop(sid), pending.pop(sid))

    def resources(self):
        self.assertIsNone(self.process.poll(), "listener exited during the workload")
        return len(os.listdir(self.descriptors)), len(worker_pids(self.process.pid))

    def sample(self):
        fds, children = self.resources()
        self.peak_fds = max(fds, self.peak_fds)
        self.peak_children = max(children, self.peak_children)
        # 16 client sockets, a report and a stream socket per worker,
        # plus two transient socketpair ends while launching one worker.
        self.assertLessEqual(fds, self.baseline + 16 + 2 * 8 + 2)
        self.assertLessEqual(children, 8)
        return fds, children

    def idle(self, completed):
        deadline = time.monotonic() + 3
        while True:
            fds, children = self.sample()
            if children == 0 and fds == self.baseline:
                self.memory.check(completed)
                return
            if time.monotonic() >= deadline:
                self.fail(f"after {completed} requests: {fds} descriptors (initially "
                          f"{self.baseline}), {children} children")
            time.sleep(.01)

    def monitor(self):
        self.descriptors = Path(f"/proc/{self.process.pid}/fd")
        # The startup marker can be visible just before its file closes.
        self.baseline = min(self.resources()[0] for _ in range(2))
        self.memory = IdleMemory(self.process.pid)
        self.peak_children = 0
        self.peak_fds = self.baseline

    def exercise(self, total):
        self.monitor()
        connections = shared = 0
        with ThreadPoolExecutor(5) as pool:
            for start in range(0, total, 64):
                stop = min(total, start + 64)
                middle = (start + stop) // 2
                connections += middle - start + 1
                shared += stop - middle
                futures = [pool.submit(self.multiplex, range(middle, stop))]
                futures.extend(pool.submit(self.reconnect, range(start + i, middle, 4))
                               for i in range(4))
                while wait(futures, timeout=.005).not_done:
                    self.sample()
                for future in futures:
                    future.result()
                self.idle(stop)
        counts = json.loads(self.http1(b"/stats"))
        self.assertEqual((counts["requests"], counts["accepted"]), (total + 1, connections + 1))
        self.assertEqual((counts["errors"], counts["timeouts"], counts["rejected"]), (0, 0, 0))
        self.idle(total + 1)
        print(f"{total - shared} HTTP/1.1, {shared} HTTP/2, {connections} load connections, "
              f"{self.baseline} idle FDs, sampled peaks {self.peak_fds} FDs / "
              f"{self.peak_children} workers, max idle RSS growth "
              f"{self.memory.peak_growth} KiB", flush=True)

    def hold_http1(self, stack, prefix):
        sock = stack.enter_context(socket.create_connection(self.address, timeout=8))
        sock.sendall(b"POST /hold HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
                     b"Content-Length: %d\r\n\r\n" % (len(prefix) + 1) + prefix)
        response = stack.enter_context(HTTPResponse(sock))
        response.begin()
        self.assertEqual((response.status, response.read(len(prefix))), (200, prefix))
        return sock, response

    def echo_http2(self, sock, expected, final=False):
        bodies = {sid: bytearray() for sid in expected} if final else {}
        pending = set(expected)
        while pending:
            kind, flags, sid, data = receive(sock)
            if kind == 4:
                if not flags & 1:
                    sock.sendall(frame(4, 1))
                continue
            if kind == 8:
                continue
            self.assertIn(sid, pending)
            if kind == 1:
                self.assertNotIn(sid, bodies)
                self.assertEqual(modern.h2_status(data), 200)
                bodies[sid] = bytearray()
            else:
                self.assertEqual(kind, 0)
                bodies[sid].extend(data)
            self.assertLessEqual(len(bodies[sid]), len(expected[sid]))
            if flags & 1 or (not final and len(bodies[sid]) == len(expected[sid])):
                self.assertEqual(bool(flags & 1), final)
                self.assertEqual(bodies[sid], expected[sid])
                pending.remove(sid)

    def interrupt(self, start):
        with ExitStack() as stack:
            h2 = stack.enter_context(socket.create_connection(self.address, timeout=8))
            h2.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            h2.sendall(PREFACE + frame(4))
            h1 = []
            # Fill eight slots, cancel half, then fill them again before
            # releasing a single surviving upload. Keep the same h2c socket.
            for first, last in ((0, 4), (4, 6)):
                prefixes = {}
                for i in range(first, last):
                    data = (start + i).to_bytes(4, "big") + bytes(range(256)) * 8
                    h1.append(self.hold_http1(stack, b"1" + data))
                    prefixes[1 + 2 * i] = b"2" + data
                h2.sendall(b"".join(frame(1, 4, sid, request(b"POST", b"/hold", len(data) + 1))
                                    + frame(0, 0, sid, data) for sid, data in prefixes.items()))
                self.echo_http2(h2, prefixes)
                # Five TCP sockets, eight report channels, four h2 stream channels.
                self.assertEqual(self.sample(), (self.baseline + 5 + 8 + 4, 8))
                self.busy.check(start + last * 2, {self.process.pid} | worker_pids(self.process.pid))
                if first == 0:
                    for sock, response in h1[:2]:
                        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                        response.close()
                        sock.close()
                    del h1[:2]
                    h2.sendall(b"".join(frame(3, 0, sid, b"\0\0\0\x08") for sid in (1, 3)))
            tails = {sid: bytes([sid]) for sid in (5, 7, 9, 11)}
            h2.sendall(b"".join(frame(0, 1, sid, data) for sid, data in tails.items()))
            self.echo_http2(h2, tails, final=True)
            for i, (sock, response) in enumerate(h1):
                tail = bytes([i])
                sock.sendall(tail)
                self.assertEqual(response.read(), tail)

    def test_disconnect_and_recovery(self):
        rounds = int(os.environ.get("VELA_HTTP_RECOVERY", "8"))
        self.assertGreaterEqual(rounds, 2)
        with tempfile.TemporaryDirectory() as name:
            with listener(self, Path(name), PROGRAM, "stream") as (proc, port):
                self.process = proc
                self.address = "127.0.0.1", port
                self.monitor()
                self.busy = BusyMemory()
                for i in range(rounds):
                    self.interrupt(12 * i)
                    self.idle(12 * (i + 1))
                stats = json.loads(self.http1(b"/stats"))
                self.assertEqual((stats["accepted"], stats["requests"]), (7 * rounds + 1, 12 * rounds + 1))
                self.assertEqual((stats["timeouts"], stats["rejected"]), (0, 0))
                self.assertEqual(stats["errors"], 2 * rounds)
                self.idle(12 * rounds + 1)
        print(f"{rounds} rounds, {rounds * 4} TCP and HTTP/2 resets, {rounds * 8} complete uploads, "
              f"{self.baseline} idle FDs, max idle RSS growth {self.memory.peak_growth} KiB, "
              f"{self.busy}", flush=True)

    def test_turnover_and_multiplexing(self):
        total = int(os.environ.get("VELA_HTTP_ENDURANCE", "512"))
        self.assertGreaterEqual(total, 8)
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            with listener(self, folder, PROGRAM) as (proc, port):
                self.process = proc
                self.address = "127.0.0.1", port
                self.exercise(total)


if __name__ == "__main__":
    unittest.main()
