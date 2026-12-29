"""Sustained hosted Linux loopback traffic. VELA_HTTP_ENDURANCE sets the request count."""
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import contextmanager
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest

from h2_pure import PREFACE, frame, receive, request
import modern
from server import reply


ROOT = Path(__file__).resolve().parents[3]
PROGRAM = r'''
import http

fn handle(req: string) -> Result {
    target = http.target(req)?
    if target == "/stats" { return http.respond(req, 200, "", http.metrics(req)?) }
    return http.respond(req, 200, "", target + http.body(req)?)
}

fn main() {
    server = http.listenConcurrent("127.0.0.1", 0)?
    http.maxConnections(server, 16)?
    http.maxStreams(server, 4)?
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

    def exercise(self, total):
        self.descriptors = Path(f"/proc/{self.process.pid}/fd")
        # The startup marker can be visible just before its file closes.
        self.baseline = min(self.resources()[0] for _ in range(2))
        self.memory = IdleMemory(self.process.pid)
        self.peak_children = 0
        self.peak_fds = self.baseline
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
