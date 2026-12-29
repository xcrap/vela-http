"""Exercise the standalone worker supervisor with real blocked connections."""
import os
from pathlib import Path
import signal
import socket
import subprocess
import time
import unittest

PROGRAM = os.environ.get("PURE_CONCURRENCY")
GET = b"GET / HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\r\n"


def open_connection(port, host="127.0.0.1"):
    for _ in range(100):
        try:
            return socket.create_connection((host, port), timeout=2)
        except ConnectionRefusedError:
            time.sleep(.01)
    raise AssertionError("listener failed to start")


def child_pids(pid):
    # The per-task children file is optional (CONFIG_PROC_CHILDREN).
    # Kernels without it still publish the parent of each live process.
    try:
        return Path(f"/proc/{pid}/task/{pid}/children").read_text().split()
    except FileNotFoundError:
        children = []
        for path in Path("/proc").glob("[0-9]*/status"):
            try:
                status = path.read_bytes().splitlines()
            except (FileNotFoundError, ProcessLookupError, PermissionError):
                continue
            if b"PPid:\t" + str(pid).encode() in status:
                children.append(path.parent.name)
        return children


@unittest.skipUnless(PROGRAM, "set PURE_CONCURRENCY to the built concurrency_example")
class Workers(unittest.TestCase):
    def test_bounds(self):
        for count in ("0", "65"):
            self.assertEqual(subprocess.run([PROGRAM, "8080", count], timeout=3).returncode, 1)

    def test_ipv6(self):
        with socket.socket(socket.AF_INET6) as reserve:
            reserve.bind(("::1", 0))
            port = reserve.getsockname()[1]
        with subprocess.Popen([PROGRAM, str(port), "1", "1", "6"]) as proc:
            try:
                with open_connection(port, "::1") as peer:
                    peer.sendall(GET.replace(b"local", b"[::1]"))
                    self.assertTrue(peer.makefile("rb").read().endswith(b"Hello from Vela!\n"))
                self.assertEqual(proc.wait(timeout=2), 0)
            finally:
                if proc.poll() is None:
                    proc.kill()

    def test_overlap(self):
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        with subprocess.Popen([PROGRAM, str(port), "2", "1"]) as proc:
            try:
                with open_connection(port) as first:
                    # Wait for the first handler to commit to reading a body.
                    first.sendall(b"POST / HTTP/1.1\r\nHost: local\r\nConnection: close\r\n"
                                  b"Content-Length: 1\r\nExpect: 100-continue\r\n\r\n")
                    self.assertEqual(first.makefile("rb").readline(), b"HTTP/1.1 100 Continue\r\n")
                    with open_connection(port) as second:
                        second.sendall(GET)
                        self.assertTrue(second.makefile("rb").read().endswith(b"Hello from Vela!\n"))
                    self.assertIsNone(proc.poll())
                    first.sendall(b"x")
                    self.assertTrue(first.makefile("rb").read().endswith(b"Hello from Vela!\n"))
                self.assertEqual(proc.wait(timeout=2), 0)
            finally:
                if proc.poll() is None:
                    proc.kill()

    def test_worker_failure_closes_group(self):
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        with subprocess.Popen([PROGRAM, str(port), "2"]) as proc:
            try:
                for _ in range(100):
                    pids = child_pids(proc.pid)
                    if len(pids) == 2:
                        break
                    time.sleep(.01)
                self.assertEqual(len(pids), 2)
                os.kill(int(pids[1]), signal.SIGSTOP)
                os.kill(int(pids[0]), signal.SIGTERM)
                self.assertEqual(proc.wait(timeout=2), 1)
                for pid in pids:
                    self.assertFalse(Path(f"/proc/{pid}").exists())
            finally:
                if proc.poll() is None:
                    proc.kill()


if __name__ == "__main__":
    unittest.main()
