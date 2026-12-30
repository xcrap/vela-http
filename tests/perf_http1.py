"""Checked HTTP/1.1 loopback measurements. See PERFORMANCE.md for comparison commands."""
import argparse
from contextlib import contextmanager
import json
import math
import os
from pathlib import Path
import socket
from statistics import median
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[3]
PROGRAM = r'''
import http

fn main() {
    server = http.listen("127.0.0.1", 0)?
    writeFile(arg(1), http.port(server)?)?
    while true {
        req = http.accept(server)?
        target = http.target(req)?
        if target == "/stop" {
            http.respond(req, 204, "", "")?
            break
        } else if target == "/headers" {
            http.respond(req, 200, "", http.headers(req)?)?
        } else if target == "/trailers" {
            http.respond(req, 200, "", http.trailers(req)?)?
        } else if target == "/echo" {
            data = http.bodyBytes(req)?
            http.respondBytes(req, 200, "", data)?
        } else {
            http.respond(req, 200, "", "hello " + http.header(req, "X-Id")?)?
        }
    }
    http.shutdown(server)?
}
'''


def workloads():
    host = b"Host: localhost"
    short = b"GET / HTTP/1.1\r\n" + host + b"\r\nX-Id: abc\r\n\r\n"
    fields = [b"X-%02d" % i for i in range(63)]
    value = b"0123456789abcdef" * 3
    request = b"GET /headers HTTP/1.1\r\n" + host + b"\r\n"
    request += b"".join(k + b":\t" + value + b" \t\r\n" for k in fields) + b"\r\n"
    normalized = b"\r\n".join([host] + [k + b": " + value for k in fields])
    post = b"POST /echo HTTP/1.1\r\n" + host + b"\r\n"
    data = bytes(range(64))
    chunks = post + b"Transfer-Encoding: chunked\r\n\r\n"
    chunks += (b"40\r\n" + data + b"\r\n") * 64 + b"0\r\nX-End: yes\r\n\r\n"
    large = bytes(range(256)) * 64
    return {
        "small": (short, b"hello abc"),
        "fields": (request, normalized),
        "chunks": (chunks, data * 64),
        "fixed": (post + b"Content-Length: 16384\r\n\r\n" + large, large),
    }


def build(root, folder):
    folder.mkdir()
    src = folder / "main.vel"
    src.write_text(PROGRAM)
    binary = folder / "server"
    subprocess.run([root / "vela", "build", src, "--no-foreign", "-o", binary],
                   env=dict(os.environ, VELA_DRIVER="self-hosted"), cwd=root,
                   check=True, stdout=subprocess.PIPE, timeout=180)
    return binary


@contextmanager
def serve(binary, cpu=None):
    with tempfile.TemporaryDirectory() as work:
        port = Path(work) / "port"
        with subprocess.Popen([binary, port], stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                if cpu is not None:
                    os.sched_setaffinity(proc.pid, {cpu})
                until = time.monotonic() + 10
                while not port.exists() or not port.read_bytes():
                    if proc.poll() is not None or time.monotonic() >= until:
                        raise RuntimeError(f"server startup failed, status {proc.poll()}")
                    time.sleep(.005)
                address = ("127.0.0.1", int(port.read_bytes()))
                yield proc, address
                with socket.create_connection(address, timeout=5) as conn:
                    conn.sendall(b"GET /stop HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    if not conn.recv(512).startswith(b"HTTP/1.1 204 "):
                        raise RuntimeError("unexpected shutdown response")
                out, err = proc.communicate(timeout=10)
                if proc.returncode or out or err:
                    raise RuntimeError((proc.returncode, out, err))
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()


def exchange(address, payload, body, count):
    head = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: " % len(body)
    keep = head + b"keep-alive\r\n\r\n" + body
    close = head + b"close\r\n\r\n" + body
    latencies = []
    for _ in range(count // 100):
        with socket.create_connection(address, timeout=10) as conn:
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            with conn.makefile("rb") as reader:
                for i in range(100):
                    expected = close if i == 99 else keep
                    start = time.perf_counter_ns()
                    conn.sendall(payload)
                    actual = reader.read(len(expected))
                    latencies.append(time.perf_counter_ns() - start)
                    if actual != expected:
                        raise RuntimeError((i, actual[:160], expected[:160]))
                if reader.read(1):
                    raise RuntimeError("extra data after final response")
    return latencies


def measure(binary, cpu, request, body, count):
    with serve(binary, cpu) as (proc, address):
        exchange(address, request, body, 100)
        status = Path(f"/proc/{proc.pid}/status")
        stats = Path(f"/proc/{proc.pid}/schedstat")
        before = int(stats.read_bytes().split()[0])
        start = time.perf_counter_ns()
        latencies = exchange(address, request, body, count)
        elapsed = time.perf_counter_ns() - start
        used = int(stats.read_bytes().split()[0]) - before
        peak = int(status.read_text().split("VmHWM:")[1].split()[0])
        if used <= 0 or len(latencies) != count:
            raise RuntimeError("missing scheduler accounting or incomplete requests")
    latencies.sort()
    return dict(requests_s=count * 1e9 / elapsed, cpu_us=used / (1000 * count),
                p50_us=median(latencies) / 1000, p95_us=latencies[math.ceil(.95 * count)-1] / 1000,
                peak_kib=peak)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, help="another Vela root containing packages/vela-http")
    parser.add_argument("--requests", type=int, default=1000, help="per workload and round, a multiple of 100")
    parser.add_argument("--rounds", type=int, default=5)
    parser.add_argument("--server-cpu", type=int, help="pin the listener to this Linux CPU")
    args = parser.parse_args()
    if args.requests < 100 or args.requests % 100 or args.rounds < 1:
        parser.error("use positive rounds and a positive multiple of 100 requests")
    with tempfile.TemporaryDirectory() as tmp:
        binaries = {}
        if args.baseline:
            binaries["before"] = build(args.baseline.resolve(), Path(tmp) / "before")
        binaries["after"] = build(ROOT, Path(tmp) / "after")
        for name, (payload, body) in workloads().items():
            samples = {key: [] for key in binaries}
            for repeat in range(args.rounds):
                order = list(binaries)
                if repeat % 2:
                    order.reverse()
                for key in order:
                    row = measure(binaries[key], args.server_cpu, payload, body, args.requests)
                    samples[key].append(row)
            for key, rows in samples.items():
                summary = {k: round(median(row[k] for row in rows), 2) for k in rows[0]}
                print(json.dumps(dict(workload=name, version=key, requests=args.requests,
                                      median=summary, samples=rows)), flush=True)


if __name__ == "__main__":
    main()
