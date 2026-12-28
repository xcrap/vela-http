"""Optional Linux VM check. Each Vela process gets a root with only three ELFs."""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time


def test_empty_root(folder):
    with tempfile.TemporaryDirectory() as jail:
        root = Path(jail)
        for name in ("identity", "secure", "quic"):
            shutil.copyfile(folder / (name + "_example"), root / name)
            (root / name).chmod(0o555)

        def isolate():
            os.chroot(jail)
            os.chdir("/")

        def run(args, data):
            result = subprocess.run(args, input=data, stdout=subprocess.PIPE,
                                    timeout=18, env={}, preexec_fn=isolate)
            if result.returncode:
                raise RuntimeError(f"{args[0]} returned {result.returncode}")
            return result.stdout

        def files():
            return sorted(path.name for path in root.iterdir())

        print("Empty-root file list", files(), flush=True)
        identity = run(["/identity", "1"], b"")
        pin = run(["/identity", "0"], identity)
        if len(pin) != 32 or pin != hashlib.sha256(identity[34:]).digest():
            raise ValueError("identity or pin failed validation")
        binary = b"\x00\xffA\r\n"
        for name, mode, expect in (("secure", 0, b"Hello over TLS!\n"), ("secure", 2, binary),
                                   ("secure", 4, b"Hello over h2!\n"), ("quic", 0, binary)):
            kind = socket.SOCK_DGRAM if name == "quic" else socket.SOCK_STREAM
            with socket.socket(type=kind) as reserve:
                reserve.bind(("127.0.0.1", 0))
                port = reserve.getsockname()[1]
            with subprocess.Popen(["/" + name, str(port), str(mode + 1)], stdin=subprocess.PIPE,
                                  preexec_fn=isolate, env={}) as server:
                try:
                    server.stdin.write(identity)
                    server.stdin.close()
                    table = Path("/proc/net/udp" if name == "quic" else "/proc/net/tcp")
                    deadline = time.monotonic() + 5
                    while f"0100007F:{port:04X}" not in table.read_text():
                        if server.poll() is not None or time.monotonic() >= deadline:
                            raise RuntimeError("server failed to bind")
                        time.sleep(.01)
                    reply = run(["/" + name, str(port), str(mode)], pin)
                    if reply != expect or server.wait(timeout=12) != 0:
                        raise AssertionError(f"failed exchange {name} mode {mode}")
                    print("Empty-root exchange passed", name, mode, len(reply), "bytes", flush=True)
                finally:
                    if server.poll() is None:
                        server.kill()
        if files() != ["identity", "quic", "secure"]:
            raise AssertionError("unexpected files in test root")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path, help="directory produced by pure.py --build-only")
    test_empty_root(parser.parse_args().folder.resolve())
