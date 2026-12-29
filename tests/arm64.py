"""Run ARM64 HTTP tests on x86-64 Linux, without system binfmt registration."""
import argparse
from contextlib import contextmanager
import os
from pathlib import Path
import platform
import shlex
import shutil
import subprocess
import sys
import tempfile
import time


TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parents[2]


def emulator():
    exe = shutil.which("qemu-aarch64")
    if not exe:
        raise SystemExit("Install qemu-user for ARM64 execution or use --build-only for inspection")
    return str(Path(exe).resolve())


def wrapper(path, exe):
    # exec preserves the PID, signals, process group, file descriptors and
    # resource limits used by the server, cancellation and ownership tests.
    path.write_text(f'#!/bin/sh\nexec {shlex.quote(emulator())} {shlex.quote(str(exe))} "$@"\n')
    path.chmod(0o700)


@contextmanager
def executables(folder, names):
    if platform.system() != "Linux":
        raise SystemExit("Execution requires Linux. Use --build-only DIR to cross-compile.")
    if platform.machine() == "aarch64":
        yield folder
        return
    print("Executing audited ARM64 binaries under", emulator(), flush=True)
    with tempfile.TemporaryDirectory() as work:
        for name in names:
            wrapper(Path(work) / name, folder / name)
        yield Path(work)


def launch(args):
    # Only the private test checkout invokes this copy as its ./vela.
    # Run, check, map and asm use the real compiler as usual. For build,
    # keep the compiler's output checks, then wrap only a successful ELF.
    compiler = os.environ["HTTP_TEST_COMPILER"]
    if not args or args[0] != "build" or args[-2:-1] != ["-o"]:
        os.execv(compiler, [compiler, *args])
    result = subprocess.run([compiler, *args])
    if result.returncode:
        return result.returncode
    output = Path(args[-1])
    with output.open("rb") as stream:
        magic = stream.read(20)
    if magic.startswith(b"\x7fELF") and magic[18:] == b"\xb7\x00":
        with tempfile.NamedTemporaryFile(dir=ROOT / ".build", delete=False) as binary:
            real = Path(binary.name)
        shutil.move(output, real)
        wrapper(output, real)
    return 0


# Many minimal Linux containers have a PID 1 that never waits for
# orphaned children. Adopt detached handoffs for the lifetime of this
# test runner only. Leave the tested worker and its signals unchanged.
def adopt_handoffs():
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    set_child_subreaper = 36
    if libc.prctl(set_child_subreaper, 1, 0, 0, 0) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def reap_handoffs(timeout=5.0):
    deadline = time.monotonic() + timeout
    while True:
        try:
            child, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return True
        if not child:
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.01)


def suites(parser, names, root, env):
    failed = []
    for name in names:
        if not name.isidentifier():
            parser.error(f"invalid suite name {name}")
        print(f"Running {name}", flush=True)
        test = root / "packages/vela-http/tests" / (name + ".py")
        result = subprocess.run([sys.executable, "-B", test, "-v"], cwd=root, env=env)
        if not reap_handoffs():
            raise SystemExit(f"{name} left a running child after shutdown")
        if result.returncode:
            failed.append(name)
    if failed:
        raise SystemExit("Failed suites " + ", ".join(failed))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native", action="store_true", help="run directly on the Linux host")
    parser.add_argument("suites", nargs="+", help="hosted test names, e.g. client interop early_data")
    args = parser.parse_args()
    if platform.system() != "Linux":
        parser.error("requires a Linux host")
    adopt_handoffs()
    if args.native:
        suites(parser, args.suites, ROOT, dict(os.environ, VELA_REFERENCE_ARM64="0"))
        return
    print("Running hosted tests under", emulator(), flush=True)
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        package = root / "packages/vela-http"
        for name in ("tests", "examples", "pure"):
            shutil.copytree(TESTS.parent / name, package / name, ignore=shutil.ignore_patterns("__pycache__"))
        (root / ".build").mkdir()
        shim = root / "vela"
        script = shlex.quote(str(package / "tests/arm64.py"))
        shim.write_text(f'#!/bin/sh\nexec {shlex.quote(sys.executable)} -B {script} --launch "$@"\n')
        shim.chmod(0o700)
        env = dict(os.environ, HTTP_TEST_COMPILER=str(ROOT / "vela"))
        # HTTP builds now target the host by default. Keep the cross
        # runner on ARM64, including runs through the compiler launcher.
        env["VELA_REFERENCE_ARM64"] = "1"
        suites(parser, args.suites, root, env)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--launch"]:
        raise SystemExit(launch(sys.argv[2:]))
    main()
