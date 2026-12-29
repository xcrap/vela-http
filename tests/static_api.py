#!/usr/bin/env python3
"""Check ordinary import http programs against the static Linux ARM64 ABI."""
import argparse
from importlib.util import find_spec
import os
import shutil
import sys
from pathlib import Path
import platform
import re
import runpy
import subprocess
import tempfile
import time

TESTS = Path(__file__).resolve().parent
HTTP = TESTS.parent
EXAMPLES = HTTP / "examples"
RUNTIME = HTTP.parent / "vela" / "src"
PURE = runpy.run_path(str(TESTS / "pure.py"))


def declarations(path, prefix):
    return {prefix + name for name in re.findall(r"^fn (\w+)\(", path.read_text(), re.M)}


def symbols_for(source):
    # The package embeds its Vela modules under http.*. The compiler emits
    # syscalls under vx_host_os* and aliases shared operations to vx_ext_os*.
    names = set()
    for symbol in PURE["symbols_for"](source):
        if "." not in symbol or symbol.startswith("_http."):
            names.add(symbol)
        else:
            names.add("_http." + symbol[1:])
    names.update(declarations(source, "_"))
    for path in (HTTP.parent / "vela-json/src").glob("*.vel"):
        names.update(declarations(path, "_json."))
    names.update(declarations(RUNTIME / "runtime/scan.vel", "_scan."))
    # Managed functions are lowered under reserved ABI names. Only accept
    # a mapping with a corresponding implementation in the Vela runtime.
    helpers = (RUNTIME / "freestanding/managed.rs").read_text()
    # The compiler may embed a single module or split helpers across files.
    # Require each declared include to exist and only admit symbols backed by it.
    modules = set(re.findall(r'include_str!\(\s*"\.\./runtime/(\w+)\.vel"', helpers))
    if "managed" not in modules:
        raise ValueError("missing managed runtime include")
    implemented = set()
    for module in modules:
        implemented.update(declarations(RUNTIME / f"runtime/{module}.vel", ""))
    for symbol, function in re.findall(r'"(vx_\w+)" => "(\w+)"', helpers):
        if function in implemented:
            names.add("_" + symbol)
    for filename in ("freestanding.s", "hostsys_linux.s"):
        code = (RUNTIME / filename).read_text()
        names.update("_vx_host_os" + suffix for suffix in re.findall(r"^entry _vx_ext_os(\w+)", code, re.M))
    cells = (RUNTIME / "hostsys_cells.s").read_text()
    names.update(re.findall(r"^(_vx_host_os\w+):", cells, re.M))
    return names


def loopback(folder):
    with tempfile.TemporaryDirectory() as work:
        address = Path(work) / "address"
        with subprocess.Popen([folder / "server", address], cwd=work,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as server:
            try:
                deadline = time.monotonic() + 8
                while True:
                    url = address.read_text() if address.exists() else ""
                    if re.fullmatch(r"http://127\.0\.0\.1:[1-9]\d{0,4}/island", url):
                        break
                    if server.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError(f"server did not publish its loopback URL ({server.poll()})")
                    time.sleep(.01)
                client = subprocess.run([folder / "client", url], cwd=work,
                                        capture_output=True, timeout=12)
                if client.returncode or client.stdout != "Hello, São Miguel\n".encode():
                    raise RuntimeError(f"client exit {client.returncode}: {client.stdout!r} {client.stderr!r}")
                output, error = server.communicate(timeout=5)
                if server.returncode or output != (url + "\n").encode():
                    raise RuntimeError(f"server exit {server.returncode}: {output!r} {error!r}")
            finally:
                if server.poll() is None:
                    server.kill()
    print("Passed static HTTP client and server loopback")


def suite(folder, *, build_only=False, run_only=False):
    folder = folder.resolve()
    sources = sorted(EXAMPLES.glob("*.vel"))
    if not {"client", "content", "early", "protocol", "secure", "server", "stream"} <= {p.stem for p in sources}:
        raise ValueError("missing an HTTP API example")
    for path in HTTP.rglob("*"):
        if path.suffix in {".c", ".h", ".rs", ".a", ".o", ".dylib", ".so", ".link"} or path.name == "Cargo.toml":
            raise ValueError(f"native dependency in HTTP package: {path}")
    for path in [*HTTP.joinpath("src").glob("*.vel"), *HTTP.joinpath("pure").glob("*.vel")]:
        if re.search(r"^\s*extern\b", path.read_text(), re.M):
            raise ValueError(f"foreign declaration in {path}")
    if not run_only:
        folder.mkdir(parents=True, exist_ok=True)
    for source in sources:
        binary = folder / source.stem
        if not run_only:
            subprocess.run([PURE["VELA"], "build", source, "--target", PURE["TARGET"], "-o", binary],
                           check=True, timeout=300)
        symbols = PURE["audit"](binary, source, symbols_for(source))
        if not any(symbol.startswith("_http.") for symbol in symbols):
            raise ValueError(f"{source.name} does not exercise import http")
    print(f"Checked {len(sources)} static HTTP executables", flush=True)
    if not build_only:
        with PURE["executables"](folder, ["client", "server"]) as programs:
            loopback(programs)


def full_suite():
    """Run the regular tests unchanged, isolating both build and run commands."""
    if platform.system() != "Linux" or platform.machine() != "aarch64":
        raise SystemExit("Full static integration tests require Linux ARM64")
    suites = ("http", "client", "client_ops", "transfer", "server", "direct_ops", "content",
              "websocket", "ws_ops", "modern", "concurrent_ops", "interop", "host_client",
              "host_server", "https_proxy", "certificate_paths", "p384_sign", "cert_fetch", "ocsp", "early_data",
              "tls_resumption", "session_reuse", "h1_increment", "h2_increment", "h3_increment")
    if find_spec("aioquic") is not None:
        suites += ("h3_reuse", "quic_limits", "quic_recovery", "quic_migration", "qpack_interop", "early_interop")
    else:
        print("Skipping HTTP/3 peer interoperability suites because aioquic is unavailable", flush=True)
    with tempfile.TemporaryDirectory() as work:
        root = Path(work)
        isolated = root / "packages" / "vela-http"
        shutil.copytree(TESTS, isolated / "tests", ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copytree(EXAMPLES, isolated / "examples")
        (root / ".build").mkdir()
        # Keep the actual checkout and launcher untouched, including when
        # the tests abort. The compiler still embeds the real package.
        launcher = root / "vela"
        launcher.write_text("""#!/bin/sh
set -eu
case "$1" in
    build)
        src=$2
        shift 2
        exec "$STATIC_COMPILER" build "$src" --target aarch64-linux-freestanding "$@"
        ;;
    run)
        src=$2
        shift 2
        if [ "${1-}" = -- ]; then shift; fi
        dir=$(mktemp -d)
        trap 'rm -rf "$dir"' EXIT
        "$STATIC_COMPILER" build "$src" --target aarch64-linux-freestanding -o "$dir/program" >/dev/null
        "$dir/program" "$@"
        ;;
    *) exec "$STATIC_COMPILER" "$@" ;;
esac
""")
        launcher.chmod(0o700)
        env = dict(os.environ, STATIC_COMPILER=str(PURE["VELA"]))
        for name in suites:
            subprocess.run([sys.executable, "-B", isolated / "tests" / (name + ".py")],
                           cwd=root, env=env, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--build-only", type=Path, metavar="DIR", help="cross-build and audit in DIR")
    mode.add_argument("--run-only", type=Path, metavar="DIR", help="audit and run binaries from DIR")
    mode.add_argument("--full", action="store_true", help="run all ordinary HTTP suites as static Linux executables")
    args = parser.parse_args()
    if args.build_only:
        suite(args.build_only, build_only=True)
    elif args.run_only:
        suite(args.run_only, run_only=True)
    else:
        with tempfile.TemporaryDirectory() as folder:
            suite(Path(folder))
        if args.full:
            full_suite()


if __name__ == "__main__":
    main()
