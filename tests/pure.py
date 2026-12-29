#!/usr/bin/env python3
"""Build and run the freestanding Linux AArch64 HTTP tests."""
import argparse
import os
from pathlib import Path
import re
import struct
import socket
import subprocess
import sys
import tempfile
import time

from arm64 import executables


TESTS = Path(__file__).resolve().parent
PURE = TESTS.parent / "pure"
VELA = TESTS.parents[2] / "vela"
TARGET = "aarch64-linux-freestanding"

EXAMPLES = {
    "serve": "PURE_SERVER", "client": "PURE_CLIENT", "concurrency": "PURE_CONCURRENCY",
    "identity": "PURE_KEYGEN", "secure": "PURE_SECURE", "quic": "PURE_QUIC",
    "h2client": "PURE_H2CLIENT", "ws": "PURE_WS", "h2": "PURE_H2", "dns": "PURE_DNS", "gzip": "PURE_GZIP",
}


def symbols_for(source):
    # The compiler links exactly the program and the freestanding ABI.
    # Check the final symbol table too, including statically linked symbols.
    runtime = TESTS.parents[1] / "vela" / "src"
    names = set(re.findall(r"^entry (\w+)", (runtime / "freestanding.s").read_text(), re.M))
    for path in (runtime / "freestanding").glob("*.s"):
        names.update(re.findall(r"^entry (\w+)", path.read_text(), re.M))
    for shared in ("runtime.s", "decimal.s"):
        names.update(re.findall(r"^(_vx_\w+):", (runtime / shared).read_text(), re.M))
    # The optimizer may lower a bounded byte sum to this Vela helper.
    # freestanding.rs gives it a reserved symbol outside the module namespace.
    if "fn sumBytes(" in (runtime / "runtime" / "reductions.vel").read_text():
        names.add("_vx_sum_bytes")
    names.update({"_bzero", "__bss_start", "__bss_end__", "__bss_start__", "_bss_end__",
                  "__end__", "_end", "_edata", "__data_start", "__data_start__"})
    for path in [*PURE.glob("*.vel"), *(PURE.parent / "src").glob("*.vel"),
                 runtime / "runtime" / "memory.vel", runtime / "runtime" / "zero.vel"]:
        module = path.stem
        if path.parent == PURE.parent / "src":
            module = "http"
        elif path.parent == runtime / "runtime":
            module = "linuxsys"
        prefix = "_" if path == source else "_" + module + "."
        names.update(prefix + name for name in re.findall(r"^fn (\w+)\(", path.read_text(), re.M))
    return names


def audit(path, source, names=None):
    """Reject dynamic loaders, shared library metadata and unresolved symbols."""
    elf = Path(path).read_bytes()
    if elf[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<HH", elf, 16) != (2, 183):
        raise ValueError("expected an AArch64 ELF64 executable")
    ph, sh = struct.unpack_from("<QQ", elf, 32)
    ps, pn, ss, sn = struct.unpack_from("<HHHH", elf, 54)
    for i in range(pn):
        kind, flags = struct.unpack_from("<II", elf, ph + ps * i)
        if kind in (2, 3) or (flags & 3) == 3:
            raise ValueError("dynamic, interpreted or writable executable segment")
    if names is None:
        names = symbols_for(source)
    symbols = set()
    for i in range(sn):
        _, kind, _, _, offset, size, link, _, _, step = struct.unpack_from("<IIQQQQIIQQ", elf, sh + ss * i)
        if kind in (6, 11):
            raise ValueError("dynamic section or symbols")
        if kind == 2:
            strings = struct.unpack_from("<Q", elf, sh + ss * link + 24)[0]
            for j in range(offset + step, offset + size, step):
                index, info, _, section = struct.unpack_from("<IBBH", elf, j)
                if section == 0:
                    raise ValueError("undefined symbol")
                if info >> 4 or (info & 15) == 2:
                    pos = strings + index
                    name = elf[pos:elf.index(b"\0", pos)].decode()
                    if name not in names:
                        raise ValueError(f"{path.name} includes unexpected symbol {name!r}")
                    symbols.add(name)
    if not {"_start", "_main"} <= symbols:
        raise ValueError("missing freestanding entry points")
    return symbols


def suite(folder, compile_only=False, run_only=False, interop=False):
    folder = folder.resolve()
    for path in PURE.iterdir():
        if path.suffix != ".vel" or not path.is_file() or path.is_symlink():
            raise ValueError(f"expected only Vela source in {PURE}, found {path}")
        if re.search(r"^\s*extern\b", path.read_text(), re.M):
            raise ValueError(f"the HTTP package must use the language's typed system calls in {path}")
    sources = sorted(PURE.glob("test_*.vel"))
    sources += [PURE / (name + "_example.vel") for name in EXAMPLES]
    if not run_only:
        folder.mkdir(parents=True, exist_ok=True)
        for source in sources:
            subprocess.run([VELA, "build", source, "--target", TARGET, "-o", folder / source.stem],
                           check=True)
    for source in sources:
        audit(folder / source.stem, source)
    print(f"Checked {len(sources)} standalone ELF executables", flush=True)
    if compile_only:
        return
    with executables(folder, [source.stem for source in sources]) as programs:
        execute(programs, sources, interop)


def execute(folder, sources, interop):
    for source in sources:
        if source.stem.startswith("test_"):
            command = [folder / source.stem]
            if source.stem == "test_sock":
                with socket.socket(socket.AF_INET6) as reserve:
                    reserve.bind(("::1", 0))
                    command.append(str(reserve.getsockname()[1]))
            subprocess.run(command, check=True, timeout=30)
            print("Passed", source.name, flush=True)
    env = os.environ.copy()
    for name, key in EXAMPLES.items():
        env[key] = str(folder / (name + "_example"))
    with tempfile.TemporaryDirectory() as tmp:
        credentials = Path(tmp) / "identity.bin"
        now = int(time.time())
        credentials.write_bytes(subprocess.check_output([env["PURE_KEYGEN"], "1"], timeout=8))
        env["PURE_IDENTITY"] = str(credentials)
        with credentials.open("rb") as stream:
            subprocess.run([folder / "test_certnames", str(now)], stdin=stream, timeout=10, check=True)
            stream.seek(0)
            subprocess.run([folder / "test_tls", "1"], stdin=stream, timeout=30, check=True)
        print("Passed in-memory TLS and QUIC handshakes", flush=True)
        suites = [name + "_pure" for name in EXAMPLES]
        if interop:
            subprocess.run([sys.executable, "-B", TESTS / "crypto_interop.py", folder / "test_crypto"],
                           check=True, timeout=100, env=env)
            subprocess.run([sys.executable, "-B", TESTS / "rsa_pure.py", "--exe", folder / "test_rsa"],
                           check=True, timeout=180, env=env)
            suites.append("quic_interop")
        for name in suites:
            subprocess.run([sys.executable, "-B", TESTS / (name + ".py"), "-v"],
                           check=True, timeout=120, env=env)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--build-only", type=Path, metavar="DIR")
    mode.add_argument("--run-only", type=Path, metavar="DIR")
    parser.add_argument("--interop", action="store_true", help="also test cryptographic operations and both QUIC roles against independent implementations")
    args = parser.parse_args()
    if args.build_only:
        suite(args.build_only, compile_only=True)
    elif args.run_only:
        suite(args.run_only, run_only=True, interop=args.interop)
    else:
        with tempfile.TemporaryDirectory() as tmp:
            suite(Path(tmp), interop=args.interop)
