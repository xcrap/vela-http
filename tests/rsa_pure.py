"""Cross-check a compiled test_rsa with OpenSSL using fresh local keys."""
import argparse
import base64
from pathlib import Path
import struct
import subprocess
import tempfile


def openssl(*args, data=b""):
    proc = subprocess.run(["openssl", *args], input=data, capture_output=True, timeout=60)
    if proc.returncode:
        raise RuntimeError(proc.stderr.decode(errors="replace"))
    return proc.stdout


def exercise(exe, directory, bits):
    key = directory / "key.pem"
    public = directory / "public.pem"
    output = directory / "signature.bin"
    cert = openssl("req", "-new", "-x509", "-nodes", "-days", "1", "-newkey", f"rsa:{bits}",
                   "-keyout", key, "-subj", "/CN=localhost", "-outform", "DER")
    public.write_bytes(openssl("pkey", "-in", key, "-pubout"))
    pkcs8 = openssl("pkcs8", "-topk8", "-nocrypt", "-in", key, "-outform", "DER")
    pem = openssl("rsa", "-traditional", "-in", key)
    pkcs1 = base64.b64decode(b"".join(pem.splitlines()[1:-1]), validate=True)
    for i, size in enumerate((256, 384, 512)):
        for pss in (False, True):
            n = (0, 111, 112, 127, 128, 4097)[i * 2 + pss]
            data = bytes((x * 19) % 256 for x in range(n))
            private = pkcs8 if pss else pkcs1
            scheme = 2052 + i if pss else 1025 + 256 * i
            options = ["-sigopt", "rsa_padding_mode:pss",
                       "-sigopt", "rsa_pss_saltlen:digest"] if pss else []
            digest = f"-sha{size}"
            signature = openssl("dgst", digest, "-sign", key, *options, data=data)
            sizes = struct.pack(">5H", scheme, len(cert), len(private), n, len(signature))
            fixture = sizes + cert + private + data + signature
            result = subprocess.run([exe, "1"], input=fixture, capture_output=True, timeout=30)
            if result.returncode or len(result.stdout) != len(signature):
                raise RuntimeError(f"Vela RSA {bits}, scheme {scheme}: {result.stderr!r}")
            if (signature == result.stdout) == pss:
                raise RuntimeError("expected randomized PSS and deterministic PKCS #1 v1.5 signatures")
            output.write_bytes(result.stdout)
            openssl("dgst", digest, "-verify", public, "-signature", output, *options, data=data)
    print(f"Passed RSA-{bits} in both directions for six SHA-2 schemes", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        for size in (2048, 3072, 4096):
            exercise(args.exe.resolve(), Path(tmp), size)
