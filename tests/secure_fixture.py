"""Generate a fresh throwaway localhost identity for loopback tests only."""
import hashlib
import os
from pathlib import Path
import subprocess


def identity(directory):
    folder = Path(directory)
    key, cert = folder / "test.key", folder / "test.pem"
    config = folder / "test.cnf"
    config.write_text("""[req]
distinguished_name=subject
prompt=no
x509_extensions=extensions
[subject]
CN=localhost
[extensions]
subjectAltName=DNS:localhost,IP:127.0.0.1
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
""")

    def openssl(*args):
        return subprocess.check_output(["openssl", *args])

    openssl("genpkey", "-algorithm", "ED25519", "-out", key)
    openssl("req", "-config", config, "-new", "-x509", "-key", key, "-out", cert, "-days", "1")
    pk = openssl("pkcs8", "-topk8", "-nocrypt", "-in", key, "-outform", "DER")
    if len(pk) != 48 or pk[:16] != bytes.fromhex("302e020100300506032b657004220420"):
        raise ValueError("unexpected Ed25519 PKCS#8 test key")
    der = openssl("x509", "-in", cert, "-outform", "DER")
    path = folder / "identity.bin"
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as stream:
        stream.write(pk[-32:] + len(der).to_bytes(2, "big") + der)
    return path, hashlib.sha256(der).digest()


if __name__ == "__main__":
    import sys
    folder = Path(sys.argv[1])
    if any((folder / name).exists() for name in ("test.pem", "test.key", "test.cnf", "identity.bin", "pin.bin")):
        raise SystemExit("use a fresh temporary directory for the test identity")
    _, pin = identity(folder)
    (folder / "pin.bin").write_bytes(pin)
