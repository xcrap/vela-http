"""Generate fresh in-memory interoperability fixtures for the Vela executable."""
import hashlib
import os
import subprocess
import sys

from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def fixture(size):
    private = x25519.X25519PrivateKey.generate()
    peer = x25519.X25519PrivateKey.generate().public_key()
    signing = ed25519.Ed25519PrivateKey.generate()
    data = os.urandom(size)
    key, iv, aad = os.urandom(16), os.urandom(12), os.urandom(13)
    return b"".join([private.private_bytes_raw(), peer.public_bytes_raw(), private.exchange(peer),
                     size.to_bytes(2, "big"), data, hashlib.sha256(data).digest(),
                     hashlib.sha512(data).digest(), signing.private_bytes_raw(),
                     signing.public_key().public_bytes_raw(), signing.sign(data),
                     key, iv, aad, AESGCM(key).encrypt(iv, data, aad)])


if __name__ == "__main__":
    sizes = [0, 1, 15, 16, 17, 31, 32, 55, 56, 63, 64, 65, 111, 112, 127, 128,
             129, 130, 255, 256, 511, 512, 1200, 4096, 16384]
    subprocess.run([sys.argv[1], str(len(sizes))], input=b"".join(map(fixture, sizes)),
                   check=True, timeout=90)
    print(f"Passed {len(sizes)} independent crypto fixtures", flush=True)
