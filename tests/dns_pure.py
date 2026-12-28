"""Loopback UDP DNS and HTTP. No external resolver or network required."""
import os
import socket
import subprocess
import unittest

EXE = os.environ.get("PURE_DNS")


@unittest.skipUnless(EXE, "set PURE_DNS to the built dns_example")
class Lookup(unittest.TestCase):
    def exchange(self, bad=False, ipv6=False):
        family = socket.AF_INET6 if ipv6 else socket.AF_INET
        with socket.socket(type=socket.SOCK_DGRAM) as dns, socket.socket(family) as web:
            dns.settimeout(3)
            web.settimeout(3)
            dns.bind(("127.0.0.1", 0))
            try:
                web.bind(("::1" if ipv6 else "127.0.0.1", 0))
            except OSError:
                if ipv6:
                    self.skipTest("IPv6 loopback unavailable")
                raise
            web.listen()
            port = str(web.getsockname()[1])
            with subprocess.Popen([EXE, str(dns.getsockname()[1]), port],
                                  stdout=subprocess.PIPE) as proc:
                query, sender = dns.recvfrom(1024)
                self.assertEqual(query[2:], bytes.fromhex("01000001000000000000")
                                 + b"\x07example\x04test\0\0\x01\0\x01")
                answer = (query[:2] + bytes.fromhex("81800001000100000000") + query[12:]
                          + bytes.fromhex("c00c000100010000000100047f000001"))
                # Ignore an unrelated transaction before the correct answer.
                dns.sendto(bytes([answer[0] ^ 1]) + answer[1:], sender)
                if bad:
                    dns.sendto(answer.replace(b"example", b"invalid"), sender)
                    self.assertEqual(proc.communicate(timeout=3)[0], b"")
                    self.assertEqual(proc.returncode, 1)
                    return
                if ipv6:
                    # Only a valid no-data response permits the AAAA fallback.
                    dns.sendto(query[:2] + bytes.fromhex("81800001000000000000") + query[12:], sender)
                    follow, peer = dns.recvfrom(1024)
                    self.assertEqual(peer, sender)
                    self.assertEqual(follow[2:], query[2:-4] + bytes.fromhex("001c0001"))
                    answer = (follow[:2] + bytes.fromhex("81800001000100000000") + follow[12:]
                              + bytes.fromhex("c00c001c0001000000010010")
                              + socket.inet_pton(socket.AF_INET6, "::1"))
                dns.sendto(answer, sender)
                with web.accept()[0] as peer:
                    peer.settimeout(2)
                    data = bytearray()
                    while not data.endswith(b"\r\n\r\n"):
                        block = peer.recv(4096)
                        self.assertTrue(block)
                        data.extend(block)
                    self.assertIn(b"\r\nHost: example.test:" + port.encode() + b"\r\n", data)
                    peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nyes")
                self.assertEqual(proc.communicate(timeout=3)[0], b"yes")
                self.assertEqual(proc.returncode, 0)

    def test_hostname(self):
        self.exchange()

    @unittest.skipUnless(socket.has_ipv6, "IPv6 unavailable")
    def test_ipv6_fallback(self):
        self.exchange(ipv6=True)

    def test_unrelated_question(self):
        self.exchange(True)


if __name__ == "__main__":
    unittest.main()
