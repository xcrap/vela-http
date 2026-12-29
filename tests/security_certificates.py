"""Hostile certificate paths, unusable revocation lists and download limits.

Every attack here sits next to the ordinary case that must keep working.
"""
import contextlib
import os
from pathlib import Path
import resource
import socket
import ssl
import subprocess
import time
import unittest

import cert_fetch as harness

PROGRAM = r'''
import http

fn answer(req: string) -> Result {
    peer = http.clientCertificate(req)?
    if peer.len == 0 { return failure("missing client certificate") }
    if http.target(req)? == "/reload" {
        update = http.reloadTLS(req)
        if !update.ok { return http.respond(req, 409, "", "kept") }
        return http.respond(req, 200, "", "reloaded")
    }
    return http.respond(req, 200, "", "accepted")
}

fn main() {
    if arg(1) == "serve" {
        http.certificateFetch(arg(2))?
        if arg(5) == "" { http.revocation(arg(3), arg(4))? }
        server = http.listenTls("127.0.0.1", 0, "server.chain", "server.key")?
        http.clientCA(server, "clients.pem")?
        if arg(5) != "" { http.revocation(arg(3), arg(4))? }
        if arg(5) == "both" { http.clientCA(server, "clients.pem")? }
        writeFile("port.new", http.port(server)?)?
        http.run(server, 4, 0, answer)?
        return
    }
    http.defaultTrust("root.pem")?
    query = http.request("GET", "https://127.0.0.1:" + arg(1) + "/")
    settings = http.version(http.options(8000, 9000, 0, 0, 0), arg(2))?
    query.options = http.identity(settings, arg(3), arg(4))?
    reply = http.response(http.send(query)?)
    print(reply.body)
}
'''

EXTRA = """
[scoped]
authorityKeyIdentifier=keyid:always
issuingDistributionPoint=critical,@users
[users]
onlyuser=TRUE
[indirect]
authorityKeyIdentifier=keyid:always
issuingDistributionPoint=critical,@all
[all]
indirectCRL=TRUE
[delta]
authorityKeyIdentifier=keyid:always
2.5.29.27=critical,DER:02:01:01
[badge]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
authorityKeyIdentifier=keyid
[evil]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
authorityInfoAccess=caIssuers;URI:{origin}/admin/revoke?serial=4,caIssuers;URI:{origin}/admin/a
[replay]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
authorityInfoAccess=caIssuers;URI:{origin}/issuer.der
"""


def setUpModule():
    unittest.addModuleCleanup(Harness.doClassCleanups)
    Harness.build()


class Harness(unittest.TestCase):
    connect = harness.Fetch.connect
    requested = harness.Fetch.requested

    @classmethod
    def build(cls):
        harness.Fetch.setUpClass.__func__(cls)
        folder = cls.folder
        config = (folder / "test.cnf").read_text() + EXTRA.format(origin=cls.origin)
        (folder / "test.cnf").write_text(config)
        for profile in ("scoped", "indirect", "delta"):
            (folder / (profile + ".cnf")).write_text(
                config.replace("crl_extensions=crl", "crl_extensions=" + profile))
        (folder / "clients.pem").write_bytes(cls.read("root.pem") + cls.read("other.pem"))
        (folder / "listen.vel").write_text(PROGRAM)
        cls.listener = folder / "listen"
        subprocess.run([harness.ROOT / "vela", "build", folder / "listen.vel", "-o", cls.listener], check=True)

    def setUp(self):
        self.http.files = dict(self.files)
        self.http.requests = []

    @classmethod
    def read(cls, name):
        return (cls.folder / name).read_bytes()

    @classmethod
    def openssl(cls, *args, config="test.cnf", data=b""):
        proc = subprocess.run(["openssl", *args], input=data, capture_output=True, timeout=15, cwd=cls.folder,
                              env=dict(os.environ, OPENSSL_CONF=config))
        if proc.returncode:
            raise RuntimeError(proc.stderr.decode(errors="replace"))
        return proc.stdout

    @classmethod
    def key(cls, name):
        cls.openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-out", name + ".key")

    @classmethod
    def issue(cls, name, ca, serial, profile, subject=None, key=None, config="test.cnf", days="2"):
        """Write name.pem. Without a CA the certificate signs itself."""
        if key is None:
            cls.key(name)
        req = ["req", "-new", "-key", (key or name) + ".key", "-subj", "/CN=" + (subject or name)]
        args = ["-set_serial", str(serial), "-days", days, "-out", name + ".pem"]
        if ca is None:
            cls.openssl(*req, "-x509", "-extensions", profile, *args, config=config)
        else:
            cls.openssl("x509", "-req", "-CA", ca + ".pem", "-CAkey", ca + ".key", "-extfile", config,
                        "-extensions", profile, *args, data=cls.openssl(*req))

    @classmethod
    def crl(cls, name, ca, *args, config="test.cnf"):
        data = cls.openssl("ca", "-batch", "-name", ca + "CA", "-gencrl", *args, config=config)
        (cls.folder / name).write_bytes(data)

    @contextlib.contextmanager
    def serving(self, fetch="", mode="off", lists="", order=""):
        ready = self.folder / "port.new"
        ready.unlink(missing_ok=True)
        with subprocess.Popen([self.listener, "serve", fetch, mode, lists, order], cwd=self.folder,
                              stderr=subprocess.DEVNULL) as proc:
            try:
                limit = time.monotonic() + 20
                while not (ready.exists() and ready.stat().st_size):
                    self.assertIsNone(proc.poll(), "the listener stopped before it published its port")
                    self.assertLess(time.monotonic(), limit)
                    time.sleep(.01)
                yield int(ready.read_text())
                self.assertIsNone(proc.poll(), "the listener stopped")
            finally:
                proc.kill()

    def quic(self, port, chain, key):
        return subprocess.run([self.listener, str(port), "HTTP/3", chain, key], cwd=self.folder,
                              capture_output=True, timeout=20)

    def ask(self, port, chain, key=None, version=ssl.TLSVersion.TLSv1_3, target="/"):
        ctx = ssl.create_default_context(cafile=str(self.folder / "root.pem"))
        ctx.minimum_version = ctx.maximum_version = version
        ctx.load_cert_chain(self.folder / chain, self.folder / ((key or chain.split(".")[0]) + ".key"))
        with socket.create_connection(("127.0.0.1", port), timeout=20) as sock:
            try:
                with ctx.wrap_socket(sock, server_hostname="localhost") as peer:
                    peer.sendall(b"GET " + target.encode() + b" HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    return peer.makefile("rb").read().partition(b"\r\n\r\n")[2]
            except (ConnectionError, ssl.SSLError):
                return b""


class Revocation(Harness):
    @classmethod
    def setUpClass(cls):
        cls.issue("badge", "root", 20, "badge")
        cls.issue("visitor", "root", 21, "badge")
        cls.issue("admin", "other", 22, "badge")
        cls.crl("clear.pem", "root")
        for name in ("plain", "badge"):
            cls.openssl("ca", "-batch", "-name", "rootCA", "-revoke", name + ".pem", "-crl_reason", "keyCompromise")
        cls.past = ("-crl_lastupdate", "20260101000000Z", "-crl_nextupdate", "20260201000000Z")
        cls.crl("current.pem", "root")
        cls.crl("stale.pem", "root", *cls.past)
        cls.crl("scoped.pem", "root", config="scoped.cnf")
        cls.crl("indirect.pem", "root", config="indirect.cnf")
        cls.crl("delta.pem", "root", config="delta.cnf")
        cls.crl("foreign.pem", "issuer")
        damaged = bytearray(cls.openssl("crl", "-in", "current.pem", "-outform", "DER"))
        damaged[-1] ^= 1
        folder = cls.folder
        (folder / "damaged.der").write_bytes(damaged)
        (folder / "truncated.der").write_bytes(damaged[:-1])
        (folder / "notalist.der").write_bytes(bytes.fromhex("30030201 01"))
        (folder / "certificate.der").write_bytes(cls.files["/issuer.der"])
        (folder / "garbage.pem").write_text(
            "-----BEGIN X509 CRL-----\nMAMCAQE=\n-----END X509 CRL-----\n")
        (folder / "both.pem").write_bytes(cls.read("plain.pem") + cls.read("root.pem"))

    def test_unusable_list_never_admits_its_issuer(self):
        # The certificate advertises no status location. Without a list for
        # its issuer, advertised mode asks for nothing.
        for local, accepted in (("", True), ("clear.pem", True), ("foreign.pem", True), ("current.pem", False),
                                ("stale.pem", False), ("scoped.pem", False), ("damaged.der", False)):
            with self.subTest(list=local):
                self.connect(accepted, "plain.pem", mode="advertised", local=local, fetch="")

    def test_unusable_list_on_a_listener(self):
        for lists in ("stale.pem", "scoped.pem", "damaged.der"):
            with self.subTest(list=lists), self.serving(mode="advertised", lists=lists) as port:
                self.assertEqual(self.ask(port, "badge.pem"), b"")
                self.assertEqual(self.ask(port, "admin.pem"), b"accepted")

    def test_policy_set_after_the_client_ca(self):
        # The listener would keep the older policy and admit revoked clients.
        for mode in ("required", "advertised"):
            with self.subTest(mode=mode):
                proc = subprocess.run([self.listener, "serve", "", mode, "current.pem", "late"], cwd=self.folder,
                                      capture_output=True, timeout=10)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn(b"set the revocation policy first", proc.stderr)
        for mode, lists, order, badge in (("advertised", "current.pem", "both", b""), ("off", "", "late", b"accepted")):
            with self.subTest(mode=mode, order=order), self.serving(mode=mode, lists=lists, order=order) as port:
                self.assertEqual(self.ask(port, "badge.pem"), badge)
                self.assertEqual(self.ask(port, "admin.pem"), b"accepted")

    def test_refusal_over_quic_is_announced(self):
        with self.serving(mode="advertised", lists="current.pem") as port:
            self.assertEqual(self.quic(port, "admin.pem", "admin.key").stdout, b"accepted\n")
            start = time.monotonic()
            refused = self.quic(port, "badge.pem", "badge.key")
            self.assertNotEqual(refused.returncode, 0)
            self.assertLess(time.monotonic() - start, 3, "the client had to wait for its own timeout")

    def test_list_expires_while_listening(self):
        for window in (5, 20, 60):
            until = int(time.time()) + window
            self.crl("short.pem", "root", "-crl_lastupdate", "20260101000000Z", "-crl_nextupdate",
                     time.strftime("%Y%m%d%H%M%SZ", time.gmtime(until)))
            with self.serving(mode="advertised", lists="short.pem") as port:
                before = [self.ask(port, name + ".pem") for name in ("badge", "visitor", "admin")]
                if time.time() >= until - 1:
                    continue
                self.assertEqual(before, [b"", b"accepted", b"accepted"])
                while time.time() < until + 2:
                    time.sleep(.1)
                after = [self.ask(port, name + ".pem") for name in ("badge", "visitor", "admin")]
                self.assertEqual(after, [b"", b"", b"accepted"])

                # An unreadable replacement changes nothing.
                (self.folder / "short.pem").write_bytes(self.read("garbage.pem"))
                self.assertEqual(self.ask(port, "admin.pem", target="/reload"), b"kept")
                self.assertEqual(self.ask(port, "badge.pem"), b"")
                (self.folder / "short.pem").write_bytes(self.read("current.pem"))
                self.assertEqual(self.ask(port, "admin.pem", target="/reload"), b"reloaded")
                limit = time.monotonic() + 10
                while self.ask(port, "visitor.pem") != b"accepted":
                    self.assertLess(time.monotonic(), limit, "reloadTLS did not install the new list")
                self.assertEqual(self.ask(port, "badge.pem"), b"")
                return
        self.fail("the machine was too busy to finish before the list expired")

    def test_useless_lists_fail_when_configured(self):
        for lists, reason in (("garbage.pem", b"X509 CRLs"), ("notalist.der", b"X509 CRLs"),
                              ("certificate.der", b"X509 CRLs"), ("truncated.der", b"X509 CRLs"),
                              ("delta.pem", b"complete CRL"), ("indirect.pem", b"complete CRL")):
            for mode in ("required", "advertised"):
                with self.subTest(list=lists, mode=mode):
                    proc = subprocess.run([self.app, "", mode, lists, "1", "root.pem", ""], cwd=self.folder,
                                          capture_output=True, timeout=10)
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertIn(reason, proc.stderr)

    def test_list_applies_to_an_exact_leaf(self):
        # A pinned leaf without its CA leaves nothing to verify a list with.
        for trust, local, accepted in (("both.pem", "clear.pem", True), ("both.pem", "current.pem", False),
                                       ("plain.pem", "clear.pem", False), ("plain.pem", "current.pem", False),
                                       ("plain.pem", "foreign.pem", True), ("plain.pem", "", True)):
            with self.subTest(trust=trust, list=local):
                self.connect(accepted, "plain.pem", mode="advertised", local=local, fetch="", trust=trust)


class Downloads(Harness):
    @classmethod
    def setUpClass(cls):
        cls.issue("evil", None, 30, "evil", subject="nobody")
        cls.issue("replay", None, 31, "replay", subject="nobody")

    def test_unknown_client_chooses_no_request(self):
        for path, mode in (("", "off"), ("/", "required"), ("/admin/", "off"), ("/issuer.der", "required")):
            with self.subTest(path=path, mode=mode), self.serving(self.origin + path, mode) as port:
                self.http.requests = []
                for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
                    self.assertEqual(self.ask(port, "evil.pem", version=version), b"")
                    self.requested()
                proc = self.quic(port, "evil.pem", "evil.key")
                self.assertNotEqual(proc.returncode, 0)
                self.requested()
                self.assertEqual(self.ask(port, "client.chain"), b"accepted")
                proc = self.quic(port, "client.chain", "client.key")
                self.assertEqual((proc.returncode, proc.stdout), (0, b"accepted\n"), proc.stderr)
                self.requested(*(["/root.crl", "/issuer.crl"] * 2 if mode == "required" else []))

    def test_listener_follows_only_the_configured_document(self):
        with self.serving(self.origin + "/issuer.der") as port:
            self.assertEqual(self.ask(port, "client.pem"), b"accepted")
            self.requested("/issuer.der")
            self.http.requests = []
            self.assertEqual(self.ask(port, "replay.pem"), b"")
            self.requested("/issuer.der")
        for fetch in ("", self.origin, self.origin + "/"):
            self.http.requests = []
            with self.subTest(fetch=fetch[len(self.origin):]), self.serving(fetch) as port:
                self.assertEqual(self.ask(port, "client.pem"), b"")
                self.requested()

    def test_client_stays_below_the_configured_path(self):
        config = (self.folder / "test.cnf").read_text()
        issuer = self.files["/issuer.der"]
        cases = (("/pki/ca/issuer.der", "/pki/", True), ("/pki/my%20ca.der", "/pki/", True),
                 ("/pki/ca/issuer.der", "/pki/ca/issuer.der", True), ("/pki/get?id=1", "/pki/get?id=1", True),
                 ("/pki/ca/issuer.der", "", True), ("/pki/ca/issuer.der", "/other/", False),
                 ("/pki/ca/issuer.der", "/pki/ca/issuer", False), ("/pki", "/pki/", False),
                 ("/pki/../admin", "/pki/", False), ("/pki/%2e%2e/admin", "/pki/", False),
                 ("/pki/..%2fadmin", "/pki/", False), ("/pki/a/..", "/pki/", False),
                 ("/pki/get?id=1", "/pki/", False), ("/pki/a;b", "/pki/", False), ("/pki/%zz", "/pki/", False),
                 ("/PKI/issuer.der", "/pki/", False))
        for i, (location, allowed, accepted) in enumerate(cases):
            with self.subTest(location=location, allowed=allowed):
                (self.folder / "place.cnf").write_text(config.replace(
                    "caIssuers;URI:" + self.origin + "/issuer.der\ncrlDistributionPoints=URI:" + self.origin +
                    "/issuer.crl\n[client]",
                    "caIssuers;URI:" + self.origin + location + "\n[client]"))
                self.issue("place", "issuer", 40 + i, "server", key="server", config="place.cnf")
                (self.folder / "place.key").write_bytes(self.read("server.key"))
                self.http.files[location] = issuer
                self.connect(accepted, "place.pem", fetch=self.origin + allowed)
                self.requested(*([location] if accepted else []))


class Paths(Harness):
    @classmethod
    def profile(cls, name, lines, names=()):
        """Write name.cnf with one extension section and its name lists."""
        text = "[req]\ndistinguished_name=dn\n[dn]\n[" + name + "]\n" + lines + "\n"
        for section, values in names:
            text += "[" + section + "]\n" + "".join(
                kind + "." + str(i) + "=" + value + "\n"
                for i, (kind, _, value) in enumerate(name.partition(":") for name in values))
        (cls.folder / (name + ".cnf")).write_text(text)
        return dict(profile=name, config=name + ".cnf")

    CA = ("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
          "subjectKeyIdentifier=none\nauthorityKeyIdentifier=none\n")
    LEAF = "basicConstraints=critical,CA:FALSE\nsubjectKeyIdentifier=none\nauthorityKeyIdentifier=none\n"

    @classmethod
    def chain(cls, name, *more):
        (cls.folder / (name + ".chain")).write_bytes(b"".join(cls.read(part + ".pem") for part in (name, *more)))

    def cost(self, chain, accepted, count=3):
        """CPU seconds that one listener spends on a few handshakes.

        TLS 1.2 sends the client's certificates in the clear, so decryption
        does not hide the cost of the path search.
        """
        start = resource.getrusage(resource.RUSAGE_CHILDREN)
        with self.serving() as port:
            for _ in range(count):
                self.assertEqual(self.ask(port, chain, version=ssl.TLSVersion.TLSv1_2),
                                 b"accepted" if accepted else b"")
        end = resource.getrusage(resource.RUSAGE_CHILDREN)
        return end.ru_utime + end.ru_stime - start.ru_utime - start.ru_stime

    def test_untrusted_chain_costs_no_more_than_a_good_one(self):
        # Every self-made CA here can issue every other one. An exhaustive
        # search tries them in many orders and none reaches a trusted anchor.
        # The honest client sends the same CAs after its own issuer.
        self.key("loop")
        for count in (0, 100):
            names = [f"DNS:host-{i:03}.example.test" for i in range(count)]
            lines = self.CA + ("subjectAltName=@names\nnameConstraints=critical,@limits" if names else "")
            loop = self.profile("loop", lines, (("names", names), ("limits", ["permitted;" + name for name in names])))
            for i in range(8):
                self.issue(f"loop{i}", None, 50 + i, key="loop", subject="loop", **loop)
            (self.folder / "loop.pem").write_bytes(self.read("loop0.pem"))
            leaf = self.profile("hostile", self.LEAF + "keyUsage=critical,digitalSignature\n"
                                "extendedKeyUsage=clientAuth\nsubjectAltName=@names",
                                (("names", names or ["DNS:host.example.test"]),))
            self.issue("hostile", "loop", 60, **leaf)
            self.chain("hostile", *(f"loop{i}" for i in range(8)))
            self.issue("honest", "issuer", 61, "badge")
            self.chain("honest", "issuer", *(f"loop{i}" for i in range(7)))
            with self.subTest(names=count):
                # A busy machine moves work between fast and slow cores.
                # Compare the cheapest of several alternating runs.
                runs = [(self.cost("honest.chain", True), self.cost("hostile.chain", False)) for _ in range(4)]
                good, bad = (min(column) for column in zip(*runs))
                self.assertLess(bad, good * 2, f"CPU {bad:.3f} s for refused chains, {good:.3f} s for good ones")

    def test_copies_of_a_trusted_name(self):
        # Self-made CAs that borrow the trusted root's name cannot use up the
        # search before the genuine path is tried, and never replace it.
        copy = self.profile("copy", self.CA)
        self.key("copy")
        for i in range(8):
            self.issue(f"copy{i}", None, 70 + i, key="copy", subject="root", **copy)
        plain = self.profile("bare", self.LEAF + "keyUsage=critical,digitalSignature\nsubjectAltName=IP:127.0.0.1")
        copies = [f"copy{i}" for i in range(8)]
        self.issue("bare", "issuer", 80, **plain)
        self.chain("bare", *copies[:7], "issuer")
        self.connect(True, "bare.chain", fetch="")
        # Eight wrong issuers of one name fill the list up to the right one.
        siblings = self.profile("sibling", self.CA)
        for i in range(9):
            self.issue(f"sibling{i}", "root", 150 + i, subject="sibling", **siblings)
        self.issue("child", "sibling8", 160, **plain)
        self.chain("child", *(f"sibling{i}" for i in range(9)))
        self.connect(True, "child.chain", fetch="")
        (self.folder / "copy.pem").write_bytes(self.read("copy0.pem"))
        self.issue("fake", "copy", 81, **plain)
        self.chain("fake", *copies)
        self.connect(False, "fake.chain", fetch="")

        # The CA's own certificate under a second key, sent before the first.
        self.issue("renewed", "root", 82, subject="issuer", **copy)
        self.chain("bare", "renewed", "issuer")
        self.connect(True, "bare.chain", fetch="")

    def test_exact_leaf_follows_the_ordinary_profile(self):
        usage = "keyUsage=critical,digitalSignature,keyEncipherment\n"
        address = "subjectAltName=IP:127.0.0.1"
        cases = (("typical", usage + address, "2", True), ("wildcard", address + ",DNS:*.example.test", "2", True),
                 ("contact", address + ",email:ops@example.test,URI:https://example.test/", "2", True),
                 ("stranger", usage + "subjectAltName=IP:127.0.0.2", "2", False),
                 ("purpose", usage + address + "\nextendedKeyUsage=clientAuth", "2", False),
                 ("unknown", usage + address + "\n1.2.3.4=critical,DER:05:00", "2", False))
        for i, (name, lines, days, accepted) in enumerate(cases):
            self.issue(name, "root", 90 + i, days=days, **self.profile(name, self.LEAF + lines))
            (self.folder / "pair.pem").write_bytes(self.read(name + ".pem") + self.read("root.pem"))
            for trust in ("root.pem", name + ".pem", "pair.pem"):
                with self.subTest(leaf=name, trust=trust):
                    self.connect(accepted, name + ".pem", trust=trust, fetch="")

        # An expired exact leaf stays refused.
        self.openssl("x509", "-req", "-CA", "root.pem", "-CAkey", "root.key", "-extfile", "typical.cnf",
                     "-extensions", "typical", "-set_serial", "99", "-not_before", "20260101000000Z",
                     "-not_after", "20260201000000Z", "-out", "expired.pem",
                     data=self.openssl("req", "-new", "-key", "typical.key", "-subj", "/CN=expired"))
        (self.folder / "expired.key").write_bytes(self.read("typical.key"))
        for trust in ("root.pem", "expired.pem"):
            with self.subTest(leaf="expired", trust=trust):
                self.connect(False, "expired.pem", trust=trust, fetch="")

        # A self-signed RSA certificate with the usual usage bits.
        self.openssl("req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "single.key",
                     "-subj", "/CN=single", "-days", "2", "-extensions", "typical", "-out", "single.pem",
                     config="typical.cnf")
        self.connect(True, "single.pem", trust="single.pem", fetch="")
        self.connect(False, "single.pem", trust="root.pem", fetch="")

    def test_many_names(self):
        def many(count, *extra):
            names = ["IP:127.0.0.1"] + [f"DNS:host-{i:04}.example.test" for i in range(count - 1 - len(extra))]
            return names + list(extra)

        cases = (("n128", many(128), True), ("n129", many(129), True), ("n512", many(512), True),
                 ("n513", many(513), False), ("twice", many(300, "DNS:HOST-0007.example.test"), False))
        for i, (name, names, accepted) in enumerate(cases):
            with self.subTest(names=name):
                lines = self.LEAF + "keyUsage=critical,digitalSignature\nsubjectAltName=@names"
                self.issue(name, "root", 110 + i, **self.profile(name, lines, (("names", names),)))
                self.connect(accepted, name + ".pem", fetch="")

    def test_many_constraints(self):
        for name, outside in (("inside", False), ("outside", True)):
            with self.subTest(names=name):
                names = [f"DNS:host-{i:04}.example.test" for i in range(300)]
                allowed = ["permitted;" + value for value in ["IP:127.0.0.0/255.0.0.0"] + names]
                limits = self.profile("limits", self.CA + "nameConstraints=critical,@trees", (("trees", allowed),))
                self.issue("limits", "root", 120, **limits)
                names.append("IP:127.0.0.1")
                if outside:
                    names.append("DNS:elsewhere.test")
                lines = self.LEAF + "keyUsage=critical,digitalSignature\nsubjectAltName=@names"
                self.issue(name, "limits", 121, **self.profile(name, lines, (("names", names),)))
                self.chain(name, "limits")
                self.connect(not outside, name + ".chain", fetch="")


if __name__ == "__main__":
    unittest.main(verbosity=2)
