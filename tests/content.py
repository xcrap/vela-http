"""Verify Vela's file/conditional and encoding selection against independent decoders."""
from pathlib import Path
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime, formatdate
import ctypes
import gzip
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.path = [p for p in sys.path if Path(p).resolve() != Path(__file__).parent.resolve()]
import http.client

ROOT = Path(__file__).resolve().parents[3]
TEXT = "São Miguel / Vela HTTP 🌊\n".encode() * 200
SOURCE = r'''
import http

fn main() {
    server = http.listen("", 0)?
    data = readFile(arg(3))?
    writeFile(arg(1), http.port(server)?)?
    running = true
    while running {
        req = http.accept(server)?
        path = http.target(req)?
        if path == "/stop" {
            http.respond(req, 204, "", "")?
            running = false
        } else if path == "/date" {
            seconds = http.header(req, "Seconds")?
            value = http.assetDate(http.rangeNumber(seconds, 0, seconds.len)?)
            if value.ok {
                http.respond(req, 200, "", value.value)?
            } else {
                http.respond(req, 400, "", value.error)?
            }
        } else if path == "/compressed" {
            http.respondCompressed(req, 200, "Content-Type: text/plain", data)?
        } else if path == "/unsafe" {
            http.serveFile(req, arg(4), "text/plain")?
        } else {
            http.serveFile(req, arg(2), "application/octet-stream")?
        }
    }
    http.shutdown(server)?
}
'''

class Content(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        d = Path(temp.name)
        cls.raw = bytes(range(256)) * 8200
        cls.asset = d/'asset'
        cls.asset.write_bytes(cls.raw)
        (d/'link').symlink_to('asset')
        (d/'text').write_bytes(TEXT)
        (d/'server.vel').write_text(SOURCE)
        subprocess.run(['./vela', 'build', d/'server.vel', '-o', d/'server'], cwd=ROOT, check=True)
        cls.proc = subprocess.Popen([d/'server',d/'port',d/'asset',d/'text',d/'link'])
        cls.addClassCleanup(cls.stop)
        for _ in range(500):
            if (d/'port').exists() and (d/'port').read_text():
                cls.port = int((d/'port').read_text())
                return
            time.sleep(.01)
        raise RuntimeError("no content listener")

    @classmethod
    def stop(cls):
        try:
            if hasattr(cls, 'port'):
                cls.get('/stop')
                if cls.proc.wait(timeout=5) != 0:
                    raise RuntimeError('failed to stop')
        finally:
            if cls.proc.poll() is None:
                cls.proc.kill()
                cls.proc.wait()

    @classmethod
    def get(cls, path='/', method='GET', **headers):
        conn = http.client.HTTPConnection('127.0.0.1', cls.port, timeout=5)
        try:
            conn.request(method, path, headers=headers)
            reply = conn.getresponse()
            return reply.status, reply.headers, reply.read()
        finally:
            conn.close()

    def test_fixed_ranges(self):
        for spec, a, b in [('bytes=-3', -3, None), ('bytes=4-9', 4, 10),
                           ('BYTES=20-', 20, None), ('bytes=24-9000000', 24, None)]:
            code, headers, data = self.get(Range=spec)
            self.assertEqual(code, 206)
            self.assertEqual(data, self.raw[a:b])
            self.assertIn('Content-Range', headers)
        for spec in ['bytes=9999999-', 'bytes=-0']:
            status, h, body = self.get(Range=spec)
            self.assertEqual(status, 416)
            self.assertEqual(h['Content-Range'], 'bytes */'+str(len(self.raw)))
            self.assertFalse(body)
        for spec in ['bytes=2-1','bytes=2-4,9-20','bytes=18446744073709551616-', 'bytes=a-1']:
            self.assertEqual(self.get(Range=spec)[2], self.raw)

    def test_non_text_request_fields(self):
        for path in ('/', '/compressed'):
            with self.subTest(path=path):
                # An undecodable field should yield an HTTP response, even
                # when the handler normally propagates helper errors.
                status, _, body = self.get(path, **{'X-Name': b'\xff'})
                self.assertEqual((status, body), (400, b''))
        self.assertEqual(self.get(method='HEAD')[0], 200)

    def test_repeated_preconditions_and_range(self):
        tag = self.get(method='HEAD')[1]['ETag']
        # http.client emits separate lines for the differently cased keys.
        for key, candidate, status in [('If-Match', tag, 200),
                                       ('If-None-Match', 'W/' + tag, 304)]:
            with self.subTest(field=key):
                fields = {key: '"old,tag"', key.upper(): candidate}
                self.assertEqual(self.get(method='HEAD', **fields)[0], status)
        status, headers, body = self.get(Range='bytes=1-3', RANGE='bytes=5-6')
        self.assertEqual(status, 200)
        self.assertNotIn('Content-Range', headers)
        self.assertEqual(body, self.raw)

    def test_repeated_accept_encoding(self):
        # The second field permits identity even with every codec absent.
        fields = {'Accept-Encoding': '*;q=0', 'ACCEPT-ENCODING': 'identity'}
        status, _, body = self.get('/compressed', **fields)
        self.assertEqual((status, body), (200, TEXT))
        if self.encode('gzip')[1].get('Content-Encoding') == 'gzip':
            fields = {'Accept-Encoding': 'identity;q=0', 'accept-encoding': 'gzip'}
            status, headers, body = self.get('/compressed', **fields)
            self.assertEqual((status, headers['Content-Encoding']), (200, 'gzip'))
            self.assertEqual(gzip.decompress(body), TEXT)

    def test_conditional_and_methods(self):
        status, h, body = self.get(method='HEAD')
        self.assertEqual((status, body), (200, b''))
        self.assertEqual(int(h['Content-Length']), len(self.raw))
        tag = h['ETag']
        for field in [{'If-None-Match':'"another", W/'+tag}, {'If-None-Match':'*'},
                      {'If-Modified-Since': h['Last-Modified']}]:
            self.assertEqual(self.get(**field)[0], 304)
        self.assertEqual(self.get(**{'If-Match':'"stale"'})[0], 412)
        self.assertEqual(self.get(**{'If-Range':'"older"', 'Range':'bytes=1-2'})[0],200)
        self.assertEqual(self.get(**{'If-Range':tag, 'Range':'bytes=1-2'})[2],b'\x01\x02')
        self.assertEqual(self.get(method='POST')[0],405)
        self.assertEqual(self.get('/unsafe')[0],404)

    def test_exact_validators(self):
        stat = self.asset.stat()
        fields = (stat.st_dev, stat.st_ino, stat.st_size,
                  *divmod(stat.st_mtime_ns, 10**9), *divmod(stat.st_ctime_ns, 10**9))
        expected = '"' + '-'.join(f'{n % 2**64:x}' for n in fields) + '"'
        status, headers, _ = self.get(method='HEAD')
        self.assertEqual(status, 200)
        self.assertEqual(headers['ETag'], expected)
        self.assertEqual(headers['Last-Modified'], formatdate(fields[3], usegmt=True))

    def test_calendar_boundaries(self):
        # Exercise the full HTTP calendar independently of filesystem date limits.
        epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
        for year, month, day in [(1601, 1, 1), (1700, 3, 1), (1900, 3, 1),
                                 (1970, 1, 1), (2000, 2, 29), (2001, 1, 1),
                                 (2100, 3, 1), (2401, 1, 1), (9999, 12, 31)]:
            midnight = datetime(year, month, day, tzinfo=timezone.utc)
            for offset in (-1, 0, 3723, 86399):
                seconds = (midnight - epoch).days * 86400 + offset
                with self.subTest(seconds=seconds):
                    status, _, text = self.get('/date', Seconds=str(seconds % 2**64))
                    if year == 1601 and offset < 0:
                        self.assertEqual(status, 400)
                    else:
                        value = midnight + timedelta(seconds=offset)
                        self.assertEqual((status, text.decode()), (200, format_datetime(value, usegmt=True)))
        self.assertEqual(self.get('/date', Seconds='253402300800')[0], 400)

    def test_date_preconditions(self):
        old = 'Sun, 06 Nov 1994 08:49:37 GMT'
        future = 'Thu, 01 Jan 2099 00:00:00 GMT'
        _, h, _ = self.get(method='HEAD')
        for field, stamp, expected in [
            ('If-Modified-Since', future, 304), ('If-Modified-Since', old, 200),
            ('If-Unmodified-Since', old, 412), ('If-Unmodified-Since', future, 200),
            ('If-Unmodified-Since', h['Last-Modified'], 200),
            ('If-Modified-Since', 'Thu, 29 Feb 2100 00:00:00 GMT', 200),
            ('If-Unmodified-Since', 'Sun, 00 Nov 1994 08:49:37 GMT', 200),
            ('If-Modified-Since', 'malformed', 200),
        ]:
            with self.subTest(field=field, stamp=stamp):
                self.assertEqual(self.get(method='HEAD', **{field: stamp})[0], expected)
        self.assertEqual(self.get(method='HEAD', **{
            'If-Match': h['ETag'], 'If-Unmodified-Since': old})[0], 200)
        self.assertEqual(self.get(method='HEAD', **{
            'If-None-Match': '"stale"', 'If-Modified-Since': future})[0], 200)

    def encode(self, offer, verb='GET'):
        return self.get('/compressed', verb, **{'Accept-Encoding':offer})

    def test_compression(self):
        code, h, data = self.encode('gzip')
        if h.get('Content-Encoding') != 'gzip':
            self.skipTest("zlib unavailable")
        self.assertEqual(code, 200)
        self.assertEqual(gzip.decompress(data), TEXT)
        self.assertEqual(h['Vary'], 'Accept-Encoding')
        self.assertEqual(self.encode('gzip', 'HEAD')[1]['Content-Length'], str(len(data)))
        self.assertEqual(self.encode('br;q=0, Gzip; Q=0.8, identity;q=0.2')[1]['Content-Encoding'], 'gzip')
        self.assertEqual(self.encode('gzip;q=0.1, identity;q=1')[2], TEXT)
        self.assertEqual(self.encode('gzip;q=0, *;q=0')[0], 406)
        self.assertEqual(self.encode('gzip;q=invalid')[2], TEXT)

    def test_optional_codecs(self):
        for coding, name, fun in [('br','brotli','BrotliDecoderDecompress'), ('zstd','zstd','ZSTD_decompress')]:
            with self.subTest(coding=coding):
                code, h, data = self.encode(coding)
                if h.get('Content-Encoding') != coding:
                    self.assertEqual(data, TEXT)
                    self.skipTest(coding+' encoder unavailable')
                self.assertEqual(code, 200)
                lib = 'libbrotlidec' if name == 'brotli' else 'libzstd'
                file = ('/opt/homebrew/opt/'+name+'/lib/'+lib+'.dylib' if sys.platform == 'darwin'
                        else lib+'.so.1')
                decoder = getattr(ctypes.CDLL(file),fun)
                output = ctypes.create_string_buffer(len(TEXT))
                n = ctypes.c_size_t(len(output))
                if coding == 'br':
                    self.assertEqual(decoder(ctypes.c_size_t(len(data)), data, ctypes.byref(n), output),1)
                    self.assertEqual(n.value, len(TEXT))
                else:
                    decoder.restype = ctypes.c_size_t
                    self.assertEqual(decoder(output,n,data,ctypes.c_size_t(len(data))), len(TEXT))
                self.assertEqual(output.raw, TEXT)

    def test_curl_interop(self):
        curl = shutil.which('curl')
        if not curl:
            self.skipTest('curl missing')
        body = subprocess.check_output([curl,'--disable','--noproxy','*','--compressed',
            '--max-time','5','-fsS',f'http://127.0.0.1:{self.port}/compressed'])
        self.assertEqual(body, TEXT)

if __name__ == '__main__':
    unittest.main(verbosity=2)
