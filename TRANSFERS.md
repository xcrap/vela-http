# HTTP forms, binary data and file transfers

Build a request with `http.request`, choose the body format with `kind` and
call `http.send`. The response contains the HTTP status, headers and body.
A transport or file error returns a failed `Result`. Check the status even
when `http.send` succeeds.

## Send and receive bytes

Use `http.sendBytes(q)?` for an in-memory binary response. The returned
`ByteResponse` has a numeric `status`, negotiated `version`, ordered `headers`
and an immutable `Blob` in `body`. The bytes may include NUL or invalid UTF-8.
Both buffered request and response bodies allow 16 MiB each.

To send raw bytes, leave `q.kind` and `q.body` at their defaults and pass a
`u8[]` or `Blob` to `http.submitBytes`. The job takes a snapshot before
returning and defaults to `application/octet-stream`. This example sends
four bytes to an echo endpoint and prints the reply in hexadecimal.

```vela
import http
import hex

fn main() {
    q = http.request("POST", arg(1))
    data = [0, 255, 0, 128]
    id = http.submitBytes(q, data)?
    reply = http.collectBytes(id)?
    print(reply.status)
    print(reply.version)
    print(hex.encode(reply.body))
}
```

Choose the completion call according to the response you need.

| Call | Result |
| --- | --- |
| `http.collectBytes(id)?` | A `ByteResponse` including the raw bytes. |
| `http.jobHead(id)?` | Final buffered metadata after retries and redirects. A successful call leaves the job live. A terminal failure releases it. |
| `http.waitBytes(id)?` | The response body alone as a `Blob`. Read the status with `jobHead` first if needed. |
| `http.waitInto(id, mut data)?` | A response with the number of bytes written as decimal text in `body`. A short buffer or transfer error leaves the destination unchanged. |
| `http.sendInto(q, mut data)?` | The same result in one call. |

These calls operate on buffered jobs. Final waits consume the job even on
transfer or capacity errors. Use `http.wait(id)?` for file output. A stream
has its own `http.streamHead(id)?` and incremental reads.

When a text protocol needs Base64, `http.submitBinary(q)?` queues a job for
use with `http.poll`, `http.cancel` and `http.wait`. Its ordinary wait returns
the same padded Base64 body as `http.sendBinary(q)?`. Calling `collectBytes`,
`waitBytes` or `waitInto` instead retrieves the original bytes directly.
To decode Base64 you already have, `http.decodeBlob(encoded)?` returns
an owned `Blob`. Use `http.decodeInto(encoded, mut data)?` to reuse a
buffer. Invalid input or insufficient space leaves that buffer unchanged.

## Read a stream as bytes

Use `http.readChunkBytes(id)?` for an owned `Blob` of up to 64 KiB. Each
chunk stays valid after later reads and after the job closes. An empty
blob marks the end of the stream. Call `http.wait(id)?` to finish the job.
If you need Base64, `http.readChunk(id)?` encodes one chunk at a time.
Decode each chunk separately because each can have its own padding.

All stream reads share a position, so you can switch between chunks and a
reusable buffer without losing bytes.

`http.readInto(id, mut data)?` returns the number of bytes read as a
`u64`. A nonempty buffer of any size works. The next read picks up exactly
where the previous read stopped. Only the first `n` bytes belong to this
read. Zero means the stream has ended. A terminal read failure releases the
job. To stop early, call `http.cancel(id)?`.

```vela
import http

fn main() {
    q = http.request("GET", arg(1))
    id = http.stream(q)?
    head = http.response(http.streamHead(id)?)
    if head.status != 200 {
        http.cancel(id)?
        fail("HTTP " + text(head.status))
    }
    data = heap(8192)
    total = 0
    n = http.readInto(id, mut data)?
    while n > 0 {
        total = total + n
        n = http.readInto(id, mut data)?
    }
    http.wait(id)?
    print(total)
}
```

All three protocols deliver response bytes incrementally. Streams preserve
the content encoding and allow up to 1 GiB. Keep `q.output` empty and
redirects and retries at zero. Check the result of every read and the
final `wait`. A peer can interrupt a response after the first chunk.

## URL-encoded fields

Use `http.form` to append an encoded name and value. Start with an empty
string. Fields keep their order and names can repeat. Spaces become `+`
and reserved characters and non-ASCII bytes use percent encoding.

```vela
import http

fn main() {
    q = http.request("POST", arg(1))
    q.kind = "form"
    fields = http.form("", "island", "São Miguel")?
    q.body = http.form(fields, "tag", "sea & sky")?
    reply = http.response(http.send(q)?)
    print(reply.status)
}
```

This sends `island=S%C3%A3o+Miguel&tag=sea+%26+sky` with the media type
`application/x-www-form-urlencoded`. Encoded forms can occupy up to 16 MiB.

## Multipart file upload

Use `http.field` for text and `http.file` for a file. Vela supplies the
multipart boundary and Content-Type header. Only the filename appears in
the file part. The file opens when the transfer starts.

```vela
import http

fn main() {
    q = http.request("POST", arg(1))
    q.kind = "multipart"
    parts = http.field("", "caption", "View from Pico")?
    q.body = http.file(parts, "photo", arg(2), "image/jpeg")?
    reply = http.response(http.send(q)?)
    print(reply.status)
}
```

Build the part description locally. It contains paths that grant the
request access to files. Never accept a whole description or a file path
from an untrusted source. Pass external text as the value argument of
`http.field`. Values may contain newlines. Names and filenames must be
nonempty and free of control characters, double quotes and backslashes.
Use a media type such as `application/octet-stream` without parameters.

Each request can contain up to 64 parts. The names and media types each
have a 255-byte limit. The complete description, including the text fields,
file paths and framing, can occupy up to 16 MiB.

## Raw binary transfers

Set `kind` to `"upload"` and supply the input file path in `body` to send
the file directly. Its default media type is `application/octet-stream`.
Use `http.sendBinary` if the server might echo binary data in the upload
response. It exposes that response body as Base64.
Set `output` to a trusted local path to stream a response to disk.

```vela
import http

fn main() {
    upload = http.request("PUT", arg(1))
    upload.kind = "upload"
    upload.body = arg(2)
    sent = http.response(http.sendBinary(upload)?)
    if sent.status < 200 || sent.status >= 300 {
        fail("upload failed with HTTP " + text(sent.status))
    }

    download = http.request("GET", arg(1))
    download.output = arg(3)
    received = http.response(http.send(download)?)
    if received.status < 200 || received.status >= 300 {
        fail("download failed with HTTP " + text(received.status))
    }
}
```

Upload files must be regular files. Keep them unchanged until the request
completes. The client opens each file at submission and reads it in
blocks of up to 64 KiB. Retries restart at the beginning and check the
original file metadata. A raw upload or an entire multipart body,
including its boundaries and fields, can occupy up to 1 GiB per attempt.

On HTTP/1.1, HTTP/2 and HTTP/3, downloads write incoming chunks to disk
and allow up to 1 GiB per response. For ordinary downloads the client
requests identity encoding by default. If the server sends gzip anyway,
automatic decoding requires both the encoded and decoded bodies to fit
within 16 MiB. Binary data stays out of Vela strings.

File output is incompatible with HEAD, `http.stream` and `http.sendBinary`.
For a download, the response body string is empty. The client writes a
private temporary file in the destination directory and atomically renames
it into place when `http.wait` confirms a complete 2xx response.
`http.send` performs this wait for you. A completed `poll` still leaves
the destination untouched. If another writer changes the destination
before publication, the wait fails. A successful empty response
creates an empty file. On an HTTP error, partial transfer or local write
failure the previous file remains intact. Use a directory you control.
The client rejects a symbolic link at the final upload or download path.
A process killed during a transfer may leave a temporary file named
`<destination>.tmp.<number>.<number>` in the destination directory.

## Resume a download with a strong ETag

Use `http.resume` only when you already have a trusted prefix of the same
resource and its **strong ETag**, including the double quotes. For example,
an earlier GET with `Range: bytes=0-65535` and `Accept-Encoding: identity`
can save the first 64 KiB. Check its 206 status, byte range and identity
encoding, then retain `http.findHeader(reply.headers, "ETag")?` alongside
the file. A 200 already supplies the full representation. Failed downloads
discard temporary bytes, so they cannot create a resumable prefix.

```vela
import http

fn main() {
    q = http.request("GET", arg(1))
    q.output = arg(2)
    q.options = http.resume(q.options, arg(3))?
    reply = http.response(http.send(q)?)
    if reply.status != 200 && reply.status != 206 {
        fail("Download failed with HTTP " + text(reply.status))
    }
    print(reply.status)
}
```

Pass the URL, existing file and quoted ETag as arguments. The prefix must
be a regular, nonempty file smaller than 1 GiB. Keep it unchanged until
the wait finishes. The client controls Range, If-Range and Accept-Encoding.
Leave the request body empty. Redirects are disabled for resume.

- A 206 must supply exactly one matching strong ETag and one Content-Range
  extending the prefix through the last byte. The total must fit in 1 GiB.
  At wait, the client combines the verified suffix and existing prefix in
  the private temporary file and atomically publishes the result.
- A 200 replaces the prefix with the complete new representation. An
  encoded, inconsistent or truncated reply fails without replacing it.
  A 416 leaves the existing file intact and returns its HTTP status.
- Without resume, an explicit Range request writes only the returned bytes.
  A file download rejects an unsolicited 206.

## Select a protocol, proxy and TLS identity

Compose these settings on `q.options` after choosing timeouts. Omit settings
for the default HTTP/1.1 behavior. `http.supportsVersion(name)` checks
which protocol names Vela accepts.

```vela
import http

fn main() {
    q = http.request("GET", arg(1))
    q.options = http.options(2000, 10000, 0, 0, 100)
    q.options = http.version(q.options, "HTTP/2")?
    q.options = http.trust(q.options, arg(2))?
    q.options = http.identity(q.options, arg(3), arg(4))?
    raw = http.send(q)?
    print(http.responseVersion(raw))
    print(http.statusCode(raw))
}
```

This example expects an HTTPS URL, a CA bundle, a client certificate and
its matching private key. Use trusted PEM files and an unencrypted key.
By default Vela builds the server's certificate chain using the system
CA bundle and the intermediates supplied by the peer. Use `trust` or
`http.defaultTrust(path)?` to replace the roots with your own trusted CAs
or an exact leaf. Use `identity` for client authentication. The identity
file should include the leaf followed by any intermediate certificates.
Set the [certificate policy](README.md#certificate-downloads-and-revocation) before submitting a transfer.
HTTPS verifies the certificate and hostname on a full handshake. An HTTPS
proxy uses the same trust bundle but verifies its own hostname separately.
Client identities are sent only to authenticated HTTPS origins. The
cookie session binds to its first trust and identity files, including the
default configuration. Use a separate session when changing identity, or
finish its jobs and call `http.clearCookies` before reusing it.

- `http.version(options, name)?` accepts `"HTTP/1.1"`, `"HTTP/2"` or
  `"HTTP/3"`. A mismatch fails the transfer. With no version selected,
  `http.responseVersion(raw)` still reports the negotiated protocol,
  including HTTP/1.0 where applicable. Cleartext HTTP/2 uses prior knowledge.
  HTTP/3 requires direct HTTPS and UDP connectivity.
- `http.proxy(options, url, tunnel)?` uses an explicit HTTP or HTTPS proxy
  even for loopback. Supply only its scheme, host and optional port.
  Credentials in the URL are rejected. Set `tunnel` to `true` for CONNECT
  even to a plaintext origin. HTTPS origins already use a tunnel. CONNECT
  response fields stay separate from the origin's headers. An empty proxy
  URL with `false` disables proxies for the request.

### Use HTTP/3

Run [protocol.vel](examples/protocol.vel) without arguments to check
HTTP/3 support. To send a GET to the example server, supply its URL,
the exact protocol and a trusted certificate file.

```sh
./vela run packages/vela-http/examples/protocol.vel
./vela run packages/vela-http/examples/protocol.vel -- https://localhost:18443/ HTTP/3 /path/to/ca.pem
```

The example prints the negotiated version, response status and text body.
The loopback tests check transfers and client multiplexing. They hold back
responses until 32 requests arrive on the same connection, then repeat
with a peer allowing only two streams at once. The HTTP/3 peer needs
Python with aioquic and pylsqpack.

```sh
python3 packages/vela-http/tests/transfer.py
python3 packages/vela-http/tests/client_ops.py
python3 packages/vela-http/tests/host_client.py
python3 packages/vela-http/tests/h2_increment.py
python3 packages/vela-http/tests/h3_reuse.py
```

## Check interoperability under concurrent requests

The loopback suite uses curl and a temporary CA to check the protocol on
both ends, binary downloads, conditional GET and HEAD, and single byte ranges
over HTTP/1.1, HTTP/2 and HTTP/3. It needs OpenSSL and curl with TLS
and HTTP/2. Testing HTTP/3 requires curl with HTTP/3. To verify multiplexing,
two handlers must enter together to open a pipe, and all four requests must
share one client port. When available, `--parallel-max-host` limits curl
to one connection per host. The port check runs on older curl too.

```sh
python3 packages/vela-http/tests/interop.py
VELA_HTTP_CLIENTS=6 VELA_HTTP_ROUNDS=5 python3 packages/vela-http/tests/interop.py
```

Each client sends four parallel requests per round and protocol. Choose
1–8 clients and 1–100 rounds. Defaults are three clients and two rounds.
The checks assert response contents and status codes without measuring speed.
