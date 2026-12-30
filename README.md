# Vela HTTP

## Workspace checkout

This repository is pinned at `packages/vela-http` in the [Vela workspace](https://github.com/xcrap/vela). Build and test from the workspace root so the compiler and shared fixtures match.

```sh
git clone --recurse-submodules https://github.com/xcrap/vela.git
cd vela
git -C packages/vela-http switch main
```

The workspace pins a specific HTTP commit. For the features documented here,
including `wsDialVersion`, use vela-http `d9d6441` or later. If the
package is missing, initialize it with
`git submodule update --init -- packages/vela-http`.

In an existing checkout, save any package edits first. From the workspace
root, update the HTTP package with

```sh
git -C packages/vela-http switch main
git -C packages/vela-http pull --ff-only origin main
```

The workspace can show `packages/vela-http` as modified when the package
is ahead of its pin. Running `git submodule update` can restore the older
revision.

[Website](https://xcrap.github.io/vela/http/) · [Documentation](https://xcrap.github.io/vela/docs/http/) · [Runnable examples](examples/)

The client, servers, TLS, QUIC, WebSockets and compression codecs are
written in Vela. The same `import http` works on Apple Silicon, GNU/Linux
ARM64 and x86-64, and freestanding Linux ARM64. There is no HTTP archive to install,
no native manifest and no external HTTP or crypto library.

On Linux, build a **native hosted executable** with the ordinary command.

```sh
mkdir -p .build/http
./vela build packages/vela-http/examples/secure.vel -o .build/http/secure
```

On Linux ARM64 and x86-64, an `import http` in the entry file, a sibling
module or a project-local package selects the native Vela compiler, package
loader and linker. The launcher follows transitive imports. Add
`--no-foreign` immediately after the source path to reject native library
dependencies.

The first build checks the pinned seed for the host and rebuilds the tools.
Run `./vela bootstrap-core` to repeat the bootstrap and `./vela test --self-hosted`
to check the compiler, runtime and hosted HTTP path. Native builds use Linux
shell utilities and require no C or Rust toolchain, emulator, system assembler
or external linker. The resulting static PIE uses a small assembly kernel
interface. It has no dynamic loader or linked libraries.

Set `VELA_DRIVER=self-hosted` on Linux to require the self-hosted tools.
See the [Linux guide](https://github.com/xcrap/vela/blob/main/docs/linux.md)
for supported operations, memory limits and explicit native links.
On Linux, specifying `--target aarch64-linux-gnu` also uses the self-hosted
path for ordinary HTTP builds. On an x86-64 Linux host this cross-build
requires `qemu-aarch64` to execute the ARM64 tools. The dependency
description above applies to ordinary Linux HTTP builds. macOS uses
system libraries.
For a fixed-address static executable, add `--target aarch64-linux-freestanding`.
See [freestanding HTTP](FREESTANDING.md) for lower-level buffer APIs.

**TLS and QUIC are experimental and have no independent security audit.**
HTTPS and WSS look for a system CA bundle on the first connection. Vela
builds a path from the leaf through the peer's intermediate certificates
to a local trust anchor. It checks signatures, validity dates, CA constraints,
key usage and the DNS or IP subject alternative name.

For a private service, use `http.defaultTrust(path)?` or set
`q.options = http.trust(q.options, path)?`. A private file replaces system
trust for that worker or request. It can contain an exact leaf or trusted
CAs. Use `http.defaultTrust("")?` to disable implicit trust and
`http.systemTrust()?` to reload the system bundle.

The loader reads regular PEM or DER files, including
`/etc/ssl/certs/ca-certificates.crt` and `/etc/ssl/cert.pem`. It accepts
up to 512 certificates in 1 MiB. Vela reads files on macOS and leaves the Keychain untouched. A missing trust
source fails the connection. Vela verifies Ed25519, P-256, P-384 and
2048–4096-bit RSA with the rsaEncryption identifier. RSA signatures
use SHA-256, SHA-384 or SHA-512. TLS 1.3 uses RSA-PSS for CertificateVerify.
Over TCP, outbound HTTPS and WSS negotiate TLS 1.3 or 1.2. HTTP/3 uses
QUIC with TLS 1.3.
The client offers X25519, P-256 and P-384. For TLS 1.3 it sends X25519 first
and accepts one HelloRetryRequest for a cookie, a different offered group
or both. TLS 1.3 over TCP supports AES-128-GCM and ChaCha20-Poly1305
with SHA-256. TLS 1.2 requires extended master secret and secure negotiation.
The client checks the certificate path, hostname and handshake signatures
for both versions. It requires the requested HTTP
version and reports a negotiation failure if the peer cannot provide it.
Local signing identities support Ed25519, P-256, P-384 and RSA. Chain building
uses exact DER issuer names, at most eight intermediate CAs and a budget of
32 candidate issuers. Vela checks DNS, IP and URI host constraints along the
path. Unsupported constraints and unknown critical extensions fail validation. See [certificate path tests](tests/certificate_paths.py) for examples.

## Certificate downloads and revocation

Certificate downloads and revocation checks start disabled. To fetch a
missing intermediate automatically, call `http.certificateFetch("public")?`
before opening the connection. Vela tries local paths first, then reads
HTTP caIssuers locations from Authority Information Access (AIA). The
response can hold a DER certificate or a certs-only CMS bundle, up to
16 KiB. Downloaded certificates can only extend a path to a root you
already trust.

The public setting allows public IPv4 destinations on port 80. For a private
CA, use an exact numeric origin such as
`http.certificateFetch("http://127.0.0.1:8080")?` instead. This limits
requests to that one IP and port. Add a path to limit certificate downloads
to one document, or to one directory if the path ends in a slash. Use `http.certificateFetch("")?` to stop
network lookups. Each lookup uses a fresh connection, without redirects,
cookies, proxy settings or credentials. The CA service can observe the
request. The shared five-second fetch budget also respects the client
deadline. The path builder allows four issuer requests and twelve status
requests in total.

Call `http.revocation("required", "")?` to require current signed evidence
for each certificate below the trust anchor. With downloads enabled, Vela
tries a complete certificate revocation list (CRL) from the distribution
points, then an OCSP responder. A revoked certificate or missing evidence
fails the connection. Use a CA trust store with this setting so that the
issuer is available to verify the evidence. The `"advertised"` mode
requires evidence only where the certificate advertises CRL or OCSP
locations, or where you configured a CRL of the same issuer. Use `http.revocation("off", "")?` to disable checking.

For offline validation use `http.revocation("required", "lists.pem")?`.
The file can hold up to 32 PEM or concatenated DER CRLs in 1 MiB.
Vela checks local lists first. A direct CRL must cover all reasons. For a
list scoped to a distribution point, its URI and certificate class must
match the certificate. An expired list counts as missing evidence.
OCSP requests start with a SHA-256 CertID over HTTP POST. If the
responder returns `malformedRequest`, Vela can retry once with SHA-1
for the identifier only, within the same budget. The signature checks
stay the same. A response needs a current nextUpdate and a signature
from the issuer or one authorized
responder it certified directly. A delegated signer needs digitalSignature
usage, the OCSP Signing purpose and the OCSP no-check extension. The
client checks both signatures. HTTPS and LDAP fetches, delta CRLs and
OCSP stapling are outside this profile. Set the policy before
queueing work. Each job retains its original settings.

## Hosted API

`import http` provides a native HTTP client, HTTP/1, HTTP/2 and HTTP/3
servers, TLS and WebSockets on Apple Silicon and [Linux ARM64 and x86-64](https://github.com/xcrap/vela/blob/main/docs/linux.md).

The [preview server](src/preview.vel) uses Vela sockets. Vela also
[reads fragmented HTTP/1 requests and writes replies](src/direct.vel),
[checks concurrent requests, body lengths and worker limits](src/streams.vel)
and [handles WebSocket handshakes, frames and send queues](src/websocket.vel).
The [client](src/client.vel) checks response framing and decides when to
retry, redirect, resume or publish a download. [Multipart encoding](src/multipart.vel)
and [Base64](src/base64.vel) are written in Vela.

The [client transport](src/host_client.vel) and [concurrent server](src/host_run.vel)
use Vela modules for [TLS](pure/tls.vel), [HTTP/2](pure/h2.vel),
[QUIC](pure/quic.vel) and [HTTP/3](pure/h3.vel). All three HTTP versions
support [`Expect: 100-continue` for uploads](CONCURRENT.md#waiting-for-an-upload).
The QUIC listener supports IPv4 and IPv6, validates changed paths and
negotiates dynamic QPACK. It accepts up to 32 concurrent request streams per
connection. As streams finish, the peer can open more.
The [server guide](CONCURRENT.md) covers automatic QUIC key updates,
optional Retry and single-use 0-RTT tickets.

- [File transfers and forms](TRANSFERS.md) covers raw bytes, resumable
  downloads, multipart uploads, proxies, TLS identities and protocol selection.
- [Concurrent servers](CONCURRENT.md) covers TLS, HTTP/2, HTTP/3, parallel
  handlers, streaming uploads, mutual TLS, rotation, metrics and shutdown.
  See [secure.vel](examples/secure.vel) and [early.vel](examples/early.vel).
- [Direct HTTP/1 server](SERVER.md) covers manual dispatch, connection limits,
  keep-alive, chunked requests, trailers and streaming responses.
- [Content and logs](CONTENT.md) covers static files, ranges, caching,
  gzip, Brotli, Zstandard, server-sent events and JSON access logs.
- [WebSockets](WEBSOCKET.md) covers compression, subprotocols and binary
  frames. Use `http.wsDial` for HTTP/1.1 or
  [`http.wsDialVersion`](WEBSOCKET.md#extended-connect-over-http2-and-http3)
  for HTTP/2 or HTTP/3. Each outbound tunnel has its own connection.
  Concurrent servers can share one connection across tunnels and HTTP requests.

## Try it locally

From the repository root, start the [one-request server](examples/server.vel)
and then run the [client](examples/client.vel) in a second terminal within
30 seconds. Both programs run as native Vela executables.

```sh
./vela run packages/vela-http/examples/server.vel
./vela run packages/vela-http/examples/client.vel
```

The client sends JSON with PATCH. The server validates the field and the
client prints `Hello, São Miguel`. The two programs use IPv4 loopback on
port 8080. The optional argument to the server is a local file where it
writes the URL of an ephemeral port. Supply that URL to the client.

## Make a request

```vela
import http

fn main() {
    q = http.request("GET", arg(1))
    q.headers = http.addHeader("", "Accept", "application/json")?
    q.options = http.options(2000, 10000, 2, 1, 150)
    reply = http.response(http.send(q)?)
    print(reply.status)
    print(reply.body)
    typeHeader = http.findHeader(reply.headers, "Content-Type")
    if typeHeader.ok { print(typeHeader.value) }
}
```

A request is an ordinary copyable record. Choose a trusted HTTP or HTTPS
URL. The resolver checks local host entries first. DNS queries use IPv4
resolvers and try AAAA after an A response with no address. Certificate
and hostname verification are enabled. URL credentials
are rejected. The client can contact other local services. Do not pass an
unchecked user-supplied URL to it.

| Request field | Meaning |
| --- | --- |
| `method` | Case-sensitive method token up to 32 bytes, including GET, HEAD, POST, PUT, PATCH, DELETE and OPTIONS. Use `http.proxy` for a proxy tunnel or [`http.wsDialVersion`](WEBSOCKET.md#extended-connect-over-http2-and-http3) for WebSockets over HTTP/2 or HTTP/3. |
| `url` | Explicit HTTP or HTTPS URL, up to 64 KiB. Use `http.form` to build query parameters. |
| `headers` | CRLF-separated request fields. Empty by default. |
| `kind` | `"text"` by default, or `"json"`, `"form"`, `"base64"`, `"multipart"` or `"upload"`. |
| `body` | The data to send, a multipart description or a trusted upload path. HEAD takes no body. |
| `options` | Start with `http.options` and add protocol, proxy, CA, identity or resume settings. |
| `session` | Optional in-memory cookie session ID. |
| `output` | Optional path for an atomic download, published by a successful wait on a 2xx response. |

`http.send(q)` returns a text `Result`. Network, validation or local I/O
failures yield `.ok == false` and an `.error` message. All final HTTP
statuses, including 4xx and 5xx, produce a successful result if the response
is valid. Use `http.response(result.value)` or `http.response(http.send(q)?)`
to obtain a record with numeric `status`, ordered `headers` and `body`.
The opaque response text owns the data. No handle needs closing. The
individual accessors `http.statusCode(raw)`, `http.responseHeaders(raw)`
and `http.responseBody(raw)` avoid extracting fields you do not need.
Read the negotiated version with `http.responseVersion(raw)`. Use
[`http.version`](TRANSFERS.md#select-a-protocol-proxy-and-tls-identity)
to require a specific HTTP version.

Use `q.kind = "json"` with a complete JSON document in `q.body`. The
client checks it before sending. `http.postJson(url, document)` is the POST
shortcut with the same response format. Use `import json` to build string
values with `json.quote` or read response fields with `json.getString`.

Build dynamic headers with `http.addHeader(list, name, value)?`. Use
`http.basic(list, user, password)?` or `http.bearer(list, token)?` to add
Authorization. Pass credentials only to trusted HTTPS endpoints. Header
names are case-insensitive. `http.findHeader(list, name)` returns the first
match and fails for an absent field. Header lists retain duplicate fields.
The client manages Host, message framing and connection headers. Request
headers allow up to 128 fields and 64 KiB. Response headers allow 64 KiB
and must be NUL-free UTF-8. Interim headers and response trailers are
excluded from the final list.

Ordinary buffered responses support automatic gzip decompression. The original headers describe the encoded transfer. Buffered
request and response bodies each allow 16 MiB. Text must be NUL-free UTF-8.
Use [`http.sendBytes(q)?`](TRANSFERS.md#send-and-receive-bytes) for
a response with a raw `Blob` body, or queue `http.submitBytes(q, data)?`
to send a buffer and `http.collectBytes(id)?` to collect the response.
For a text representation, `http.responseBody(http.sendBinary(q)?)` gives
you the response body as padded Base64. Use `http.encodeBytes(buffer)?`
with `q.kind = "base64"` to send
binary data. `http.decodeBlob(encoded)?` returns an owned `Blob`, including
any embedded zero bytes. `http.decodeInto(encoded, mut buffer)?` returns the number of
bytes written as decimal text. An invalid encoding or a short buffer leaves
the destination unchanged. `http.encode(text)?` and `http.decode(encoded)?`
work with text. See [file transfers](TRANSFERS.md) for bodies up to 1 GiB.

## Timeouts and redirects

`http.options(connectMs, timeoutMs, redirects, retries, backoffMs)` defaults
to `http.options(3000, 10000, 0, 0, 100)`. Connect time is 1–300000 ms.
The total deadline is 1–3600000 ms from submission through all attempts,
including time spent waiting for the application to drive the pool.
The next poll or wait expires overdue queued requests and unfinished
downloads. A terminal upload failure releases open files and replay buffers.
Consume the result or cancel the request to release its handle.

- Allow up to ten same-origin redirects. With no remaining allowance, the
  client returns the 3xx response. An attempted cross-origin redirect fails.
  A 303 switches to GET except for HEAD. POST also switches on 301 or 302.
  A 307 or 308 preserves the method and may resend a body.
- Allow up to five retries on transient connection errors or HTTP 408,
  429, 500, 502, 503 and 504. The initial delay is 0–60000 ms and doubles
  for each retry. Only GET, HEAD, PUT, DELETE and OPTIONS are retried.
  A single `Retry-After` value of 0–60 seconds sets a minimum delay.
  If the value is repeated, malformed, a date or over 60 seconds, the
  client returns the original response. It also keeps a completed response
  when the next retry would reach or exceed the request deadline.
  Use retries only when resending the operation is appropriate.

The client rejects unexpected 101 protocol switches, duplicate Content-Length
and conflicting Content-Length and Transfer-Encoding before exposing the
response or publishing a download. Use the WebSocket API for upgrades.

## Concurrent transfers and sessions

```vela
import http

fn main() {
    q = http.request("GET", arg(1))
    q.options = http.version(http.options(2000, 10000, 0, 0, 0), "HTTP/2")?
    q.session = http.session()?
    a = http.submit(q)?
    q.url = arg(2)
    b = http.submit(q)?
    first = http.wait(a)
    second = http.wait(b)
    http.closeSession(q.session)?
    if first.ok { print(http.statusCode(first.value)) }
    if second.ok { print(http.statusCode(second.value)) }
}
```

Use the same session for requests to the same origin. Each
session can hold one idle connection. Direct HTTP/1.1 connections can be
reused for up to 30 seconds. Plaintext HTTP/1.1 sockets can be shared across
sessions. TLS connections stay with the session that authenticated them.

For a new direct HTTPS connection after the previous TCP connection closed,
enable [TLS 1.3 resumption](CONCURRENT.md#tls-13-resumption-over-tcp) with
`http.tlsResumption(jar, true)?` on an idle HTTP session. The client can
reuse one authenticated ticket for the same origin and protocol. It sends
the request only after completing the handshake. `http.tlsResumed(jar)`
reports whether the most recent eligible handshake resumed.

For HTTP/2 or HTTP/3, select the same protocol and session for both URLs
and submit both requests before waiting. Up to 32 requests to one origin
can share a connection at once. The peer can advertise a lower limit.
Jobs wait for stream credit and use new stream IDs as earlier requests
finish. You can wait in either order, add jobs while a response is open,
and cancel a stream without cancelling its siblings.

Buffered bodies, incremental reads and file downloads can share the
connection. File uploads use a separate path and can reuse an idle
HTTP/2 channel. Proxies, checks requiring fresh revocation evidence and
HTTP/3 sessions configured for 0-RTT use dedicated connections.
The idle limits are 30 seconds for HTTP/2 and up to five seconds for
HTTP/3. The peer can close or drain a connection earlier.

Each session has a separate cookie jar. A request without a session has
no cookie persistence. Use `http.clearCookies(id)?` to empty a jar and
`http.closeSession(id)?` to release it. Finish or cancel its pending jobs
first. A client pool supports 32 live jobs and 32 sessions. Each concurrent
handler has its own pool.

`http.submit(q)?` queues a copy of the request. Calling `http.wait(id)`,
`http.poll(id, ms)` or reading a stream advances the pool on the calling
thread. Workers handle file downloads, HTTP/2 and HTTP/3 response
streams, and connection setup or uploads that would block a poll. Poll returns `"1"` for completion,
failure or an available stream chunk, and `"0"` when the interval expires.
A zero interval is nonblocking. Each wait consumes its job even on error.
Use `http.cancel(id)?` to abandon a job and discard pending file output.
In library functions, clean up other outstanding IDs before propagating
an error with `?`. IDs are process-local. Within an `http.run` handler,
IDs are private to the current invocation and expire on return.
Copying an ID shares the resource.

## Read incrementally

```vela
import http

fn main() {
    q = http.request("GET", arg(1))
    id = http.stream(q)?
    head = http.response(http.streamHead(id)?)
    print(head.status)
    data = heap(8192)
    count = http.readInto(id, mut data)?
    while count > 0 {
        print(count)
        count = http.readInto(id, mut data)?
    }
    http.wait(id)?
}
```

For HTTP/1.1, HTTP/2 and HTTP/3, you can inspect the final headers and
start reading while the server is still sending the body. A slow reader
can pause the sender through flow control. A reset or incomplete response
can still fail a later read or `wait` after the first bytes arrive.

Only the first `count` bytes belong to each read. Zero indicates EOF.
Use `http.readChunkBytes(id)?` to keep an owned `Blob` of up to 64 KiB.
An empty blob indicates EOF. You can switch between this and `readInto`
without losing your position. `http.readChunk(id)?` returns independently encoded base64
chunks. Decode each before combining bytes. A UTF-8 character may span chunks. A stream preserves content encoding,
allows up to 1 GiB of data and returns up to 64 KiB per read.
When multiplexing, read large streams as they become ready. Waiting for
another job can queue up to 16 MiB of unread data per stream. Exceeding
that limit fails that stream. Use a file download to write directly to disk
while waiting on another response. Streams require no file
destination and zero redirects and retries. `streamHead` reads metadata
without consuming body bytes. An empty chunk marks the end. Use `wait` to
consume the job and return final metadata with an empty body, or `cancel`
to stop early. A terminal stream read error releases the job.

## Fetch and post text

```vela
import http

fn main() {
    body = http.get("http://127.0.0.1:8080/")?
    print(body)
}
```

`http.get(url)` fetches text. `http.post(url, body)` sends
`text/plain; charset=utf-8` to an endpoint that accepts POST. Both accept explicit HTTP and HTTPS URLs. Use `http.defaultTrust(path)?`
to override the system CA bundle. Vela checks the certificate and hostname. URL credentials are rejected. Only
2xx responses succeed. A redirect is reported as a status error and never
followed. The connection timeout is three seconds and the overall request
timeout is ten seconds. Both request and response bodies are limited to
16 MiB. The response must contain valid UTF-8 without an embedded NUL.
The client can access network services, so choose trusted URLs. Compiler
inspection commands do not execute requests.

## Preview an HTML page

```vela
import http

fn main() {
    html = "<!doctype html><meta charset=utf-8><h1>Açores</h1>"
    http.serve(8080, html, 10)?
}
```

Open [the preview](http://127.0.0.1:8080/) from the same computer. The server
binds to IPv4 loopback only. It accepts a port from 1 through 65535 and serves
one static UTF-8 page of at most 16 MiB. Escape any untrusted text with
`escapeHtml(text)` before embedding it in HTML.

The final argument limits how many connections to accept, including malformed
or disconnected clients. Pass `0` to keep listening until interrupted. The
call blocks while serving, handles one client at a time and returns an empty
success string when the limit is reached. A bind or listen failure returns an
error. Use a single local preview, without relying on authentication or TLS.
Other processes on this computer can also reach the page.

`GET /` and `HEAD /` accept an optional query string. HTTP/1.1 requires a
single Host of `localhost` or `127.0.0.1`, optionally with the listening port.
The server closes each connection after one request, with a five-second
deadline for headers and response. Headers may occupy up to 8192 bytes.
Paths other than root return 404. Unsupported methods return 405.
Request bodies and transfer encoding are unsupported.

## Verification

- [Where Vela HTTP is used](ADOPTION.md) links to the projects that import
  the package and explains how to verify the source count.
- [Operating Vela HTTP](OPERATIONS.md) covers monitoring, the Vela metrics
  converter, worker recovery, certificate rotation and graceful shutdown.
- [HTTP/1.1 performance](PERFORMANCE.md) reports throughput, latency,
  CPU time and peak memory with reproducible loopback benchmarks.
- [Protocol verification](VERIFICATION.md) lists reproducible checks, test
  peers and [native results](VERIFICATION.md#native-results-for-d9d6441).
  The [Linux load profile](VERIFICATION.md#resource-checks) exercises
  connection turnover, interrupted uploads and worker recovery.

Run `./vela test --self-hosted` on Linux from the workspace root or use the package suites below.
The TLS and interop tests use OpenSSL and an independent curl executable
with HTTP/2 and HTTP/3 support as test peers. Use Python with TLS 1.3 support.

```sh
for suite in http client client_ops transfer server direct_ops content websocket ws_ops modern concurrent_ops interop host_client host_server https_proxy certificate_paths p384_sign cert_fetch ocsp early_data tls_resumption session_reuse h1_increment h2_increment h3_increment; do
    python3 "packages/vela-http/tests/$suite.py" || exit 1
done
if python3 -c "import h2" 2>/dev/null; then
    python3 packages/vela-http/tests/h2_websocket.py || exit 1
    python3 packages/vela-http/tests/ws_extended.py || exit 1
fi
if python3 -c "import aioquic" 2>/dev/null; then
    python3 packages/vela-http/tests/h3_websocket.py || exit 1
    python3 packages/vela-http/tests/h3_reuse.py || exit 1
    python3 packages/vela-http/tests/h3_trailers.py || exit 1
    python3 packages/vela-http/tests/quic_limits.py || exit 1
fi
for test in packages/vela-http/tests/security_*.py packages/vela-http/tests/hostile.py; do
    python3 "$test" || exit 1
done
python3 packages/vela-http/tests/static_api.py --build-only .build/http/examples
```

`security_h3_streams.py`, `security_quic_core.py` and `hostile.py` need the
`aioquic` package for Python. `./vela test` leaves them out if it is missing.

On either Linux host, run the native HTTP/1.1, HTTP/2 and HTTP/3
[endurance tests](CONCURRENT.md#build-and-test) with procfs, Python,
OpenSSL, h2 and aioquic available.

```sh
python3 -B packages/vela-http/tests/arm64.py --native endurance h3_endurance
```

For ARM64 cross-testing on x86-64 Linux, install `binutils-aarch64-linux-gnu` and `qemu-user`.
The following commands execute ARM64 programs under QEMU. The hosted
runner makes a temporary copy of the test scripts and wraps each built
ARM64 executable. It needs no system-wide binfmt registration.

```sh
VELA_REFERENCE_ARM64=1 python3 -B packages/vela/tests/hosted_http.py
python3 -B packages/vela-http/tests/arm64.py modern concurrent_ops quic_recovery quic_migration
python3 -B packages/vela-http/tests/pure.py --interop
```

On Linux, run `python3 packages/vela-http/tests/static_api.py` to
audit the seven static examples and exercise the client and server together.
On native Linux ARM64 add `--full` to run the ordinary HTTP suites with both builds and runs targeting
static Linux ARM64 executables in an isolated temporary directory.
The [matched HTTP workloads](https://github.com/xcrap/vela-httpbench/blob/main/README.md) use the
same Vela transport for each native counter.

## License

Vela HTTP is available under the [MIT License](LICENSE).
