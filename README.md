# Vela HTTP

[Website](https://xcrap.github.io/vela/http/) · [Documentation](https://xcrap.github.io/vela/http/docs/) · [Runnable examples](examples/)

`import http` provides a native HTTP client, HTTP/1, HTTP/2 and HTTP/3
servers, TLS and WebSockets on Apple Silicon and [Linux ARM64](../../docs/linux.md).

The [preview server](src/preview.vel) uses Vela sockets. Vela also
[reads fragmented HTTP/1 requests and writes replies](src/direct.vel),
[checks concurrent requests, body lengths and worker limits](src/streams.vel)
and [handles WebSocket handshakes, frames and send queues](src/websocket.vel).
The [client](src/client.vel) checks response framing and decides when to
retry, redirect, resume or publish a download. [Multipart encoding](src/multipart.vel)
and [Base64](src/base64.vel) are written in Vela.

The native runtime manages sockets, open files, transfer lifetimes,
compression and platform cryptography. Outgoing requests use libcurl.
Concurrent servers link the [Rust transport](CONCURRENT.md#building-the-native-transport)
for dispatch, TLS with Rustls, HTTP/1 with Hyper, HTTP/2 with h2 and
HTTP/3 with h3 and Quinn. All three support
[`Expect: 100-continue` for uploads](CONCURRENT.md#waiting-for-an-upload).
Direct HTTP/1 and preview servers run without that archive.

- [File transfers and forms](TRANSFERS.md) covers raw bytes, resumable
  downloads, multipart uploads, proxies, TLS identities and protocol selection.
- [Concurrent servers](CONCURRENT.md) covers TLS, HTTP/2, HTTP/3, parallel
  handlers, streaming uploads, mutual TLS, rotation, metrics and shutdown.
  See [secure.vel](examples/secure.vel).
- [Direct HTTP/1 server](SERVER.md) covers manual dispatch, connection limits,
  keep-alive, chunked requests, trailers and streaming responses.
- [Content and logs](CONTENT.md) covers static files, ranges, caching,
  gzip, Brotli, Zstandard, server-sent events and JSON access logs.
- [WebSockets](WEBSOCKET.md) covers upgrades, subprotocols, compression,
  binary frames, polling, queued writes and long-lived socket handoff.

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
URL. Certificate and hostname verification are enabled. URL credentials
are rejected. The client can contact other local services. Do not pass an
unchecked user-supplied URL to it.

| Request field | Meaning |
| --- | --- |
| `method` | Case-sensitive method token up to 32 bytes, including GET, HEAD, POST, PUT, PATCH, DELETE and OPTIONS. Use `http.proxy` for a CONNECT tunnel. |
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
to require a specific version supported by the linked libcurl.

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

Ordinary responses are transparently decompressed when supported by
libcurl. The original headers describe the encoded transfer. Buffered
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

The multi interface pools connections across structured requests.
Each session has a separate cookie jar. A request without a session has
no cookie persistence. Use `http.clearCookies(id)?` to empty a jar and
`http.closeSession(id)?` to release it. Finish or cancel its pending jobs
first. A client pool supports 32 live jobs and 32 sessions. Each concurrent
handler has its own pool.

`http.submit(q)?` queues a copy of the request. Calling `http.wait(id)`,
`http.poll(id, ms)` or reading a stream advances the pool on the calling
thread. There is no background worker. Poll returns `"1"` for completion,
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

Only the first `count` bytes belong to each read. Zero indicates EOF.
Use `http.readChunkBytes(id)?` to keep an owned `Blob` of up to 64 KiB.
An empty blob indicates EOF. You can switch between this and `readInto`
without losing your position. `http.readChunk(id)?` returns independently encoded base64
chunks. Decode each before combining bytes. A UTF-8 character may span chunks. A stream preserves content encoding,
allows up to 1 GiB of data and stages up to 64 KiB in the Vela adapter.
libcurl and the operating system may buffer more. Streams require no file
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
`text/plain; charset=utf-8` to an endpoint that accepts POST. Both use the
system libcurl and accept explicit HTTP and HTTPS URLs. HTTPS uses normal
certificate and hostname verification. URL credentials are rejected. Only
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

## Native integration

Use `import http` for the supported package interface. Rebuild any custom
transport archive with this checkout because the HTTP and WebSocket
callback signatures changed. The standalone C entry `vx_http_queue`
accepts default settings and the text, JSON, form and upload body kinds.
For custom options, multipart or Base64, submit the request from Vela.
The [C example](../../apps/vela-httpbench/structured/main.c#L28-L53)
uses `vx_ok` to create length-prefixed Vela strings for every argument,
including empty strings. It releases both fields of each result with
`vx_release`.

## Verification

All 12 HTTP suites ran on Debian 13 ARM64 with the compiler built inside
the guest and a matching cross-built transport archive. The loopback tests
covered TLS, HTTP/1.1, HTTP/2, HTTP/3 and WebSockets with curl 8.14.1.
For the Linux setup, see [Linux ARM64](../../docs/linux.md).

Run `./vela test` from the repository root for the integrated suite. For
just this package use the following loopback checks.

```sh
for suite in http client client_ops transfer server direct_ops content websocket ws_ops modern concurrent_ops interop; do
    python3 "packages/vela-http/tests/$suite.py" || exit 1
done
```

The concurrent tests use Cargo, OpenSSL and curl with TLS and HTTP/2.
They prefer a Homebrew curl with HTTP/3 and report skips if a required
tool is unavailable. The [matched HTTP workloads](../../apps/vela-httpbench/README.md)
check GET and PATCH across five languages and compare four line counters
inside a concurrent server over all three HTTP versions.
