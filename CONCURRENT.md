# Concurrent HTTP servers

[The example](examples/secure.vel) serves the same Vela function over
HTTP/1.1, HTTP/2 and HTTP/3. It listens on loopback port 18443 and runs up to
four handlers at once. The native executable terminates TLS itself.

```vela
import http

fn handle(req: string) -> Result {
    protocol = http.protocol(req)?
    if http.target(req)? != "/" {
        return http.respond(req, 404, "", "Unknown path\n")
    }
    if http.method(req)? != "GET" && http.method(req)? != "HEAD" {
        return http.respond(req, 405, "Allow: GET, HEAD", "")
    }
    return http.respond(req, 200, "Content-Type: text/plain", "Hello over " + protocol + "\n")
}

fn main() {
    server = http.listenTls("", 18443, arg(1), arg(2))?
    http.run(server, 4, 0, handle)?
}
```

Build from the workspace root. Supply a PEM certificate chain for localhost,
leaf first, and its matching unencrypted PEM key. Keep the key outside the
repository and restrict access to the account running the service.

```sh
./vela build packages/vela-http/examples/secure.vel -o .build/secure
.build/secure /path/to/chain.pem /path/to/key.pem
```

In another terminal, use a curl build with HTTP/2 and HTTP/3 support. Use the
CA that issued the certificate. The response text names the protocol actually
seen by the handler. For an automated check that generates and removes its
own temporary CA and credentials, run `python3 packages/vela-http/tests/modern.py`.

```sh
curl --cacert /path/to/ca.pem --http1.1 https://localhost:18443/
curl --cacert /path/to/ca.pem --http2 https://localhost:18443/
curl --cacert /path/to/ca.pem --http3-only https://localhost:18443/
```

## Choosing a listener

| Constructor | Transport | Dispatch |
| --- | --- | --- |
| `http.listenTls(address, port, chain, key)?` | HTTP/1.1 and HTTP/2 over TLS on TCP, HTTP/3 over QUIC on UDP | `http.run` |
| `http.listenConcurrent(address, port)?` | Plain HTTP/1 or HTTP/2 with a prior-knowledge preface on TCP | `http.run` |
| [`http.listen(address, port)?`](SERVER.md) | Plain HTTP/1 on TCP | `http.accept` or `http.acceptFor` |

An empty address or `localhost` selects 127.0.0.1. Use a numeric IPv4 or
IPv6 address for a specific interface. Port 0 selects a free port. Read its
decimal value with `http.port(server)?` before calling `http.run`. Close an
unused listener with `http.shutdown(server)?`.

The TLS constructor checks the certificate and key and binds **both TCP and
UDP on the same port** before returning. Failure releases both sockets. Allow
UDP on that port for QUIC clients. TCP negotiates HTTP/2 or HTTP/1.1 via ALPN
with TLS 1.2 or 1.3. QUIC uses TLS 1.3 and the `h3` application protocol.
Early data is disabled. A secure TCP response advertises HTTP/3 via
`Alt-Svc` with that port unless the handler supplies its own field. If a
proxy changes the public port, supply the public endpoint or `Alt-Svc: clear`.

## Client certificates and renewal

To require mutual TLS, call `http.clientCA(server, path)?` **before** `run`.
Supply a PEM file containing the CA certificates trusted for client
authentication. The server requires a valid client certificate on both TCP
and QUIC. The default listener accepts clients without a certificate.

`http.clientCertificate(req)?` returns the verified leaf certificate as a DER
`Blob`, or an empty Blob if there is no client certificate. Use the verified
certificate for application identity checks. A trusted chain alone does
not grant access to specific application resources.

The TLS listener reads credentials at startup. To rotate credentials without
rebinding, replace the files at the original paths and call
`http.reloadTLS(req)?` inside an authorized handler. It rereads the chain,
key and configured client CA bundle. Both configurations are built before
publication. A failed reload keeps the last working pair. Existing connections
and handshakes keep their credentials. Use absolute paths and coordinate file
replacement with reloads. No automatic file watcher runs.

## Handler contract

`http.run(server, workers, limit, handle)?` consumes the listener and blocks
until shutdown. Use 1 through 32 workers. A nonzero limit counts requests
admitted to handlers across all connections and protocols. Invalid requests
rejected before dispatch do not count. Use 0 for an unlimited run. Calling
`http.shutdown(req)?` from a handler starts draining the server. Finish the
current response and return. Protect any endpoint that initiates shutdown.

- Pass a named Vela function of type `fn handle(req: string) -> Result`.
  A sibling function such as `routes.handle` also works. The compiler checks
  the signature and shows the callback in `vela map`. There is no captured
  state. Independent requests, including streams on a single HTTP/2 or HTTP/3
  connection, can run at the same time.
- Use the [request and response API](SERVER.md#listen-and-read). Read
  `http.protocol(req)?` before answering to get `HTTP/1.0`, `HTTP/1.1`,
  `HTTP/2` or `HTTP/3`. Header names are normalized. The authority is
  available as `Host`. Keep application checks for permitted hosts, browser
  origins and authorization. By default, Vela buffers the entire body.
  Use `http.body(req)?` for text and `http.bodyBytes(req)?` for arbitrary
  bytes. Return a Blob with `http.respondBytes(req, 200, "", data)`.
  `http.body64` and `http.respond64` also support base64.
  For HEAD, `http.headLength(req, status, headers, size)` supplies the
  representation length without constructing the body.
- For incremental responses call `http.start`, then `http.chunk`,
  `http.chunkBytes` or `http.chunk64`, then `http.finish`. The driver chooses HTTP/1.1 chunk
  framing or HTTP/2 or HTTP/3 data frames. A successful write queues bytes
  for delivery. It cannot confirm receipt by the peer.
- A handler returning without a response normally produces an empty 500.
  A failed input stream can instead produce a client error. Returning
  `failure(...)` or propagating an error with `?` keeps error details private.
  Once a stream starts, returning without `finish` aborts the transfer.
  A completed reply stands. Use a returned error for request failures.
  `fail()`, out-of-bounds traps and allocation failures terminate the process.
- Request IDs, cookie sessions, client transfers, direct listeners and
  WebSockets created by a handler belong to that invocation. Complete work
  before returning. The worker releases leftover handles on exit. Files
  and databases remain shared and need application-level coordination.
- [WebSocket upgrades](WEBSOCKET.md) work on HTTP/1.1 including WSS.
  A session occupies an HTTP worker unless you transfer it with
  `http.wsHandoff(socket, onMessage)?` and return. The first handoff starts
  a dedicated callback thread for this server run. It handles up to 1024
  queued and active sockets combined. Each socket still occupies one
  connection slot. A failed transfer leaves the socket with the caller.
  Callbacks share one thread, so keep them brief. Shutdown closes handed-off
  sockets and joins the callback thread. CONNECT tunnels, extended CONNECT
  and HTTP/1.1 Upgrade to cleartext HTTP/2 are unsupported.

## Stream uploads

Enable `http.streaming(server, true)?` before `run` to receive a request
after its headers pass validation. This works over HTTP/1, HTTP/2 and
HTTP/3. A worker can check credentials, reject an upload or process bytes
before the client finishes sending them. This example counts bytes without
holding the whole upload in memory.

```vela
import http

fn upload(req: string) -> Result {
    if http.method(req)? != "POST" {
        return http.respond(req, 405, "Allow: POST", "")
    }
    count = 0
    reading = true
    while reading {
        piece = http.bodyChunk(req)?
        if piece.len == 0 {
            reading = false
        } else {
            count = count + piece.len
        }
    }
    return http.respond(req, 200, "Content-Type: text/plain", text(count))
}

fn main() {
    server = http.listenConcurrent("", 8080)?
    http.streaming(server, true)?
    http.maxBody(server, 67108864)?
    http.maxConnections(server, 128)?
    http.readTimeout(server, 30000)?
    http.drainOnSignal(server, true)?
    http.run(server, 4, 0, upload)?
}
```

Save the example as `upload.vel` and run `./vela run upload.vel`. In a
second terminal, `curl --data-binary 'Pico' http://127.0.0.1:8080/` prints
`4`. Press Ctrl-C in the server terminal to start draining.

- `http.bodyChunk(req)?` returns a Blob of at most 64 KiB. An empty Blob
  marks a clean end. Chunk boundaries may split UTF-8 characters and differ
  from the client's writes. Read `http.trailers(req)?` after EOF.
- Streaming replaces `body`, `bodyBytes` and `body64` for the entire listener.
  Buffered listeners reject `bodyChunk`. Read each piece before retaining more
  data to let protocol flow control slow the sender.
- A declared length over budget is rejected before dispatch. The reader
  checks actual bytes, final length and trailers as they arrive. A read
  failure is terminal. Propagate it with `?` for an empty 400, 408, 413 or
  431 as appropriate. Delay committing uploads until clean EOF.
- You can alternate `http.bodyChunk` reads with `http.chunkBytes` writes
  after `http.start`. If a body read fails after the response starts,
  Vela aborts the response. A reply started before the input ends closes
  the HTTP/1 connection after that reply. HTTP/2 and HTTP/3 isolate streams.
- Streaming reserves a worker while the upload is active. Set explicit
  deadlines and byte limits for your expected traffic. The read deadline
  covers the entire body, including queueing and application processing
  between reads. Individual chunks do not reset it. A streaming request
  counts toward the `run` limit at dispatch, even if a later read fails.

### Waiting for an upload

With `Expect: 100-continue`, a client can wait for the server to check
the headers, declared length and available capacity before sending the
body. HTTP/1.1, HTTP/2 and HTTP/3 support this handshake. On HTTP/2 the
interim response leaves the stream open for the upload and final reply.
Other streams can proceed while the client waits. HTTP/1.0 ignores the
expectation.

Try the upload example with a curl build that supports HTTP/2. Look for
`HTTP/2 100`, then `HTTP/2 200` and the byte count `4`.

```sh
curl -i --http2-prior-knowledge -H 'Expect: 100-continue' \
  --data-binary 'Pico' http://127.0.0.1:8080/
```

An oversized declared body receives 413, an unsupported or repeated
expectation receives 417, and a request rejected for lack of capacity
receives 503. These responses skip the interim 100. A 100 permits
the transfer to start. Handlers should still check the body through EOF
before committing an upload.

## Observe a running server

`http.peer(req)?` returns the socket peer's numeric IP without a port. A
reverse proxy is the peer when it terminates the client connection. Forwarded
headers never replace the socket address. `http.trace(req)?` returns an
opaque process-local identifier for correlating log entries. Both calls and
`http.metrics(req)?` remain available until the handler returns, including
after sending a response. Capture `http.access(req)?` before responding if
you also need the method, path and protocol for `http.logAccess`.

`http.metrics(req)?` returns a JSON snapshot for this server run. Protect
metrics routes with your usual administrative access checks.

| Field | Meaning |
| --- | --- |
| `connections` | TCP and QUIC connections currently holding a slot |
| `active` | Workers currently assigned to handlers |
| `accepted` | Connections admitted, including handshakes |
| `requests` | Handler invocations, including the current request |
| `rejected` | Observed admission, parsing, handshake and input failures |
| `timeouts` | Observed handshake, input and response timeouts |
| `errors` | Handler 5xx replies and observed response write failures |

The first two fields are gauges. The remaining fields accumulate until
`run` exits. Failure categories can overlap. A protocol library can close
a malformed connection before reporting a request to the server.

## Limits and shutdown

Apply listener settings before `http.run`. Each returns a `Result`. Invalid
values leave the previous setting in place. All timeouts use milliseconds
from 1 through 2,147,483,647.

| Setting | Default | Scope |
| --- | --- | --- |
| `http.maxConnections(server, n)` | 64 | 1–4096 combined TCP and QUIC connections |
| `http.maxStreams(server, n)` | 32 for HTTP/2, 16 for HTTP/3 | 1–16 concurrent request streams per connection, for both protocols |
| `http.maxHeaders(server, bytes)` | 8192 | 512–65536 bytes per incoming header or trailer section, with protocol-specific accounting |
| `http.maxBody(server, bytes)` | 16 MiB | 1 byte to 16 MiB buffered or 1 TiB streamed |
| `http.readTimeout(server, ms)` | 5000 | Handshake, initial protocol reads and whole body, per phase |
| `http.writeTimeout(server, ms)` | 10000 | Stalled network write or enqueue |
| `http.idleTimeout(server, ms)` | 30000 | TCP inactivity and advertised QUIC idle timeout |
| `http.drainTimeout(server, ms)` | 10000 | Network shutdown deadline |
| `http.drainOnSignal(server, enabled)` | false | Drain on SIGTERM and SIGINT |

Enable streaming before raising the body limit above 16 MiB. Lower it again
before returning to buffered reads.

`http.maxStreams(server, 8)?` advertises eight concurrent streams to HTTP/2
clients and allows eight bidirectional request streams per QUIC connection.
It leaves HTTP/1 connections and the shared worker queue unchanged. The
direct HTTP/1 listener rejects this setting. Omit it to keep the separate
protocol defaults.

For settings read from a configuration file, use
`http.configure(server, "maxStreams", "8")?`. It accepts the same names
and bounds. Numeric values use decimal digits and boolean switches use
`0` or `1`.

The following bounds apply independently of listener settings.

| Resource | Bound |
| --- | --- |
| Concurrent listeners waiting for `run` | 8 |
| Requests reading bodies, waiting for a worker or in a handler | Twice the worker count, minimum 4 and maximum 32 |
| Request fields including trailers, custom response fields | 100 each |
| Custom response headers | 8192 bytes |
| Fixed reply or individual response chunk | 16 MiB each |
| Response queue per stream | Two 64 KiB pieces |

When request slots fill, the server can reply 503 before invoking the handler.
HTTP/2 and QUIC also enforce their own flow control. With signal handling
enabled, `run` temporarily installs process-wide handlers for SIGINT and
SIGTERM and restores the previous dispositions on exit. Only one server can
own them at a time.

Shutdown stops new work and allows protocol drivers to drain. A drain
timeout returns an error. Vela code runs on native threads and must return
cooperatively. A handler stuck in application code or blocking I/O can keep
`run` waiting past the network deadline. Apply timeouts to external calls.

## Building the native transport

`./vela build` and `./vela run` use Cargo for programs containing these
concurrent server calls. Cargo builds the [locked transport](transport/Cargo.toml)
with Rustls, AWS-LC, Tokio, Hyper, h2, Quinn and h3. The first build needs the
locked sources from the Cargo cache or registry. The transport is linked
into the executable. Existing clients, direct HTTP/1 servers, `check`, `map`
and `asm` do not invoke Cargo. Outgoing requests still use system libcurl.

If you set `VELA_LINUX_HTTP_ARCHIVE` or link a prebuilt archive manually,
rebuild it from the same checkout as the compiler. Concurrent servers now
link against the `vx_http_run_policy_v2` entry point.

On [GNU Linux ARM64](../../docs/linux.md), install Cargo, libcurl and OpenSSL
development packages. Linux uses system libcrypto for the WebSocket handshake.
For cross-builds supply an ARM64 sysroot and the Linux Rust target. Test locally
with `python3 packages/vela-http/tests/modern.py` and
`python3 packages/vela-http/tests/concurrent_ops.py`. The tests use loopback,
temporary credentials and a curl CLI with HTTP/2 and optionally HTTP/3.
With curl versions lacking `--parallel-max-host`, the test compiles a
[small client](tests/multiplex.c) against libcurl 8.2 or newer. Both paths
cap each host at one connection, compare the two connection IDs and check
the negotiated protocol, response status and bodies. Two handlers signal each
other through a FIFO so they must overlap.

For manual assembly linking on Apple Silicon, use the same archive and
frameworks as the compiler. Transport programs keep Vela functions other
than `main` local to the assembly unit to avoid overriding native imports.

```sh
./vela asm packages/vela-http/examples/secure.vel -o .build/secure.s
MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-14.0}" cargo build \
  --locked --release --manifest-path packages/vela-http/transport/Cargo.toml \
  --target-dir .build/http-transport
clang -arch arm64 .build/secure.s .build/http-transport/release/libvela_http_transport.a \
  -framework Security -framework CoreFoundation -Wl,-dead_strip -o .build/secure
```
