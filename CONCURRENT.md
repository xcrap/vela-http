# Concurrent HTTP servers

[The example](examples/secure.vel) serves the same Vela function over
HTTP/1.1, HTTP/2 and HTTP/3. It listens on loopback port 18443 and runs up to
four handlers at once. The native executable terminates TLS itself.

```vela
import http

fn handle(req: string) -> Result {
    return http.respond(req, 200, "Content-Type: text/plain", http.protocol(req)?)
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
The listener reads its credentials once at startup. Certificate renewal
requires a new listener. This API has no client-certificate authentication.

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
  origins and authorization. Body reads are buffered. For arbitrary bytes
  use `http.body64` and `http.respond64`.
- For incremental responses call `http.start`, then `http.chunk` or
  `http.chunk64`, then `http.finish`. The driver chooses HTTP/1.1 chunk
  framing or HTTP/2 or HTTP/3 data frames. A successful write queues bytes
  for delivery. It cannot confirm receipt by the peer.
- A handler returning without a response produces an empty 500. Returning
  `failure(...)` or propagating an error with `?` keeps error details private.
  Once a stream starts, returning without `finish` aborts the transfer.
  A completed reply stands. Use a returned error for request failures.
  `fail()`, out-of-bounds traps and allocation failures terminate the process.
- Request IDs, cookie sessions, client transfers, direct listeners and
  WebSockets created by a handler belong to that invocation. Complete work
  before returning. The worker releases leftover handles on exit. Files
  and databases remain shared and need application-level coordination.
- [WebSocket upgrades](WEBSOCKET.md) work on HTTP/1.1 including WSS.
  Each open session occupies a handler until it returns. CONNECT tunnels,
  extended CONNECT and HTTP/1.1 Upgrade to cleartext HTTP/2 are unsupported.

## Limits and shutdown

| Resource | Bound |
| --- | --- |
| Concurrent listeners waiting for `run` | 8 |
| TCP and QUIC connections combined | 64 |
| Concurrent HTTP/2 streams per connection | 32 |
| Concurrent HTTP/3 bidirectional streams per connection | 16 |
| Requests being read, waiting for a worker or in a handler | Twice the worker count, minimum 4 and maximum 32 |
| Header section, trailers, custom response headers | 8192 bytes each, with protocol-specific accounting |
| Request fields including trailers, custom response fields | 100 each |
| Request body, fixed reply, individual response chunk | 16 MiB each |
| Handshake and request read deadlines | 5 seconds per phase |
| Response queue | Two 64 KiB pieces per stream, 10 seconds per stalled enqueue |
| Protocol drain deadline | 10 seconds |

When body slots fill, the server can reply 503 before invoking the handler.
HTTP/2 and QUIC also enforce their own flow control. Shutdown stops new work
and allows protocol drivers to drain. A drain timeout returns an error.
Vela code runs on native threads and must return cooperatively.
A handler stuck in application code or blocking I/O can keep `run` waiting
past the network deadline. Apply timeouts to external calls.

## Building the native transport

`./vela build` and `./vela run` use Cargo for programs containing these
concurrent server calls. Cargo builds the [locked transport](transport/Cargo.toml)
with Rustls, AWS-LC, Tokio, Hyper, Quinn and h3. The first build needs the
locked sources from the Cargo cache or registry. The transport is linked
into the executable. Existing clients, direct HTTP/1 servers, `check`, `map`
and `asm` do not invoke Cargo. Outgoing requests still use system libcurl.

On [GNU Linux ARM64](../../docs/linux.md), install Cargo, libcurl and OpenSSL
development packages. Linux uses system libcrypto for the WebSocket handshake.
For cross-builds supply an ARM64 sysroot and the Linux Rust target. Test locally
with `python3 packages/vela-http/tests/modern.py`. The tests use loopback,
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
