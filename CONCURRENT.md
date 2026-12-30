# Concurrent HTTP servers

[The example](examples/secure.vel) serves the same Vela function over
HTTP/1.1, HTTP/2 and HTTP/3. It listens on loopback port 18443 and runs up to
four handlers at once. Vela handles TLS and QUIC in the application.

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

Build from the workspace root. Supply an Ed25519, P-256, P-384 or RSA leaf
certificate for localhost and a matching unencrypted PKCS#8 private key. P-384 keys can also use SEC 1. RSA keys can also use PKCS#1. Keep the key outside the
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
| `http.listenTls(address, port, certificate, key)?` | HTTP/1.1 and HTTP/2 over TLS on TCP, plus HTTP/3 over QUIC on IPv4 or IPv6 | `http.run` |
| `http.listenConcurrent(address, port)?` | Plain HTTP/1 or HTTP/2 with a prior-knowledge preface on TCP | `http.run` |
| [`http.listen(address, port)?`](SERVER.md) | Plain HTTP/1 on TCP | `http.accept` or `http.acceptFor` |

An empty address or `localhost` selects 127.0.0.1. Use a numeric IPv4 or
IPv6 address for a specific interface. Port 0 selects a free port. Read its
decimal value with `http.port(server)?` before calling `http.run`. Close an
unused listener with `http.shutdown(server)?`.

Put the leaf first in a PEM or concatenated DER file, followed by its
intermediate certificates in issuing order. The listener checks the private
key against the leaf and sends the chain. Allow up to ten certificates
and 16 KiB of DER in total. The client must already trust the root.
Prefer a P-256 or Ed25519 key. The server signs every full handshake before
it knows the client. That takes about 2 ms of CPU with Ed25519, 3 ms with
P-256 or RSA-2048, 7 ms with RSA-3072 and 13 ms with RSA-4096 on an Apple
M4 Pro.
TCP and UDP share a port on either address family. A failed bind releases
both sockets. Allow UDP for HTTP/3.

TCP uses ALPN for HTTP/2 and accepts HTTP/1.1 with or without ALPN.
A client that offers only other protocols is refused. Direct `http.accept`
serves HTTP/1.1 and does not advertise an HTTP/3 port. Both TCP roles
support X25519, P-256 and P-384 key exchange. A TLS 1.3 server may request
a missing share for an advertised group. TLS 1.3 over TCP prefers
AES-128-GCM and also accepts ChaCha20-Poly1305. Both use SHA-256 with
Ed25519, P-256, P-384 or RSA-PSS signatures. TLS 1.2 uses
extended master secret with `ECDHE-ECDSA-AES128-GCM-SHA256` or `ECDHE-RSA-AES128-GCM-SHA256`.
Both versions support mutual TLS. QUIC uses TLS 1.3 with AES-128-GCM
and `h3`.

When UDP is available, secure TCP replies advertise the HTTP/3 port through
`Alt-Svc` if there is header space and the handler has not set the field.
If a proxy changes the public port, supply the public endpoint or send
`Alt-Svc: clear`.

## TLS 1.3 resumption over TCP

Call `http.tlsResumption(server, true)?` after `http.listenTls` and
before `http.run`. For client requests, set `q.session = jar` after
`jar = http.session()?` and `http.tlsResumption(jar, true)?`. Each
endpoint is off by default. These settings are independent of HTTP/3
early data. TCP never sends or accepts 0-RTT requests.

A live pooled HTTP/1.1 or HTTP/2 connection still takes priority. When a
new TCP connection is needed, the client can offer one single-use ticket
with a fresh ephemeral key share. It considers the first ticket received
before application data and retains identities up to 256 bytes. Concurrent
dials can displace an outstanding ticket. After a response,
`http.tlsResumed(jar)` reports the latest eligible handshake for the
session. Reusing an open connection performs no new handshake.

A client session binds its trust configuration, origin and protocol.
The listener keeps at most 64 tickets in memory and checks the server
name, negotiated protocol and ticket binder. Each claim removes its
entry before replying to a handshake worker. Unknown or expired tickets
use a full handshake. A bad binder on a selected identity aborts it.
Resumption never extends the original authentication past 60 seconds.
Renewing the listener identity, clearing session cookies or changing the
opt-in setting discards the corresponding tickets. Set the option only
while the listener or session is idle.

Client identities, mutual TLS listeners, configured certificate downloads
or revocation checks, proxies and TLS 1.2 require full handshakes. The
[interoperability tests](tests/tls_resumption.py) exercise both endpoints
against Python TLS and OpenSSL. They cover fragmented ServerHello and
HelloRetryRequest messages during both full and resumed TLS 1.3 handshakes.

## QUIC Retry, key updates and early data

With QUIC Retry, a client proves its address before the server allocates
a connection. Retry starts by itself when four clients without a token
have not finished their handshake, or when every place for a QUIC peer is
taken. Those clients need one more round trip. To ask every new client
for a token, call `http.quicRetry(server, true)?` before `http.run`.
Clients accept one authenticated Retry on the original path before a
server Initial. A token can hold up to 1,024 bytes. Server tokens expire
after ten seconds. The client resets its Initial keys and congestion state
while keeping packet numbers monotonic. QUIC updates traffic keys automatically after
1,024 packets once the current phase has been acknowledged and the
interval of three probe timeouts between local updates has elapsed.
The receiver retains the previous keys for three probe timeouts to handle
reordered packets. Each timeout starts at one second and adjusts to the
measured round-trip time. A sender stops at 2²³ packets under a single
traffic key if it cannot update safely.

HTTP/3 early data (0-RTT) is opt-in. Call `http.quicEarlyData(server, true)?`
before starting the listener. On the client, create a session with
`jar = http.session()?`, call `http.quicEarlyData(jar, true)?` and set
`q.session = jar` on each HTTP/3 request. The first handshake authenticates
the server. A later request to the same origin can use a single-use ticket.
After the transfer, `http.quicEarlyAccepted(jar)` reports whether the
peer accepted early data during the handshake. In a server handler,
`http.quicEarlyAccepted(req)` is true only for the request delivered
from early data. A peer can also resume without sending early data.
Clearing the session cookies discards the ticket. Rotating the listener identity
invalidates outstanding tickets. The client uses a sliding 1 KiB window
for post-handshake CRYPTO data and measures ticket age from receipt.

Only enable early data where repeating a read is safe. The client can send
one GET or HEAD with no query, extra fields or body and at most 1,024
encoded bytes. The listener keeps up to 64 tickets in memory, consumes
each once and waits for the client Finished message before dispatch.
If a peer sends an early request in fragments or adds ordinary headers,
the listener waits for retransmission at 1-RTT.
A full handshake is required at least once every 60 seconds across resumed connections. Mutual TLS and client revocation checks
always use full handshakes. If early data is declined, the client sends the
request at 1-RTT. Enabling Retry on every new connection also defers
requests to 1-RTT. A 425 response to an accepted early request triggers
one retry without early data, even when ordinary retries are disabled.

Start the example server with a certificate for localhost. The optional
final argument selects early data or Retry.

```sh
./vela run packages/vela-http/examples/secure.vel -- /path/to/chain.pem /path/to/key.pem early
```

In another terminal run the [two-request client](examples/early.vel). Expect
`1-RTT` and then `0-RTT`, each followed by `200`. Change the server argument
to `retry` to exercise address validation instead.

```sh
./vela run packages/vela-http/examples/early.vel -- https://localhost:18443/ /path/to/ca.pem
```

## Client certificates and renewal

To require mutual TLS, call `http.clientCA(server, path)?` **before** `run`.
Supply a PEM or DER bundle of trusted issuing CAs. Set the
[revocation policy](README.md#certificate-downloads-and-revocation)
before calling `clientCA`. Only an explicitly configured numeric origin
can supply revocation status for incoming connections. Clients should
send their intermediate certificates. The listener downloads a missing one
only if `http.certificateFetch` names its document. `http.run` fails if the
revocation policy changed after `clientCA`. The server verifies
the client's chain and proof of key possession before dispatch. TCP
accepts TLS 1.2 and 1.3 client identities. QUIC requires TLS 1.3. The default listener accepts clients without a certificate.

`http.clientCertificate(req)?` returns the verified leaf certificate as a DER
`Blob`, or an empty Blob if there is no client certificate. Use the verified
certificate for application identity checks. Check application permissions separately.

To rotate the server identity, replace both files at their original paths
and call `http.reloadTLS(req)?` in an authorized handler
before responding. The worker checks the replacement pair. When it returns,
the supervisor rereads the files and installs the pair only if it still
matches. Keep both files stable through that step. The call also
rereads the CRL file. Do this before the `nextUpdate` date of the list,
because clients of that issuer are refused once it has passed. Existing connections
retain their credentials. Restart the listener to change the client CA.

## Handler contract

`http.run(server, workers, limit, handle)?` consumes the listener and blocks
until shutdown. Set `workers` from 1 to 32 to bound simultaneous
handlers across TCP and QUIC. The supervisor forks a process for each invocation. A separate
process handles TLS records for each secure TCP connection. QUIC uses a
process per peer. It requests a handler slot from the listener before starting each request. Allow for those
additional processes when sizing a service. Set `limit` to 0 for an
unlimited run. A positive limit starts draining after that many admissions.
TCP and QUIC share this count. Calling `http.shutdown(req)?` from a handler starts draining the server. Finish the
current response and return. Protect any endpoint that initiates shutdown.

At the connection limit, the listener processes ready worker reports and closing sockets before rejecting a waiting client. It can defer acceptance for two polling turns per slot and one scheduling interval. This interval is 2 ms for busy workers or up to 25 ms when a readable TCP socket may indicate a peer close. Upload data can cause the same delay. Opening a slot ends this wait. Idle connections still count toward the limit.

An HTTP/2 stream releases its stream slot once both sides have finished sending. The handler continues to count toward the worker limit until it exits. During shutdown the earlier of the peer's linger deadline and the server's drain deadline applies.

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
  `fail()`, out-of-bounds traps and allocation failures terminate the worker process.
- Request IDs, cookie sessions, client transfers, direct listeners and
  WebSockets created by a handler belong to that invocation. Complete work
  before returning. The worker releases leftover handles on exit. Files
  and databases remain shared and need application-level coordination.
- [WebSockets](WEBSOCKET.md) use HTTP/1.1 Upgrade or HTTP/2 and HTTP/3
  extended CONNECT. Each tunnel uses one worker. Extended CONNECT allows
  sibling requests on the same connection and ends with the handler.
  On HTTP/1.1 you can release the worker by transferring the session with
  `http.wsHandoff(socket, onMessage)?` and return. A successful transfer starts
  a separate process for that socket. It continues to occupy a connection
  slot. A failed transfer leaves it with the caller. Shutdown closes the
  supervisor's control channel to stop the callback loop. Generic CONNECT
  proxy tunnels and HTTP/1.1 Upgrade to cleartext HTTP/2 are unsupported.

## Stream uploads

Enable `http.streaming(server, true)?` before `run` to receive a request
after its headers pass validation. This works over HTTP/1, HTTP/2 and
HTTP/3. A worker can check credentials, reject an upload or process bytes
before the client finishes sending them. This TCP example counts bytes
without retaining the entire upload. On HTTP/3, each stream has a 256 KiB
receive window. Reading one upload frees space for more data on that
stream, even when another handler is busy.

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

- `http.bodyChunk(req)?` returns a Blob of up to 16 KiB on HTTP/1 and HTTP/2,
  or 64 KiB on HTTP/3. An empty Blob marks a clean end. Pieces can split
  UTF-8 characters. Read `http.trailers(req)?` after EOF on all three
  HTTP versions. HTTP/3 returns validated trailers only after the stream
  finishes. They stay separate from the initial headers.
- Streaming replaces `body`, `bodyBytes` and `body64` for the entire listener.
  Buffered listeners reject `bodyChunk`. Read each piece before retaining more
  data to let protocol flow control slow the sender.
- Check for a clean EOF before committing uploads. Propagate read
  failures with `?`. A malformed, oversized or late body can cause a client
  error, a stream reset or a closed connection.
- You can alternate `http.bodyChunk` reads with `http.chunkBytes` writes
  after `http.start`. If a body read fails after the response starts,
  Vela aborts the response. A reply started before the input ends closes
  the HTTP/1 connection after that reply. HTTP/2 and HTTP/3 isolate streams.
- Streaming reserves a worker while the upload is active. Set explicit
  deadlines and byte limits for your expected traffic. Read deadlines include
  time spent processing earlier pieces. On HTTP/3, each nonempty
  `bodyChunk` read starts a fresh `readTimeout` interval. On TCP the
  original read deadline still applies.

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

Errors before admission can include 413 for a body over budget,
417 for an unsupported expectation or 503 for insufficient capacity.
Other streams on an HTTP/2 or HTTP/3 connection continue.
A 100 permits the transfer to start. Validate the entire body before
committing it.

## Observe a running server

See [Operating Vela HTTP](OPERATIONS.md) for a Prometheus textfile
converter and procedures for recovery and shutdown.

`http.peer(req)?` returns the socket peer's numeric IP without a port. A
reverse proxy is the peer when it terminates the client connection. Forwarded
headers never replace the socket address. `http.trace(req)?` returns an
opaque process-local identifier for correlating log entries. Read these values and
`http.metrics(req)?` before completing the response. A completed response
expires the request ID. Capture `http.access(req)?` before replying if
you need the method, path and protocol for `http.logAccess`.

`http.metrics(req)?` returns a JSON snapshot for this server run. Protect
metrics routes with your usual administrative access checks.

| Field | Meaning |
| --- | --- |
| `connections` | TCP connections holding a slot, including unfinished TLS handshakes |
| `active` | Admitted requests and active QUIC peers |
| `accepted` | Connections admitted after setup, which includes the TLS handshake |
| `requests` | Requests recorded in this process |
| `rejected` | Observed admission, parsing, handshake and input failures |
| `timeouts` | Observed handshake, input and response timeouts |
| `errors` | Handler 5xx replies and observed response write failures |

The first two fields are gauges. Workers inherit a snapshot at dispatch.
The supervisor collects TCP worker reports after each handler returns and
counts each HTTP/3 request when it grants a handler a place. A snapshot
can lag concurrent work. Use access logs for per-request accounting.

## Limits and shutdown

Apply listener settings before `http.run`. Each returns a `Result`. Invalid
values leave the previous setting in place. All timeouts use milliseconds
from 1 through 2,147,483,647.

| Setting | Default | Scope |
| --- | --- | --- |
| `http.maxConnections(server, n)` | 64 | 1–4096 TCP connections, also checked on QUIC peer admission |
| `http.maxStreams(server, n)` | 32 for HTTP/2, up to 32 for HTTP/3 | 1–32 for either protocol |
| `http.maxHeaders(server, bytes)` | 8192 | 512–65536 bytes per TCP header or trailer section |
| `http.maxBody(server, bytes)` | 16 MiB | 1 byte to 16 MiB buffered. Stream up to 1 TiB over TCP or 1 GiB over QUIC |
| `http.readTimeout(server, ms)` | 5000 | TCP request reads and HTTP/3 upload progress |
| `http.writeTimeout(server, ms)` | 5000 | HTTP/3 response progress. On TCP, the first 16 KiB and then 16 KiB every two intervals |
| `http.idleTimeout(server, ms)` | 5000 | Inactivity between requests |
| `http.drainTimeout(server, ms)` | 10000 | Network shutdown deadline |
| `http.drainOnSignal(server, enabled)` | false | Drain on SIGTERM and SIGINT |

Enable streaming before raising the body limit above 16 MiB. Lower it again
before returning to buffered reads.

`http.maxStreams(server, 8)?` advertises eight concurrent HTTP/2 streams.
On HTTP/3, up to 32 request streams can run concurrently on a connection.
A smaller `maxStreams` value, worker count or remaining request budget
lowers that limit. Once a stream ends in both directions and its handler
exits, the peer can open another stream on the same connection.
The direct HTTP/1 listener rejects this setting.

An HTTP/2 connection is closed when more than 32 KiB of output is waiting,
or when it accepts less than 16 KiB in two `writeTimeout` intervals. A
single response that gets no flow-control credit for one interval is reset,
and other streams continue. Frames without request data are limited to a
burst of 1000 and then 100 per second.

A handler that waits for a slow client gives its worker to another request
and continues once the client reads again. It still counts in `active`. When
more than 64 handlers wait, or their replies exceed 256 MiB, the server ends
the reply that has been stuck for longest.

The supervisor admits up to 32 simultaneous QUIC peers. When all places
are taken, a client with a valid Retry token can replace an unfinished
handshake. If there is none, the server asks the oldest connection without
a running request to leave once it is idle. The server sends GOAWAY when
an idle connection reaches `idleTimeout` or the listener shuts down.

The QUIC handshake has a 10-second deadline. After that, `idleTimeout`
applies before the first request and between requests. A shorter peer
idle timeout takes precedence. New request data
and response writes extend the connection deadline. Vela uses
`readTimeout` for uploads and `writeTimeout` for responses, taking the
longer interval when both are active. Pings and duplicate data alone
do not extend the deadline.

Connection IDs let a peer change its UDP port or IP address within the
listener's address family. Vela challenges the new path and keeps the previous path until
validation succeeds. Each connection tracks one candidate path at a time.
If an acknowledged handshake is followed by a stalled request, the client can
try one new local socket with a spare connection ID when the peer permits
migration. It retransmits pending stream bytes on the same connection.
After confirmation, the hosted client can validate a preferred port on
the same resolved IP address if at least 1.5 seconds remain. To allow one
additional destination for an HTTPS origin, configure an idle session with
`http.quicPreferredAddress(jar, "https://example.org", "2001:db8::1", 443)?`.
The peer must advertise that exact numeric IPv4 or IPv6 address and port.
The client keeps the original server name and trust policy and requires a
successful path challenge before moving application traffic. A failed
probe falls back to the original socket. Revoke the additional endpoint
with `http.quicPreferredAddress(jar, "", "", 0)?`. Changing this setting
closes an idle multiplexed channel.

Each connection
allows up to eight active connection IDs, with 16 rotating local slots
and up to 20 retained peer records.
QUIC v1 sends datagrams of up to 1,200 bytes and accepts up to 1,350 bytes.
A hosted connection accepts
up to 4,194,304 packets.

The retransmission queue holds 16 frame bundles, with 12 available for
bulk transfers and four recent packet numbers per bundle. NewReno starts
at 12,000 bytes, with a 2,400-byte minimum and a 16-datagram ceiling. A
gap of three packets or a delay of 9/8 of the larger of the latest and
smoothed round-trip times can trigger loss recovery. The three packet
number spaces share a window and exponential timeout backoff. Each
timeout permits one probe. ACKs, path probes, close packets and the
dedicated early flight bypass the paced queue.

The concurrent listener retains up to 32 closing or draining routes for
three probe intervals after releasing their workers. It may replay a
protected close up to three times on the validated path. A draining route
stays silent. After release, an unmatched short-header packet larger than
43 bytes can trigger a rate-limited 43-byte stateless reset. Reset tokens
last for one listener lifetime. Client and one-shot sockets close on return.

HTTP/3 negotiates dynamic QPACK with up to 4096 bytes per table and
16 blocked request streams. A peer can select zero capacity for static
encoding. A client making a single request sends its initial fields before
receiving peer settings and can still decode a dynamic response. The encoder
indexes selected reusable response fields. Each incoming control stream
has a sliding 16,383-byte window. A SETTINGS frame must fit in that
window. The connection allows three simultaneous peer unidirectional
streams, each with a maximum offset of 4,294,967,295 bytes. Field
sections use an 8192-byte header buffer.

Buffered HTTP/3 requests start with a receive window of up to 256 KiB.
It grows as data arrives, up to `maxBody` plus 32 KiB for framing.
Streaming keeps a 256 KiB window and allows up to 1 GiB of body data
within a 2 GiB limit for the entire encoded request. Both modes enforce
`maxBody` and track up to 64 out-of-order ranges per stream.

TLS on TCP has a separate 15-second handshake deadline. Each connection
has its own process from the start, so a slow handshake does not delay
other clients. When `maxConnections` is reached, a new connection replaces
the oldest unfinished handshake. If the system runs out of descriptors or
memory, the listener pauses for 100 ms and tries again. Listener,
connection and stream handles share 4096 slots per process with other
HTTP resources. The operating system can impose lower descriptor and
process limits.

For settings read from a configuration file, use
`http.configure(server, "maxStreams", "8")?`. It accepts the same names
and bounds. Numeric values use decimal digits and boolean switches use
`0` or `1`.

The following bounds apply independently of listener settings.

| Resource | Bound |
| --- | --- |
| Listeners per process, including those waiting for `run` | 8 |
| TCP request admission budget | Twice the worker count, minimum 4 and maximum 32. QUIC peers do not count |
| Request fields including trailers, custom response fields | 100 each |
| Custom response headers | 8192 bytes |
| Fixed reply or individual response chunk | 16 MiB each |
| QUIC retransmission queue per peer | 16 frame bundles |

When request slots fill, the server can reply 503 before invoking the handler.
HTTP/2 and QUIC also enforce their own flow control. With signal handling
enabled, `run` temporarily installs process-wide handlers for SIGINT and
SIGTERM and restores the previous dispositions on exit. Only one server can
own them at a time.

Shutdown stops new admissions, drops unfinished handshakes and waits for
active work and for replies that are still being delivered. At the drain
deadline the supervisor terminates remaining workers and returns an error.
Use timeouts on external operations and keep application writes safe if a
worker exits early.

## Build and test

The Linux endurance test mixes new HTTP/1.1 connections with groups of four HTTP/2 streams. After each batch of 64 requests it checks that the listener returns to its initial descriptor count and has no workers left. It also checks response bodies, admission counts, errors and shutdown. It requires procfs and defaults to 512 requests.

The HTTP/3 test sends 256 streaming POSTs by default. It runs four
requests at once and rotates the connection after every 64 requests.
The client waits for all four response headers before completing the
uploads. It checks binary data, trailers, metrics and worker cleanup.
It requires OpenSSL, aioquic and pylsqpack. Both tests verify graceful
shutdown. To run a longer workload on Linux ARM64 or x86-64, use

```sh
VELA_HTTP_ENDURANCE=2048 python3 -B packages/vela-http/tests/endurance.py
VELA_HTTP3_ENDURANCE=2048 python3 -B packages/vela-http/tests/h3_endurance.py
```

The two suites also interrupt uploads while all workers are occupied.
Each runs eight recovery rounds by default. Set `VELA_HTTP_RECOVERY=128`
to exercise memory growth after warmup. These tests read Linux
`/proc/PID/smaps_rollup` and sum proportional set size (PSS) across
the busy listener, connection processes and workers. They allow 128 MiB
in total and 16 MiB of growth after warmup. See the [full command and
results](VERIFICATION.md#resource-checks).

Both tests also record Linux resident memory after worker and descriptor
cleanup. The listener may grow by up to 64 MiB from startup and up to
16 MiB above its sample at 1,024 requests. An HTTP/3 peer may grow by
up to 32 MiB after the handshake. These fixed test budgets apply to each
sampled process. Short runs below 1,024 requests exercise only the startup
and peer budgets. The [HTTP/1.1 benchmark](PERFORMANCE.md) measures latency and throughput
separately from these resource checks.

To repeat them on ARM64 under QEMU from x86-64 Linux, run
`python3 -B packages/vela-http/tests/arm64.py endurance h3_endurance`.

The compiler includes the Vela HTTP, TLS and QUIC modules with the
program. No separate transport archive or package manager is required.
For local interoperability checks, use OpenSSL to generate temporary
credentials and a curl executable with HTTP/2 and HTTP/3 support.
Use a recent curl for multiplexing tests. Debian curl 8.14.1 can omit
the QPACK encoder stream and stall a request. See [curl issue 21463](https://github.com/curl/curl/issues/21463).

```sh
python3 packages/vela-http/tests/modern.py
python3 packages/vela-http/tests/concurrent_ops.py
python3 packages/vela-http/tests/certificate_paths.py
python3 packages/vela-http/tests/p384_sign.py
python3 packages/vela-http/tests/cert_fetch.py
python3 packages/vela-http/tests/ocsp.py
python3 packages/vela-http/tests/early_data.py
```

For independent HTTP/3 checks, install `aioquic` and `pylsqpack` in a
test environment. Run `python3 packages/vela-http/tests/quic_migration.py`,
`python3 packages/vela-http/tests/quic_recovery.py`
and `python3 packages/vela-http/tests/qpack_interop.py`. These peers exercise
connection ID changes, probe loss, Retry, key updates and out-of-order
compressed fields. Run `python3 packages/vela-http/tests/quic_limits.py` for
stream reuse, concurrent uploads and idle deadlines. Run
`python3 packages/vela-http/tests/h3_trailers.py` for buffered and
streaming trailers, blocked QPACK fields and paused readers.
Run `python3 packages/vela-http/tests/early_interop.py` for
ticket reuse, early packet loss and handshake fallback.
Only the tests use these dependencies.

Run `python3 packages/vela-http/tests/hostile.py` to try silent, slow and
malformed clients against a running server. It needs Python with TLS 1.3 and
`aioquic`. The `security_*.py` files beside it cover the defects found in the
0.7 review of TLS and QUIC. That review was internal. It is not an independent
security audit.
