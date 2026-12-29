# WebSockets

`import http` supports [RFC 6455](https://www.rfc-editor.org/rfc/rfc6455.html)
version 13 on an HTTP/1.1 connection. A socket ID is an opaque string.
Copying it refers to the same connection. Operations return a text `Result`
except for `wsReadBlob`, which returns `Result<Blob>`.

## Connect and send

Run against a trusted echo endpoint. Supply its URL as the first argument
and an optional private trust file as the second argument for WSS.

```vela
import http

fn main() {
    if arg(2) != "" { http.defaultTrust(arg(2))? }
    socket = http.wsConnect(arg(1), "", 5000)?
    http.wsSend(socket, "São Miguel 🌊")?
    print(http.wsRead(socket)?)
    http.wsClose(socket, 1000, "done")?
}
```

Use a `ws://` or `wss://` URL with a percent-encoded path and query.
The client rejects URL credentials and fragments. It connects directly
without proxy discovery or redirects.

WSS negotiates TLS 1.3 or 1.2 and verifies the server name, certificate dates and chain.
Vela reads a system CA bundle by default. To trust a private CA or exact
leaf, call `http.defaultTrust(path)?` before connecting. A bundle can hold
up to 512 certificates in 1 MiB. Vela verifies Ed25519, P-256, P-384 and RSA keys.
WSS shares the HTTP [certificate download and revocation policy](README.md#certificate-downloads-and-revocation).
Use `http.defaultTrust("")?` to disable default trust or
`http.systemTrust()?` to reload the system bundle.

The second argument of `http.wsConnect` accepts extra HTTP headers. Use `http.addHeader`,
`http.basic` or `http.bearer` to prepare them. The client owns the handshake,
Host, framing and connection headers. The URL limit is 8192 bytes and each
client handshake header block must fit in 16 KiB.

## Upgrade a request

This example accepts one local echo connection. Before upgrading a browser
client, validate the route, the exact allowed Origin and any credentials your
application requires. Local programs can also access a loopback listener.

```vela
import http

fn main() {
    server = http.listen("", 8080)?
    request = http.accept(server)?
    if http.target(request)? == "/echo" && http.header(request, "Origin")? == "" {
        socket = http.wsUpgrade(request, 5000)?
        message = http.wsRead(socket)?
        if http.wsBinary(socket)? == "1" {
            http.wsSendBinary(socket, message)?
        } else {
            http.wsSend(socket, message)?
        }
        http.wsClose(socket, 1000, "done")?
    } else {
        http.respond(request, 403, "", "")?
    }
    http.shutdown(server)?
}
```

The example is for a non-browser client that sends no Origin header. It
provides no authentication. Supply `ws://127.0.0.1:8080/echo` to the client above.

An upgrade requires an HTTP/1.1 GET with the correct handshake fields and
no body. The upgrade retains any bytes already read after the HTTP headers.
If handshake validation fails, the request remains available for an HTTP
error response. Closing a direct listener leaves upgraded sockets open.

For WSS use [`http.listenTls`](CONCURRENT.md) and upgrade in the
handler. Complete the exchange before returning or use [handoff](#hand-off-a-long-lived-connection)
to keep the socket open independently of the HTTP worker. HTTP/2 and HTTP/3
extended CONNECT are unsupported.

## Negotiate a protocol and compression

`http.wsOptions()` returns `http.WsOptions` with empty headers and protocols,
a 5000 ms timeout and compression disabled. Use `wsDial` with an endpoint
that supports at least one of the requested subprotocols.

```vela
import http

fn main() {
    if arg(2) != "" { http.defaultTrust(arg(2))? }
    options = http.wsOptions()
    options.timeoutMs = 10000
    options.protocols = "chat.v2, chat.v1"
    options.deflate = http.hasCodec("gzip")
    socket = http.wsDial(arg(1), options)?
    print(http.wsProtocol(socket)?)
    print(http.wsCompressed(socket)?)
    http.wsClose(socket, 1000, "done")?
}
```

On the server call `http.wsHandshake(request, options)` with empty
`options.headers`. The client accepts extra headers through this field.
The equivalent positional calls are
`http.wsOpen(url, headers, timeoutMs, protocols, deflate)` and
`http.wsAccept(request, timeoutMs, protocols, deflate)`.

- A nonempty protocol list requires a match. Supply up to 16 distinct
  case-sensitive HTTP tokens of at most 127 bytes each, separated by commas.
  The server chooses its first supported entry. `wsProtocol` returns the
  selected token or an empty string when no protocol was negotiated.
- Set `deflate` to offer or accept [permessage-deflate](https://www.rfc-editor.org/rfc/rfc7692.html).
  Both ends can fall back to uncompressed messages. `wsCompressed` returns
  `"1"` when negotiated and `"0"` otherwise. The client requires the server
  to reset compression history between messages. The server requests the
  same of its clients. Only the full-window, stateless profile is supported.
- Vela implements DEFLATE and inflation directly. Compression is
  optional. Leave it off for messages combining secrets with untrusted input.

## Messages and closing

- `http.wsSend(socket, text)` sends one NUL-free UTF-8 message.
- `http.wsSendBytes(socket, data)` sends a byte buffer or a `Blob` as one
  binary message. `http.wsReadBlob(socket)?` returns the original bytes of
  a complete text or binary message. Neither call uses base64.
- `http.wsSendBinary(socket, base64)` sends binary bytes from padded standard
  base64. Use `http.encodeBytes(buffer)?` with a Vela byte buffer.
- `http.wsRead(socket)` waits for one complete message. Read
  `http.wsBinary(socket)?` after either read call. It returns `"1"` for binary
  or `"0"` for text. `wsRead` represents binary as padded base64 and text as
  a plain string. An empty message is valid.
- `http.wsPing(socket, text)` sends up to 125 bytes. Reads handle incoming
  ping and pong frames automatically, including between message fragments.
- `http.wsClose(socket, 1000, reason)` starts an orderly close. A valid close
  code and a reason of at most 123 UTF-8 bytes are required. The call waits
  for a peer close until the deadline and releases the socket even on timeout.
  If the peer closes first, `wsRead` acknowledges it, releases the socket and
  returns an error containing the close code when present.
- `http.wsAbort(socket)` immediately releases the socket, discarding pending
  data and skipping the close handshake.

## Poll several sockets

Use these operations to drive several sockets from one process. A waiting
period of zero makes one bounded pass through immediately available I/O.
Positive waits allow up to 300000 ms. Partial frames survive between calls.

- `http.wsPoll(socket, ms)?` returns `"1"` when a complete message can be
  read and `"0"` while pending. A terminal error releases the socket.
- `http.wsWaitAny(ms)?` polls all the caller's sockets in round-robin order.
  It returns an ID with a complete message or a terminal error, or `""`
  when none is ready. Read that ID to consume the message or error.
- `http.wsQueue(socket, text)` and `http.wsQueueBytes(socket, data)` copy
  one outgoing message. Mutating a borrowed buffer afterward is safe.
  A second enqueue fails while the first is pending.
- `http.wsFlush(socket, ms)?` returns `"1"` once drained or `"0"` if more
  work remains. Polls and waits also advance queued writes and handle
  control frames. Blocking sends and close flush pending output first.

For example, this function handles at most one ready message per call.
It drops a slow peer if the previous reply still occupies its send queue.
Pair it with `http.acceptFor(server, 0)` to check a direct listener for
incoming upgrade requests between calls.

```vela
import http

fn echoOne() -> Result {
    id = http.wsWaitAny(10)?
    if id == "" { return success("") }
    data = http.wsReadBlob(id)
    if !data.ok { return success("") }
    sent = http.wsQueueBytes(id, data.value)
    if !sent.ok { return http.wsAbort(id) }
    return success("")
}
```

## Hand off a long-lived connection

After an upgrade inside [`http.run`](CONCURRENT.md), `http.wsHandoff(id, message)`
starts a separate callback process for that socket. Return from the HTTP
handler to free its worker slot. A successful handoff invalidates
the original ID. A failed handoff leaves the socket with the worker.
Hand off before reading and with no pending writes. Direct listeners and
outgoing clients use the polling API above.

This loopback example accepts non-browser binary messages and echoes them
with a single HTTP worker. Supply the certificate and key paths as arguments.

```vela
import http

fn message(socket: string) -> Result {
    data = http.wsReadBlob(socket)?
    if http.wsBinary(socket)? != "1" {
        return http.wsClose(socket, 1003, "binary messages only")
    }
    return http.wsQueueBytes(socket, data)
}

fn handle(request: string) -> Result {
    if http.target(request)? != "/echo" || http.header(request, "Origin")? != "" {
        return http.respond(request, 403, "", "")
    }
    upgrade = http.wsUpgrade(request, 5000)
    if !upgrade.ok { return http.respond(request, 400, "", "") }
    return http.wsHandoff(upgrade.value, message)
}

fn main() {
    listener = http.listenTls("", 8443, arg(1), arg(2))?
    http.run(listener, 1, 0, handle)?
}
```

- The callback must be a named `fn message(socket: string) -> Result`.
  It receives the socket ID once per complete message. Read once with
  `wsRead` or `wsReadBlob`. Returning an error or leaving the message
  unread drops that socket. Peer disconnects require no callback.
- Send a reply with `wsQueue` or `wsQueueBytes`. The next callback for that
  socket waits for its output to drain. `wsClose` schedules an orderly
  close after any queued reply, bounded by the socket's timeout.
  `wsAbort` closes immediately.
- Callbacks run serially on one socket. Different sockets run independently.
  Keep callbacks brief. Blocking sends, pings and positive waits in
  `wsPoll` and `wsFlush` are rejected on the callback socket.
  `wsPoll(id, 0)` checks the current message and `wsFlush(id, 0)`
  can advance a pending write.
- Each handed-off socket still occupies one connection slot. Secure
  connections also use a TLS relay process. Listener shutdown closes
  the control channel and the callback loop exits when it next polls.

## Limits and checks

The upgrade and synchronous operations use a timeout of 1–300000 ms.
Partial reads, fragments and control frames share the operation deadline.
A WSS connection also has a separate 15-second TLS handshake deadline. Transport
errors, blocking timeouts and malformed frames invalidate the ID. A poll
or flush returning `"0"` leaves it open. An invalid local send argument
leaves a live socket available to retry.

`http.wsPoll`, `http.wsFlush` and `http.wsWaitAny` accept waits of
0–300000 ms. Vela checks this range before looking up a socket ID,
so an invalid wait takes precedence over a stale ID.

WebSockets share a table of 4096 handles per process with other HTTP
resources. File descriptor, process and memory limits can reduce capacity.
Messages may use up to 4096 fragments
and 16 MiB of payload, enforced on both wire and decompressed data before
base64 encoding. Compression runs synchronously. Inbound text containing NUL
is unsupported. Send arbitrary bytes as binary. There is no automatic
reconnect. Outside handoff, the caller drives all socket progress.

Run both loopback suites from the repository root. TLS checks generate
temporary certificates with OpenSSL. The WebSocket client, server,
compression and TLS code are part of the Vela HTTP package.

```sh
python3 packages/vela-http/tests/websocket.py
python3 packages/vela-http/tests/ws_ops.py
```
