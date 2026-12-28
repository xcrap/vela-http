# WebSockets

`import http` supports [RFC 6455](https://www.rfc-editor.org/rfc/rfc6455.html)
version 13 on an HTTP/1.1 connection. All calls return a text `Result`.
The socket ID is an opaque string. Copying it refers to the same connection.

## Connect and send

Run against a trusted echo endpoint. Supply its URL as the first argument.

```vela
import http

fn main() {
    socket = http.wsConnect(arg(1), "", 5000)?
    http.wsSend(socket, "São Miguel 🌊")?
    print(http.wsRead(socket)?)
    http.wsClose(socket, 1000, "done")?
}
```

Use a `ws://` or `wss://` URL with a percent-encoded path and query.
The client rejects URL credentials and fragments. It connects directly
without proxy discovery or redirects. For `wss://`, system libcurl handles TLS
with certificate and hostname verification. Prefer `wss://` outside local tests.

The second argument accepts extra HTTP headers. Use `http.addHeader`,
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
no body. The direct HTTP/1 listener also rejects buffered follow-up data.
If handshake validation fails, the request remains available for an HTTP
error response. Closing a direct listener leaves upgraded sockets open.

For native WSS use [`http.listenTls`](CONCURRENT.md) and call
`http.wsUpgrade` in the handler. Read, write and close the socket before
returning. A WebSocket occupies one worker and expires when that handler
returns. HTTP/2 and HTTP/3 extended CONNECT are unsupported.

## Messages and closing

- `http.wsSend(socket, text)` sends one NUL-free UTF-8 message.
- `http.wsSendBinary(socket, base64)` sends binary bytes from padded standard
  base64. Use `http.encodeBytes(buffer)?` with a Vela byte buffer.
- `http.wsRead(socket)` waits for one complete message. Read
  `http.wsBinary(socket)?` after success. It returns `"1"` for base64-encoded
  binary or `"0"` for plain text. An empty string is a valid message.
- `http.wsPing(socket, text)` sends up to 125 bytes. Reads handle incoming
  ping and pong frames automatically, including between message fragments.
- `http.wsClose(socket, 1000, reason)` starts an orderly close. A valid close
  code and a reason of at most 123 UTF-8 bytes are required. The call waits
  for a peer close until the deadline and releases the socket even on timeout.
  If the peer closes first, `wsRead` acknowledges it, releases the socket and
  returns an error containing the close code when present.

Each operation blocks for up to the configured timeout of 1–300000 ms.
Partial reads, fragments and control frames share that deadline. Transport
errors, timeouts and malformed frames invalidate the ID. An invalid local
send argument leaves a live socket available to retry. A process can hold
32 WebSockets. Messages may use up to 4096 fragments and 16 MiB of payload
before base64 encoding. Inbound text containing NUL is unsupported. Send
arbitrary bytes as binary. The implementation does not negotiate extensions,
compression or subprotocols. It has no background reader or automatic reconnect.

Run `python3 packages/vela-http/tests/websocket.py` from the repository root.
The fixtures use loopback only. The TLS rejection test creates a temporary
self-signed certificate with the system openssl command.
