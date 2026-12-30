# Direct HTTP/1 server

For parallel Vela handlers, HTTPS, HTTP/2 or HTTP/3 see
[Concurrent HTTP servers](CONCURRENT.md). Both APIs use the same request
accessors and response functions.

Use `import http` to handle HTTP/1 requests directly in a Vela program. The
example serves an echo endpoint for up to 100 requests. It stops after 30
seconds without a complete request.

```vela
import http

fn reply(req: string) -> Result {
    if http.target(req)? != "/echo" {
        return http.respond(req, 404, "", "Unknown endpoint")
    }
    if http.method(req)? != "POST" {
        return http.respond(req, 405, "Allow: POST", "")
    }
    body = http.body(req)
    if !body.ok {
        return http.respond(req, 400, "", "Expected UTF-8 text")
    }
    return http.respond(req, 200, "Content-Type: text/plain; charset=utf-8", body.value)
}

fn main() {
    server = http.listen("", 8080)?
    remaining = 100
    while remaining > 0 {
        req = http.acceptFor(server, 30000)?
        if req == "" {
            remaining = 0
        } else {
            sent = reply(req)
            if !sent.ok { print(sent.error) }
            remaining = remaining - 1
        }
    }
    http.shutdown(server)?
}
```

Save as `echo.vel`, run `./vela run echo.vel`, then use a second terminal.

```sh
curl -i --data 'São Miguel' http://127.0.0.1:8080/echo
```

## Listen and read

- `http.listen(address, port)?` returns an opaque server ID. An empty address
  or `localhost` selects IPv4 loopback. Use a numeric IPv4 or IPv6 address
  for a specific interface. IPv6 listeners accept IPv6 only. Port `0`
  requests an available port. Use `http.port(server)?` for its decimal text.
- `http.accept(server)?` waits for a request and returns its ID.
  `http.acceptFor(server, milliseconds)?` returns `""` on timeout and keeps
  partially read requests for the next call. Use `0` for one nonblocking
  poll or a timeout up to 2,147,483,647 ms.
- `http.protocol(req)?` reports `HTTP/1.0` or `HTTP/1.1` on this listener.
- `http.method(req)?` gives the original method. `http.target(req)?` gives
  the raw path with its query string, or `*` for `OPTIONS *`. No URL decoding,
  routing, filesystem access or form parsing happens automatically.
- `http.header(req, name)?` looks up the first matching field, ignoring name
  case. An absent field gives `""`. Use `http.headers(req)?` for all fields
  in order, including duplicates. They are separated by CRLF and have outer
  whitespace trimmed. `http.trailers(req)?` returns a separate list of trailer
  fields. Use `http.findHeader(list, name)` to distinguish absent and empty.
- `http.body(req)?` returns NUL-free UTF-8 text. `http.body64(req)?` accepts
  arbitrary bytes and returns standard padded base64. `http.bodyBytes(req)?`
  returns a raw `Blob`. The default listener buffers the request before
  delivery. Content encodings remain intact.
- Use `http.peer(req)?`, `http.trace(req)?` and `http.metrics(server)?`
  for socket address, request ID and counters. See [access logs](CONTENT.md#access-logs).

## Receive a body incrementally

Call `http.streaming(server, true)?` before the first accept. The listener
delivers a request once its fields are ready. Each `http.bodyChunk(req)?`
returns a `Blob` of up to 16 KiB, stripping chunk framing. An empty Blob
indicates EOF. Read trailers then. Buffered accessors reject streaming
requests. The read deadline covers the entire request, including time
spent in the application. An invalid or late upload fails the read and
closes the connection. A reply started before the end of the body also
disables keep-alive. The handler may alternate body reads and response
chunks before calling `finish`. Once the reply is complete the ID expires.

Try the [one-request counter](examples/stream.vel) from the repository root.
Start the server in one terminal and run curl in another.

```sh
./vela run packages/vela-http/examples/stream.vel
curl --data-binary @README.md http://127.0.0.1:18081/count
```

Set `http.maxConnections(server, n)?`, `http.maxHeaders(server, bytes)?`,
`http.maxBody(server, bytes)?`, `http.readTimeout(server, ms)?`,
`http.writeTimeout(server, ms)?` and `http.idleTimeout(server, ms)?` before
accepting requests. Enable streaming first when raising the body limit
above 16 MiB. Timeout values are 1–2,147,483,647 milliseconds.

## Respond and release

- `http.respond(req, status, headers, text)?` sends a complete reply.
  `http.respondBytes(req, status, headers, data)?` accepts a `Blob` or
  `u8[]`. `http.respond64(req, status, headers, base64)?` decodes base64.
  Use `""` for no extra fields. Build dynamic fields with
  `http.addHeader(list, name, value)?` so untrusted values cannot introduce
  extra fields. The server owns connection and framing headers.
- Final statuses range from 200 through 599. For HEAD supply the ordinary
  response body. The server calculates its length and suppresses the bytes.
  Status 204, 205 and 304 require empty bodies. The server omits Content-Length
  for 204 and 304 and sends a zero length for 205.
- For an HTTP/1.1 response with a body, call `http.start(req, status, headers)?`,
  write text with `http.chunk(req, data)?` or binary with
  `http.chunkBytes(req, data)?` or `http.chunk64(req, base64)?`.
  Close the response with `http.finish(req)?`. Empty chunks
  have no effect. Streaming is unavailable for HEAD, 204, 205 and 304.
- A completed reply or socket write failure invalidates the request ID.
  Local validation errors leave it available to correct the reply. A
  successful [WebSocket upgrade](WEBSOCKET.md) transfers the connection to
  the new socket ID. Copying an ID does not duplicate its resource.
- `http.shutdown(server)?` closes the listener and every HTTP connection it
  owns, including unanswered requests. Finish pending replies first for a
  graceful stop. Upgraded WebSockets have their own lifetime.

## Operation and limits

The Vela poll loop reads several clients on the calling process, including
clients waiting on different parts of a request. One connection can have one request with the application
at a time. Pipelined requests are delivered in wire order after the previous
response. Handlers and response writes run synchronously. A long handler or a
slow reader can delay other clients. Call `accept` or `acceptFor` regularly
to make progress and enforce receive deadlines. Listener and request IDs
share a table of 4096 handles per process with other HTTP resources.
Each accepted connection also needs a file descriptor. The operating
system can impose a lower limit.

| Resource | Limit |
| --- | --- |
| Direct and concurrent listeners combined per process | 8 |
| Active connections per listener | 64 by default, configurable from 1 to 1024 |
| Requests per HTTP/1.1 connection | 100 |
| Request line and headers together, trailers, each chunk size line | 8192 bytes per section by default, configurable from 512 to 65536 |
| Custom reply headers | 8192 bytes |
| Request fields including trailers, custom reply fields | 100 per message |
| Request body | 16 MiB by default, configurable up to 16 MiB buffered or 1 TiB streamed |
| Fixed reply body, individual response chunk | 16 MiB each |
| Buffered request body data per listener | 64 MiB of payload across connections |
| Request chunk count and framing overhead | 65,536 chunks and 1 MiB |
| Read deadline and idle time between requests | 5 seconds each by default |
| Write deadline | 5 seconds per reply or streaming call by default |

HTTP/1.1 requires a single Host field. The server accepts Content-Length,
chunked requests with extensions and trailers, and `Expect: 100-continue`.
HTTP/1.0 ignores this expectation. Other or repeated expectations receive
417. Header lines must end with CRLF. A bare LF or a CR followed by a
different byte receives 400 as soon as the server sees it.
It validates and ignores chunk extensions. It rejects ambiguous framing,
folded fields and trailers that would change framing, routing or credentials.
A rejection closes the connection. With streaming enabled, a bad body
may be discovered after dispatch. HTTP/1.0 connections close after one response. The direct HTTP/1 listener does not support proxy requests or CONNECT
tunnels. To serve [WebSockets over HTTP/2 or HTTP/3](WEBSOCKET.md#extended-connect-over-http2-and-http3),
use a concurrent listener with `http.run`.

`http.listen` accepts plaintext connections. To serve TLS directly, use
[`http.listenTls` and `http.run`](CONCURRENT.md). Validate allowed hosts,
browser origins and credentials in the application or a trusted proxy.

Run the direct server checks from the repository root.

```sh
python3 packages/vela-http/tests/server.py
python3 packages/vela-http/tests/direct_ops.py
python3 packages/vela-http/tests/host_server.py
```
