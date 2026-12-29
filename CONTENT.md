# Content and access logs

Both the [direct](SERVER.md) and [concurrent](CONCURRENT.md) listeners use
the same Vela helpers for files, compression, event streams and logging.
Run the [example](examples/content.vel) from the repository root. It binds
to loopback and exits after 30 seconds without a request.

```sh
./vela run packages/vela-http/examples/content.vel README.md
```

In a second terminal, request a range, a compressed page and an event.

```sh
curl -i --range 0-23 http://127.0.0.1:18080/file
curl -i --compressed http://127.0.0.1:18080/
curl -N http://127.0.0.1:18080/events
```

File and compression helpers read the request headers as UTF-8. Invalid
text produces an empty 400 response. Repeated Accept-Encoding and ETag
condition fields are considered together in wire order. Multiple Range
fields fall back to the full file.

## Serve a file

Pass a trusted local path to `http.serveFile(req, path, media)?`. For
example, map a fixed route to a known file. Never append a request target
directly to a filesystem path. Vela opens regular files
and rejects a final symlink. Directories in the path must be trusted.
Publish updates by replacing the file atomically. An open file descriptor
survives replacement, but in-place edits can change its contents during a read.

- GET returns the bytes. HEAD sends the full length without reading the data.
  Other methods receive 405 with `Allow: GET, HEAD`.
- Responses include a metadata-based ETag, Last-Modified and Accept-Ranges.
  `If-Match` uses strong comparison and takes precedence over
  `If-Unmodified-Since`. A failed precondition returns 412.
  `If-None-Match` uses weak comparison and takes precedence over
  `If-Modified-Since`. A cache hit returns 304. Date preconditions use
  IMF-fixdate at one-second resolution. Other formats are ignored.
- For GET, a single `bytes` range can specify both ends, a starting offset
  or a suffix. A matching `If-Range` requires the strong tag or the exact
  Last-Modified value. A stale validator selects the full file. A satisfied
  range returns 206 and Content-Range. A valid range that cannot be
  satisfied returns 416. Malformed and multi-range fields are ignored.
- Responses up to 1 MiB are buffered. Larger ones reuse a 64 KiB buffer and
  require HTTP/1.1, HTTP/2 or HTTP/3. Each read waits for the previous
  chunk to be accepted. A failed read or write ends the operation. Close
  a direct listener or return the error from a concurrent handler if a
  response has already started.

The [range and validator code](src/content.vel) runs in Vela. For a custom
HEAD response, `http.headLength(req, status, headers, byteCount)?` sets
the length without allocating a body.

For custom reads, open a trusted path with `file = http.openAsset(path)?`.
`n = http.readAssetInto(file, offset, mut data)?` fills up to `data.len`
bytes and returns zero at the original end of the file. Only the first
`n` bytes belong to this read. An offset past the end or an unexpected
short read fails. Close the handle with `http.closeAsset(file)` even on
error. Use a mutable buffer of 1 byte to 16 MiB and discard its contents
after a failed read. A process can hold up to 16 open HTTP assets.

## Choose a content encoding

Use `http.respondCompressed(req, status, headers, text)?` or
`http.respondCompressedBytes(req, status, headers, data)?` for a complete
unencoded representation. The byte version accepts a `Blob` or `u8[]`.
Leave streaming, partial and bodyless replies uncompressed. Both input and
encoded output must fit the 16 MiB buffered limit. Avoid compressing secrets
together with user-controlled content.

[Negotiation](src/encoding.vel) uses Accept-Encoding weights, wildcards,
explicit exclusions and the three built-in Vela encoders. Equal weights favor Zstandard,
then Brotli, then gzip. An absent field selects identity. Replies vary on
Accept-Encoding. If every available representation is excluded the client
receives 406. Compression changes a strong ETag such as `"v1"` to
`W/"v1"`. Identity replies keep the original tag.

- `http.selectEncoding(offer)?` chooses a coding. `http.hasCodec(name)`
  checks whether Vela recognizes a coding. `http.compressBytes(name, data)?` returns a Blob.
  Use `"gzip"`, `"br"` or `"zstd"` for an encoder.
- `n = http.compressInto(name, data, mut output)?` writes into a separate
  reusable buffer of 1 byte to 16 MiB. Keep the first `n` bytes or copy
  them with `snapshot(output, 0, n)?`. A buffer that is too small returns
  an error and may contain partial output.
- `http.textBytes(value)?` converts a string to a Blob.
  `http.bytesText(data)?` requires NUL-free UTF-8.
- Vela implements gzip, Brotli and Zstandard directly. All three are
  available in the same build. Compression runs synchronously. An input
  near the size limit can expand beyond the available output buffer.

## Server-sent events

Call `http.beginEvents(req)?` on a GET request. It starts a UTF-8 event
stream, requests no cache or transformation and disables proxy buffering
where X-Accel-Buffering is honored. Send messages with
`http.event(req, name, data, id)?`. Empty names and IDs omit those fields.
Names and IDs must be single lines. Data preserves empty lines and handles
CRLF, CR and LF. `http.eventText(name, data, id)?` formats an event alone.

Use `http.retryEvents(req, milliseconds)?` for the reconnect interval and
`http.heartbeat(req)?` to send a comment. For resumption, read
`http.header(req, "Last-Event-ID")?` and have the application select events
to replay. Finish with `http.finish(req)?`. An open stream occupies its
handler until it returns. Plan for one worker process per active event
stream on a concurrent server. For HTTP/3, send a heartbeat before
`writeTimeout` expires if there are no events to send. For example, with
the default 5-second timeout, send a heartbeat every 2 seconds. Each
successful response write extends the connection deadline.

## Access logs

Capture `info = http.access(req)?` before replying. Call
`http.logAccess(info, status)` after a successful reply to print one JSON
line. `http.logEntry(info, status)` returns the same line as a string.
Supply the actual response status. The helpers do not infer a status from a
conditional or negotiated response.

The record includes a local request ID, the socket peer's IP, protocol,
method, path without the query, status and elapsed milliseconds since capture.
It excludes headers, cookies and bodies. Paths may still contain private
values. Use `http.peer(req)?` and `http.trace(req)?` for individual fields.
The trace is local to the server and does not automatically propagate to
other services.

`http.metrics(server)?` on a direct listener, or `http.metrics(req)?` in a
handler before replying, returns JSON with connections, accepted connections, requests,
active requests, rejections, timeouts and errors. See [the concurrent listener guide](CONCURRENT.md#observe-a-running-server)
for its counter definitions.
Workers inherit a snapshot at dispatch. Counts can lag concurrent activity.
Keep metrics behind application access controls.

Run `python3 packages/vela-http/tests/content.py` for range, validation and
independent decoder checks. The [interoperability suite](tests/interop.py)
also exercises file serving over TLS, HTTP/2 and HTTP/3.
