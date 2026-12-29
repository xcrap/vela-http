# Freestanding Vela HTTP

The [freestanding modules](pure/) are written entirely in Vela. The
`aarch64-linux-freestanding` target links a static Linux ARM64 executable
directly against Vela's [kernel entry and system calls](https://github.com/xcrap/vela/blob/main/packages/vela/src/freestanding.s).
There is no libc, libcurl, OpenSSL, zlib, Cargo archive or Rust runtime in
the executable. Building the Vela compiler still uses its usual toolchain.

## Use the regular HTTP API

The same [`import http` API](README.md#hosted-api) also builds on this
target. The commands below compile the standard JSON client and server
with the same compiler as the lower-level examples.

```sh
mkdir -p .build/http
./vela build packages/vela-http/examples/server.vel --target aarch64-linux-freestanding -o .build/http/patch-server
./vela build packages/vela-http/examples/client.vel --target aarch64-linux-freestanding -o .build/http/patch-client
```

Start the server on Linux ARM64 and run the client in another terminal.
It prints `Hello, São Miguel`. The [static API check](tests/static_api.py)
also inspects the ELF headers and symbol table. The usual API supports
configured trust anchors, mutual TLS and multiplexed servers. TLS and
QUIC remain experimental and have no independent security audit.

The rest of this guide describes the lower-level, caller-buffer APIs
under [pure/](pure/). Their entry points and limits differ from the
regular HTTP API.

## Run a client and server

From the repository root, build both programs on Linux ARM64 or Apple Silicon.
On macOS, the assembler is Clang and the linker is `ld.lld`. On Linux the
compiler uses GNU `as` and `ld`, prefixed with `aarch64-linux-gnu-` on x86-64.

```sh
mkdir -p .build/http
./vela build packages/vela-http/pure/serve_example.vel --target aarch64-linux-freestanding -o .build/http/server
./vela build packages/vela-http/pure/client_example.vel --target aarch64-linux-freestanding -o .build/http/client
```

On Linux ARM64, start the server with a limit of one request. Run the client
in a second terminal. It prints `Hello from Vela!` and both processes exit.

```sh
.build/http/server 8080 1
```

```sh
.build/http/client 8080
```

Omit the server's request limit for continuous operation. The examples bind
to loopback. The server also echoes a binary body on `/echo`, returns the
first uploaded file on `POST /upload` and negotiates gzip on `/gzip`.

## Encrypted connections

The pinned TLS example requires the **32 raw bytes of the SHA-256 digest of the
trusted leaf certificate in DER form**. Associate each pin with its intended
host ahead of time. The client matches the exact leaf, verifies its validity
period against the Linux wall clock, checks its subject alternative names
and verifies proof of possession of its Ed25519 key. Name matching accepts
exact ASCII DNS names and canonical IPv4 addresses. Wildcards and common
name fallback are unsupported. The client does not evaluate a public trust
store, chain of issuers or revocation status. A new certificate needs a new
pin. Failed handshakes never fall back to plaintext.

The server examples read a private 32-byte Ed25519 seed, a two-byte
big-endian certificate length and the DER certificate from standard input.
Keep the seed private. Only distribute the pin to clients. Use
[identity_example](pure/identity_example.vel) to create a disposable,
self-signed localhost identity valid for a day. It reads kernel randomness,
builds the certificate and signs it entirely in Vela.

From the repository root, build all three examples. Run the identity
commands on Linux ARM64. Save the temporary directory path to use in both
terminals.

```sh
mkdir -p .build/http
./vela build packages/vela-http/pure/identity_example.vel --target aarch64-linux-freestanding -o .build/http/identity
./vela build packages/vela-http/pure/secure_example.vel --target aarch64-linux-freestanding -o .build/http/secure
./vela build packages/vela-http/pure/quic_example.vel --target aarch64-linux-freestanding -o .build/http/quic
```

```sh
umask 077
id_dir=$(mktemp -d)
.build/http/identity 1 > "$id_dir/identity.bin"
.build/http/identity 0 < "$id_dir/identity.bin" > "$id_dir/pin.bin"
echo "$id_dir"
```

Start the server in the first terminal. In the second, set `id_dir` to the
printed path and run the matching client. Each server accepts one connection.
The WSS and HTTP/3 clients print binary data, so pipe their output through
`od` to see the bytes.

| Protocol | Server | Client |
| --- | --- | --- |
| HTTPS, HTTP/1.1 | `.build/http/secure 8443 1 < "$id_dir/identity.bin"` | `.build/http/secure 8443 0 < "$id_dir/pin.bin"` |
| HTTPS, HTTP/2 | `.build/http/secure 8443 5 < "$id_dir/identity.bin"` | `.build/http/secure 8443 4 < "$id_dir/pin.bin"` |
| WSS | `.build/http/secure 8443 3 < "$id_dir/identity.bin"` | `.build/http/secure 8443 2 < "$id_dir/pin.bin" \| od -tx1` |
| HTTP/3 over QUIC v1 | `.build/http/quic 8443 1 < "$id_dir/identity.bin"` | `.build/http/quic 8443 3 < "$id_dir/pin.bin" \| od -tx1` |

Remove the temporary credentials after the test. The HTTP/1.1 client prints
`Hello over TLS!`, HTTP/2 prints `Hello over h2!`, and both binary exchanges
return `00 ff 41 0d 0a`.

### Transport limits

* [tls](pure/tls.vel) and [tls12client](pure/tls12client.vel) support
  TLS 1.3 and TLS 1.2 over TCP with X25519, P-256 or P-384 key exchange,
  AES-128-GCM and SHA-256. TLS 1.3 over TCP also supports
  [ChaCha20-Poly1305](pure/chacha.vel). The application selects one ALPN protocol per
  connection. A leaf may contain up to 16 KiB, 64 extensions and 128 subject
  alternative names. The authenticated entry points support mutual TLS.
  TCP accepts one TLS 1.3 retry for a cookie or missing share.
  `import http` supports [opt-in TCP resumption](CONCURRENT.md#tls-13-resumption-over-tcp).
  The standalone examples use full handshakes. TCP never enables early data.
  QUIC uses TLS 1.3, offers all three key shares together and uses QUIC Retry
  for address validation. [tickets](pure/tickets.vel) implements single-use
  tickets for both transports. [qearly](pure/qearly.vel) handles QUIC early data.
* [tlsio](pure/tlsio.vel) handles TCP records, post-handshake key updates and
  close alerts in a relay process. A successful handshake returns a plaintext
  channel over a local socket pair. Call `tlsio.finish` once and check its
  result before trusting a close-delimited response. Close the original TCP
  descriptor separately. [secure](pure/secure.vel) supplies the HTTPS and WSS
  entry points. [wsclient](pure/wsclient.vel) sends masked messages and
  handles fragmented replies, control frames and close.
* [quic](pure/quic.vel) carries TLS handshake messages in QUIC CRYPTO frames
  over IPv4 UDP. The example uses one request stream, dynamic QPACK
  and bounded retransmissions. The client sends GET or POST. Its request
  frames share an 8 KiB buffer. The server handler has an 8,000-byte reply
  buffer. The example binds to loopback. Use mode 8 to exercise an active
  client migration with `quic.exchangePath`. The peer must confirm the
  handshake, permit migration and provide a spare connection ID.
  The server validates new paths and supports NAT rebinding. Use mode 9
  or `quic.serveRetry` for address validation. Both peers update keys
  automatically. Use `quic.updateKeys` for an explicit transition after
  confirmation. The low-level `clientHandshakeEarly`, `serverHandshakeEarly`
  and `collectTicket` calls require application-owned ticket storage.
  See [the server guide](CONCURRENT.md#quic-retry-key-updates-and-early-data)
  for the standard API. [qrecovery](pure/qrecovery.vel) implements
  bounded NewReno congestion control, pacing, loss detection and probe timers.

## Use the modules in your own project

Vela resolves imports from siblings or the entry file's `packages` directory.
The following example creates an isolated project with only Vela library modules
and one server entry point. Edit the handler in `main.vel` to change routes.

```sh
project=$(mktemp -d)
for source in packages/vela-http/pure/*.vel; do
    name=$(basename "$source" .vel)
    case "$name" in
        test_*|*_example) continue ;;
    esac
    mkdir -p "$project/packages/$name"
    cp "$source" "$project/packages/$name/"
done
cp packages/vela-http/pure/serve_example.vel "$project/main.vel"
./vela build "$project/main.vel" --target aarch64-linux-freestanding -o "$project/server"
```

The HTTP/1 and WebSocket servers reuse the Vela wire parsers in `import http`.
The compiler drops unused hosted functions. The freestanding target rejects
unavailable runtime calls at build time.

| Module and example | Behavior and limits |
| --- | --- |
| [client](pure/client_example.vel) | One HTTP/1 exchange per connection. GET, POST, HEAD, PUT, PATCH, DELETE and OPTIONS. The request head is limited to 4 KiB, including up to 128 application fields. The caller supplies response buffers. |
| [serve](pure/serve_example.vel) | HTTP/1.0 and HTTP/1.1, up to 100 requests per connection. Supports chunked bodies, trailers and 100 Continue. Request head and trailers have separate 8 KiB budgets. The decoded body and reply each fit 16 KiB. Reply fields share the reply budget. |
| [workers](pure/concurrency_example.vel) | One to 64 processes with a shared listener and private handler state. Arguments are port, workers, connection limit per worker and IP family. Use `8080 4 0 6` for four IPv6 loopback workers. A failed worker stops the group. |
| [h2](pure/h2_example.vel) and [h2client](pure/h2client_example.vel) | Prior-knowledge h2c. Static HPACK with Huffman decoding, an 8 KiB header budget and 16 KiB bodies. The server permits one active stream per connection. The client makes one GET or binary POST. No push or dynamic table. |
| [ws](pure/ws_example.vel) | WebSocket server at `/ws`. Supports fragmented text and binary messages, ping, pong and close. A message or reply can contain up to 8 KiB. No extensions or subprotocol negotiation. |
| [resolve](pure/dns_example.vel) | A lookup with AAAA fallback using an explicit IPv4 UDP resolver and an ASCII name. Follows in-order CNAME answers. Rejects truncated replies. No DNS over TCP or automatic system resolver discovery. |
| [gzip](pure/gzip_example.vel) and [inflate](pure/inflate.vel) | Compress or decode a single gzip member in caller-owned buffers. Decode stored, fixed and dynamic DEFLATE blocks and check CRC and size. |
| [multipart](pure/multipart.vel) | Binary fields and file parts with bounded headers. The caller selects the boundary. The scanner returns offsets into the input and can resume after more bytes arrive. |
| [h3](pure/h3.vel) and [qpack](pure/qpack.vel) | HTTP/3 frames, variable-length integers, stream ordering, SETTINGS, dynamic field sections and [QPACK tables](pure/qtable.vel). See [the stream tests](pure/test_h3.vel). |

Use `client.requestWithHeaders` for custom fields. Supply CRLF-terminated
lines without a blank line. The client controls message framing, the Host
field and connection options. Gzip decoding is explicit. Check `reply.error`
before using lengths or reading a response. An HTTP error status such as
404 is a valid reply.

For an existing connected socket, call `serve.connection`, `h2.serve` or
`ws.session`. The caller closes the socket. A `workers.supervise` callback
borrows its descriptor and the worker closes it after the callback returns.
Use [sock](pure/sock.vel) for nonblocking IPv4 and IPv6 TCP. IPv6 addresses
are 16 network-order bytes with a zero scope ID. The high-level clients
currently dial numeric IPv4 addresses.

## Verify the binaries

On Linux ARM64 and x86-64, the baseline tests use Python 3 with TLS 1.3 and the OpenSSL
CLI with Ed25519 support. Install curl with HTTP/2 support for both curl
tests. Add `--interop` with Python packages `aioquic` and `cryptography` for
independent QUIC peers and random cryptographic test fixtures. These
dependencies are confined to the test driver. On x86-64 Linux the driver runs
audited binaries with `qemu-aarch64`. Install `qemu-user` for execution.

```sh
python3 -B packages/vela-http/tests/pure.py
```

To cross-compile and inspect on macOS, run the first command. Transfer the
output directory alongside this checkout to Linux ARM64 and run the second.

```sh
python3 -B packages/vela-http/tests/pure.py --build-only .build/http-check
python3 -B packages/vela-http/tests/pure.py --run-only .build/http-check
```

The [test driver](tests/pure.py) checks for Vela-only sources in `pure/`,
rejects package-local foreign declarations and verifies the ELF machine,
static entry points, segment permissions and symbol table. It rejects a
dynamic loader, undefined symbols and unexpected function names. The
[compiler's freestanding linker](https://github.com/xcrap/vela/blob/main/packages/vela/src/freestanding.rs) controls the
two link inputs and accepts no native libraries.

For a separate dependency check, use a disposable Linux ARM64 VM where the
test process can call `chroot`. Run the following after building into
`.build/http-check`. The [test driver](tests/empty_root.py) places only the
identity, secure and QUIC executables in a new root, clears their environment
and runs each encrypted exchange. All fixture generation, TLS, HTTPS, WSS,
QUIC and HTTP/3 code inside that root runs in the three Vela executables.

```sh
python3 -B packages/vela-http/tests/empty_root.py .build/http-check
```
