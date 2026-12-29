# HTTP verification and review scope

**TLS and QUIC still need an independent security audit.** These tests
exercise application behavior and interoperability. The peer implementations
are independent of Vela. The maintainers running them are part of the project.

## Reproduce the checks

Use a Vela workspace with the revision under review at `packages/vela-http`.
Run the following commands at the workspace root. Record both revisions
because the compiler and kernel interface are supplied by the workspace.

```sh
git rev-parse HEAD
git -C packages/vela-http rev-parse HEAD
git -C packages/vela-http status --short
uname -sm
python3 -c 'import ssl,sys; print(sys.version, ssl.OPENSSL_VERSION)'
openssl version
curl -V
go version
sh packages/vela-http/tests/native.sh
```

The [native workflow](.github/workflows/native.yml) pins the Vela checkout
and tests the current package revision. It checks the OS and CPU, inspects
a built client's machine type and executes loopback tests on Linux ARM64
and Apple Silicon. A skipped case fails the native script. Per-run evidence
is available in the [Actions logs](https://github.com/xcrap/vela-http/actions/workflows/native.yml).
Check both job conclusions before attributing a result to either platform.

Use Python with TLS 1.3, OpenSSL 3, aioquic, pylsqpack, h2 and a Go toolchain
for the test peers. The [Go fixture](tests/go_peer.go) uses the standard
library with external modules and cgo disabled. Go is used only for tests.
The Linux endurance checks need procfs. For the larger suite below use
curl with HTTP/2 and HTTP/3. Record skips separately from executed cases.

## Protocol controls

| Behavior to confirm | Reproducible evidence |
| --- | --- |
| The client validates server identity and chain. The server checks required client certificates before dispatch. | [Certificate paths](tests/certificate_paths.py), [identity and exact TLS versions](tests/client_ops.py) |
| The configured revocation policy checks fresh, signed status from an allowed issuer or delegated responder. | [Offline and local OCSP cases](tests/ocsp.py) |
| Negotiation handles a supported alternative group, fragmented hellos and resumption policy. | [TLS 1.3 resumption](tests/tls_resumption.py), [TLS version and group negotiation](tests/modern.py) |
| TLS 1.3 with ALPN h2 carries overlapping streams in both client and server roles. | [Go net/http interoperability](tests/go_interop.py), including a 96,000-byte echo while another stream stays open |
| Connection IDs, preferred paths, Retry and key updates work with an independent QUIC peer. | [Migration](tests/quic_migration.py) and [loss recovery, close, drain and reset](tests/quic_recovery.py) |
| An early request can fall back to 1-RTT. Ticket reuse and ordinary headers are subject to listener policy. | [0-RTT interoperability](tests/early_interop.py) |
| Independent streams retain their own payload and trailers across blocking and flow control. | [HTTP/3 trailers](tests/h3_trailers.py) and [curl loopback](tests/interop.py) |
| A failed handler frees its slot and increments the error counter. Shutdown refuses late work and finishes an admitted stream. | [Operations](tests/operations.py) |

Run the larger Linux set serially to keep the deadline checks meaningful.

```sh
export VELA_DRIVER=self-hosted
t=packages/vela-http/tests
python3 -B "$t/arm64.py" --native certificate_paths tls_resumption quic_migration quic_recovery early_interop interop h3_trailers
python3 -B "$t/arm64.py" --native operations go_interop ocsp
python3 -B "$t/modern.py" -v Modern.test_tls13_retries_for_supported_group Modern.test_tls_versions_and_hostname Modern.test_tls_disconnect_during_handler
python3 -B "$t/concurrent_ops.py" -v ServerOps.test_mutual_tls_rotation_and_quic
python3 -B "$t/client_ops.py" -v ClientOps.test_exact_tls_versions ClientOps.test_tls_identity
```

## Resource checks

```sh
VELA_HTTP_ENDURANCE=16384 VELA_HTTP3_ENDURANCE=4096 VELA_DRIVER=self-hosted \
  python3 -B packages/vela-http/tests/arm64.py --native endurance h3_endurance
```

The HTTP/1.1 and HTTP/2 test alternates connection turnover and
multiplexing in each batch of 64. The HTTP/3 test waits for all four
response heads before completing any upload, verifies binary payloads
and trailers, and rotates the connection every 64 requests. Both require
the process group to finish on SIGTERM.

After each batch the listener must recover its initial descriptor count
and have no remaining worker children. HTTP/3 checks its connection
process after each group of four as well. The tests sample Linux VmRSS
only after that cleanup and report the maximum increase over the initial
sample. See the [fixed budgets](CONCURRENT.md#build-and-test).
These samples include shared pages. They do not measure peak memory for
the entire process tree or establish that a service can run indefinitely.
Repeat at deployment concurrency and duration before setting capacity.

### Linux x86-64 results

The following runs used the self-hosted Linux tools at Vela `ecf65fd`
and the HTTP test sources committed in `1c80d94`. Each row started a new
listener on loopback. Counts exclude the metrics requests.

| Load | Connections | Idle listener descriptors | Max idle RSS increase |
| --- | ---: | ---: | ---: |
| 8,192 HTTP/1.1 + 8,192 HTTP/2 | 8,448 | 4 | 40,036 KiB |
| 32,768 HTTP/1.1 + 32,768 HTTP/2 | 33,792 | 4 | 40,036 KiB |
| 4,096 HTTP/3 POSTs | 64 | 5 | 37,104 KiB |
| 8,192 HTTP/3 POSTs | 128 | 5 | 37,144 KiB |

All four runs passed their response, counter, cleanup and shutdown checks.
The longer HTTP/3 run observed four simultaneous handlers and up to
12,832 KiB of idle RSS growth in a peer. To repeat the two longest rows,
set `VELA_HTTP_ENDURANCE=65536` and `VELA_HTTP3_ENDURANCE=8192` in the
command above. Treat these numbers as fixture results. Traffic mix, body
size and the deployment environment affect real capacity.

## Evidence for independent review

Give the reviewer both revision IDs, tool and peer versions, OS and CPU,
the actual listener settings and the per-suite logs, including skips and
failures. Include the trust source, client-certificate requirements,
revocation mode and whether resumption, Retry or early data are enabled.
Exclude private keys, session material and live request data.

The review scope includes certificate and hostname policy, TLS negotiation
and resumption, QUIC connection state and key lifecycle, stream isolation,
resource bounds and shutdown. Record which settings and platforms the
review covered, any unresolved findings and the revision on which fixes
were verified. Keep the experimental notice until the independent review
is complete.
