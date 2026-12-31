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

The [preferred address tests](tests/quic_recovery.py) use two loopback
addresses. When the OS cannot bind `127.0.0.2`, the peer starts on `::1`
and advertises `127.0.0.1`. This requires IPv6 loopback on a single-address
IPv4 host. The tests need no interface changes or administrator privileges.

## Native results for d9d6441

The [HTTP implementation at `d9d6441`](https://github.com/xcrap/vela-http/commit/d9d644172d45c1ff88fda10dbb82578f4ed18229)
passed the following runs of `tests/native.sh`. All three ran compiled
programs on the listed processors. Counts exclude cross-builds and
emulation. The two ARM64 results come from the [same GitHub Actions
run](https://github.com/xcrap/vela-http/actions/runs/52672876985).

| Host | Vela revision | Passed | Skipped |
| --- | --- | ---: | ---: |
| Linux x86-64, Codex Cloud | `df19942` | 35 | 0 |
| Linux ARM64, GitHub Actions | `ecf65fd` | 35 | 0 |
| macOS 15 Apple Silicon, GitHub Actions | `ecf65fd` | 28 | 0 |

All three runs exercised WebSockets over HTTP/2 and HTTP/3. Linux also
ran three HTTP/1.1 buffer cases and four endurance and recovery cases.
The default CI workload is smaller than the full load profile below.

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
| WebSocket clients wait for extended CONNECT settings and verify identity and subprotocols. WebSocket streams share server connections with ordinary requests. | [HTTP/2 with h2](tests/h2_websocket.py), [HTTP/3 with aioquic](tests/h3_websocket.py), [Vela client and server](tests/ws_extended.py) |
| The HTTP/1.1 parser preserves split sections, duplicate fields and pipelined requests. HEAD and fixed replies respect buffer boundaries. | [Wire checks](tests/perf_http1_test.py) and [measured workloads](PERFORMANCE.md) |
| A failed handler frees its slot and increments the error counter. Shutdown refuses late work and finishes an admitted stream. | [Operations](tests/operations.py) |
| Cancelled uploads free worker slots at full concurrency. Surviving streams complete, and the next group can use the full limit. | [TCP and HTTP/2 resets](tests/endurance.py) and [HTTP/3 resets and peer close](tests/h3_endurance.py) |

Run the larger Linux set serially to keep the deadline checks meaningful.

```sh
export VELA_DRIVER=self-hosted
t=packages/vela-http/tests
python3 -B "$t/arm64.py" --native certificate_paths tls_resumption quic_migration quic_recovery early_interop interop h3_trailers
python3 -B "$t/arm64.py" --native h2_websocket h3_websocket ws_extended perf_http1_test
python3 -B "$t/arm64.py" --native operations go_interop ocsp
python3 -B "$t/modern.py" -v Modern.test_tls13_retries_for_supported_group Modern.test_tls_versions_and_hostname Modern.test_tls_disconnect_during_handler
python3 -B "$t/concurrent_ops.py" -v ServerOps.test_mutual_tls_rotation_and_quic
python3 -B "$t/client_ops.py" -v ClientOps.test_exact_tls_versions ClientOps.test_tls_identity
```

## Resource checks

```sh
VELA_HTTP_ENDURANCE=16384 VELA_HTTP3_ENDURANCE=4096 VELA_HTTP_RECOVERY=128 VELA_DRIVER=self-hosted \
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
These idle RSS samples include shared pages.

### Disconnect and recovery checks

Each suite also runs a separate listener for `VELA_HTTP_RECOVERY` rounds
(default 8, minimum 2). A round admits 12 streaming uploads. Both suites
verify exact responses for surviving requests, admission counters, zero
timeouts and zero rejections. They allow three seconds after a round to
recover the initial descriptor count and reap all children.

- The TCP client waits for eight binary echoes with one byte of every
  upload still outstanding. It resets two HTTP/1.1 connections and two
  streams on a shared HTTP/2 connection. Four replacements must reach the
  same barrier before any survivor finishes. The listener must hold eight
  workers and exactly 17 extra descriptors at both barriers.
- The HTTP/3 client waits for all four response heads, cancels two uploads
  and requires the corresponding `H3_REQUEST_CANCELLED` stream resets.
  Two other uploads finish with trailers. Four fresh uploads must complete
  on the same connection. The client then closes the QUIC connection with
  four more handlers blocked. The test checks those worker PIDs are gone
  even after the connection process exits. A final connection must serve
  four more uploads simultaneously.

At full occupancy the recovery tests sum proportional set size (PSS) from
Linux `/proc/PID/smaps_rollup` for the listener, any QUIC peer and all
handlers. The runner needs read access to these files. PSS apportions
shared pages across the processes mapping them. The total must stay
within 128 MiB. Growth above the first sample at or after 1,024 admissions
must stay within 16 MiB. Use at least 86 rounds to exercise both limits.
These samples can miss short spikes. Repeat with the intended traffic mix,
concurrency and duration before setting deployment capacity.

### Linux x86-64 results for d9d6441

The full command above passed all four cases with Vela `df19942`.
The uninterrupted tests completed 20,480 requests. Both listeners
returned to their original descriptor counts with no workers left.

| Workload | Load connections | Idle listener descriptors | Max idle listener RSS increase |
| --- | ---: | ---: | ---: |
| 8,192 HTTP/1.1 + 8,192 HTTP/2 | 8,448 | 4 | 39,876 KiB |
| 4,096 HTTP/3 uploads | 64 | 5 | 37,104 KiB |

Separately, 128 recovery rounds per suite interrupted 1,280 uploads.
Surviving and replacement requests completed. Each row reports memory
across the listener and its live children at full occupancy.

| Protocol | Interrupted | Completed | Max busy PSS | Max PSS growth after warmup |
| --- | ---: | ---: | ---: | ---: |
| HTTP/1.1 + HTTP/2 | 512 | 1,024 | 42,859 KiB | 2,858 KiB |
| HTTP/3 | 768 | 772 | 42,182 KiB | 2,186 KiB |

The HTTP/3 interruptions include 256 stream resets and 512 uploads
interrupted by closing a connection. These numbers measure HTTP uploads
and connection turnover. The WebSocket loopbacks run separately.

### Earlier recovery runs

The recovery checks ran against HTTP sources at `d0e53c5` with these
two extended test files and the self-hosted Vela tools at `df19942`.
The peers used Python 3.12.14, aioquic 1.10.0 and pylsqpack 1.2.1.
The run used the command above with `VELA_HTTP3_ENDURANCE=1024`.
All four cases passed without skips. The two recovery cases each ran
128 rounds, with no remaining workers or descriptors above baseline.

| Protocol | Interrupted uploads | Completed uploads | Idle listener descriptors | Max idle listener RSS increase | Max busy tree PSS | Max PSS increase after warmup |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| HTTP/1.1 + HTTP/2 | 512 | 1,024 | 4 | 38,456 KiB | 43,039 KiB | 2,844 KiB |
| HTTP/3 | 768 | 772 | 5 | 36,924 KiB | 42,077 KiB | 3,677 KiB |

Four final successful HTTP/3 uploads verified full recovery.
The uninterrupted cases completed 16,384 mixed TCP requests
and 1,024 HTTP/3 uploads. Their maximum idle listener RSS increases were
39,968 KiB and 36,852 KiB respectively.

A repeat with the HTTP/1.1 optimizations and extended CONNECT support
passed the same four cases. Both listeners returned to their original
descriptor counts. The table shows the recovery samples for this repeat.

| Protocol | Max busy tree PSS | Max PSS increase after warmup | Max idle listener RSS increase |
| --- | ---: | ---: | ---: |
| HTTP/1.1 + HTTP/2 | 41,753 KiB | 1,750 KiB | 38,388 KiB |
| HTTP/3 | 42,021 KiB | 2,425 KiB | 36,924 KiB |

### Earlier Linux x86-64 endurance results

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
