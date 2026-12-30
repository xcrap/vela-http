# Hosted HTTP/1.1 performance

The largest improvement in both loopback runs was serving a GET with
64 headers. Throughput rose by 13–17×. Buffered binary echoes improved
too. Small GET throughput varied between runs. Peak resident memory
stayed near 37 MiB.

## What changed

* The listener sizes one normalized header block after validating every
  field. It keeps field order, duplicates, empty values and opaque bytes.
  In the 64-field fixture, building that block previously required 255
  appends. Their successive output lengths sum to 445,813 bytes. Now one
  3,543-byte buffer is filled and frozen. This counts buffer lengths before
  freezing, excluding allocator overhead.
* The parser borrows spans of the current receive buffer. Split headers,
  chunk sizes and trailers still have storage across reads. Streamed data
  and unread pipelined bytes get immutable snapshots. A completed body
  batch can share its existing immutable storage when its destination is
  empty. The upload, field count and framing limits still apply.
* For a fixed response that fits, the listener appends the body to the
  header buffer and passes both to the same write loop. HEAD, streaming
  and larger replies keep their existing paths.

## HTTP/1.1 changes in isolation

Values are medians of six rounds per version, with 1,000 measured requests
per round. Each cell shows **before → after**. CPU and latency are in
microseconds per request. Peak resident memory is in KiB.

| Workload | Requests/s | Listener CPU | p50 latency | p95 latency | Peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| Small GET | 11,319 → 10,950 | 63.67 → 53.08 | 53.67 → 45.85 | 179.51 → 168.33 | 38,152 → 38,096 |
| 64 fields | 296 → 3,985 | 3,218.91 → 171.65 | 2,994.63 → 170.69 | 5,455.07 → 586.19 | 38,384 → 38,094 |
| Chunked echo | 3,357 → 5,769 | 259.94 → 147.22 | 221.00 → 121.10 | 461.45 → 269.96 | 38,382 → 38,384 |
| Fixed echo | 1,824 → 2,987 | 503.16 → 289.30 | 470.15 → 274.89 | 871.09 → 487.80 | 38,368 → 38,376 |

The small GET had considerable run-to-run variation. Its throughput ranged
from 6,016 to 13,613 requests/s before and 9,708 to 13,548 after. Treat
these results as measurements of this single-client loopback setup.
Concurrent workers, TLS, HTTP/2 and HTTP/3 require separate measurements.

## Repeat with the extended CONNECT implementation

The same baseline and method produced these medians with the full package
during integration. The benchmark exercises a direct HTTP/1.1 listener.
It does not measure WebSocket traffic or encrypted connections.
The 64-field and upload workloads again improved.
Small GET throughput rose 16.5% in this run after falling 3.3% in the
first. Both runs showed lower median listener CPU time for that workload.
The measurements do not establish a consistent throughput change for it.

| Workload | Requests/s | Listener CPU | p50 latency | p95 latency | Peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| Small GET | 14,269 → 16,620 | 54.14 → 44.56 | 51.00 → 43.39 | 113.46 → 103.82 | 38,148 → 38,044 |
| 64 fields | 325 → 5,537 | 2,988.41 → 159.85 | 2,711.20 → 147.45 | 5,058.87 → 259.17 | 38,384 → 38,040 |
| Chunked echo | 3,857 → 6,336 | 235.42 → 135.49 | 204.65 → 117.68 | 339.08 → 227.15 | 38,382 → 38,328 |
| Fixed echo | 2,056 → 3,537 | 448.29 → 249.77 | 424.55 → 243.99 | 714.98 → 371.84 | 38,372 → 38,320 |

## Method

The fixture builds the same Vela listener with `--no-foreign` in each
checkout. It starts a fresh process for each sample, warms up with 100
requests, and alternates the order of the versions between rounds. One
Python client sends sequential requests over IPv4 loopback with
`TCP_NODELAY`, using a new connection every 100 requests. It checks every
response byte and verifies that the listener closes after the 100th reply.

* **Small GET** reads one application header and returns nine bytes.
* **64 fields** echoes 63 custom fields and Host after trimming whitespace.
* **Chunked echo** uploads 64 chunks of 64 bytes with a trailer and echoes
  the 4,096 decoded bytes.
* **Fixed echo** uploads and echoes 16,384 binary bytes. The request headers
  plus body exceed the listener's 16 KiB receive buffer.

Throughput includes connecting, checking replies and closing. Latency runs
from sending one request through reading its entire reply, excluding the
comparison and connection setup. Listener CPU is the change in the first
field of `/proc/PID/schedstat` for the single listener thread. Peak RSS
uses `VmHWM` in `/proc/PID/status` and includes warmup. Build time and
listener startup are outside the measured interval.

## Reproduce

The measured Cloud host ran Linux 6.18.64 x86-64 on an Intel Xeon Platinum
8573C with Python 3.12.14. Both builds used the native self-hosted compiler
from Vela `df19942`. The baseline was vela-http `d0e53c5`. The first candidate
changed only `host_server_input.vel` and `host_server_output.vel` in that
package's source, including the extended CONNECT guards.

Run from the Vela workspace root with Vela `df19942` and the HTTP
revisions available locally. The commands benchmark the current package
commit against `d0e53c5`. The measured integration build preceded the
final macOS compatibility edit, so the results above describe that run.
The following commands create isolated copies under a temporary directory.
Choose two allowed CPU IDs on the host or omit both affinity options. Keep
other benchmarks idle while measuring. To measure only the HTTP/1.1
changes, set `candidate=dabe212` in place of `candidate=HEAD`.

```sh
set -eu
work=$(mktemp -d)
pkg=packages/vela-http
mkdir -p "$work/before/$pkg"
git archive df19942 vela tools packages/vela packages/vela-json | tar -xf - -C "$work/before"
git -C "$pkg" archive d0e53c5 | tar -xf - -C "$work/before/$pkg"
candidate=HEAD
mkdir -p "$work/after/$pkg"
git archive df19942 vela tools packages/vela packages/vela-json | tar -xf - -C "$work/after"
git -C "$pkg" archive "$candidate" | tar -xf - -C "$work/after/$pkg"
cd "$work/after"
python3 -B "$pkg/tests/perf_http1_test.py"
taskset -c 3 python3 -B "$pkg/tests/perf_http1.py" \
    --baseline "$work/before" --requests 1000 --rounds 6 --server-cpu 4
```

The script emits one JSON line per workload and version with the median
and individual samples. Omit `--baseline` to measure the current checkout
alone. Request counts must be positive multiples of 100.
