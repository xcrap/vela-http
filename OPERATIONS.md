# Operating Vela HTTP

TLS and QUIC remain experimental. The [verification record](VERIFICATION.md)
describes the controls exercised with other implementations and the remaining
independent review. Use a staged rollout with a known working version available.

## Before accepting traffic

1. Bind an explicit address. A TLS listener uses TCP and UDP on the same
   port. Test the public route for each advertised protocol, including UDP
   forwarding. If the public port changes, set the correct Alt-Svc or clear it.
2. Install a matching key and leaf-first chain. Check the hostname, trust
   source, expiry and any required client certificates from a separate client.
   Set the [revocation policy](README.md#certificate-downloads-and-revocation)
   before configuring the client CA. Certificate downloads and revocation
   checking start disabled. Arrange fresh evidence if policy requires it.
3. Budget workers, peers, descriptors and upload storage together. Set
   connection, stream and body limits before calling `http.run`. A streaming
   upload holds a worker. Set timeouts for the handler's own external calls.
   See the [limits and shutdown guide](CONCURRENT.md#limits-and-shutdown).
4. Keep 0-RTT disabled unless each eligible read can safely be repeated.
   Check the [early data rules](CONCURRENT.md#quic-retry-key-updates-and-early-data)
   before opting in. A single-use ticket does not make an application
   operation idempotent.
5. Enable `http.drainOnSignal(server, true)?` if the supervisor sends SIGTERM.
   Give the process more time to exit than its configured drain timeout.
   Only one listener in a process can own these signal handlers.

## Collect metrics

Call `http.metrics(req)?` in an authorized handler before completing the
reply. Have the collector save the resulting JSON for one listener. Use
an authenticated management channel and keep it outside public routing.
The example converter reads a local file and opens no network port.

Run from the Vela workspace root on Linux. For macOS, omit `--self-hosted`.

```sh
mkdir -p .build/http
./vela build packages/vela-http/examples/metrics/main.vel --self-hosted -o .build/http/metrics
.build/http/metrics snapshot.json
```

For a Prometheus node exporter textfile collector, write to a temporary file
in its configured directory. Give the collector read access to the resulting
file. This example assumes the same account writes and reads it.

```sh
set -eu
umask 077
pending=$(mktemp "$TEXTFILE_DIR/.vela.XXXXXXXX")
trap 'rm -f "$pending"' EXIT
.build/http/metrics snapshot.json > "$pending"
mv "$pending" "$TEXTFILE_DIR/vela_http.prom"
```

A missing or invalid field makes the converter exit unsuccessfully before
emitting any samples. Alert separately on stale file modification time and
collector failures. A previous successful snapshot can stay on disk.
Use a distinct scrape target for each listener. Prometheus stores large
integer samples as floating point, so retain the original JSON for exact counts.

| Metric suffix after `vela_http_` | Interpretation and first check |
| --- | --- |
| `connections` | Gauge of TCP slots, including pending handshakes. Compare with maxConnections. |
| `active` | Gauge including requests and active QUIC peers. Compare with per-protocol access logs before increasing workers. |
| `accepted_total`, `requests_total` | Counters for admitted connections and recorded requests. Check keep-alive and multiplexing when they diverge. |
| `rejected_total` | Check saturation, input limits and TLS setup. Rejections can precede a handler. |
| `timeouts_total` | Check upload progress, stalled readers and external dependencies. |
| `errors_total` | Check 5xx responses, worker exits and writes that failed after headers went out. |

Counters restart with the listener. Workers inherit snapshots at dispatch,
so concurrent samples may lag or arrive out of order. Collect serially from
one process, record restarts and confirm changes over multiple intervals.
A metrics request itself can affect the counters. Use access logs to account
for individual requests. A useful starting query is
`increase(vela_http_errors_total[5m])`. Compare it with request volume,
timeouts and independent client results before paging.

Capture `http.access(req)?` before sending the response. The log entry includes
the path without the query, peer, method, protocol, process-local trace,
status and elapsed milliseconds. Redact sensitive path segments and restrict
log access. Record incomplete streams separately. An initial 200 alone
cannot confirm that the client received the last byte.

## Recover and verify

- **Truncated response.** Discard incomplete output. Check worker exits
  and `errors_total`. A fresh request should be able to acquire the released
  slot. Retry only when the operation is safe to repeat. Reconcile writes
  against durable application state first.
- **Saturation.** Remove an unhealthy instance from rotation. Compare
  active requests, peers, available descriptors and external latency. Check
  that an isolated request succeeds after the pressure falls. A connection
  refused before admission can close without a response.
- **Certificate rotation.** Keep the previous pair for rollback. Replace
  both files at the configured paths and keep them stable while an authorized
  handler calls `http.reloadTLS(req)?` and returns. Verify the served identity
  on a fresh handshake against each endpoint. Existing connections retain
  their identity. Restore the previous pair and reload if validation fails.
  Restart to change the client CA.
- **Shutdown or rollback.** Withdraw the listener from routing, then request
  shutdown or send SIGTERM with signal draining enabled. New work can
  receive 503. Check the completion of admitted streams and the exit code.
  On deadline expiry the supervisor terminates remaining workers and returns
  an error. Reconcile incomplete operations before returning a replacement
  to service. Verify readiness with a real request on each enabled protocol.

Run `python3 -B packages/vela-http/tests/operations.py` from the workspace
to reproduce a worker exit, capacity reuse, a drain with a live upload,
and conversion of a real metrics snapshot. The test control routes bind to
loopback and exist only for the lifetime of the fixture.

### Check cleanup under load

Before rollout, run the [Linux endurance checks](VERIFICATION.md#resource-checks)
with `VELA_HTTP_RECOVERY=128`. They deliberately interrupt live uploads
on all three protocols. Confirm that surviving uploads finish and that new
ones fill every released slot. A healthy response on one spare slot can
hide a loss of capacity.

After traffic subsides, compare the listener's open descriptors and worker
count with their idle baselines. Include QUIC connection processes and
their children. Inspect `/proc/PID/fd` and `/proc/PID/task/PID/children`
on Linux. A steadily growing count across repeated load cycles warrants
investigation before returning the instance to rotation. Compare memory
at the same load and worker count after warmup. Sum `Pss` from each
process's `smaps_rollup` to account for shared pages. Keep the fixture's
memory limits separate from the service's deployment budget.
