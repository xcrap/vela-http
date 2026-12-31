#!/bin/sh
# Run from the package or the workspace. Require actual test execution
# even when an optional peer would otherwise make unittest skip a class.
set -eu
cd "$(dirname "$0")/../../.."
http=packages/vela-http/tests
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
unset VELA_STAGE VELA_LINKER VELA_REFERENCE_ARM64 VELA_DRIVER
case "$(uname -sm)" in
    "Linux aarch64") machine=aarch64; export VELA_DRIVER=self-hosted ;;
    "Linux x86_64") machine=x86-64; export VELA_DRIVER=self-hosted ;;
    "Darwin arm64") machine=arm64 ;;
    *) echo "Unsupported native host" >&2; exit 1 ;;
esac
uname -sm
openssl version
python3 -c 'import ssl,sys,aioquic; print(sys.version, ssl.OPENSSL_VERSION, "aioquic", aioquic.__version__); assert ssl.HAS_TLSv1_3'
./vela build packages/vela-http/examples/client.vel -o "$work/client"
file "$work/client"
file "$work/client" | grep -q "$machine"
run() {
    suite=$1
    shift
    if ! python3 -B "$http/$suite.py" -v "$@" >"$work/report" 2>&1; then
        cat "$work/report"
        exit 1
    fi
    cat "$work/report"
    grep -Eq '^Ran [1-9][0-9]* tests? in ' "$work/report"
    grep -qx 'OK' "$work/report"
}
run client_ops ClientOps.test_tls_identity
run concurrent_ops ServerOps.test_streaming_keepalive_and_asset_head ServerOps.test_streaming_http2_before_eof
run tls_resumption Resumption.test_fragmented_hellos_with_compatibility_ccs Resumption.test_client_retry
run h3_trailers
run h2_websocket
run h3_websocket
run ws_extended
run quic_recovery
run quic_migration Migration.test_change_connection_id Migration.test_retry_with_peer_key_update
go version
run go_interop
run operations
if [ "$(uname -s)" = Linux ]; then
    run perf_http1_test
    run endurance
    run h3_endurance
fi
