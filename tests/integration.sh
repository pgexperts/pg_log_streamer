#!/usr/bin/env bash
# tests/integration.sh
#
# End-to-end test: a real PostgreSQL with pg_log_streamer preloaded must
# deliver log records to a real pg_log_receiver.
#
# Every other test in the tree drives one side against a hand-built stand-in
# for the other, which is how issue #43 shipped: each side agreed with its own
# fixtures and the extension never once connected to the receiver. This script
# is the only check that the two actual artifacts talk to each other, so it
# fails -- non-zero, with diagnostics -- unless a record emitted inside
# PostgreSQL is found in the receiver's output.
#
# Steps:
#   1. Mint a server certificate the extension will verify (not skip).
#   2. Build the receiver and package the extension, without installing it.
#   3. Start the receiver on an ephemeral UDP port.
#   4. initdb a throwaway cluster that preloads the packaged library and
#      points server_addr at the receiver.
#   5. Raise an error carrying a unique marker, and wait for that marker to
#      arrive in the receiver's JSON output.
#
# Nothing is installed into the PostgreSQL tree. The library is loaded from
# the package directory through dynamic_library_path, so this needs no write
# access to pkglibdir and cannot clobber an installed copy.
#
# Prerequisites: openssl, cargo, and cargo-pgrx initialised for pg_version.
#
# Usage: ./tests/integration.sh [pg_version]
#   pg_version defaults to "pg18" (must be a pgrx-initialised version)
#
# Environment:
#   INTEGRATION_TIMEOUT  seconds to wait for the marker (default 60)

set -euo pipefail

PG_VERSION="${1:-pg18}"
TIMEOUT_SECS="${INTEGRATION_TIMEOUT:-60}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

# Not named TMPDIR: that variable is inherited by every child process here,
# initdb and cargo included, and repointing it at a directory this script
# deletes is asking for trouble.
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/pgls-it.XXXXXX")"
PGDATA="$WORKDIR/pgdata"
RECEIVER_PID=""
PG_CTL=""

cleanup() {
    if [ -n "$PG_CTL" ] && [ -f "$PGDATA/postmaster.pid" ]; then
        "$PG_CTL" -D "$PGDATA" -m immediate -w stop >/dev/null 2>&1 || true
    fi
    if [ -n "$RECEIVER_PID" ]; then
        kill "$RECEIVER_PID" 2>/dev/null || true
        wait "$RECEIVER_PID" 2>/dev/null || true
    fi
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

# Print what a person needs to tell "never connected" from "connected but
# nothing arrived", then fail. The receiver's stderr carries handshake
# failures (issue #43 showed there as a TLS alert); the server log carries the
# bgworker's side.
fail() {
    echo ""
    echo "FAILURE: $*"
    echo ""
    echo "--- receiver stderr ---"
    cat "$WORKDIR/receiver_stderr.log" 2>/dev/null || true
    echo "--- receiver stdout (first 20 lines) ---"
    head -20 "$WORKDIR/receiver_output.jsonl" 2>/dev/null || true
    echo "--- postgres log (last 50 lines) ---"
    tail -50 "$WORKDIR/postgres.log" 2>/dev/null || true
    exit 1
}

cd "$PROJECT_DIR"

PG_CONFIG="$(cargo pgrx info pg-config "$PG_VERSION")" ||
    fail "cargo-pgrx has no $PG_VERSION; run: cargo pgrx init --$PG_VERSION download"
BINDIR="$("$PG_CONFIG" --bindir)"
PG_CTL="$BINDIR/pg_ctl"
echo "Using $("$PG_CONFIG" --version) from $BINDIR"

echo "=== Generating TLS certificate ==="
# Both -addext flags are load-bearing, because the extension verifies this
# certificate (tls_ca_path below) rather than skipping verification:
#
#   * rustls ignores CN entirely and matches against SANs, so a CN-only
#     certificate fails verification. The IP entry is the one that matters --
#     the extension parses server_addr with SocketAddr::from_str (see
#     try_connect in bgworker.rs), so it only ever dials an IP literal and
#     derives its SNI from that.
#   * `openssl req -x509` applies v3_ca from the system openssl.cnf by
#     default, stamping the certificate CA:TRUE, and webpki rejects a CA
#     certificate presented as an end entity (CaUsedAsEndEntity) before it
#     even inspects a SAN.
#
# Keep this in sync with docker/entrypoint.sh, which mints the same thing.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout "$WORKDIR/key.pem" -out "$WORKDIR/cert.pem" \
    -days 1 -nodes -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    -addext "basicConstraints=critical,CA:FALSE" 2>/dev/null
# The receiver refuses a group- or world-readable key, and
# openssl's resulting mode depends on its version and the umask.
chmod 600 "$WORKDIR/key.pem"

echo "=== Building receiver ==="
cargo build -p pg_log_receiver

echo "=== Packaging extension for $PG_VERSION ==="
# --no-default-features: the crate defaults to pg18, and two pg* features at
# once do not build.
cargo pgrx package --package pg_log_streamer --debug \
    --pg-config "$PG_CONFIG" \
    --no-default-features --features "$PG_VERSION" \
    --out-dir "$WORKDIR/pkg"
# The package mirrors the install tree under --out-dir.
LIBDIR="$WORKDIR/pkg$("$PG_CONFIG" --pkglibdir)"
[ -d "$LIBDIR" ] || fail "packaged library directory $LIBDIR not found"

echo "=== Starting receiver ==="
# Port 0: the receiver reports the port it was given, so there is nothing to
# collide with on a shared CI runner.
"$PROJECT_DIR/target/debug/pg_log_receiver" \
    --cert "$WORKDIR/cert.pem" \
    --key "$WORKDIR/key.pem" \
    --listen "127.0.0.1:0" \
    --format json \
    >"$WORKDIR/receiver_output.jsonl" 2>"$WORKDIR/receiver_stderr.log" &
RECEIVER_PID=$!

RECEIVER_ADDR=""
for _ in $(seq 1 50); do
    kill -0 "$RECEIVER_PID" 2>/dev/null || fail "receiver exited during startup"
    RECEIVER_ADDR="$(sed -n 's/^listening on \(127\.0\.0\.1:[0-9]*\).*/\1/p' \
        "$WORKDIR/receiver_stderr.log")"
    [ -n "$RECEIVER_ADDR" ] && break
    sleep 0.1
done
[ -n "$RECEIVER_ADDR" ] || fail "receiver did not report a listening address"
echo "Receiver listening on $RECEIVER_ADDR (PID $RECEIVER_PID)"

echo "=== Starting PostgreSQL with pg_log_streamer preloaded ==="
"$BINDIR/initdb" -D "$PGDATA" -A trust -U postgres --no-locale -E UTF8 \
    >"$WORKDIR/initdb.log" 2>&1 || {
    cat "$WORKDIR/initdb.log"
    fail "initdb failed"
}

# A random TCP port and no Unix socket: the socket path would otherwise sit
# under WORKDIR, and macOS's long temp paths can exceed the sun_path limit.
PG_PORT=$((20000 + RANDOM % 20000))

# tls_ca_path, not tls_insecure_skip_verify: this exercises the default,
# verifying code path, which is the one production uses. The short reconnect
# interval only matters if the first attempt races the receiver; it keeps a
# single failed attempt from eating the whole timeout in backoff.
cat >>"$PGDATA/postgresql.conf" <<EOF
listen_addresses = '127.0.0.1'
port = $PG_PORT
unix_socket_directories = ''
shared_preload_libraries = 'pg_log_streamer'
dynamic_library_path = '$LIBDIR:\$libdir'
pg_log_streamer.server_addr = '$RECEIVER_ADDR'
pg_log_streamer.tls_ca_path = '$WORKDIR/cert.pem'
pg_log_streamer.batch_timeout_ms = 100
pg_log_streamer.reconnect_interval = 1
pg_log_streamer.reconnect_max_interval = 2
EOF

"$PG_CTL" -D "$PGDATA" -l "$WORKDIR/postgres.log" -w -t 30 start >/dev/null ||
    fail "PostgreSQL did not start"

echo "=== Emitting log records ==="
# A marker unique to this run, so a match cannot come from anything but the
# statement below -- startup chatter alone must not make this pass.
MARKER="pgls_integration_$$_${RANDOM}"
"$BINDIR/psql" -h 127.0.0.1 -p "$PG_PORT" -U postgres -d postgres -X -q \
    -c "SELECT * FROM $MARKER" >/dev/null 2>&1 || true

echo "=== Waiting up to ${TIMEOUT_SECS}s for the record to arrive ==="
deadline=$((SECONDS + TIMEOUT_SECS))
until grep -q "$MARKER" "$WORKDIR/receiver_output.jsonl"; do
    kill -0 "$RECEIVER_PID" 2>/dev/null || fail "receiver exited while waiting"
    [ "$SECONDS" -lt "$deadline" ] ||
        fail "no record containing $MARKER reached the receiver within ${TIMEOUT_SECS}s"
    sleep 0.5
done

LINES=$(wc -l <"$WORKDIR/receiver_output.jsonl" | tr -d ' ')
echo "SUCCESS: receiver captured $LINES log entries, including the marker:"
grep -m 1 "$MARKER" "$WORKDIR/receiver_output.jsonl"
