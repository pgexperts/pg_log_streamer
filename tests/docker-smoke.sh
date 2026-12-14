#!/usr/bin/env bash
# tests/docker-smoke.sh
#
# Smoke test for the optional receiver container (docker/Dockerfile).
#
# This does not exercise the QUIC data path — that needs a sending PostgreSQL
# instance, which tests/integration.sh covers. What it checks is everything
# the container adds on top of the binary, all of which is easy to break and
# silent when broken:
#
#   1. The image builds without a PostgreSQL toolchain present.
#   2. Container arguments override the RECEIVER_* environment mapping.
#   3. A self-signed certificate is generated when none is mounted, with the
#      Subject Alternative Names and basic constraints the extension's
#      verification path needs.
#   4. The receiver starts and binds.
#   5. docker-compose.yml publishes UDP, not TCP.
#   6. Supplying half a certificate pair fails loudly instead of clobbering it.
#   7. --cert/--key given as container arguments drive the bootstrap too.
#
# Prerequisites: docker
#
# Usage: ./tests/docker-smoke.sh

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

IMAGE="pg_log_streamer/pg_log_receiver:smoke"
CONTAINER="pg-log-receiver-smoke-$$"
OVERRIDE_CONTAINER="${CONTAINER}-override"
ARGPATH_CONTAINER="${CONTAINER}-argpath"
UNBINDABLE_CONTAINER="${CONTAINER}-unbindable"
HOST_PORT=14434

# The scratch directory must live inside the project tree, not under $TMPDIR.
# Docker Desktop on macOS shares /Users by default but shares neither /tmp nor
# the /var/folders path `mktemp -d` returns, and an unshared bind mount is not
# an error — the container just sees an empty directory. That failure mode
# makes check 6 pass vacuously, so the location is load-bearing.
SCRATCH=$(mktemp -d "$PROJECT_DIR/.docker-smoke.XXXXXX")

# mktemp creates the directory 0700 owned by the invoking user. On Linux a
# bind mount passes host ownership and mode through unchanged, so uid 10001
# inside the container cannot traverse it and check 6 fails for the wrong
# reason. macOS Docker Desktop's sharing layer ignores host uid/gid, which is
# why this is invisible on a developer machine and breaks only in CI.
chmod 0755 "$SCRATCH"

FAILURES=0

cleanup() {
    docker rm -f "$CONTAINER" "$OVERRIDE_CONTAINER" "$ARGPATH_CONTAINER" \
        "$UNBINDABLE_CONTAINER" >/dev/null 2>&1 || true
    rm -rf "$SCRATCH"
}
trap cleanup EXIT

pass() { echo "  PASS: $1"; }
fail() { echo "  FAIL: $1"; FAILURES=$((FAILURES + 1)); }

# Wait for a line to appear in a container's logs, giving up either at the
# deadline or as soon as the container exits. Polling beats a fixed sleep:
# cold starts vary far more than the receiver's own startup does.
wait_for_log() {
    local container="$1" needle="$2" deadline=$((SECONDS + 30)) logs
    while [ $SECONDS -lt $deadline ]; do
        # Captured rather than piped into grep: `grep -q` exits on first match,
        # which SIGPIPEs `docker logs`, and `set -o pipefail` would then report
        # a successful match as a failed pipeline.
        logs=$(docker logs "$container" 2>&1 || true)
        if grep -q "$needle" <<<"$logs"; then
            return 0
        fi
        if ! docker ps -q --filter "name=^${container}$" | grep -q .; then
            # Re-read before giving up. The snapshot above was taken before the
            # liveness check, so a container that logged the line and exited in
            # between would otherwise be reported as never having logged it —
            # and a container that is *expected* to exit, like the unbindable
            # listen check, hits that window every time it is close.
            logs=$(docker logs "$container" 2>&1 || true)
            grep -q "$needle" <<<"$logs" && return 0
            return 1   # exited without ever logging it
        fi
        sleep 1
    done
    return 1
}

# ---------------------------------------------------------------------------
echo "=== 1. Building image ==="
# Built from the project root: the Dockerfile copies the whole Cargo workspace.
docker build -f "$PROJECT_DIR/docker/Dockerfile" -t "$IMAGE" "$PROJECT_DIR"

# ---------------------------------------------------------------------------
echo "=== 2. Container arguments override the environment ==="
# The environment asks for one listen address and format; the container
# arguments ask for others. Three outcomes are distinguishable from the log:
#   - both flags passed  -> clap aborts, "cannot be used multiple times"
#   - argument dropped   -> it listens on the environment's address
#   - correct override   -> it listens on the argument's address
docker run -d --name "$OVERRIDE_CONTAINER" \
    -e RECEIVER_LISTEN=0.0.0.0:4433 \
    -e RECEIVER_FORMAT=json \
    "$IMAGE" --listen 127.0.0.1:19999 --format text >/dev/null

if wait_for_log "$OVERRIDE_CONTAINER" "listening on 127.0.0.1:19999"; then
    pass "container arguments override RECEIVER_* variables"
else
    fail "argument override did not take effect"
    docker logs "$OVERRIDE_CONTAINER" 2>&1 | sed 's/^/    /'
fi
docker rm -f "$OVERRIDE_CONTAINER" >/dev/null 2>&1 || true

# ---------------------------------------------------------------------------
echo "=== 2b. An explicit listen address that cannot bind is fatal ==="
# The receiver binds one endpoint per address family by default and tolerates
# one family being unavailable. An address the operator named explicitly gets
# no such tolerance: it binds or the receiver refuses to start. Without that
# distinction a typo'd RECEIVER_LISTEN would look like a working receiver that
# silently serves nothing the operator asked for.
#
# 240.0.0.1 is reserved and assigned to no interface, so the bind cannot succeed.
docker rm -f "$UNBINDABLE_CONTAINER" >/dev/null 2>&1 || true
docker run -d --name "$UNBINDABLE_CONTAINER" \
    -e RECEIVER_LISTEN=240.0.0.1:4433 \
    "$IMAGE" >/dev/null

if wait_for_log "$UNBINDABLE_CONTAINER" "cannot bind 240.0.0.1:4433"; then
    pass "an unbindable explicit listen address is reported and fatal"
else
    fail "receiver did not report the unbindable address"
    docker logs "$UNBINDABLE_CONTAINER" 2>&1 | sed 's/^/    /'
fi
docker rm -f "$UNBINDABLE_CONTAINER" >/dev/null 2>&1 || true

# ---------------------------------------------------------------------------
echo "=== 3. Starting container (no certificate mounted) ==="
docker run -d --name "$CONTAINER" \
    -p "127.0.0.1:${HOST_PORT}:4433/udp" \
    -e RECEIVER_FORMAT=text \
    -e RECEIVER_CERT_HOSTS=localhost,receiver,127.0.0.1 \
    "$IMAGE" >/dev/null

if wait_for_log "$CONTAINER" "listening on"; then
    pass "receiver started and reported listening"
else
    fail "receiver did not report 'listening on' within 30s"
    docker logs "$CONTAINER" 2>&1 | sed 's/^/    /'
fi

# ---------------------------------------------------------------------------
echo "=== 4. Generated certificate ==="
if docker exec "$CONTAINER" test -f /certs/cert.pem 2>/dev/null; then
    pass "certificate was generated"

    san=$(docker exec "$CONTAINER" \
        openssl x509 -in /certs/cert.pem -noout -ext subjectAltName 2>/dev/null || true)

    # SANs are what rustls actually matches on when the extension enables
    # server verification via pg_log_streamer.tls_ca_path; a CN-only cert
    # would fail there with an error that points nowhere useful.
    for expected in "DNS:localhost" "DNS:receiver" "IP Address:127.0.0.1"; do
        if grep -q "$expected" <<<"$san"; then
            pass "SAN contains $expected"
        else
            fail "SAN missing $expected (got: ${san//$'\n'/ })"
        fi
    done

    # `openssl req -x509` stamps CA:TRUE by default, and webpki rejects a CA
    # certificate presented as an end entity (CaUsedAsEndEntity) before it
    # ever inspects a SAN. That failure only appears once someone sets
    # pg_log_streamer.tls_ca_path, so nothing else here would catch it.
    constraints=$(docker exec "$CONTAINER" \
        openssl x509 -in /certs/cert.pem -noout -ext basicConstraints 2>/dev/null || true)
    if grep -q "CA:FALSE" <<<"$constraints"; then
        pass "certificate is CA:FALSE (usable as an end entity)"
    else
        fail "expected CA:FALSE, got: ${constraints//$'\n'/ }"
    fi

    perms=$(docker exec "$CONTAINER" stat -c '%a' /certs/key.pem 2>/dev/null || echo "?")
    if [ "$perms" = "600" ]; then
        pass "private key mode is 600"
    else
        fail "private key mode is $perms, expected 600"
    fi
else
    fail "no certificate at /certs/cert.pem"
fi

# ---------------------------------------------------------------------------
echo "=== 5. UDP publication ==="
# Two separate things. The runtime mapping below only echoes back what this
# script itself passed, so it proves nothing on its own -- the file that can
# actually regress is docker-compose.yml, which is what operators copy.
compose_ports=$(docker compose -f "$PROJECT_DIR/docker-compose.yml" config 2>/dev/null || true)
if grep -q "protocol: udp" <<<"$compose_ports"; then
    pass "docker-compose.yml publishes UDP"
else
    fail "docker-compose.yml does not publish a UDP port"
fi
if grep -q "protocol: tcp" <<<"$compose_ports"; then
    fail "docker-compose.yml publishes a TCP port; QUIC traffic would be dropped"
fi

port_map=$(docker port "$CONTAINER" 2>/dev/null || true)
if grep -q "4433/udp" <<<"$port_map"; then
    pass "running container's mapping is UDP ($port_map)"
else
    fail "expected a 4433/udp mapping, got: ${port_map:-<none>}"
fi

docker rm -f "$CONTAINER" >/dev/null 2>&1 || true

# ---------------------------------------------------------------------------
echo "=== 6. Half a certificate pair is refused ==="
# Mounting a cert with no key must not be silently "fixed" by generating a
# fresh self-signed pair over the operator's file.
echo "not-a-real-cert" > "$SCRATCH/cert.pem"

# Guard against the mount silently not happening (see the SCRATCH comment
# above): if the container cannot see the file, the check below would pass for
# the wrong reason.
if ! docker run --rm -v "$SCRATCH:/certs" --entrypoint test "$IMAGE" \
        -f /certs/cert.pem; then
    fail "bind mount of $SCRATCH is not visible in the container; cannot test"
else
    half_out=$(docker run --rm -v "$SCRATCH:/certs" "$IMAGE" 2>&1 || true)

    if grep -q "found only one of the certificate/key pair" <<<"$half_out"; then
        pass "refused to overwrite a partially-supplied pair"
    else
        fail "expected a refusal, got:"
        echo "$half_out" | sed 's/^/    /'
    fi

    if grep -q "not-a-real-cert" "$SCRATCH/cert.pem"; then
        pass "operator-supplied file left untouched"
    else
        fail "operator-supplied certificate was modified"
    fi
fi

# ---------------------------------------------------------------------------
echo "=== 7. Certificate paths given as arguments are honoured ==="
# Regression guard: the bootstrap must resolve --cert/--key from the container
# arguments, not just from RECEIVER_CERT/RECEIVER_KEY. If it consults only the
# environment it checks /certs/cert.pem, finds nothing, generates a pair
# there, and then hands the binary the argument path paired with a key that
# does not match it -- surfacing as "invalid TLS certificate/key pair" from
# deep inside rustls.
docker run -d --name "$ARGPATH_CONTAINER" "$IMAGE" \
    --cert /certs/mycert.pem --key /certs/mykey.pem >/dev/null
argpath_ct="$ARGPATH_CONTAINER"

if wait_for_log "$argpath_ct" "generated certificate: /certs/mycert.pem"; then
    pass "bootstrap used the certificate path from the arguments"
else
    fail "bootstrap ignored --cert; it generated somewhere else"
    docker logs "$argpath_ct" 2>&1 | sed 's/^/    /'
fi

if wait_for_log "$argpath_ct" "listening on"; then
    pass "receiver started with argument-supplied certificate paths"
else
    fail "receiver did not start with argument-supplied certificate paths"
    docker logs "$argpath_ct" 2>&1 | sed 's/^/    /'
fi
docker rm -f "$argpath_ct" >/dev/null 2>&1 || true

# ---------------------------------------------------------------------------
echo
if [ "$FAILURES" -eq 0 ]; then
    echo "SUCCESS: all container smoke checks passed"
    exit 0
else
    echo "FAILURE: $FAILURES check(s) failed"
    exit 1
fi
