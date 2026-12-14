#!/bin/sh
# Container entrypoint for pg_log_receiver.
#
# Two jobs, then get out of the way:
#   1. Make sure a TLS certificate exists, generating a development one if the
#      operator did not supply their own.
#   2. Translate RECEIVER_* environment variables into command-line flags.
#
# Why (2) exists here and not in the binary: pg_log_receiver deliberately has
# no configuration layer other than its command line (see the comment above
# `struct Args` in src/main.rs), which keeps its behaviour easy to reason
# about. Docker and compose users expect environment variables, so the
# translation lives in this container-only shim. The program still has exactly
# one configuration surface; this script just drives it.
#
# Container arguments override the variables: `docker run <image> --format
# text` beats RECEIVER_FORMAT. That is implemented by *omitting* the
# env-derived flag when the caller already supplied it, not by appending and
# letting the last one win — clap rejects a repeated flag outright ("cannot be
# used multiple times") rather than overriding, so emitting both would be a
# hard startup failure. tests/docker-smoke.sh covers this.

set -eu

# ---------------------------------------------------------------------------
# Argument inspection
# ---------------------------------------------------------------------------

# True when the caller passed the given flag, in either `--flag value` or
# `--flag=value` form.
#
# This is a plain scan of every token: it has no model of which words are
# values rather than flags, and does not treat `--` as end-of-options. So a
# caller who writes `--output-path --listen` would have --listen suppressed.
# Every such input is already rejected by clap for its own reasons, and the
# alternative (a full argument parser in sh, duplicating clap's grammar) would
# be far more likely to disagree with the binary than to help.
supplied() {
    needle="$1"
    shift
    for arg in "$@"; do
        case "$arg" in
            "$needle"|"$needle"=*) return 0 ;;
        esac
    done
    return 1
}

# Echo the value the caller gave for a flag, or fail if they did not give it.
flag_value() {
    needle="$1"
    shift
    while [ "$#" -gt 0 ]; do
        case "$1" in
            "$needle")
                shift
                [ "$#" -gt 0 ] || return 1
                printf '%s' "$1"
                return 0
                ;;
            "$needle"=*)
                printf '%s' "${1#*=}"
                return 0
                ;;
        esac
        shift
    done
    return 1
}

CERT="${RECEIVER_CERT:-/certs/cert.pem}"
KEY="${RECEIVER_KEY:-/certs/key.pem}"
# Deliberately no default. The binary's own default binds one endpoint per
# address family, and passing --listen here would override that with a single
# IPv4 socket -- and do so strictly, since an explicit --listen must bind or the
# receiver refuses to start. Set RECEIVER_LISTEN only to pin a specific address.
LISTEN="${RECEIVER_LISTEN:-}"
FORMAT="${RECEIVER_FORMAT:-json}"
OUTPUT="${RECEIVER_OUTPUT:-stdout}"

# Command-line --cert/--key must be resolved *before* the bootstrap below,
# not just before the exec. Otherwise `docker run <image> --cert /tls/c.pem`
# would check /certs for an existing pair, find none, mint a self-signed one
# there, and then hand the binary the operator's certificate paired with the
# generated key — which fails deep in rustls as "invalid TLS certificate/key
# pair" rather than anywhere near the actual mistake.
if arg_cert="$(flag_value --cert "$@")"; then
    CERT="$arg_cert"
fi
if arg_key="$(flag_value --key "$@")"; then
    KEY="$arg_key"
fi

# ---------------------------------------------------------------------------
# Certificate bootstrap
# ---------------------------------------------------------------------------

# The three cases are distinct on purpose. Having exactly one of the pair is
# treated as an error rather than "generate the missing half": an operator who
# mounted a real certificate and mistyped the key path would otherwise have
# their certificate silently overwritten with a self-signed one, and would
# then debug a confusing verification failure on the extension side instead of
# a clear message here.
if [ -f "$CERT" ] && [ -f "$KEY" ]; then
    echo "using existing certificate: $CERT" >&2
elif [ -f "$CERT" ] || [ -f "$KEY" ]; then
    echo "error: found only one of the certificate/key pair." >&2
    echo "  cert: $CERT $([ -f "$CERT" ] && echo '(present)' || echo '(MISSING)')" >&2
    echo "  key:  $KEY $([ -f "$KEY" ] && echo '(present)' || echo '(MISSING)')" >&2
    echo "Refusing to overwrite operator-supplied material. Mount both, or neither." >&2
    exit 1
else
    # Subject Alternative Names are load-bearing, not decoration. The extension
    # can be pointed at a CA with pg_log_streamer.tls_ca_path, which turns on
    # real server-certificate verification; rustls (like every modern TLS
    # stack) ignores CN entirely and matches against SANs.
    #
    # The IP entries are the ones that actually matter. The extension parses
    # pg_log_streamer.server_addr with SocketAddr::from_str (bgworker.rs), so
    # it can only ever dial an IP literal, and it derives SNI from that same
    # host portion — meaning rustls matches against an IP SAN. The DNS entries
    # are kept for other clients and for readability, but a deployment that
    # enables tls_ca_path must include the address PostgreSQL dials.
    HOSTS="${RECEIVER_CERT_HOSTS:-localhost,receiver,127.0.0.1}"

    SAN=""
    OLD_IFS="$IFS"
    IFS=','
    # Word splitting on commas requires leaving $HOSTS unquoted, which also
    # exposes it to pathname expansion: without `set -f`, an entry like
    # `*.example.com` would be silently replaced by matching filenames in the
    # working directory.
    set -f
    for entry in $HOSTS; do
        # Trim surrounding whitespace only. Deleting *all* whitespace would
        # quietly turn "my host" into the valid-looking SAN "DNS:myhost".
        entry="$(printf '%s' "$entry" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
        [ -n "$entry" ] || continue

        # Accept either a bare host/address or an already-qualified openssl
        # SAN entry, so RECEIVER_CERT_HOSTS is forgiving about which one the
        # operator reaches for.
        case "$entry" in
            DNS:*|IP:*|URI:*|email:*|dirName:*|RID:*|otherName:*)
                                      qualified="$entry" ;;
            \[*\])                    qualified="IP:$(printf '%s' "$entry" | tr -d '[]')" ;;
            *:*)                      qualified="IP:$entry" ;;   # IPv6 literal
            *[!0-9.]*)                qualified="DNS:$entry" ;;  # has non-IPv4 chars
            *.*.*.*)                  qualified="IP:$entry" ;;   # dotted quad
            *)                        qualified="DNS:$entry" ;;
        esac

        if [ -z "$SAN" ]; then SAN="$qualified"; else SAN="$SAN,$qualified"; fi
    done
    set +f
    IFS="$OLD_IFS"

    if [ -z "$SAN" ]; then
        echo "error: RECEIVER_CERT_HOSTS produced no usable SAN entries" >&2
        exit 1
    fi

    mkdir -p "$(dirname "$CERT")" "$(dirname "$KEY")"

    echo "==============================================================" >&2
    echo "WARNING: no certificate found; generating a SELF-SIGNED one." >&2
    echo "         This is for development only. For anything real," >&2
    echo "         mount a certificate and key over $CERT / $KEY." >&2
    echo "         SAN: $SAN" >&2
    echo "==============================================================" >&2

    # EC P-256, matching the recipe in tests/integration.sh and the README.
    #
    # basicConstraints=CA:FALSE is required, not tidiness. `openssl req -x509`
    # applies the v3_ca extensions from the system openssl.cnf by default,
    # which stamp the certificate CA:TRUE — and webpki rejects a CA
    # certificate presented as an end entity outright (CaUsedAsEndEntity),
    # before it ever looks at a SAN. Without this the certificate works only
    # on the skip-verification path and fails the moment anyone sets
    # tls_ca_path, which is exactly when they are least able to debug it.
    #
    # umask, not a post-hoc chmod: openssl would otherwise create the key
    # 0644 and leave it world-readable for the window before it is tightened,
    # which matters when /certs is a shared volume.
    (
        umask 077
        if ! openssl_err="$(openssl req -x509 -newkey ec \
            -pkeyopt ec_paramgen_curve:prime256v1 \
            -keyout "$KEY" -out "$CERT" \
            -days "${RECEIVER_CERT_DAYS:-365}" -nodes \
            -subj "/CN=${RECEIVER_CERT_CN:-localhost}" \
            -addext "subjectAltName=$SAN" \
            -addext "basicConstraints=critical,CA:FALSE" 2>&1)"; then
            echo "error: certificate generation failed:" >&2
            echo "$openssl_err" >&2
            echo "hint: if /certs is a host bind mount, it must be writable by" >&2
            echo "      uid 10001, or you should mount a cert and key instead." >&2
            exit 1
        fi
    )

    # The certificate itself is public; only the key needs to stay private.
    chmod 0644 "$CERT"
    echo "generated certificate: $CERT" >&2
fi

# ---------------------------------------------------------------------------
# Environment → flags
# ---------------------------------------------------------------------------

# Each env-derived flag is prepended only if the caller did not supply it, so
# explicit container arguments win without ever producing a duplicate (which
# clap treats as a fatal error, not an override).
#
# --output-path and --output-url are passed only when their variables are set.
# The binary already rejects `--output=file` with no path, with a clear
# message; re-checking here, or quietly inventing a default log path, would
# just add a second place for that behaviour to drift.
if [ -n "${RECEIVER_OUTPUT_URL:-}" ] && ! supplied --output-url "$@"; then
    set -- --output-url "$RECEIVER_OUTPUT_URL" "$@"
fi
if [ -n "${RECEIVER_OUTPUT_PATH:-}" ] && ! supplied --output-path "$@"; then
    set -- --output-path "$RECEIVER_OUTPUT_PATH" "$@"
fi
# Mutual TLS. Passed only when set: supplying --client-ca is what switches
# client-certificate enforcement on, so an empty default must not appear in
# the argument list at all. The bundle has to be mounted in -- it is the
# operator's CA, and there is nothing sensible to generate here (a CA this
# container invented would attest to nothing).
if [ -n "${RECEIVER_CLIENT_CA:-}" ] && ! supplied --client-ca "$@"; then
    set -- --client-ca "$RECEIVER_CLIENT_CA" "$@"
fi
supplied --output "$@" || set -- --output "$OUTPUT" "$@"
supplied --format "$@" || set -- --format "$FORMAT" "$@"
supplied --key    "$@" || set -- --key    "$KEY"    "$@"
supplied --cert   "$@" || set -- --cert   "$CERT"   "$@"
if [ -n "$LISTEN" ] && ! supplied --listen "$@"; then
    set -- --listen "$LISTEN" "$@"
fi

# exec so the receiver becomes PID 1 rather than leaving this shell in the
# way.
#
# Note that this does NOT give you a fast `docker stop`. The receiver installs
# no SIGTERM handler, and the kernel discards default-disposition signals sent
# to a PID-namespace init — so SIGTERM is ignored and docker waits out its full
# grace period before SIGKILL. Run with `--init` (or `init: true` in compose,
# as docker-compose.yml does) to get a real init process that forwards the
# signal; measured, that takes teardown from 10s to 1s. Nothing is lost on the
# hard stop either way: the receiver buffers nothing, writing each entry as it
# decodes it.
exec pg_log_receiver "$@"
