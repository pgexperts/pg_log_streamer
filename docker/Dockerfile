# Container image for pg_log_receiver — the standalone QUIC log sink.
#
# This image is entirely optional: the extension, the Makefile, and the test
# suite never depend on it. It exists so an operator evaluating
# pg_log_streamer can start a receiver with one command instead of building
# Rust and minting a certificate by hand.
#
# Scope is the receiver only. PostgreSQL is deliberately not containerized
# here — that would require a pgrx build stage and a PG base image pinned to
# a matching major version, which is a separate piece of work.
#
# Build from the repository root, not from this directory:
#     docker build -f docker/Dockerfile -t pg_log_receiver .

# ---------------------------------------------------------------------------
# Build stage
# ---------------------------------------------------------------------------
# The two stages must stay on the same Debian suite: the binary is dynamically
# linked against the builder's glibc, so bumping this to `rust:1` (which now
# tracks trixie) while the runtime stays on bookworm produces an image that
# builds cleanly and then dies at startup with "GLIBC_2.xx not found".
FROM rust:1-bookworm AS builder

WORKDIR /src

# The entire workspace is copied even though only one crate is built: Cargo
# refuses to resolve a workspace whose members' manifests are missing, and
# pg_log_streamer is a member.
#
# Selecting the package by name below is what keeps PostgreSQL out of this
# image. `--package pg_log_receiver` leaves pg_log_streamer out of the build
# graph entirely, so its pgrx dependency is never compiled and pg_config is
# never invoked. Changing this to a bare `cargo build` would drag the whole
# pgrx toolchain in and fail for want of PostgreSQL headers.
COPY . .

# Deliberately one plain build with no dependency-caching layer.
#
# The usual trick, `RUN --mount=type=cache`, requires BuildKit and is a hard
# error on Docker's classic builder — which is what you get on a daemon
# without the buildx plugin installed. This image has to build on both. The
# alternative (stubbing every workspace member to create a cacheable
# dependency layer) silently rots whenever a member is added, which is a poor
# trade for an optional development tool.
RUN cargo build --release --locked --package pg_log_receiver

# ---------------------------------------------------------------------------
# Runtime stage
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim

# openssl is a *tool* dependency, not a link dependency: the receiver uses
#   rustls + ring and never loads libssl. It is here solely so the entrypoint
#   can mint a development certificate when none is mounted.
# iproute2 provides `ss` for the healthcheck below.
RUN apt-get update \
    && apt-get install --no-install-recommends -y openssl iproute2 \
    && rm -rf /var/lib/apt/lists/*

# Run unprivileged. Port 4433 is above 1024, so no capabilities are needed;
# the only writable paths are the two directories created below.
RUN groupadd --system --gid 10001 receiver \
    && useradd --system --uid 10001 --gid receiver --no-create-home receiver \
    && mkdir -p /certs /var/log/pg_log_streamer \
    && chown receiver:receiver /certs /var/log/pg_log_streamer

COPY --from=builder /src/target/release/pg_log_receiver /usr/local/bin/pg_log_receiver
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
COPY LICENSE /usr/share/doc/pg_log_receiver/LICENSE
RUN chmod 0755 /usr/local/bin/entrypoint.sh

# Defaults for the entrypoint's env→flag mapping. These mirror the binary's
# own defaults except for the cert paths, which have no default in the CLI
# because it has no notion of a conventional location.
ENV RECEIVER_LISTEN=0.0.0.0:4433 \
    RECEIVER_FORMAT=json \
    RECEIVER_OUTPUT=stdout \
    RECEIVER_CERT=/certs/cert.pem \
    RECEIVER_KEY=/certs/key.pem

# QUIC runs over UDP. This is documentation only — EXPOSE publishes nothing —
# but the protocol suffix is the part everyone forgets at `docker run -p`
# time, and getting it wrong yields a receiver that binds, logs "listening
# on", and never sees a packet.
#
# Hardcoded to the default port because EXPOSE cannot read RECEIVER_LISTEN. If
# you override the listen port, `docker run -P` will publish the wrong one;
# publish it explicitly with -p instead.
EXPOSE 4433/udp

# There is no cheap protocol-level QUIC probe — a real check would need a full
# TLS handshake — so this asks only whether the process holds a bound UDP
# socket.
#
# It deliberately does not check for a *specific* port. The obvious version
# greps for ${RECEIVER_LISTEN##*:}, but the entrypoint lets a container
# argument override the listen address (`docker run <image> --listen
# 0.0.0.0:5433`), and RECEIVER_LISTEN still holds the default in that case —
# so the container would report unhealthy forever while working perfectly.
# Since the receiver is the only process here and quinn holds its socket for
# the process lifetime, "some UDP socket is bound" is the same signal without
# the false negative.
#
# Be aware this is a weak check by construction: the failure modes worth
# catching (unreadable certificate, bad listen address) make the receiver
# panic at startup, which surfaces as an exited container rather than an
# unhealthy one.
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ss -lun | grep -q UNCONN || exit 1

USER receiver

# No VOLUME declarations: they would create anonymous volumes on every plain
# `docker run`, accumulating stale certificates. Persistence is the caller's
# choice — see docker-compose.yml for named volumes.
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
