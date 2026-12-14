# pg_log_streamer

A PostgreSQL extension that streams structured log data over
[QUIC](https://www.rfc-editor.org/rfc/rfc9000) to a remote receiver.

It hooks into PostgreSQL's `emit_log_hook` to capture log messages at the
source, serializes the full `ErrorData` structure as
[MessagePack](https://msgpack.org/), and delivers them over QUIC with
automatic reconnection and zero impact on database availability.

## Why QUIC?

- **Cheap streams** — each log batch is a single unidirectional stream;
  no application-level framing needed.
- **Built-in TLS 1.3** — encryption is mandatory, not bolted on.
- **Connection migration** — survives network changes without dropping
  the session.
- **0-RTT reconnection** — fast recovery after transient failures.

## Architecture

```
PostgreSQL
├─ Backend processes
│   └─ emit_log_hook → MessagePack → shared-memory ring buffer
├─ Ring buffer (MPSC, lock-free, fixed slots)
└─ Background worker (forked by postmaster)
    └─ Drains buffer → QUIC stream → receiver

pg_log_receiver (standalone binary)
└─ Accepts QUIC → deserializes → stdout / file / webhook
```

The extension never blocks a backend. If the buffer is full or the
network is down, messages are dropped and a counter is incremented.
The background worker is automatically restarted by the postmaster if
it crashes.

## Requirements

- PostgreSQL 14–18

  PostgreSQL 19 beta is tested in CI, but that job is non-blocking and PG 19
  is not yet a supported target: it builds, but expect breakage until 19.0.
- Rust toolchain (stable), 1.96 or newer (required by pgrx 0.19)
- [cargo-pgrx](https://github.com/pgcentralfoundation/pgrx) 0.19.3

## Building and Installing

The repository ships a top-level `Makefile` that mirrors the standard
PostgreSQL extension interface (`make`, `make install`, `make clean`,
`make installcheck`). It discovers everything it needs from `pg_config`
— the install directories, and the PostgreSQL major version, which it
maps to the matching pgrx feature flag automatically. You do not need
to pass paths, feature flags, or version numbers by hand.

### System prerequisites

Beyond PostgreSQL itself (with its server development headers), pgrx
requires a C toolchain, `pkg-config`, and `libclang` — the last one is
used by `bindgen` to parse the PostgreSQL headers, and its absence is
the most common first-time build failure. You also need a Rust
toolchain; install via [rustup](https://rustup.rs) if your distribution
doesn't ship a recent enough stable Rust.

**Debian / Ubuntu:**

```sh
sudo apt install build-essential pkg-config libclang-dev \
                 postgresql-server-dev-18
# Replace "18" with your target major version (14..18).
```

**RHEL / Fedora / Rocky / Alma:**

```sh
sudo dnf install gcc make pkgconfig clang-devel \
                 postgresql-server-devel
# On PGDG repos the package is named e.g. postgresql18-devel.
```

**macOS (Homebrew):**

```sh
xcode-select --install            # provides clang, make, libclang
brew install pkg-config postgresql@18
```

Notes:

- This project uses `rustls` (not OpenSSL) for QUIC, so `libssl-dev` /
  `openssl-devel` is **not** a required dependency. You may still want
  it installed if other crates in your workspace pull in `openssl-sys`.
- `libreadline-dev` / `readline-devel` is only needed if you ask pgrx
  to *build PostgreSQL from source* via `cargo pgrx init --pg18
  download`. When you point pgrx at an existing `pg_config` (the path
  documented below), readline is not required.
- The PostgreSQL server development package must match the major
  version of the cluster you intend to install the extension into.

### One-time setup

```sh
# 1. Install the cargo-pgrx CLI (must be the same release as the pgrx crate
#    pinned in pg_log_streamer/Cargo.toml)
cargo install cargo-pgrx --version "=0.19.3" --locked

# 2. Point pgrx at your PostgreSQL installation. This is a one-time step
#    per pg_config; it prepares the pgrx build environment for that
#    cluster and caches the result under ~/.pgrx. Use the flag that
#    matches your PostgreSQL major version (--pg14 .. --pg18).
cargo pgrx init --pg18 $(which pg_config)
```

### Build and install

Building and installing are two phases, exactly as with a C/PGXS extension:
`make` compiles **as your user**, and `make install` only **copies** files
into the cluster's directories. The install prefix (e.g. `/usr/local/pgsql`)
is normally root-owned, so the copy step needs privileges — but the build
does not, which is why the privileged step runs no Rust toolchain:

```sh
# 1. Build the receiver and stage the extension (release profile), as your user.
#    This produces target/release/pg_log_streamer-pg<NN>/ — the control file,
#    the generated SQL, and the loadable module.
make

# 2. Copy the staged extension into the cluster that owns `pg_config`.
#    Needs write access to the install prefix; use sudo if it is root-owned.
sudo make install

# Optional: install the standalone receiver binary next to PG's binaries.
sudo make install-receiver
```

Do **not** use `sudo cargo pgrx install`: sudo resets `$HOME`, so the Rust
toolchain (`~/.cargo`, `~/.rustup`) and pgrx config (`~/.pgrx`) disappear and
the build breaks. The split above sidesteps that — `make install` never
invokes cargo.

If `pg_config` is not on your `PATH`, or you have multiple PostgreSQL
installations, point the Makefile at a specific one (pass it on both lines so
the privileged `make` sees it too):

```sh
PG_CONFIG=/opt/pg17/bin/pg_config make
sudo make install PG_CONFIG=/opt/pg17/bin/pg_config
```

The Makefile validates the reported major version (14–18, plus 19 so a beta
can be tried) and selects the right pgrx feature automatically, so the same
commands work against any supported PostgreSQL. Plain `cargo build` does **not** produce installable
artifacts (no control file, no generated SQL); always go through `make`.

Packagers can stage into a build root with `DESTDIR`, which both `install`
targets honour:

```sh
make
make install DESTDIR=/tmp/stage          # copies under /tmp/stage/...
```

### Receiver from crates.io

The receiver needs no PostgreSQL headers or pgrx setup, so it can be installed
on its own:

```sh
cargo install pg_log_receiver --locked
```

### Other targets

```sh
make installcheck   # run the pgrx test suite against an ephemeral cluster
make clean          # cargo clean
sudo make uninstall # remove installed extension files from the cluster
make help           # list targets and show detected PG_CONFIG / PG_FEATURE
```

## Configuration

Add to `postgresql.conf`:

```ini
shared_preload_libraries = 'pg_log_streamer'

pg_log_streamer.server_addr = '127.0.0.1:4433'
pg_log_streamer.min_severity = 8          # WARNING (see table below)
```

Restart PostgreSQL — the extension requires `shared_preload_libraries`
because it allocates shared memory and registers a background worker
during postmaster startup.

Then register the extension's SQL objects (the `pg_log_streamer_stats()`
monitoring function) in any database where you want to query them:

```sql
CREATE EXTENSION pg_log_streamer;
```

Run this *after* the preload and restart. `CREATE EXTENSION` loads the same
shared library the postmaster already loaded; doing it before the preload
works but logs a warning and leaves the background worker unregistered until
the next restart.

### GUC Parameters

| Parameter | Default | Restart? | Description |
|---|---|---|---|
| `pg_log_streamer.enabled` | `true` | No | Master enable/disable switch |
| `pg_log_streamer.server_addr` | `127.0.0.1:4433` | No | Receiver address — IPv4 or IPv6 literal and port, no DNS |
| `pg_log_streamer.min_severity` | `8` (WARNING) | No | Minimum severity to stream |
| `pg_log_streamer.buffer_size` | `1024` | **Yes** | Ring buffer slot count |
| `pg_log_streamer.max_message_size` | `8192` | **Yes** | Max bytes per message |
| `pg_log_streamer.batch_timeout_ms` | `100` | No | Flush partial batch after N ms |
| `pg_log_streamer.reconnect_interval` | `5` | No | Base reconnect delay (seconds) |
| `pg_log_streamer.reconnect_max_interval` | `300` | No | Max reconnect delay (seconds) |
| `pg_log_streamer.tls_cert_path` | — | No | Client TLS certificate (PEM) |
| `pg_log_streamer.tls_key_path` | — | No | Client TLS private key (PEM) |
| `pg_log_streamer.tls_ca_path` | — | No | CA bundle for receiver verification; platform trust store when unset |
| `pg_log_streamer.tls_insecure_skip_verify` | `false` | No | Accept any receiver certificate — **development only** |

### Severity Levels

| Value | Level | Value | Level |
|---|---|---|---|
| 0 | DEBUG5 | 6 | INFO |
| 1 | DEBUG4 | 7 | NOTICE |
| 2 | DEBUG3 | 8 | **WARNING** (default) |
| 3 | DEBUG2 | 9 | ERROR |
| 4 | DEBUG1 | 10 | FATAL |
| 5 | LOG | 11 | PANIC |

### TLS Modes

The receiver's certificate is verified in every mode except the one you
explicitly ask to be insecure. Omitting configuration never disables
verification.

| Mode | Configuration | Use case |
|---|---|---|
| Platform trust store | *(default)* | Receiver holds a publicly-trusted certificate |
| Private CA | `tls_ca_path` | Production — verify against your own CA |
| Client certificate | `tls_cert_path` + `tls_key_path` | Either of the above, plus a client identity |
| Insecure | `tls_insecure_skip_verify = on` | Local development only |

`tls_cert_path` and `tls_key_path` must be set together; setting one alone is
rejected rather than silently ignored. `tls_insecure_skip_verify` cannot be
combined with any `tls_*_path` — that combination is contradictory, so the
extension refuses to connect instead of picking a winner. While insecure mode
is active the extension logs a warning at most once an hour.

Misconfiguration is reported and retried with backoff, not worked around: an
unreadable CA bundle, a bundle containing no certificates, or an empty
platform trust store all stop the connection and log the reason.

`server_addr` takes an IP literal and port — IPv6 in the usual bracketed form,
`[2001:db8::1]:4433`. An IPv4-mapped literal such as `[::ffff:10.0.0.1]:4433`
(the form `ss` and `netstat` print) is treated as the IPv4 address it denotes.

Hostnames are not resolved: the value is parsed as a socket address, so a DNS
name never connects. Note it is not rejected at startup — the parse happens on
each connect attempt, so a hostname surfaces as a repeating
`QUIC connect failed: ... is not an IP address and port` warning in the log
under the usual reconnect backoff, exactly like an unreachable receiver.

Because the verified identity is therefore always an IP, the receiver's
certificate needs an IP SAN covering the address PostgreSQL dials.

The `pg_log_streamer.` GUC prefix is reserved at load time, so a misspelled
parameter (`pg_log_streamer.tls_ca` for `tls_ca_path`) produces a startup
warning naming it, rather than being silently accepted as a placeholder while
the real setting keeps its default. On PG 14 this is a one-shot check at load
time; PG 15+ also rejects typos introduced later and applied by SIGHUP.

Note that an empty string is a *set* value, not an absent one — PostgreSQL
configuration cannot express NULL. `tls_ca_path = ''` is read as a path that
cannot be opened, not as "no CA configured". To return a setting to its
default, use `RESET` or remove the line.

**Mutual TLS requires configuration on both sides.** Setting `tls_cert_path`
and `tls_key_path` makes the extension offer a client certificate, but the
receiver only requests one when started with `--client-ca`. Without that flag
the offered certificate is discarded at the protocol layer — rustls never asks
for it — so the extension-side settings alone are not an access control. See
[Mutual TLS](#mutual-tls) below.

## Running the Receiver

```sh
# Generate self-signed certs for development
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout key.pem -out cert.pem -days 365 -nodes -subj "/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    -addext "basicConstraints=critical,CA:FALSE"

# Start the receiver
pg_log_receiver --cert cert.pem --key key.pem --listen 0.0.0.0:4433

# JSON output (default) — pipe to jq, Promtail, etc.
pg_log_receiver --cert cert.pem --key key.pem --format json

# Human-readable text output
pg_log_receiver --cert cert.pem --key key.pem --format text
```

Text output is one line per record plus indented continuations:

```
2023-11-14 22:13:20.123456 [7000000000000000001/12345] mydb/postgres ERROR 42P01: relation "foo" does not exist
  DETAIL: Could not find table foo.
```

The bracketed field is `system_id/pid`. `system_id` identifies the PostgreSQL
cluster, so a receiver collecting from several can tell their records apart;
`42P01` is the SQLSTATE.

Peer-supplied fields are escaped: `\n`, `\r`, `\t` and `\` explicitly, and
`\u{...}` for other control characters, the Unicode line/paragraph separators
U+2028 and U+2029, and the explicit bidirectional formatting characters.
Without that, a newline inside a logged value forges a syntactically perfect
additional log line that grep, fluent-bit, journald or a SIEM will parse as
genuine, and an ESC byte reaches an operator's terminal as an ANSI control
sequence. `database` and `username` additionally escape space and `/`, since
those are the field delimiters. Escaping backslash is what keeps the encoding
reversible — otherwise a literal `\n` in the data is indistinguishable from an
escaped newline. JSON output needs none of this: `serde_json` escapes all of
0x00–0x1F already.

The text format is intended for humans. Use `--format json` for anything that
parses the output.

With `--output=file`, the log file is created mode `0600`. It accumulates query
text (routinely containing literal values), usernames, database names and error
detail — the same material TLS protects in transit — and would otherwise be
created world-readable under the usual umask. The mode applies at creation, so
it neither fights an operator who deliberately widened an existing file nor
re-tightens one recreated by log rotation.

### Listen addresses

With no `--listen`, the receiver binds **both** `0.0.0.0:4433` and `[::]:4433`,
so it is reachable over either address family without the operator choosing.
`--listen` may be repeated to bind a specific set instead:

```sh
# IPv6 only
pg_log_receiver --cert cert.pem --key key.pem --listen '[::]:4433'

# Specific addresses, one per family
pg_log_receiver --cert cert.pem --key key.pem \
    --listen 10.0.0.5:4433 --listen '[2001:db8::5]:4433'
```

> **Upgrading:** if you currently pass `--listen '[::]:4433'` to get both
> families, stop passing `--listen` at all. That worked on Linux and macOS only
> because their `IPV6_V6ONLY` default lets one IPv6 socket serve IPv4 as well —
> it never worked on FreeBSD or Windows. Each socket now serves exactly one
> family, so that command is **IPv6-only everywhere**. The default binds both.

The two cases are deliberately treated differently. An address you named
explicitly must bind, or the receiver refuses to start — serving fewer
addresses than asked for would be the receiver deciding it knew better. The
default pair only requires *one* of the two to bind, because a host with IPv6
disabled cannot bind `[::]` and should still run over IPv4; the one that fails
is reported, not hidden.

Each socket serves exactly one family: `IPV6_V6ONLY` is set explicitly rather
than left to the platform, which defaults it to "off" on Linux and macOS and
"on" on FreeBSD and Windows. Without that, a lone `[::]` listener would accept
IPv4 on some hosts and refuse it on others, and the default pair could not bind
at all on the former — the IPv6 wildcard already claims the IPv4 port. The
consequence you can see is that IPv4 peers appear in the log as real IPv4
addresses rather than IPv4-mapped ones.

On Unix, the receiver refuses to start if the private key is reachable by
other accounts. A key the whole host can read is otherwise a silent failure:
TLS works perfectly and nothing ever surfaces it. The rule is the same one
PostgreSQL applies to its own key — the file must be a regular file owned by
the running user or by root, mode `0600` or less if you own it, `0640` or less
if root does. The root-owned allowance is what lets the conventional
`root:ssl-cert` group arrangement work, and it accommodates Kubernetes secret
volumes, which land at `0440` under `fsGroup`. Windows has no equivalent bits,
so the check is skipped there rather than faked.

### Mutual TLS

Pass `--client-ca` to require every sender to present a certificate signed by
a CA in that bundle. Clients that present nothing, or a certificate from
another CA, are rejected during the handshake.

```sh
pg_log_receiver --cert cert.pem --key key.pem --client-ca client-ca.pem
```

On the extension side, point `tls_cert_path` and `tls_key_path` at a
certificate signed by that CA:

```
pg_log_streamer.tls_ca_path   = '/etc/pg/receiver-ca.pem'
pg_log_streamer.tls_cert_path = '/etc/pg/client.pem'
pg_log_streamer.tls_key_path  = '/etc/pg/client-key.pem'
```

Without `--client-ca` the receiver does not request a client certificate at
all, and logs that fact at startup. Scope access with network policy in that
case.

### Resource limits

The receiver is reachable by anyone who can route a UDP packet to its port, so
its exposure to an unauthenticated peer is bounded explicitly rather than left
to quinn's general-purpose defaults.

| Flag | Default | Bounds |
|---|---|---|
| `--max-connections` | `256` | Concurrent connections across *all* listen addresses; at the cap further peers are refused |
| `--handshake-timeout` | `10` | Seconds an unauthenticated peer may hold a slot |
| `--idle-timeout` | `30` | Seconds a connection may sit idle before being dropped |
| `--stream-timeout` | `30` | Seconds allowed to read one batch to completion |

Worst-case peer-controlled buffering is `--max-connections` × 2 MiB — 512 MiB
at the defaults. `--max-connections` is the term that scales, so it is the one
to move if you need a different bound.

At the cap, peers are refused rather than queued. Queueing would leave later
peers stuck behind whoever holds the slots, which is the same denial the
connection cap exists to prevent.

Per connection the receiver allows 4 concurrent unidirectional streams, no
bidirectional streams, no DATAGRAM frames (the protocol uses neither, and
datagram buffering is accounted separately from the connection window), a 2 MiB
per-stream window, and a 2 MiB connection-level window. quinn's defaults are
100 uni streams and *unlimited* connection-level flow control, which allowed
roughly 125 MB of buffering per peer.

A peer that opens a stream and never finishes it has its connection closed
after `--stream-timeout`. Closing is deliberate rather than merely abandoning
the stream: QUIC returns a stream slot only when the peer sends FIN or
RESET_STREAM, so a peer that sends neither would otherwise hold slots
permanently and wedge the connection.

Note that neither side sets a QUIC keep-alive, so a PostgreSQL instance that
logs nothing for `--idle-timeout` seconds is disconnected and reconnects on its
next batch. That was already true of the previous defaults and is harmless, but
it does mean lowering `--idle-timeout` increases reconnect churn on quiet
instances.

Both `-addext` flags matter if you later enable server verification with
`pg_log_streamer.tls_ca_path`. rustls ignores CN and matches against Subject
Alternative Names, and the **IP** entry is the one that gets matched, since
`server_addr` is always an IP literal and the extension derives its SNI from
it — add the address PostgreSQL actually dials. Separately, `openssl req
-x509` marks the certificate `CA:TRUE` by default, and a CA certificate
presented as an end entity is rejected outright before its SANs are ever
examined.

### Running the Receiver in Docker

An optional container image is provided for the receiver. Nothing else in the
project depends on it, and it needs no PostgreSQL installation — only Docker.

```sh
docker compose up --build
```

That builds the image, generates a self-signed development certificate on
first start, and streams decoded log entries to `docker compose logs -f`.
Point a PostgreSQL instance at it with:

```
pg_log_streamer.server_addr = '127.0.0.1:4433'
```

**`server_addr` must be an IP literal and port.** The extension parses it
with `SocketAddr::from_str`, which performs no DNS resolution — a hostname
such as `localhost` or `host.docker.internal` fails to parse, and the
background worker then retries on its backoff schedule forever without ever
connecting. If PostgreSQL runs on a different host from the container, use
the container host's IP address.

Without compose:

```sh
docker build -f docker/Dockerfile -t pg_log_receiver .
docker run --rm --init -p 4433:4433/udp -e RECEIVER_FORMAT=text pg_log_receiver
```

`--init` is worth keeping: the receiver installs no `SIGTERM` handler, and
the kernel discards default-disposition signals sent to a PID-namespace init,
so without an init process `docker stop` waits out its full grace period
before `SIGKILL`. Nothing is lost either way — the receiver buffers nothing —
but shutdown takes ten seconds instead of one.

**The `/udp` suffix is required.** QUIC runs over UDP; publishing the port as
TCP — which is what Docker does when no protocol is given — leaves the
receiver bound and logging normally while every inbound packet is discarded,
with no error on either side.

The container is configured with environment variables, which the entrypoint
translates into the ordinary command-line flags. Anything you pass as a
container argument overrides the corresponding variable.

`RECEIVER_LISTEN` has no default on purpose: leaving it unset lets the binary's
own default apply, which binds both address families. Setting it pins a single
address, strictly — if that address cannot bind, the container exits rather
than starting up serving something other than what was asked for.

| Variable | Default | Maps to |
|---|---|---|
| `RECEIVER_LISTEN` | — (binary default: both families) | `--listen` |
| `RECEIVER_FORMAT` | `json` | `--format` |
| `RECEIVER_OUTPUT` | `stdout` | `--output` |
| `RECEIVER_OUTPUT_PATH` | — | `--output-path` |
| `RECEIVER_OUTPUT_URL` | — | `--output-url` (see note) |
| `RECEIVER_CERT` | `/certs/cert.pem` | `--cert` |
| `RECEIVER_KEY` | `/certs/key.pem` | `--key` |
| `RECEIVER_CERT_HOSTS` | `localhost,receiver,127.0.0.1` | SANs of the generated cert |
| `RECEIVER_CERT_CN` | `localhost` | Subject CN of the generated cert |
| `RECEIVER_CERT_DAYS` | `365` | Validity of the generated cert |

Note that webhook output is not implemented in the receiver yet: setting
`RECEIVER_OUTPUT=webhook` writes to stdout and ignores `RECEIVER_OUTPUT_URL`.

**Certificates.** If `RECEIVER_CERT` and `RECEIVER_KEY` both exist, they are
used as-is. If neither exists, a self-signed EC P-256 certificate is generated
with `RECEIVER_CERT_HOSTS` as its Subject Alternative Names. If exactly one
exists, the container refuses to start rather than overwrite what you
supplied. Passing `--cert`/`--key` as container arguments works too, and
drives the generation paths as well as the receiver's.

If you enable server verification with `pg_log_streamer.tls_ca_path`, the SAN
that matters is the **IP** entry. Because `server_addr` is always an IP
literal, the extension's SNI is an IP address, and rustls matches it against
an IP SAN — the `DNS:` entries are never consulted by this client. Make sure
`RECEIVER_CERT_HOSTS` includes the address PostgreSQL actually dials.

For a real deployment, mount your own pair read-only and skip generation
entirely:

```sh
docker run --rm -p 4433:4433/udp \
    -v /etc/pki/pg_log:/certs:ro \
    pg_log_receiver
```

Note that the container runs as uid 10001. If you bind-mount a host directory
and expect the container to *generate* a certificate into it, that directory
must be writable by that uid; a named volume (as in `docker-compose.yml`)
inherits the right ownership automatically.

Only the receiver is containerized — running PostgreSQL with the extension
preloaded would require a pgrx build stage and a version-matched PG image.
`make docker-build`, `make docker-run`, and `make docker-smoke` wrap the above.

## Monitoring

```sql
SELECT * FROM pg_log_streamer_stats();
```

| Column | Description |
|---|---|
| `messages_sent` | Records written and finished on a QUIC stream |
| `messages_dropped` | A backend could not enqueue — the ring buffer was full |
| `messages_undelivered` | The worker consumed the record and then had to give up on it |
| `bytes_sent` | Total bytes written to QUIC streams |
| `connection_errors` | Total QUIC connection failures |
| `current_buffer_usage` | Ring buffer slots currently occupied |
| `connected` | Whether the QUIC connection is active |

The two loss counters are separate because they are losses at opposite ends of
the pipeline and point at different fixes. `messages_dropped` rising means the
ring filled up — the worker is not draining fast enough, so raise `buffer_size`
or find out why it is slow. `messages_undelivered` rising means the receiver
stayed unreachable long enough to fill the retry backlog; the ring is fine and
the problem is at the other end.

A batch that cannot be delivered is retried on the next tick rather than
discarded, so a brief receiver outage costs latency rather than log records.
The backlog is bounded at `buffer_size` entries; beyond that the newest records
are discarded (matching what the ring buffer itself does when full, which keeps
the beginning of an incident) and counted in `messages_undelivered`. Anything
still held when the worker shuts down is counted there too.

Note `messages_sent` counts records written and finished on a stream locally,
which is not an acknowledgement of receipt — a connection lost with a frame in
flight still counts them as sent. Making it a true delivery count would need
application-level acknowledgement the protocol does not have.

A large drain is split across several QUIC streams so it stays within the frame
size the receiver accepts (`pg_log_proto::MAX_FRAME_BYTES`, 1 MiB). Before that,
an error storm could produce a single batch of several MiB — up to
`buffer_size × max_message_size` — which the receiver rejected whole, losing
every record in it while the sender counted them as sent.

## Project Structure

```
pg_log_streamer/          PostgreSQL extension (pgrx)
  src/lib.rs              Entry point, shared memory, hook + BGW wiring
  src/guc.rs              GUC parameter definitions
  src/ring_buffer.rs      MPSC shared-memory ring buffer (lock-free)
  src/hook.rs             emit_log_hook implementation
  src/bgworker.rs         Background worker with QUIC client

pg_log_receiver/          Standalone receiver binary
  src/main.rs             QUIC server, deserialize, output

pg_log_proto/             Shared protocol library
  src/lib.rs              LogEntry, Severity, batch wire format

docker/                   Optional receiver container
  Dockerfile              Two-stage build of pg_log_receiver
  entrypoint.sh           Cert bootstrap + env-to-flag mapping

tests/integration.sh      End-to-end test: real PostgreSQL + real receiver
tests/docker-smoke.sh     Receiver container smoke test
deny.toml                 cargo-deny policy (advisories, licences, sources)
```

## Checks

Everything CI gates on runs locally:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test -p pg_log_proto -p pg_log_receiver
cargo pgrx test pg18 --package pg_log_streamer
cargo deny check
./tests/integration.sh pg18
```

`tests/integration.sh` is the end-to-end test, and the only one that runs the
extension's background worker (preloaded) against the real receiver. It
packages the extension into a temp directory (nothing is installed), starts a
throwaway cluster with it preloaded and a receiver with verifying TLS, raises
an error carrying a unique marker, and fails unless the marker arrives in the
receiver's output. It needs `openssl`, `cargo`, and cargo-pgrx initialised for
the version under test (e.g. `cargo pgrx init --pg18 $(which pg_config)`).
`pg18` is the default argument; CI runs it in the pg18 leg only.
`INTEGRATION_TIMEOUT` (seconds, default 60) bounds the wait for the marker.

Clippy is split across two CI jobs even though one command covers it here. The
extension crate needs pgrx bindings, which need an installed PostgreSQL, so it
is linted in the job that already has one rather than in the fast no-PostgreSQL
job — and only against `pg18`, because clippy re-checks `pgrx-pg-sys` under its
own metadata hash and that is a bindgen build over the server headers. Between
the two jobs every crate and every target is linted, so the workspace command
above is exactly what CI enforces and not a stricter superset.

## Supply chain

`cargo-deny` runs on every push and pull request, and weekly on a schedule. The
schedule is the point: an advisory published against a dependency nobody has
touched is exactly the case a push trigger cannot catch, because nothing fires.

```bash
cargo deny check
```

It gates the pipeline. quinn + rustls + tokio + pgrx is a large dependency
surface that attracts routine RUSTSEC advisories, and a security check that only
warns is one everyone learns to scroll past. An advisory that genuinely cannot be
fixed gets a dated, commented entry in `deny.toml`'s ignore list recording why
and what would let us remove it — deliberately more effort than ignoring a
warning. The list is currently empty.

Beyond advisories it enforces permissive licences only (copyleft in the tree is
a problem for whoever deploys this, not just a preference), rejects any source
other than crates.io, and bans a second TLS stack or rustls crypto provider
entering the graph.

## Wire Protocol

Each QUIC unidirectional stream carries one batch:

```
[version: u8] [flags: u8] [entry_count: u16 BE]
[len: u32 BE] [msgpack...]   ← entry 0
[len: u32 BE] [msgpack...]   ← entry 1
...
```

Log entries are serialized as MessagePack using the `LogEntry` struct
defined in `pg_log_proto`. Each entry includes the full PostgreSQL
`ErrorData` fields: severity, SQLSTATE, message, detail, hint, context,
schema/table/column/constraint names, source location, and the cluster's
`system_identifier` for multi-cluster disambiguation.

## License

Copyright (c) PGX Inc.

Permission to use, copy, modify, and distribute this software and its
documentation for any purpose, without fee, and without a written agreement
is hereby granted, provided that the above copyright notice and this
paragraph appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
