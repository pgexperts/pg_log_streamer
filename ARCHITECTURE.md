# pg_log_streamer — Architecture & Conventions

Architecture and working conventions for this repository. See `README.md` for
the user-facing overview; this file captures the operational details a
contributor needs to be effective here.

## What this project is

`pg_log_streamer` is a PostgreSQL extension (Rust, via pgrx) that captures
log records through `emit_log_hook`, serializes them as MessagePack, and
ships them over QUIC to a standalone receiver. The extension must **never**
block a backend — on pressure, messages are dropped and counted, not queued
synchronously.

## Workspace layout

Three crates in one Cargo workspace:

| Crate | Role | PG dependency |
|---|---|---|
| `pg_log_proto` | Wire format, `LogEntry`, `Severity`, batch framing | None — keep it portable |
| `pg_log_streamer` | pgrx extension: hook, shared-memory ring buffer, bgworker, GUCs | pgrx 0.19 |
| `pg_log_receiver` | Standalone QUIC server binary | None |

An optional container for the receiver lives in `docker/` with a
`docker-compose.yml` at the root. It is additive only — no build, install, or
test path depends on Docker. The `docker-*` Makefile targets (along with
`receiver`, `clean`, and `help`) are exempted from the `pg_config` version
check via `PG_INDEPENDENT_GOALS`, so they work on a machine with no
PostgreSQL installed.

Two things about the container are easy to get wrong and silent when wrong:
QUIC is UDP, so a port publication without the `/udp` suffix leaves the
receiver bound and logging normally while dropping every packet; and
`openssl req -x509` stamps `CA:TRUE` by default, which webpki rejects as an
end-entity certificate — so the generated development cert must pass
`basicConstraints=critical,CA:FALSE` explicitly. `tests/docker-smoke.sh`
covers both.

The ring buffer lives in PostgreSQL shared memory (MPSC, fixed slots, lock-free).
Backends write; the single background worker drains and sends.

## Background worker threading

The worker (`bgworker.rs`, `worker_runtime()`) runs a **multi-thread tokio
runtime with exactly one worker thread**, not a current-thread runtime. The
drain loop runs on the backend thread via `block_on` and blocks in `WaitLatch`
between ticks; quinn's endpoint and connection drivers are spawned tasks that
must keep running while it does. On a current-thread runtime they ran only
while the loop was awaiting, so sent data sat in quinn's buffers and the
receiver idled the connection out (issue #50). Rules that follow:

- **All PostgreSQL/pgrx calls stay on the backend thread.** Never call into
  PostgreSQL from a `tokio::spawn`ed task or a quinn/rustls callback — those
  run on the runtime thread, which PostgreSQL knows nothing about.
- **The runtime thread must keep every signal blocked**
  (`on_thread_start(block_all_signals)`). PostgreSQL's SIGTERM/SIGHUP/SIGURG
  handlers assume they interrupt the thread owning process state. Removing
  the hook fails no behaviour you would notice — only
  `the_runtime_thread_blocks_postgres_signals` catches it.
- **Client and receiver must share `pg_log_proto::ALPN`.** QUIC requires
  ALPN; a missing or mismatched value fails the handshake (issue #43). The
  extension's `client_tls_config()` sets it in every TLS mode (including
  insecure-skip-verify) and the receiver's `build_server_crypto()` sets it
  on the server side. Never hard-code the string elsewhere.

## Toolchain — exact versions matter

- **pgrx `0.19.3`** (pinned with `=`) with **PostgreSQL 18.3** as the default
  target. The `cargo-pgrx` CLI must be the same release as the `pgrx` crate;
  cargo-pgrx rejects a pgrx crate older than itself.
- Since pgrx 0.18 the extension is a plain `cdylib` with the SQL schema
  embedded in it: there is no `lib` crate type and no `pgrx_embed` binary.
- Default crate feature is `pg18`. The extension also supports `pg14`–`pg17`
  via features; CI builds against the matrix. Any new code touching PG
  internals must compile on all five supported majors, and should compile on
  `pg19` too: CI tests the PG 19 beta (whichever beta cargo-pgrx pins) in a
  non-blocking leg, so a red pg19 job is an early warning, not a merge blocker.
- pgrx 0.19 requires **rustc >= 1.96** (its declared `rust-version`); CI uses
  the `stable` toolchain.
- pgrx 0.17+ API differs from older 0.12:
  - String GUCs are `GucSetting<Option<CString>>`.
  - GUC registration uses `c"..."` CStr literals.
  - `_PG_init` is `unsafe extern "C-unwind"` with `#[pg_guard]`.
  - `shmem_request_hook` only exists on PG 15+, so gate it with
    `#[cfg(not(feature = "pg14"))]` (which also covers any newer `pgNN`).

## Common commands

```sh
# One-time pgrx setup against the system Postgres
cargo install cargo-pgrx --version "=0.19.3" --locked
cargo pgrx init --pg18 $(which pg_config)

# Build / install the extension into the local PG
cargo pgrx install --package pg_log_streamer --release

# Build the receiver
cargo build --release -p pg_log_receiver

# Fast workspace checks (no pgrx PG builds)
cargo fmt --all -- --check
cargo clippy --workspace --exclude pg_log_streamer -- -D warnings
cargo test  --workspace --exclude pg_log_streamer

# pgrx-aware tests (requires cargo pgrx init to have run)
cargo pgrx test --package pg_log_streamer pg18

# End-to-end: throwaway cluster with the extension preloaded -> real receiver.
# Needs openssl, cargo, and `cargo pgrx init --pg18`. Packages the extension
# into a temp dir (nothing is installed), verifies TLS against a generated CA,
# and fails unless a marker record shows up in the receiver's output.
# The only test that runs the preloaded extension and the real receiver against
# each other. CI runs it in the pg18 leg only.
./tests/integration.sh pg18

# Optional receiver container (needs docker; needs no PostgreSQL at all)
make docker-build          # or: docker build -f docker/Dockerfile -t ... .
make docker-smoke          # tests/docker-smoke.sh
docker compose up --build  # receiver on udp/4433, logs to stdout
```

Note: the `ring_buffer` unit tests depend on pgrx shared-memory types, so
they are intentionally **not** in the quick-check job — see recent CI fix.

## Conventions

- **Comments** explain *why*, not *what*: tradeoffs, invariants, ordering
  dependencies, side effects. Each file starts with a one-paragraph header
  describing its role in the system. Do not restate what well-named code
  already says.
- **Never block a backend.** Code on the hook path (`hook.rs`, ring buffer
  producer side) must be allocation-light and lock-free. If you are tempted
  to add a mutex or `.await`, you are on the wrong side of the boundary.
- **Drop, don't queue.** Overflow increments `messages_dropped` and returns;
  it never stalls.
- **Wire format is versioned.** Any change to the batch framing or
  `LogEntry` fields is a protocol change — bump the version byte and keep
  the receiver backward compatible.
- GUCs that require restart (`buffer_size`, `max_message_size`) allocate
  shared memory sized from their values; changing them at runtime is not
  supported.
- **Merge commits, not squash.** PRs land on `main` as merge commits; the
  repository has squash and rebase merging turned off (ADR 0022). Keep each
  commit on a branch buildable with a real message, because it lands as is.

## Design & planning docs

`docs/` is maintainer-local: it is gitignored and not part of the public
repository, so a fresh clone does not have it. Where it exists it holds the
original spec and plan (`docs/superpowers/`), review reports, and the
architecture decision records, one file each in `docs/adr/` (index:
`docs/adr/README.md`). Consult them before large architectural changes — they
capture the rationale (QUIC choice, MPSC ring buffer, MessagePack) that is not
re-explained in the source. "ADR NNNN" references in comments point there.
For the toolchain, see ADR 0020 (pgrx 0.19.3, PG 14–18, non-blocking PG 19
beta leg; supersedes 0007). For the worker's runtime thread, see ADR 0021.

## Commenting standards

Comments should explain choices, tradeoffs, higher-level algorithms, constraints, and invariants — not restate what the code does. Each file should have a brief header noting its role in the overall system. Emphasize non-obvious side effects, ordering dependencies, and intentional design decisions. The audience is a reader (human or AI) encountering this code for the first time.

## Things to avoid

- Don't add synchronous network I/O to the hook path.
- Don't call PostgreSQL APIs from tokio-spawned tasks or quinn callbacks, and
  don't unblock signals on the runtime thread (see "Background worker
  threading").
- Always remember that this is running within the main PostgreSQL backend
  namespace, and must never do anything to cause an abnormal backend
  termination.
- Don't introduce a dependency from `pg_log_proto` onto pgrx or Postgres —
  it must stay usable by the receiver.
- Don't hand-edit `Cargo.lock` or pin pgrx to a different minor version
  without also updating the `cargo-pgrx` CLI expectation in CI and docs.
- Don't use `--no-verify` on commits; fix the hook failure instead.
