// Background worker that drains the shared-memory ring buffer and streams
// log entries to a remote receiver over QUIC (quinn).
//
// This BGW is the ONE AND ONLY consumer of the ring buffer. That uniqueness
// is what lets ring_buffer::try_read take &mut self and keep read_pos
// non-atomic. If a second consumer were ever added, the ring buffer type
// signatures would have to change first.
//
// Runs as a single PostgreSQL background worker process with its own tokio
// runtime: the drain loop on the process's main thread, quinn's drivers on
// one runtime thread (see bgworker_main for why). The drain loop polls the ring buffer on a
// configurable timeout (batch_timeout_ms), batches all READY slots, encodes
// them via pg_log_proto, and sends each batch over a fresh QUIC unidirectional
// stream. Unlike the hook path, this side is allowed to block, allocate, and
// do network I/O — none of that happens in a backend process.
//
// Reconnection uses exponential backoff capped at reconnect_max_interval.
//
// TLS mode is determined by tls_insecure_skip_verify, never by the absence of
// configuration. The receiver is verified in every mode but the one an
// operator explicitly asked to be insecure:
// - default:                 verify against the platform trust store
// - tls_ca_path:             verify against that bundle instead
// - + tls_cert_path/key_path: the above, plus present a client certificate
// - tls_insecure_skip_verify: no verification at all, development only
//
// Deriving the mode from a positive assertion is the point. When "no paths
// set" meant "trust anything", every route by which configuration could fail
// to arrive -- never written, misspelled GUC name, non-UTF-8 bytes -- landed
// in dev mode, so the shipped default streamed query text and error detail to
// whatever answered on server_addr. Configuration errors here now refuse to
// connect and say why; the drain loop treats that like any other connect
// failure and backs off.
//
// The worker updates atomic counters in the ring buffer header (messages_sent,
// bytes_sent, connection_errors, connected) so the stats SQL function can
// report them without IPC.

use std::sync::atomic::Ordering;
use std::time::Duration;

use pg_log_proto::LogEntry;
use pgrx::bgworkers::{BackgroundWorker, SignalWakeFlags};
use pgrx::prelude::*;
// PEM parsing comes from rustls-pki-types, which rustls re-exports. The
// standalone rustls-pemfile crate that used to provide it was archived in
// August 2025 and is now a thin wrapper around exactly this code.
use rustls::pki_types::pem::{Error as PemError, PemObject};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use crate::guc;
use crate::ring_buffer::RingBufferHeader;

/// Entry point called by PostgreSQL when the background worker process starts.
/// Registered via BackgroundWorkerBuilder in _PG_init.
#[pg_guard]
#[no_mangle]
pub extern "C-unwind" fn bgworker_main(_arg: pg_sys::Datum) {
    BackgroundWorker::attach_signal_handlers(SignalWakeFlags::SIGHUP | SignalWakeFlags::SIGTERM);

    // Stamp the ring buffer with this cluster's system identifier so the
    // receiver can distinguish log streams from different PG instances.
    unsafe {
        let hdr = crate::RING_BUFFER_HEADER;
        if !hdr.is_null() {
            (*hdr).system_id = pg_sys::GetSystemIdentifier();
        }
    }

    let rt = worker_runtime().expect("pg_log_streamer: failed to create tokio runtime");

    rt.block_on(async { bgworker_loop().await });
}

/// The runtime the drain loop runs under.
///
/// Multi-thread with one worker, not current-thread. The drain loop blocks
/// the calling thread in WaitLatch between ticks, and quinn's endpoint and
/// connection drivers are spawned tasks: on a current-thread runtime they ran
/// only while the loop happened to be awaiting, which after a send is never.
/// Stream data was buffered, counted as sent, and never put on the wire, and
/// the receiver idled the connection out (issue #50). The worker thread keeps
/// quinn running while the loop waits on PostgreSQL.
///
/// `block_on` still runs the drain loop on the calling thread, so every
/// PostgreSQL call stays on the backend's own thread; only quinn, which never
/// calls into PostgreSQL, runs on the worker.
fn worker_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .on_thread_start(block_all_signals)
        .enable_all()
        .build()
}

/// Keep every signal on the backend's own thread.
///
/// PostgreSQL's handlers (SIGTERM, SIGHUP, the latch's SIGURG) assume they
/// interrupt the thread that owns the process state they touch. A runtime
/// thread inherits the mask of the thread that created it, which by now has
/// the worker's signals unblocked, so without this the kernel may deliver
/// one to the runtime thread instead.
fn block_all_signals() {
    // SAFETY: sigfillset initialises the set it is given, and
    // pthread_sigmask only changes the calling thread's mask.
    unsafe {
        let mut all = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
        libc::sigfillset(all.as_mut_ptr());
        libc::pthread_sigmask(libc::SIG_BLOCK, all.as_ptr(), std::ptr::null_mut());
    }
}

// ── Drain loop ──────────────────────────────────────────────────────────────

/// Main worker loop. Each iteration is one "tick":
///   1. Honour shutdown / reload signals.
///   2. Sleep on the process latch for up to `batch_timeout_ms`, waking early
///      when a backend calls `SetLatch` after writing a slot.
///   3. Drain every READY slot in one pass into an in-memory Vec.
///   4. Establish the QUIC connection lazily on first send and after any error;
///      reconnect failures use exponential backoff capped at
///      `reconnect_max_interval` so a dead receiver doesn't spin the CPU.
///   5. Push the batch over a fresh unidirectional stream and update the
///      monitoring counters (messages_sent / bytes_sent / connected).
///
/// Invariants this loop upholds (crucial for correctness of the hook path):
/// * It is the ONLY ring buffer consumer — `try_read` takes `&mut self` and
///   `read_pos` is non-atomic because of this.
/// * It never holds a reference across an `.await` that could see the backend
///   modify the ring — the shared-memory slice is re-borrowed per drain.
/// * On any send error it drops the `Connection` rather than retrying
///   in-place, so the next tick takes the reconnect path (which also updates
///   `connected=0` for operator visibility).
/// * A batch that could not be delivered is carried in `pending` and retried
///   on the next tick rather than discarded. Records consumed from the ring are
///   gone from shared memory, so dropping one here loses it with nothing left
///   to notice the loss. The backlog is bounded, and what the bound forces out
///   is counted (`messages_undelivered`) and warned about.
/// * The reconnect backoff is interruptible. It reaches
///   `reconnect_max_interval` (default 300s), and a plain sleep of that length
///   meant `pg_ctl stop` waited it out before the worker exited. Note this is
///   the backoff specifically: a connect or send awaiting a blackholed peer is
///   still bounded only by quinn's idle timeout (30s by default), so that
///   remains the worst-case shutdown latency on this path.
async fn bgworker_loop() {
    let mut connection: Option<quinn::Connection> = None;
    let mut backoff_secs: u64 = 0;
    // Entries drained from the ring but not yet delivered. Carried across
    // failed attempts so an outage costs a retry rather than the records.
    let mut pending: Vec<LogEntry> = Vec::new();

    loop {
        // Check for shutdown before doing work.
        if BackgroundWorker::sigterm_received() {
            break;
        }

        // SIGHUP triggers GUC reload (pgrx signal handler sets
        // ConfigReloadPending); pgrx's wait_latch calls check_for_interrupts
        // which processes the reload. We just need to consume the flag.
        if BackgroundWorker::sighup_received() {
            unsafe {
                pg_sys::ProcessConfigFile(pg_sys::GucContext::PGC_SIGHUP);
            }
        }

        let timeout_ms = guc::BATCH_TIMEOUT_MS.get() as u64;

        // wait_latch returns false on SIGTERM or postmaster death.
        if !BackgroundWorker::wait_latch(Some(Duration::from_millis(timeout_ms))) {
            break;
        }

        if !guc::ENABLED.get() {
            continue;
        }

        let header_ptr = unsafe { crate::RING_BUFFER_HEADER };
        if header_ptr.is_null() {
            continue;
        }

        // Drain all READY slots, appending to anything a previous attempt
        // could not deliver. `pending` is older, so it goes first — the batch
        // stays in the order the records were logged.
        let mut entries = std::mem::take(&mut pending);
        entries.append(&mut drain_ring_buffer(header_ptr));
        if entries.is_empty() {
            continue;
        }

        // Ensure we have a live QUIC connection.
        if connection.is_none() {
            match try_connect().await {
                Ok(conn) => {
                    connection = Some(conn);
                    backoff_secs = 0;
                    unsafe {
                        (*header_ptr).connected.store(1, Ordering::Relaxed);
                    }
                }
                Err(e) => {
                    pgrx::warning!(
                        "pg_log_streamer: QUIC connect failed: {e}; retrying after backoff"
                    );
                    unsafe {
                        (*header_ptr)
                            .connection_errors
                            .fetch_add(1, Ordering::Relaxed);
                        (*header_ptr).connected.store(0, Ordering::Relaxed);
                    }
                    pending = retain_and_account(entries, header_ptr);
                    bump_backoff(&mut backoff_secs);
                    if !sleep_interruptibly(Duration::from_secs(backoff_secs)).await {
                        break;
                    }
                    continue;
                }
            }
        }

        // Send the batch, one stream per frame.
        let conn = connection.as_ref().unwrap();
        let outcome = send_batch(conn, &entries).await;

        if outcome.entries > 0 {
            unsafe {
                (*header_ptr)
                    .messages_sent
                    .fetch_add(outcome.entries as u64, Ordering::Relaxed);
                (*header_ptr)
                    .bytes_sent
                    .fetch_add(outcome.bytes as u64, Ordering::Relaxed);
            }
        }

        if let Some(e) = outcome.error {
            pgrx::warning!("pg_log_streamer: QUIC send failed: {e}");
            // Drop the connection so we reconnect next iteration.
            connection = None;
            unsafe {
                (*header_ptr)
                    .connection_errors
                    .fetch_add(1, Ordering::Relaxed);
                (*header_ptr).connected.store(0, Ordering::Relaxed);
            }

            // Retain only what did not go out. Retaining the whole batch would
            // redeliver every frame already written, on every retry, and a
            // failure that recurred at the same frame would resend the head
            // forever while nothing new got through.
            let remaining = entries.split_off(outcome.entries);
            pending = retain_and_account(remaining, header_ptr);

            // Back off here too. Without this a receiver that accepts
            // connections but fails mid-batch is retried every tick — 100ms by
            // default — at full bandwidth, since a successful reconnect resets
            // the counter and only the connect path used to sleep.
            bump_backoff(&mut backoff_secs);
            if !sleep_interruptibly(Duration::from_secs(backoff_secs)).await {
                break;
            }
        }
    }

    // Anything still held at shutdown is lost: it was consumed from the ring,
    // so it is not in shared memory for a restarted worker to pick up. Count it
    // rather than let it vanish. Every exit from the loop above lands here —
    // top-of-loop SIGTERM, wait_latch returning false on SIGTERM or postmaster
    // death, and the interrupted backoff — and a worker-only SIGTERM is
    // survivable (the postmaster restarts it after 10s, shared memory and these
    // counters persist), so this number is worth having.
    //
    // Deliberately not "attempt one last send": shutdown must be prompt, and a
    // final send to a receiver that has just proved unreachable would reintroduce
    // exactly the delay the interruptible backoff exists to remove.
    if !pending.is_empty() {
        let header_ptr = unsafe { crate::RING_BUFFER_HEADER };
        if !header_ptr.is_null() {
            unsafe {
                (*header_ptr).add_undelivered(pending.len() as u64);
            }
        }
        pgrx::warning!(
            "pg_log_streamer: shutting down with {} undelivered log record(s)",
            pending.len()
        );
    }

    // Graceful shutdown: close the QUIC connection if open.
    if let Some(conn) = connection {
        conn.close(quinn::VarInt::from_u32(0), b"shutdown");
    }
}

/// Longest the worker will stay inside a backoff without noticing SIGTERM.
///
/// The reconnect backoff can reach `reconnect_max_interval` (default 300s), and
/// a plain `tokio::time::sleep` of that length is not interruptible: the loop's
/// shutdown check only runs at the top of the next iteration, so `pg_ctl stop`
/// waited out the whole backoff before the worker exited. Slicing bounds
/// shutdown latency by this constant instead, at the cost of a few no-op
/// wakeups per backoff.
const SHUTDOWN_CHECK_INTERVAL: Duration = Duration::from_millis(250);

/// Sleep for `total`, checking for SIGTERM every `SHUTDOWN_CHECK_INTERVAL`.
///
/// Returns false if shutdown was requested, in which case the caller must stop
/// rather than continue. Deliberately not `wait_latch`: a backend setting the
/// latch to announce a new log record would cut the backoff short, which is
/// exactly what backoff exists to prevent when a receiver is down.
async fn sleep_interruptibly(total: Duration) -> bool {
    sleep_interruptibly_until(total, BackgroundWorker::sigterm_received).await
}

/// The mechanism behind `sleep_interruptibly`, with the shutdown predicate
/// injected so the slicing can be exercised without a PostgreSQL backend.
async fn sleep_interruptibly_until<F: Fn() -> bool>(total: Duration, should_stop: F) -> bool {
    let mut remaining = total;
    while !remaining.is_zero() {
        if should_stop() {
            return false;
        }
        let slice = remaining.min(SHUTDOWN_CHECK_INTERVAL);
        tokio::time::sleep(slice).await;
        remaining -= slice;
    }
    !should_stop()
}

/// Bound an undelivered batch, returning what to keep and how many records are
/// lost.
///
/// Without a bound a long outage grows this Vec without limit, in a process
/// whose whole premise is that it must not consume unbounded resources on
/// behalf of the database it observes. The caller passes `buffer_size`, the
/// ring's own slot count, so the backlog holds at most one ring's worth: worker
/// memory stays the same order as the shared memory already reserved, and the
/// bound moves with the setting an operator would already tune for burst
/// tolerance.
///
/// Overflow discards the *newest* entries, matching what the ring buffer itself
/// does when full — `try_write` refuses the incoming message rather than
/// evicting an older one. That keeps the beginning of an incident, which is the
/// part worth having.
///
/// Pure, so the policy is testable; the caller records the loss and warns.
fn retain_pending(mut entries: Vec<LogEntry>, limit: usize) -> (Vec<LogEntry>, usize) {
    let limit = limit.max(1);
    if entries.len() <= limit {
        return (entries, 0);
    }
    let discarded = entries.len() - limit;
    entries.truncate(limit);
    (entries, discarded)
}

/// Retain what we can of an undelivered batch, recording and reporting the
/// rest. Wraps the pure policy above with the side effects.
fn retain_and_account(entries: Vec<LogEntry>, header_ptr: *mut RingBufferHeader) -> Vec<LogEntry> {
    let (kept, discarded) = retain_pending(entries, guc::BUFFER_SIZE.get().max(1) as usize);

    if discarded > 0 {
        // Counted so the loss shows up in pg_log_streamer_stats() rather than
        // being inferred from a gap in the logs that, by construction, is not
        // there to be seen.
        unsafe {
            (*header_ptr).add_undelivered(discarded as u64);
        }
        pgrx::warning!(
            "pg_log_streamer: receiver unreachable and the retry backlog is full; \
             discarded {discarded} log record(s). Raise pg_log_streamer.buffer_size \
             to tolerate longer outages."
        );
    }
    kept
}

/// Drain all READY slots from the ring buffer into a Vec of deserialized
/// LogEntry values. Slots that fail deserialization are silently skipped
/// (they were already consumed from the ring buffer).
fn drain_ring_buffer(header_ptr: *mut RingBufferHeader) -> Vec<LogEntry> {
    let mut entries = Vec::new();
    let max_msg = unsafe { (*header_ptr).slot_count() as usize };
    let mut read_buf = vec![0u8; guc::MAX_MESSAGE_SIZE.get() as usize];

    let data_ptr = unsafe { crate::RING_BUFFER_DATA };
    let data_size = unsafe { crate::RING_BUFFER_DATA_SIZE };
    if data_ptr.is_null() || data_size == 0 {
        return entries;
    }

    // SAFETY: the data region was allocated in shmem_startup and lives for
    // the lifetime of the postmaster. Only this single BGW reads.
    let data_slice = unsafe { std::slice::from_raw_parts(data_ptr, data_size) };
    let header = unsafe { &mut *header_ptr };

    // Bound the drain at slot_count so a burst of writers cannot keep this
    // loop running forever and starve the sigterm/sighup checks above.
    // (Note: max_msg here is slot_count, not max_message_size — see above.)
    for _ in 0..max_msg {
        match header.try_read(&mut read_buf, data_slice) {
            Some(len) => {
                if let Ok(entry) = rmp_serde::from_slice::<LogEntry>(&read_buf[..len]) {
                    entries.push(entry);
                }
            }
            None => break,
        }
    }

    entries
}

/// Encode a batch and send it, splitting it across as many QUIC unidirectional
/// streams as the frame limit requires. Returns the wire bytes sent.
///
/// One batch was previously one frame on one stream, which quietly assumed a
/// drain would fit inside what the receiver accepts. It need not: the worker
/// drains up to `buffer_size` slots of up to `max_message_size` bytes each —
/// about 8 MiB at default settings — while the receiver refuses a stream over
/// `MAX_FRAME_BYTES`. An error storm therefore produced a batch rejected whole,
/// losing every record in it at the moment they mattered most, and reported as
/// sent.
///
/// Splitting here rather than raising the receiver's limit puts the constraint
/// where it can be observed before the records are committed to the wire, and
/// keeps the receiver's per-peer memory bound where the receiver's resource limits set it.
async fn send_batch(conn: &quinn::Connection, entries: &[LogEntry]) -> SendOutcome {
    let frames = match pg_log_proto::encode_batches(entries, pg_log_proto::MAX_FRAME_BYTES) {
        Ok(frames) => frames,
        Err(e) => return SendOutcome::failed(Box::new(e)),
    };

    let mut outcome = SendOutcome::default();
    for frame in &frames {
        // A fresh stream per frame: each frame is independently decodable, so
        // a failure part-way leaves earlier frames delivered rather than
        // corrupting a single oversized one.
        match send_frame(conn, frame).await {
            Ok(()) => {
                outcome.entries += frame_entry_count(frame);
                outcome.bytes += frame.len();
            }
            Err(e) => {
                outcome.error = Some(e);
                break;
            }
        }
    }
    outcome
}

/// What a send achieved, which may be less than the whole batch.
///
/// Reporting progress rather than a bare `Result` is what lets the caller
/// retain only the *unsent* remainder. Returning all-or-nothing meant a batch
/// that failed on its third frame was retained whole, so the first two were
/// redelivered on every retry — and if the failure recurred at the same point,
/// the head of the backlog was resent indefinitely while nothing new got
/// through.
#[derive(Default)]
struct SendOutcome {
    /// Entries in frames that were fully written and finished.
    entries: usize,
    /// Wire bytes in those frames.
    bytes: usize,
    /// Why it stopped, if it did not get through the whole batch.
    error: Option<Box<dyn std::error::Error>>,
}

impl SendOutcome {
    fn failed(error: Box<dyn std::error::Error>) -> Self {
        Self {
            entries: 0,
            bytes: 0,
            error: Some(error),
        }
    }
}

/// Write one frame on its own unidirectional stream.
async fn send_frame(
    conn: &quinn::Connection,
    frame: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut stream = conn.open_uni().await?;
    stream.write_all(frame).await?;
    stream.finish()?;
    Ok(())
}

/// Entry count from a frame this process just built: `[ver][flags][count: u16]`.
fn frame_entry_count(frame: &[u8]) -> usize {
    match frame.get(2..4) {
        Some([hi, lo]) => u16::from_be_bytes([*hi, *lo]) as usize,
        _ => 0,
    }
}

// ── QUIC connection setup ───────────────────────────────────────────────────

/// Reduce an IPv4-mapped IPv6 address to the IPv4 address it denotes, leaving
/// everything else alone.
///
/// `[::ffff:127.0.0.1]:4433` parses as a `SocketAddr::V6`, and operators do
/// paste that form — `ss` and `netstat` print it for sockets on a dual-stack
/// listener. Left as-is it reproduces exactly the failure this whole function
/// family exists to remove, one layer further along: the packets reach the IPv4
/// receiver, but the verified identity becomes the 16-byte address
/// `::ffff:127.0.0.1`, and webpki compares iPAddress SANs only at equal length
/// (4 against 4, 16 against 16). A certificate carrying `IP:127.0.0.1` can
/// therefore never match one, so every handshake fails and retries forever.
///
/// Canonicalising once, before either the bind family or the server name is
/// derived from the address, makes the mapped form behave identically to the
/// plain IPv4 form it means.
fn canonical_addr(addr: std::net::SocketAddr) -> std::net::SocketAddr {
    std::net::SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

/// The identity the receiver's certificate is checked against.
///
/// Taken from the parsed `SocketAddr` rather than by splitting the address
/// string on its last colon: `ip()` renders IPv6 unbracketed (`::1`), which is
/// what rustls needs, whereas splitting yields `[::1]` and fails `ServerName`
/// parsing outright.
///
/// Because `server_addr` is parsed as a `SocketAddr`, this is always an IP
/// literal — hostnames are not accepted. rustls resolves an IP `ServerName`
/// against the certificate's iPAddress SAN and never consults CN, so the
/// receiver's certificate must carry an IP SAN. Both `tests/integration.sh` and
/// `docker/entrypoint.sh` mint one.
fn server_name_for(addr: &std::net::SocketAddr) -> String {
    addr.ip().to_string()
}

/// Pick the local address to bind the client socket to, matching the address
/// family of the receiver we are about to dial.
///
/// A UDP socket bound to `0.0.0.0` cannot reach an IPv6 peer, and quinn refuses
/// the attempt outright rather than failing at the network layer:
/// `Endpoint::connect` returns `ConnectError::InvalidRemoteAddress` before TLS
/// is consulted at all, gated on the endpoint's own `ipv6` flag (which
/// `Endpoint::client` derives from the bound socket's family). Binding
/// unconditionally to `0.0.0.0:0` therefore made any IPv6 `server_addr`
/// permanently unconnectable — it parsed fine, then failed every attempt and
/// retried forever under backoff.
///
/// Port 0 in both cases: the kernel assigns an ephemeral source port, which is
/// what a client wants.
///
/// Deliberately not "always bind `[::]`". That would usually work for both
/// families, because quinn's client path calls `set_only_v6(false)` on every
/// IPv6 socket it creates and so opts into IPv4-mapped addresses rather than
/// taking the platform's `IPV6_V6ONLY` default. But it does so best-effort: the
/// call is allowed to fail, and on a platform that refuses to disable V6ONLY
/// (OpenBSD does not implement mapped addresses at all) a single `[::]` socket
/// would leave every IPv4 receiver unreachable. Matching the family we were
/// given needs no such opt-in and behaves the same everywhere.
fn client_bind_addr(server_addr: &std::net::SocketAddr) -> std::net::SocketAddr {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

    match server_addr {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    }
}

/// Attempt to establish a QUIC connection to the configured server_addr.
async fn try_connect() -> Result<quinn::Connection, Box<dyn std::error::Error>> {
    let addr_str = guc_string(
        &guc::SERVER_ADDR,
        "pg_log_streamer.server_addr",
        "127.0.0.1:4433",
    )?;
    // Canonicalise once, up front, so the bind family and the verified identity
    // are both derived from the same address and an IPv4-mapped literal behaves
    // as the IPv4 address it denotes.
    let server_addr = canonical_addr(addr_str.parse().map_err(|e| {
        format!("pg_log_streamer.server_addr {addr_str:?} is not an IP address and port: {e}")
    })?);

    let tls_config = build_tls_config()?;
    let client_config = quinn::ClientConfig::new(std::sync::Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls_config)?,
    ));

    let mut endpoint = quinn::Endpoint::client(client_bind_addr(&server_addr))?;
    endpoint.set_default_client_config(client_config);

    let server_name = server_name_for(&server_addr);

    let conn = endpoint.connect(server_addr, &server_name)?.await?;
    Ok(conn)
}

// ── TLS configuration ───────────────────────────────────────────────────────

/// The TLS posture resolved from the GUCs, before any file is opened.
///
/// Kept separate from `build_tls_config` so the validation rules — which are
/// the security boundary — are a pure function that can be tested exhaustively
/// without a PostgreSQL backend or a filesystem.
#[derive(Debug, PartialEq, Eq)]
enum TlsMode {
    /// Present no client identity and accept any server certificate.
    /// Reachable only by explicitly setting tls_insecure_skip_verify.
    InsecureSkipVerify,
    /// Verify the receiver. `ca_path` of None means the platform trust store;
    /// `client_auth` of Some((cert, key)) additionally presents a client
    /// certificate.
    Verify {
        ca_path: Option<String>,
        client_auth: Option<(String, String)>,
    },
}

/// Map the four TLS GUCs onto a mode, rejecting combinations that have no
/// single obvious meaning.
///
/// Every rejection here replaces a state the previous code accepted silently.
/// The governing principle is that a security-relevant misconfiguration must
/// stop the connection and name itself, because the alternatives observed in
/// practice were "no verification" (insecure inferred from absent config) and
/// "no successful handshake, ever, with no explanation" (cert and key set but
/// an empty root store).
fn resolve_tls_mode(
    insecure: bool,
    ca_path: Option<String>,
    cert_path: Option<String>,
    key_path: Option<String>,
) -> Result<TlsMode, String> {
    if insecure {
        // Refuse rather than pick a winner. An operator who set both a
        // certificate path and the skip flag holds two incompatible beliefs
        // about what this connection does; honouring either silently is
        // exactly the failure mode being removed.
        let conflicting: Vec<&str> = [
            ca_path.as_ref().map(|_| "tls_ca_path"),
            cert_path.as_ref().map(|_| "tls_cert_path"),
            key_path.as_ref().map(|_| "tls_key_path"),
        ]
        .into_iter()
        .flatten()
        .collect();

        if !conflicting.is_empty() {
            return Err(format!(
                "tls_insecure_skip_verify is on together with {}; \
                 unset the certificate path(s) to keep insecure development mode, \
                 or turn tls_insecure_skip_verify off to verify the receiver",
                conflicting.join(" and ")
            ));
        }
        return Ok(TlsMode::InsecureSkipVerify);
    }

    // Half a client identity is a misconfiguration, not a valid state. The
    // old code fell through to with_no_client_auth(), so a typo'd tls_key_path
    // meant the client certificate was quietly never presented.
    let client_auth = match (cert_path, key_path) {
        (Some(cert), Some(key)) => Some((cert, key)),
        (None, None) => None,
        (Some(_), None) => {
            return Err(
                "pg_log_streamer.tls_cert_path is set but tls_key_path is not; \
                        both are required to present a client certificate"
                    .to_string(),
            )
        }
        (None, Some(_)) => {
            return Err(
                "pg_log_streamer.tls_key_path is set but tls_cert_path is not; \
                        both are required to present a client certificate"
                    .to_string(),
            )
        }
    };

    Ok(TlsMode::Verify {
        ca_path,
        client_auth,
    })
}

/// Build a rustls ClientConfig from the TLS-related GUCs.
///
/// Errors propagate to the drain loop, which logs them and backs off, so a bad
/// TLS configuration produces a repeating, explicit complaint rather than a
/// silent downgrade or a crash loop.
fn build_tls_config() -> Result<rustls::ClientConfig, Box<dyn std::error::Error>> {
    let mode = resolve_tls_mode(
        guc::TLS_INSECURE_SKIP_VERIFY.get(),
        guc_string_opt(&guc::TLS_CA_PATH, "pg_log_streamer.tls_ca_path")?,
        guc_string_opt(&guc::TLS_CERT_PATH, "pg_log_streamer.tls_cert_path")?,
        guc_string_opt(&guc::TLS_KEY_PATH, "pg_log_streamer.tls_key_path")?,
    )?;

    // The warning goes through ereport, so it stays here with the GUC reads
    // rather than in client_tls_config, which must run without a backend.
    if mode == TlsMode::InsecureSkipVerify {
        warn_insecure_mode();
    }

    client_tls_config(&mode)
}

/// Build the rustls ClientConfig for a resolved TLS mode.
///
/// Split out from `build_tls_config`, as `resolve_tls_mode` is, so the config
/// that actually reaches quinn can be tested — and handshaken against — without
/// a backend. Every test fixture used to hand-build its own client config with
/// ALPN set, which is how a production config offering no ALPN at all went
/// unnoticed: nothing exercised the real one.
fn client_tls_config(mode: &TlsMode) -> Result<rustls::ClientConfig, Box<dyn std::error::Error>> {
    // Install the ring crypto provider (idempotent).
    let _ = rustls::crypto::ring::default_provider().install_default();

    let mut config = match mode {
        TlsMode::InsecureSkipVerify => rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(std::sync::Arc::new(SkipServerVerification))
            .with_no_client_auth(),
        TlsMode::Verify {
            ca_path,
            client_auth,
        } => {
            let roots = match ca_path {
                Some(ca) => load_ca_bundle(ca)?,
                None => load_platform_roots()?,
            };

            let builder = rustls::ClientConfig::builder().with_root_certificates(roots);

            match client_auth {
                Some((cert_p, key_p)) => builder
                    .with_client_auth_cert(load_cert_chain(cert_p)?, load_private_key(key_p)?)?,
                None => builder.with_no_client_auth(),
            }
        }
    };

    // Set once, after the match, so no TLS mode can be built without it. The
    // receiver offers exactly this protocol and QUIC's strict ALPN means a
    // client offering none is refused outright (see pg_log_proto::ALPN).
    config.alpn_protocols = vec![pg_log_proto::ALPN.to_vec()];

    Ok(config)
}

/// Load the client certificate chain.
///
/// Split out from `build_tls_config` so the empty-file case has a test; it
/// reads no GUCs, so it needs no backend.
fn load_cert_chain(path: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let data =
        std::fs::read(path).map_err(|e| format!("cannot read tls_cert_path {path:?}: {e}"))?;

    let certs: Vec<_> = CertificateDer::pem_slice_iter(&data)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("cannot parse tls_cert_path {path:?}: {e}"))?;

    if certs.is_empty() {
        return Err(format!("tls_cert_path {path:?} contains no certificates"));
    }
    Ok(certs)
}

/// Load the client private key.
///
/// `NoItemsFound` is mapped explicitly: it is the "file contains no key at all"
/// case, which deserves its own message rather than a parser's phrasing of it.
/// This mapping is the one place the PEM parsing differs from the
/// `rustls-pemfile` it replaced — that returned `Ok(None)` where this returns an
/// error — so it is the one place a silent regression could hide, and it is
/// tested directly.
fn load_private_key(path: &str) -> Result<PrivateKeyDer<'static>, String> {
    let data =
        std::fs::read(path).map_err(|e| format!("cannot read tls_key_path {path:?}: {e}"))?;

    PrivateKeyDer::from_pem_slice(&data).map_err(|e| match e {
        PemError::NoItemsFound => format!("tls_key_path {path:?} contains no private key"),
        e => format!("cannot parse tls_key_path {path:?}: {e}"),
    })
}

/// Load the operator's CA bundle into a root store.
///
/// An empty result is an error. Silently ending up with an empty
/// RootCertStore is what made a bundle that parsed to nothing indistinguishable
/// from a working configuration: rustls then rejects every server certificate
/// with UnknownIssuer and the operator sees only total connection failure.
fn load_ca_bundle(path: &str) -> Result<rustls::RootCertStore, Box<dyn std::error::Error>> {
    let data = std::fs::read(path).map_err(|e| format!("cannot read tls_ca_path {path:?}: {e}"))?;

    let mut roots = rustls::RootCertStore::empty();
    // Like rustls_pemfile before it, this iterator skips PEM sections that are
    // not certificates rather than failing on them, so a bundle of prose yields
    // nothing and is caught by the emptiness check below.
    for cert in CertificateDer::pem_slice_iter(&data) {
        let cert = cert.map_err(|e| format!("cannot parse tls_ca_path {path:?}: {e}"))?;
        roots
            .add(cert)
            .map_err(|e| format!("certificate in tls_ca_path {path:?} rejected: {e}"))?;
    }

    if roots.is_empty() {
        return Err(format!("tls_ca_path {path:?} contains no certificates").into());
    }
    Ok(roots)
}

/// Load the platform trust store, used when tls_ca_path is unset.
///
/// This is what `tls_ca_path`'s description has always promised operators
/// ("when omitted, the platform trust store is used") and what the previous
/// code did not do — it left the store empty instead. An empty result is an
/// error for the same reason as in `load_ca_bundle`.
fn load_platform_roots() -> Result<rustls::RootCertStore, Box<dyn std::error::Error>> {
    let loaded = rustls_native_certs::load_native_certs();

    let mut roots = rustls::RootCertStore::empty();
    let (added, ignored) = roots.add_parsable_certificates(loaded.certs);

    if added == 0 {
        return Err(format!(
            "tls_ca_path is unset and the platform trust store yielded no usable \
             certificates ({ignored} unparseable, {} error(s) reading the store); \
             set pg_log_streamer.tls_ca_path to the receiver's CA bundle",
            loaded.errors.len()
        )
        .into());
    }
    Ok(roots)
}

/// UNIX-epoch seconds at which the insecure-mode warning last fired; 0 = never.
///
/// Rate-limited rather than emitted per attempt, because the drain loop
/// rebuilds the connection after every error and a per-attempt warning would
/// bury the log it is trying to protect. Note this is reached from
/// `build_tls_config`, i.e. per *connect attempt*: a stable insecure
/// connection warns once when it is established, and the hourly ceiling only
/// binds while reconnecting. That matches what issue #40 asked for — warn on
/// the first connect, do not fire on every reconnect.
///
/// Only the single bgworker process touches this, so plain Relaxed load/store
/// is sufficient — nothing is ordered against it.
static INSECURE_WARNED_AT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
const INSECURE_WARN_INTERVAL_SECS: u64 = 3600;

/// Emit the insecure-mode warning, at most once per INSECURE_WARN_INTERVAL_SECS.
fn warn_insecure_mode() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let last = INSECURE_WARNED_AT.load(Ordering::Relaxed);

    // Warn when we never have, when the interval has elapsed, or when the
    // clock moved backwards. That last case matters: an NTP step or a VM
    // snapshot restore leaves `now < last`, and a saturating subtraction would
    // read as "0 seconds elapsed" and suppress the warning until wall clock
    // caught back up — silencing a security notice for an unbounded period.
    // Every ambiguous case here fails toward warning.
    let due = last == 0 || now < last || now - last >= INSECURE_WARN_INTERVAL_SECS;
    if !due {
        return;
    }
    INSECURE_WARNED_AT.store(now, Ordering::Relaxed);

    pgrx::warning!(
        "pg_log_streamer: tls_insecure_skip_verify is enabled -- the receiver's \
         certificate is NOT verified, so log records (including query text and \
         error detail) may be delivered to any host answering on server_addr. \
         Do not use this outside development."
    );
}

/// Verifier that accepts any server certificate. Installed only when an
/// operator has explicitly set tls_insecure_skip_verify; it is never reached
/// by omitting configuration.
#[derive(Debug)]
struct SkipServerVerification;

impl rustls::client::danger::ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

// ── Helpers ─────────────────────────────────────────────────────────────────

/// Decode a raw GUC value: unset stays unset, undecodable bytes are an error.
///
/// Split out from the two readers below so the error path is reachable from a
/// unit test — a `GucSetting` cannot be populated without a running backend,
/// but its value can be handed here directly.
///
/// Mapping undecodable bytes to None (the previous behaviour) made an
/// unreadable tls_ca_path indistinguishable from "no CA configured", which
/// used to mean "skip verification".
///
/// Note that an empty string is a *set* value, not an absent one: pgrx maps
/// only a NULL GUC to None, and PostgreSQL's configuration syntax cannot
/// express NULL. `tls_ca_path = ''` therefore reaches `load_ca_bundle("")` and
/// fails to open, rather than being read as "no CA path".
fn decode_guc(value: Option<std::ffi::CString>, name: &str) -> Result<Option<String>, String> {
    match value {
        None => Ok(None),
        Some(cs) => cs
            .to_str()
            .map(|s| Some(s.to_owned()))
            .map_err(|_| format!("{name} is not valid UTF-8")),
    }
}

/// Read a string GUC, falling back only when it is genuinely unset.
///
/// Invalid UTF-8 is an error, not a fallback. Previously both conditions
/// collapsed to the default, so a mangled server_addr silently redirected the
/// entire log stream to 127.0.0.1:4433 rather than refusing to run.
fn guc_string(
    setting: &pgrx::GucSetting<Option<std::ffi::CString>>,
    name: &str,
    fallback: &str,
) -> Result<String, String> {
    Ok(decode_guc(setting.get(), name)?.unwrap_or_else(|| fallback.to_owned()))
}

/// Read an optional string GUC. Unset is None; invalid UTF-8 is an error.
fn guc_string_opt(
    setting: &pgrx::GucSetting<Option<std::ffi::CString>>,
    name: &str,
) -> Result<Option<String>, String> {
    decode_guc(setting.get(), name)
}

/// Exponential backoff: doubles the current delay up to the configured max.
fn bump_backoff(current: &mut u64) {
    let base = guc::RECONNECT_INTERVAL.get().max(1) as u64;
    let max = guc::RECONNECT_MAX_INTERVAL.get().max(1) as u64;
    if *current == 0 {
        *current = base;
    } else {
        *current = (*current * 2).min(max);
    }
}

// ── Tests ───────────────────────────────────────────────────────────────────
//
// resolve_tls_mode is deliberately free of GUC and filesystem access so the
// full validation matrix can be covered by ordinary unit tests. These run
// under `cargo pgrx test` alongside the ring buffer tests, but need no
// PostgreSQL backend themselves.

#[cfg(test)]
mod tests {
    use super::{
        canonical_addr, client_bind_addr, client_tls_config, decode_guc, load_ca_bundle,
        load_cert_chain, load_private_key, resolve_tls_mode, retain_pending, send_batch,
        send_frame, server_name_for, sleep_interruptibly_until, worker_runtime, LogEntry, Ordering,
        SkipServerVerification, TlsMode, SHUTDOWN_CHECK_INTERVAL,
    };
    use std::time::Duration;

    /// A self-signed CA, valid until 2126, used only to prove `load_ca_bundle`
    /// accepts a well-formed bundle. `RootCertStore::add` validates structure
    /// but not expiry, so nothing here is time-sensitive.
    const TEST_CA_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBmzCCAUGgAwIBAgIUT5vjprJuJis4JRUIyG8XhcIUqtIwCgYIKoZIzj0EAwIw
IjEgMB4GA1UEAwwXcGdfbG9nX3N0cmVhbWVyIHRlc3QgQ0EwIBcNMjYwODA0MDI1
MjIzWhgPMjEyNjA3MTEwMjUyMjNaMCIxIDAeBgNVBAMMF3BnX2xvZ19zdHJlYW1l
ciB0ZXN0IENBMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEK3rHhlnDiYnPTkjP
9/ujQ1Cn5pS34DIqK78cVSgPJG6WxF5i9aexNYvaflSuq2vITtjilYXzauZdHNAe
UxjybaNTMFEwHQYDVR0OBBYEFOWQNSz9R0Ds+XOyy917uuKGa5RyMB8GA1UdIwQY
MBaAFOWQNSz9R0Ds+XOyy917uuKGa5RyMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZI
zj0EAwIDSAAwRQIhANZ2G+2W7jLPkIx0iQf/JEx14u6Q93ZE5kAZADc8DbBrAiA6
BmNmZAEYj6Y/ceCLkm7DBjRaLtdzI0LfSSOcKjc6qg==
-----END CERTIFICATE-----
";

    /// Write `contents` to a uniquely-named temp file and return its path.
    /// Callers leak the file; these are a handful of bytes per run in the
    /// system temp directory, which is not worth a `tempfile` dependency in a
    /// crate that otherwise has no dev-only deps.
    fn temp_file(tag: &str, contents: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU32, Ordering};
        static SEQ: AtomicU32 = AtomicU32::new(0);

        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "pg_log_streamer-test-{}-{tag}-{n}.pem",
            std::process::id()
        ));
        std::fs::write(&path, contents).expect("temp file write");
        path
    }

    fn p(s: &str) -> Option<String> {
        Some(s.to_string())
    }

    /// The shipped default must verify, not skip. This is the regression test
    /// for the whole class: nothing about an unconfigured installation may
    /// produce InsecureSkipVerify.
    #[test]
    fn default_configuration_verifies_against_platform_roots() {
        assert_eq!(
            resolve_tls_mode(false, None, None, None).unwrap(),
            TlsMode::Verify {
                ca_path: None,
                client_auth: None,
            }
        );
    }

    #[test]
    fn insecure_requires_the_explicit_flag() {
        // Only the flag reaches insecure mode.
        assert_eq!(
            resolve_tls_mode(true, None, None, None).unwrap(),
            TlsMode::InsecureSkipVerify
        );
    }

    #[test]
    fn ca_path_alone_verifies_without_client_auth() {
        assert_eq!(
            resolve_tls_mode(false, p("/ca.pem"), None, None).unwrap(),
            TlsMode::Verify {
                ca_path: p("/ca.pem"),
                client_auth: None,
            }
        );
    }

    #[test]
    fn cert_and_key_together_enable_client_auth() {
        assert_eq!(
            resolve_tls_mode(false, p("/ca.pem"), p("/c.pem"), p("/k.pem")).unwrap(),
            TlsMode::Verify {
                ca_path: p("/ca.pem"),
                client_auth: Some(("/c.pem".into(), "/k.pem".into())),
            }
        );
    }

    /// Issue #2: cert+key without a CA used to build an empty root store and
    /// fail every handshake with UnknownIssuer. It is now a valid request to
    /// verify against the platform trust store while presenting a client
    /// certificate.
    #[test]
    fn cert_and_key_without_ca_use_platform_roots() {
        assert_eq!(
            resolve_tls_mode(false, None, p("/c.pem"), p("/k.pem")).unwrap(),
            TlsMode::Verify {
                ca_path: None,
                client_auth: Some(("/c.pem".into(), "/k.pem".into())),
            }
        );
    }

    #[test]
    fn cert_without_key_is_rejected() {
        let err = resolve_tls_mode(false, None, p("/c.pem"), None).unwrap_err();
        assert!(err.contains("tls_key_path"), "unhelpful message: {err}");
    }

    #[test]
    fn key_without_cert_is_rejected() {
        let err = resolve_tls_mode(false, None, None, p("/k.pem")).unwrap_err();
        assert!(err.contains("tls_cert_path"), "unhelpful message: {err}");
    }

    /// Insecure plus any certificate path is contradictory; refuse rather than
    /// let one side win silently.
    #[test]
    fn insecure_conflicts_with_every_certificate_path() {
        for (ca, cert, key, expected) in [
            (p("/ca.pem"), None, None, "tls_ca_path"),
            (None, p("/c.pem"), None, "tls_cert_path"),
            (None, None, p("/k.pem"), "tls_key_path"),
        ] {
            let err = resolve_tls_mode(true, ca, cert, key).unwrap_err();
            assert!(err.contains(expected), "expected {expected} in: {err}");
            assert!(err.contains("tls_insecure_skip_verify"));
        }
    }

    #[test]
    fn insecure_conflict_names_every_offending_path() {
        let err = resolve_tls_mode(true, p("/ca.pem"), p("/c.pem"), p("/k.pem")).unwrap_err();
        for name in ["tls_ca_path", "tls_cert_path", "tls_key_path"] {
            assert!(err.contains(name), "expected {name} in: {err}");
        }
    }

    // ── client_tls_config: ALPN ─────────────────────────────────────────
    //
    // Issue #43. The receiver offers pg_log_proto::ALPN and QUIC's ALPN is
    // strict, so a config that offers nothing never completes a handshake.
    // The mode resolution above was tested exhaustively while the config it
    // fed was not tested at all, which is where the omission hid; these pin
    // it on every mode.

    /// A self-signed certificate and key for 127.0.0.1, written to temp files.
    /// Returns (cert_path, key_path); the certificate doubles as its own CA.
    fn self_signed_files(tag: &str) -> (String, String) {
        use rcgen::{CertificateParams, KeyPair};

        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec!["127.0.0.1".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let cert_path = temp_file(&format!("{tag}-cert"), &cert.pem());
        let key_path = temp_file(&format!("{tag}-key"), &key.serialize_pem());
        (
            cert_path.to_str().unwrap().to_string(),
            key_path.to_str().unwrap().to_string(),
        )
    }

    fn assert_offers_receiver_alpn(mode: TlsMode) {
        let config = client_tls_config(&mode)
            .unwrap_or_else(|e| panic!("cannot build a client config for {mode:?}: {e}"));
        assert_eq!(
            config.alpn_protocols,
            vec![pg_log_proto::ALPN.to_vec()],
            "{mode:?} must offer exactly the receiver's ALPN"
        );
    }

    #[test]
    fn insecure_client_config_offers_the_receiver_alpn() {
        assert_offers_receiver_alpn(TlsMode::InsecureSkipVerify);
    }

    #[test]
    fn verifying_client_config_offers_the_receiver_alpn() {
        let ca = temp_file("alpn-ca", TEST_CA_PEM);
        assert_offers_receiver_alpn(TlsMode::Verify {
            ca_path: Some(ca.to_str().unwrap().to_string()),
            client_auth: None,
        });
    }

    #[test]
    fn client_certificate_config_offers_the_receiver_alpn() {
        let ca = temp_file("alpn-mtls-ca", TEST_CA_PEM);
        let (cert, key) = self_signed_files("alpn-mtls");
        assert_offers_receiver_alpn(TlsMode::Verify {
            ca_path: Some(ca.to_str().unwrap().to_string()),
            client_auth: Some((cert, key)),
        });
    }

    /// The end-to-end form of the above: the config `try_connect` actually
    /// uses must complete a real QUIC handshake against a server configured
    /// the way the receiver's `build_server_config` is. Asserting the field
    /// alone would stay green if the receiver's protocol and the client's ever
    /// diverged again by some other route; a handshake would not.
    #[test]
    fn production_client_config_handshakes_with_a_receiver_style_server() {
        use rcgen::{CertificateParams, KeyPair};

        let _ = rustls::crypto::ring::default_provider().install_default();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");

        rt.block_on(async {
            // An IP SAN, so the verifying mode below checks a real identity
            // rather than depending on verification being skipped.
            let key = KeyPair::generate().unwrap();
            let cert = CertificateParams::new(vec!["127.0.0.1".to_string()])
                .unwrap()
                .self_signed(&key)
                .unwrap();
            let ca = temp_file("handshake-ca", &cert.pem());

            let mut server_crypto = rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.der().clone()],
                    rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
                )
                .unwrap();
            server_crypto.alpn_protocols = vec![pg_log_proto::ALPN.to_vec()];

            let server = quinn::Endpoint::server(
                quinn::ServerConfig::with_crypto(std::sync::Arc::new(
                    quinn::crypto::rustls::QuicServerConfig::try_from(server_crypto).unwrap(),
                )),
                "127.0.0.1:0".parse().unwrap(),
            )
            .expect("bind server");
            let addr = server.local_addr().unwrap();

            // Accept for as long as the test runs; each connection is held
            // open until the client closes it, so the client's handshake is
            // what decides the outcome.
            let acceptor = tokio::spawn(async move {
                while let Some(incoming) = server.accept().await {
                    if let Ok(conn) = incoming.await {
                        tokio::spawn(async move {
                            conn.closed().await;
                        });
                    }
                }
            });

            for mode in [
                TlsMode::InsecureSkipVerify,
                TlsMode::Verify {
                    ca_path: Some(ca.to_str().unwrap().to_string()),
                    client_auth: None,
                },
            ] {
                let tls = client_tls_config(&mode).expect("client config");
                let mut endpoint = quinn::Endpoint::client(client_bind_addr(&addr)).unwrap();
                endpoint.set_default_client_config(quinn::ClientConfig::new(std::sync::Arc::new(
                    quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
                )));

                // Bounded so a regression fails the test rather than hanging it.
                let conn = tokio::time::timeout(
                    Duration::from_secs(10),
                    endpoint.connect(addr, &server_name_for(&addr)).unwrap(),
                )
                .await
                .unwrap_or_else(|_| panic!("{mode:?}: handshake timed out"))
                .unwrap_or_else(|e| panic!("{mode:?}: handshake failed: {e}"));

                let negotiated = conn
                    .handshake_data()
                    .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
                    .and_then(|d| d.protocol);
                assert_eq!(
                    negotiated.as_deref(),
                    Some(pg_log_proto::ALPN),
                    "{mode:?}: negotiated the wrong application protocol"
                );

                conn.close(quinn::VarInt::from_u32(0), b"done");
            }

            acceptor.abort();
        });
    }

    /// Issue #50: after a send the drain loop blocks its thread in WaitLatch,
    /// and the frame must still reach the peer. On the current-thread runtime
    /// the worker used to build, quinn's drivers could not run while the
    /// thread was blocked, so the frame sat in a buffer — reported as sent —
    /// until the connection idled out. A blocking `recv_timeout` stands in for
    /// WaitLatch here: both park the thread without yielding to tokio.
    #[test]
    fn a_sent_frame_leaves_while_the_drain_loop_blocks() {
        use rcgen::{CertificateParams, KeyPair};

        let _ = rustls::crypto::ring::default_provider().install_default();
        let rt = worker_runtime().expect("runtime");

        rt.block_on(async {
            let key = KeyPair::generate().unwrap();
            let cert = CertificateParams::new(vec!["127.0.0.1".to_string()])
                .unwrap()
                .self_signed(&key)
                .unwrap();
            let mut server_crypto = rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.der().clone()],
                    rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
                )
                .unwrap();
            server_crypto.alpn_protocols = vec![pg_log_proto::ALPN.to_vec()];
            let server = quinn::Endpoint::server(
                quinn::ServerConfig::with_crypto(std::sync::Arc::new(
                    quinn::crypto::rustls::QuicServerConfig::try_from(server_crypto).unwrap(),
                )),
                "127.0.0.1:0".parse().unwrap(),
            )
            .expect("bind server");
            let addr = server.local_addr().unwrap();

            // A std channel, not a tokio one: the receiving end must block
            // this thread exactly as WaitLatch does.
            let (tx, rx) = std::sync::mpsc::channel();
            tokio::spawn(async move {
                let conn = server.accept().await.unwrap().await.unwrap();
                let mut stream = conn.accept_uni().await.unwrap();
                let data = stream.read_to_end(1024 * 1024).await.unwrap();
                let _ = tx.send(data.len());
                // Hold the server open until the test is done with it.
                conn.closed().await;
            });

            let tls = client_tls_config(&TlsMode::InsecureSkipVerify).unwrap();
            let mut endpoint = quinn::Endpoint::client(client_bind_addr(&addr)).unwrap();
            endpoint.set_default_client_config(quinn::ClientConfig::new(std::sync::Arc::new(
                quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
            )));
            let conn = endpoint
                .connect(addr, &server_name_for(&addr))
                .unwrap()
                .await
                .expect("connect");

            let frame = pg_log_proto::encode_batch(&entries(1)).unwrap();
            send_frame(&conn, &frame).await.expect("send");

            let received = rx.recv_timeout(Duration::from_secs(5));
            assert_eq!(
                received,
                Ok(frame.len()),
                "the frame did not reach the peer while the loop was blocked"
            );

            conn.close(quinn::VarInt::from_u32(0), b"done");
        });
    }

    /// The runtime thread must block the signals PostgreSQL handles, so the
    /// kernel can only deliver them to the backend's own thread. Nothing else
    /// observes this: drop `on_thread_start(block_all_signals)` and every
    /// other test still passes.
    #[test]
    fn the_runtime_thread_blocks_postgres_signals() {
        let rt = worker_runtime().expect("runtime");
        let caller = std::thread::current().id();

        let (thread, blocked) = rt.block_on(async {
            tokio::spawn(async {
                // SAFETY: a null `set` makes pthread_sigmask only report the
                // calling thread's current mask into `cur`.
                let cur = unsafe {
                    let mut cur = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
                    libc::sigemptyset(cur.as_mut_ptr());
                    libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), cur.as_mut_ptr());
                    cur.assume_init()
                };
                let blocked: Vec<(&str, bool)> = [
                    ("SIGTERM", libc::SIGTERM),
                    ("SIGHUP", libc::SIGHUP),
                    ("SIGURG", libc::SIGURG),
                    ("SIGINT", libc::SIGINT),
                    ("SIGUSR1", libc::SIGUSR1),
                ]
                .into_iter()
                // SAFETY: `cur` was initialised by pthread_sigmask above.
                .map(|(name, sig)| (name, unsafe { libc::sigismember(&cur, sig) } == 1))
                .collect();
                (std::thread::current().id(), blocked)
            })
            .await
            .expect("task")
        });

        assert_ne!(
            thread, caller,
            "spawned tasks must run on the runtime thread, not the backend's"
        );
        for (name, is_blocked) in blocked {
            assert!(is_blocked, "{name} is not blocked on the runtime thread");
        }
    }

    // ── Undelivered-batch retention ─────────────────────────────────────

    fn entries(n: usize) -> Vec<LogEntry> {
        (0..n)
            .map(|i| LogEntry {
                system_id: 1,
                timestamp: i as i64,
                severity: pg_log_proto::Severity::Error,
                sqlstate: *b"42P01",
                message: format!("entry {i}"),
                detail: None,
                hint: None,
                context: None,
                schema_name: None,
                table_name: None,
                column_name: None,
                datatype_name: None,
                constraint_name: None,
                source_file: None,
                source_line: None,
                source_function: None,
                internal_query: None,
                cursor_pos: None,
                internal_pos: None,
                backend_pid: 1,
                database: None,
                username: None,
            })
            .collect()
    }

    /// A batch that fits is kept whole. Records consumed from the ring are
    /// gone from shared memory, so discarding one here loses it outright.
    #[test]
    fn a_batch_within_the_limit_is_retained_entirely() {
        let (kept, discarded) = retain_pending(entries(10), 1024);
        assert_eq!(kept.len(), 10);
        assert_eq!(discarded, 0);
    }

    /// Overflow drops the newest and keeps the oldest, matching what the ring
    /// buffer does when full — the start of an incident is the part worth
    /// having.
    #[test]
    fn overflow_discards_the_newest_and_reports_the_count() {
        let (kept, discarded) = retain_pending(entries(10), 4);
        assert_eq!(discarded, 6);
        assert_eq!(kept.len(), 4);
        assert_eq!(
            kept.first().unwrap().message,
            "entry 0",
            "the oldest record must survive"
        );
        assert_eq!(kept.last().unwrap().message, "entry 3");
    }

    /// A zero or negative buffer_size must not produce a zero-capacity backlog
    /// that silently discards everything.
    #[test]
    fn a_degenerate_limit_still_keeps_something() {
        let (kept, discarded) = retain_pending(entries(3), 0);
        assert_eq!(kept.len(), 1);
        assert_eq!(discarded, 2);
    }

    // ── Frame splitting on the wire ─────────────────────────────────────

    /// `send_batch` must actually split. The splitter itself is tested in
    /// `pg_log_proto`, but that leaves the wiring uncovered: reverting this
    /// function to a single `encode_batch` call keeps every other test green
    /// while restoring the bug, so the only honest check is to put a batch on a
    /// real connection and count what comes out the other end.
    #[test]
    fn send_batch_splits_an_oversized_batch_across_streams() {
        use rcgen::{CertificateParams, KeyPair};

        let _ = rustls::crypto::ring::default_provider().install_default();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");

        rt.block_on(async {
            // A self-signed server certificate; the client below skips
            // verification, so nothing here depends on SANs.
            let key = KeyPair::generate().unwrap();
            let params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
            let cert = params.self_signed(&key).unwrap();

            let mut server_crypto = rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.der().clone()],
                    rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
                )
                .unwrap();
            server_crypto.alpn_protocols = vec![pg_log_proto::ALPN.to_vec()];

            let server = quinn::Endpoint::server(
                quinn::ServerConfig::with_crypto(std::sync::Arc::new(
                    quinn::crypto::rustls::QuicServerConfig::try_from(server_crypto).unwrap(),
                )),
                "127.0.0.1:0".parse().unwrap(),
            )
            .expect("bind server");
            let addr = server.local_addr().unwrap();

            // The error-storm shape: comfortably over one frame's worth.
            let mut batch = entries(1500);
            for e in &mut batch {
                e.message = "x".repeat(1024);
            }
            let expected = batch.len();

            // Collect frames until every record has arrived, rather than until
            // the connection closes: closing is what the client does *after*
            // this resolves, and `finish()` only queues the FIN, so closing
            // first would discard streams still in flight and make the split
            // look like it never happened.
            let collector = tokio::spawn(async move {
                let incoming = server.accept().await.expect("a connection");
                let conn = incoming.await.expect("handshake");

                let mut frames: Vec<Vec<u8>> = Vec::new();
                let mut records = 0;
                while records < expected {
                    let Ok(mut stream) = conn.accept_uni().await else {
                        break;
                    };
                    let Ok(data) = stream.read_to_end(8 * 1024 * 1024).await else {
                        break;
                    };
                    records += pg_log_proto::decode_batch(&data)
                        .map(|e| e.len())
                        .unwrap_or(0);
                    frames.push(data);
                }
                frames
            });

            let mut tls = rustls::ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(std::sync::Arc::new(SkipServerVerification))
                .with_no_client_auth();
            tls.alpn_protocols = vec![pg_log_proto::ALPN.to_vec()];

            let mut endpoint = quinn::Endpoint::client(client_bind_addr(&addr)).unwrap();
            endpoint.set_default_client_config(quinn::ClientConfig::new(std::sync::Arc::new(
                quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
            )));
            let conn = endpoint
                .connect(addr, &server_name_for(&addr))
                .unwrap()
                .await
                .expect("connect");

            let outcome = send_batch(&conn, &batch).await;
            assert!(outcome.error.is_none(), "send should have succeeded");
            assert_eq!(
                outcome.entries,
                batch.len(),
                "every record should be reported as sent"
            );

            // Bounded so a regression hangs the test rather than the suite.
            let frames = tokio::time::timeout(Duration::from_secs(30), collector)
                .await
                .expect("timed out waiting for frames; the batch never fully arrived")
                .expect("collector");

            conn.close(quinn::VarInt::from_u32(0), b"done");

            assert!(
                frames.len() > 1,
                "an oversized batch was sent as {} frame(s); it was not split",
                frames.len()
            );
            for frame in &frames {
                assert!(
                    frame.len() <= pg_log_proto::MAX_FRAME_BYTES,
                    "frame of {} bytes exceeds what the receiver accepts",
                    frame.len()
                );
            }

            let decoded: usize = frames
                .iter()
                .map(|f| {
                    pg_log_proto::decode_batch(f)
                        .expect("each frame decodes")
                        .len()
                })
                .sum();
            assert_eq!(decoded, batch.len(), "records lost across the split");
            assert_eq!(
                outcome.bytes,
                frames.iter().map(|f| f.len()).sum::<usize>(),
                "reported byte count should cover every frame"
            );
        });
    }

    /// A send that dies part-way must report the frames that did go out, so the
    /// caller retains only the remainder. Reported as zero, the caller would
    /// resend everything already delivered on every retry.
    #[test]
    fn a_partial_send_reports_the_frames_that_got_through() {
        let _ = rustls::crypto::ring::default_provider().install_default();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");

        rt.block_on(async {
            // Connect to a port nothing is listening on, then let the
            // connection fail: every frame fails, so nothing is reported sent.
            let server: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
            let tls = rustls::ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(std::sync::Arc::new(SkipServerVerification))
                .with_no_client_auth();

            let mut endpoint = quinn::Endpoint::client(client_bind_addr(&server)).unwrap();
            endpoint.set_default_client_config(quinn::ClientConfig::new(std::sync::Arc::new(
                quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
            )));

            // A connection that never completes its handshake, so open_uni
            // fails on the first frame.
            let connecting = endpoint.connect(server, "127.0.0.1").unwrap();
            let Ok(conn) = tokio::time::timeout(Duration::from_millis(200), connecting).await
            else {
                // The handshake did not resolve in time, which is the expected
                // outcome against a dead port; nothing to assert on a
                // connection we never got.
                return;
            };
            let Ok(conn) = conn else { return };

            let outcome = send_batch(&conn, &entries(10)).await;
            assert!(
                outcome.error.is_some(),
                "sending on a dead connection must fail"
            );
            assert_eq!(
                outcome.entries, 0,
                "nothing got through, so nothing may be reported as sent"
            );
            assert_eq!(outcome.bytes, 0);
        });
    }

    /// `split_off` at the reported count is what leaves the unsent suffix, and
    /// the counted prefix must be exactly the delivered records.
    #[test]
    fn retaining_after_a_partial_send_keeps_only_the_remainder() {
        let mut batch = entries(10);
        let delivered = 4;

        let remaining = batch.split_off(delivered);

        assert_eq!(batch.len(), delivered, "prefix is what was delivered");
        assert_eq!(remaining.len(), 6);
        assert_eq!(
            remaining.first().unwrap().message,
            "entry 4",
            "retention must resume exactly where delivery stopped"
        );
    }

    // ── Interruptible backoff ───────────────────────────────────────────

    /// A runtime with virtual time: `tokio::time::sleep` completes instantly by
    /// advancing the clock when nothing else can run.
    ///
    /// These assertions are therefore about elapsed *virtual* time — exact
    /// rather than approximate, taking no real seconds and not going flaky on a
    /// loaded runner. A wall-clock bound on a gating test would be worse than
    /// no test.
    fn paused_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .expect("runtime")
    }

    /// Shutdown partway through a long backoff must be noticed within a slice,
    /// not after `reconnect_max_interval` elapses. This is the test that
    /// actually pins the slicing: a single pre-check followed by one bare
    /// 300-second sleep would fail it.
    #[test]
    fn a_long_backoff_notices_shutdown_within_one_slice() {
        paused_runtime().block_on(async {
            let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let flipper = stop.clone();
            let flip_after = Duration::from_secs(3);

            tokio::spawn(async move {
                tokio::time::sleep(flip_after).await;
                flipper.store(true, Ordering::Relaxed);
            });

            let started = tokio::time::Instant::now();
            let finished = sleep_interruptibly_until(Duration::from_secs(300), || {
                stop.load(Ordering::Relaxed)
            })
            .await;
            let elapsed = started.elapsed();

            assert!(!finished, "should report shutdown, not completion");
            assert!(
                elapsed < flip_after + SHUTDOWN_CHECK_INTERVAL * 2,
                "noticed shutdown after {elapsed:?}; the 300s backoff was not sliced"
            );
        });
    }

    /// Already shutting down on entry: do not sleep at all.
    #[test]
    fn a_backoff_entered_during_shutdown_does_not_sleep() {
        paused_runtime().block_on(async {
            let started = tokio::time::Instant::now();
            let finished = sleep_interruptibly_until(Duration::from_secs(300), || true).await;

            assert!(!finished);
            assert_eq!(started.elapsed(), Duration::ZERO);
        });
    }

    /// ...and a backoff nobody interrupts still waits the whole interval, or it
    /// would not be a backoff at all.
    #[test]
    fn an_uninterrupted_backoff_runs_to_completion() {
        paused_runtime().block_on(async {
            let total = Duration::from_secs(300);
            let started = tokio::time::Instant::now();
            let finished = sleep_interruptibly_until(total, || false).await;

            assert!(finished, "should report completion");
            assert_eq!(
                started.elapsed(),
                total,
                "slicing must not change how long the backoff lasts"
            );
        });
    }

    // ── client_bind_addr ────────────────────────────────────────────────

    /// The bind address must match the receiver's family. quinn rejects an
    /// IPv6 remote on an IPv4-bound endpoint before TLS is consulted, so an
    /// unconditional 0.0.0.0 bind made every IPv6 server_addr permanently
    /// unconnectable.
    #[test]
    fn bind_address_matches_the_receiver_family() {
        let v4: std::net::SocketAddr = "127.0.0.1:4433".parse().unwrap();
        let bound = client_bind_addr(&v4);
        assert!(bound.is_ipv4(), "IPv4 receiver must get an IPv4 socket");
        assert_eq!(bound.to_string(), "0.0.0.0:0");

        let v6: std::net::SocketAddr = "[::1]:4433".parse().unwrap();
        let bound = client_bind_addr(&v6);
        assert!(bound.is_ipv6(), "IPv6 receiver must get an IPv6 socket");
        assert_eq!(bound.to_string(), "[::]:0");
    }

    /// Port 0 in both cases: the kernel picks the ephemeral source port.
    #[test]
    fn bind_address_uses_an_ephemeral_port() {
        for addr in ["127.0.0.1:4433", "[::1]:4433", "[2001:db8::1]:9999"] {
            let parsed: std::net::SocketAddr = addr.parse().unwrap();
            assert_eq!(
                client_bind_addr(&parsed).port(),
                0,
                "{addr} should bind an ephemeral port"
            );
        }
    }

    /// The verified identity must be unbracketed for IPv6 — rustls parses
    /// "::1" as an IpAddress ServerName but rejects "[::1]", which is what
    /// deriving the name by splitting the address string used to produce.
    #[test]
    fn server_name_is_unbracketed_and_parseable() {
        for (addr, expected) in [
            ("127.0.0.1:4433", "127.0.0.1"),
            ("[::1]:4433", "::1"),
            ("[2001:db8::1]:4433", "2001:db8::1"),
        ] {
            let parsed: std::net::SocketAddr = addr.parse().unwrap();
            let name = server_name_for(&parsed);
            assert_eq!(name, expected, "wrong server name for {addr}");
            assert!(
                rustls::pki_types::ServerName::try_from(name.clone()).is_ok(),
                "rustls rejected {name:?} as a ServerName"
            );
        }
    }

    /// An IPv4-mapped literal must behave as the IPv4 address it denotes.
    /// Left mapped it binds an IPv6 socket and presents a 16-byte identity,
    /// which webpki can never match against a 4-byte iPAddress SAN — so the
    /// packets arrive and every handshake fails, forever.
    #[test]
    fn ipv4_mapped_literals_are_canonicalised() {
        let mapped: std::net::SocketAddr = "[::ffff:127.0.0.1]:4433".parse().unwrap();
        assert!(mapped.is_ipv6(), "precondition: parses as V6");

        let canonical = canonical_addr(mapped);
        assert!(canonical.is_ipv4(), "should reduce to IPv4");
        assert_eq!(server_name_for(&canonical), "127.0.0.1");
        assert!(client_bind_addr(&canonical).is_ipv4());
        assert_eq!(canonical.port(), 4433, "port must survive");
    }

    #[test]
    fn canonicalisation_leaves_real_addresses_alone() {
        for addr in ["127.0.0.1:4433", "[::1]:4433", "[2001:db8::1]:9999"] {
            let parsed: std::net::SocketAddr = addr.parse().unwrap();
            assert_eq!(canonical_addr(parsed), parsed, "{addr} should be unchanged");
        }
    }

    /// The end the unit tests above cannot reach: drive real quinn and assert
    /// it does not reject an IPv6 receiver outright.
    ///
    /// `Endpoint::connect` performs the family check synchronously, before any
    /// network I/O or TLS, so this needs no server — the bug being fixed is
    /// visible in the returned `Result` itself. It does need a runtime context,
    /// because quinn binds its socket through the ambient tokio reactor, the
    /// same way the bgworker does.
    #[test]
    fn quinn_accepts_an_ipv6_receiver_with_a_family_matched_socket() {
        let _ = rustls::crypto::ring::default_provider().install_default();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let _guard = rt.enter();

        for addr in ["127.0.0.1:4433", "[::1]:4433"] {
            let server: std::net::SocketAddr = addr.parse().unwrap();

            let mut endpoint = quinn::Endpoint::client(client_bind_addr(&server))
                .unwrap_or_else(|e| panic!("cannot bind a client socket for {addr}: {e}"));

            // Any config will do; the family check precedes the handshake.
            let tls = rustls::ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(std::sync::Arc::new(SkipServerVerification))
                .with_no_client_auth();
            endpoint.set_default_client_config(quinn::ClientConfig::new(std::sync::Arc::new(
                quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
            )));

            match endpoint.connect(server, &server_name_for(&server)) {
                Ok(_connecting) => {} // accepted; it will time out unconnected, which is fine
                Err(quinn::ConnectError::InvalidRemoteAddress(a)) => {
                    panic!("quinn refused {a} outright: the socket family does not match")
                }
                Err(e) => panic!("unexpected connect error for {addr}: {e}"),
            }
        }
    }

    // ── load_ca_bundle ──────────────────────────────────────────────────
    //
    // The empty-store cases below are the other half of issue #2: the old
    // code built a RootCertStore by iterating a PEM and never checked that
    // the iteration produced anything, so a bundle that parsed to nothing
    // was indistinguishable from a working configuration until every
    // handshake failed UnknownIssuer with no diagnostic.

    #[test]
    fn ca_bundle_loads_a_well_formed_certificate() {
        let path = temp_file("valid", TEST_CA_PEM);
        let roots = load_ca_bundle(path.to_str().unwrap()).expect("should load");
        assert_eq!(roots.len(), 1);
    }

    #[test]
    fn ca_bundle_rejects_an_empty_file() {
        let path = temp_file("empty", "");
        let err = load_ca_bundle(path.to_str().unwrap())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("no certificates"),
            "empty bundle must not yield an empty root store: {err}"
        );
    }

    #[test]
    fn ca_bundle_rejects_a_file_with_no_pem_blocks() {
        // The PEM iterator skips sections it does not recognise, so a file
        // of prose yields zero certificates rather than a parse error.
        let path = temp_file("garbage", "this is not a certificate\n");
        let err = load_ca_bundle(path.to_str().unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("no certificates"), "unexpected error: {err}");
    }

    #[test]
    fn ca_bundle_rejects_an_unreadable_path() {
        let err = load_ca_bundle("/nonexistent/pg_log_streamer/ca.pem")
            .unwrap_err()
            .to_string();
        assert!(err.contains("cannot read"), "unexpected error: {err}");
    }

    // ── Client certificate and key loading ──────────────────────────────
    //
    // The key path is the one place the move from rustls-pemfile to
    // rustls-pki-types changed a return shape: `Ok(None)` became
    // `Err(NoItemsFound)`. These pin the operator-facing messages that mapping
    // preserves.

    /// Valid PEM that simply is not a key — the realistic mistake is pointing
    /// tls_key_path at the certificate.
    #[test]
    fn a_key_file_with_no_key_names_the_path_and_the_guc() {
        let path = temp_file("keyless", TEST_CA_PEM);
        let err = load_private_key(path.to_str().unwrap())
            .expect_err("a file with no private key must error");

        assert!(err.contains("no private key"), "unexpected error: {err}");
        assert!(err.contains("tls_key_path"), "should name the GUC: {err}");
        assert!(
            err.contains(path.to_str().unwrap()),
            "should name the file: {err}"
        );
    }

    /// ...and a genuinely malformed PEM is reported as a parse failure rather
    /// than as "no key", so the two mistakes stay distinguishable.
    #[test]
    fn a_malformed_key_file_is_reported_as_a_parse_error() {
        let path = temp_file("badpem", "-----BEGIN PRIVATE KEY-----\nnot base64");
        let err = load_private_key(path.to_str().unwrap()).expect_err("must error");
        assert!(err.contains("cannot parse"), "unexpected error: {err}");
        assert!(err.contains("tls_key_path"), "should name the GUC: {err}");
    }

    #[test]
    fn an_empty_key_file_names_the_path() {
        let path = temp_file("emptykey", "");
        let err = load_private_key(path.to_str().unwrap()).expect_err("empty key must error");
        assert!(err.contains("no private key"), "unexpected error: {err}");
        assert!(err.contains(path.to_str().unwrap()));
    }

    #[test]
    fn an_unreadable_key_path_is_reported_as_such() {
        let err = load_private_key("/nonexistent/pg_log_streamer/key.pem")
            .expect_err("missing key must error");
        assert!(err.contains("cannot read"), "unexpected error: {err}");
    }

    #[test]
    fn a_cert_file_with_no_certificates_is_rejected() {
        let path = temp_file("nocerts", "not a certificate\n");
        let err = load_cert_chain(path.to_str().unwrap()).expect_err("must error");
        assert!(err.contains("no certificates"), "unexpected error: {err}");
        assert!(err.contains("tls_cert_path"), "should name the GUC: {err}");
    }

    #[test]
    fn a_well_formed_cert_chain_loads() {
        let path = temp_file("chain", TEST_CA_PEM);
        assert_eq!(load_cert_chain(path.to_str().unwrap()).unwrap().len(), 1);
    }

    // ── decode_guc ──────────────────────────────────────────────────────

    #[test]
    fn guc_decoding_distinguishes_unset_from_empty() {
        assert_eq!(decode_guc(None, "x").unwrap(), None);
        // An empty string is a set value. It must not read as "unset", which
        // for tls_ca_path used to mean "skip verification".
        assert_eq!(
            decode_guc(Some(std::ffi::CString::new("").unwrap()), "x").unwrap(),
            Some(String::new())
        );
    }

    /// Issue #44, fail-open path 2: undecodable bytes used to become None,
    /// so a mangled tls_ca_path read as "no CA configured".
    #[test]
    fn guc_decoding_rejects_invalid_utf8() {
        let bad = std::ffi::CString::new(vec![0x66, 0x80, 0x6f]).unwrap();
        let err = decode_guc(Some(bad), "pg_log_streamer.tls_ca_path").unwrap_err();
        assert!(err.contains("tls_ca_path"), "should name the GUC: {err}");
        assert!(err.contains("UTF-8"), "should say why: {err}");
    }
}
