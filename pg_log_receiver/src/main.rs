// pg_log_receiver — standalone QUIC server that accepts log streams from pg_log_streamer.
//
// This binary is the consumer side of the `pg_log_proto` contract: the PG extension
// serializes LogEntry batches into the wire format defined in that crate and pushes
// them over QUIC; this process decodes them and writes them to a sink (stdout, file,
// or — eventually — a webhook).  It is designed to run as a long-lived daemon or
// under a process supervisor.
//
// Why QUIC (stream multiplexing and built-in TLS 1.3) matters less here than the
// fact that this receiver MUST stay backward compatible with the `PROTOCOL_VERSION`
// byte in `pg_log_proto`: older producers in the field must keep working after the
// receiver is upgraded, which is why version handling lives in `decode_batch` rather
// than being duplicated here.
//
// Concurrency model: each accepted QUIC connection spawns its own tokio task, and
// each unidirectional stream within that connection carries exactly one batch frame
// (see `pg_log_proto::encode_batch`).  Multiple PostgreSQL instances can ship to a
// single receiver concurrently; there is no cross-connection ordering guarantee, and
// none is required — each LogEntry carries its own timestamp and `system_id`.
//
// Unlike the extension side, this process is a normal async Tokio binary: it is
// free to allocate, `.await`, and perform blocking I/O.  The "never block the
// backend" rule from the extension crate does NOT apply here.

use std::borrow::Cow;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use pg_log_proto::{decode_batch, LogEntry, Severity};
use quinn::Endpoint;
// PEM parsing comes from rustls-pki-types, which rustls re-exports. The
// standalone rustls-pemfile crate that used to provide it was archived in
// August 2025 and is now a thin wrapper around exactly this code.
use rustls::pki_types::pem::{Error as PemError, PemObject};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use tokio::io::AsyncWriteExt;

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

// All runtime configuration is command-line only: there is deliberately no
// config file or env-var layer, which keeps supervisor integration (systemd,
// docker, etc.) obvious and avoids a second surface area for surprises.
#[derive(Parser, Debug)]
#[command(
    name = "pg_log_receiver",
    about = "QUIC log receiver for pg_log_streamer"
)]
struct Args {
    /// Listen address; repeat to bind several.
    ///
    /// When omitted, binds both `0.0.0.0:4433` and `[::]:4433` so the receiver
    /// is reachable over either family. Given explicitly, exactly the listed
    /// addresses are bound and a failure to bind any of them is fatal — see
    /// `bind_endpoints` for why the two cases differ.
    #[arg(long)]
    listen: Vec<SocketAddr>,

    /// Path to PEM-encoded TLS certificate
    #[arg(long)]
    cert: PathBuf,

    /// Path to PEM-encoded TLS private key
    #[arg(long)]
    key: PathBuf,

    /// Path to a PEM CA bundle used to verify client certificates (mutual TLS).
    ///
    /// When set, clients MUST present a certificate signed by one of these
    /// CAs or the handshake is rejected. When unset, client certificates are
    /// neither requested nor verified.
    #[arg(long)]
    client_ca: Option<PathBuf>,

    /// Output mode: stdout, file, or webhook
    #[arg(long, default_value = "stdout")]
    output: OutputMode,

    /// File path for file output mode
    #[arg(long)]
    output_path: Option<PathBuf>,

    /// Webhook URL for webhook output mode (not yet implemented)
    #[arg(long)]
    output_url: Option<String>,

    /// Output format: json or text
    #[arg(long, default_value = "json")]
    format: OutputFormat,

    /// Maximum number of QUIC connections handled concurrently.
    ///
    /// At the cap further peers are refused immediately rather than queued,
    /// which bounds memory: see the per-connection arithmetic on
    /// `build_transport_config`.
    #[arg(long, default_value_t = 256)]
    max_connections: usize,

    /// Seconds a connection may sit idle before it is dropped.
    #[arg(long, default_value_t = 30)]
    idle_timeout: u64,

    /// Seconds a peer may take to complete the TLS handshake.
    ///
    /// Bounds how long an unauthenticated peer can occupy a connection slot,
    /// so this is the setting that decides how expensive a slot-exhaustion
    /// attempt is.
    #[arg(long, default_value_t = 10)]
    handshake_timeout: u64,

    /// Seconds allowed to read one batch stream to completion.
    #[arg(long, default_value_t = 30)]
    stream_timeout: u64,
}

#[derive(Debug, Clone, clap::ValueEnum)]
enum OutputMode {
    Stdout,
    File,
    Webhook,
}

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
enum OutputFormat {
    Json,
    Text,
}

// ---------------------------------------------------------------------------
// TLS setup
// ---------------------------------------------------------------------------

/// Refuse to run with a private key that other accounts can read.
///
/// A group- or world-readable key is one of the most common operator
/// mistakes and it is entirely silent: TLS works perfectly, so nothing ever
/// surfaces the fact that every account on the host can read the key. Note
/// that the receiver runs as (or can read as) the key's owner, so no amount
/// of successfully *reading* the file would detect this — only the mode bits
/// carry the information.
///
/// The rule deliberately mirrors PostgreSQL's own
/// `check_ssl_key_file_permissions` (src/backend/libpq/be-secure-common.c):
///
///   * the key must be a regular file;
///   * it must be owned by us or by root — an owner we cannot reason about is
///     refused;
///   * if we own it, no group or other bits at all (0600 or less);
///   * if root owns it, no group-write, group-execute or other bits
///     (0640 or less).
///
/// Matching the server matters practically, not merely for symmetry. The
/// root-owned 0640 allowance is what makes the conventional `root:ssl-cert`
/// packaging pattern work — a shared, root-owned key reached through a
/// supplementary group. A blanket "no group bits" rule would reject that and
/// leave operators copying private keys around to satisfy the check, which is
/// worse for security than what it prevents. It also accommodates Kubernetes
/// secret volumes, which apply group ownership under `fsGroup` and so commonly
/// land at 0440 rather than the 0400 that `defaultMode` requests.
///
/// Non-Unix targets have no equivalent bits to inspect, so the check is a
/// no-op there rather than a false assurance.
#[cfg(unix)]
fn check_key_permissions(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;

    let meta = std::fs::metadata(path)
        .map_err(|e| format!("cannot stat private key {}: {e}", path.display()))?;

    if !meta.is_file() {
        return Err(format!(
            "private key {} is not a regular file",
            path.display()
        ));
    }

    let uid = meta.uid();
    // SAFETY: geteuid() has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };

    if uid != euid && uid != 0 {
        return Err(format!(
            "private key {} is owned by uid {uid}: it must be owned by the user \
             running pg_log_receiver (uid {euid}) or by root",
            path.display()
        ));
    }

    let owned_by_us = uid == euid;
    // Ours: any group or other bit is wrong. Root's: group-read is allowed so a
    // supplementary group can reach a shared system key, but group-write,
    // group-execute and every other bit are not.
    let forbidden = if owned_by_us { 0o077 } else { 0o037 };
    let limit = if owned_by_us { "0600" } else { "0640" };

    let mode = meta.mode() & 0o777;
    if mode & forbidden != 0 {
        return Err(format!(
            "private key {} is mode {mode:04o}: it has group or world access. \
             It must be {limit} or less{}. Fix with `chmod {limit} {}`.",
            path.display(),
            if owned_by_us {
                ""
            } else {
                ", because it is owned by root"
            },
            path.display(),
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_key_permissions(_path: &Path) -> Result<(), String> {
    Ok(())
}

/// Load a PEM CA bundle into a root store, rejecting one that yields nothing.
///
/// An empty root store would make `WebPkiClientVerifier` reject every client,
/// which looks identical to "clients are misconfigured" and sends the
/// operator hunting on the wrong side of the connection.
fn load_root_store(path: &Path) -> Result<rustls::RootCertStore, String> {
    let pem = std::fs::read(path)
        .map_err(|e| format!("cannot read client CA bundle {}: {e}", path.display()))?;

    let mut roots = rustls::RootCertStore::empty();
    // This iterator skips PEM sections that are not certificates rather than
    // failing on them, so a bundle of prose yields nothing and is caught by the
    // emptiness check below.
    for cert in CertificateDer::pem_slice_iter(&pem) {
        let cert =
            cert.map_err(|e| format!("cannot parse client CA bundle {}: {e}", path.display()))?;
        roots.add(cert).map_err(|e| {
            format!(
                "certificate in client CA bundle {} rejected: {e}",
                path.display()
            )
        })?;
    }

    if roots.is_empty() {
        return Err(format!(
            "client CA bundle {} contains no certificates",
            path.display()
        ));
    }
    Ok(roots)
}

/// Build a quinn::ServerConfig from PEM cert/key files: the TLS configuration
/// from `build_server_crypto` under the bounded transport from
/// `build_transport_config`.
///
/// Returns an error rather than panicking so the caller can print a plain
/// diagnostic: these are operator mistakes, not bugs, and a backtrace is the
/// wrong response to a mistyped path.
fn build_server_config(
    cert_path: &Path,
    key_path: &Path,
    client_ca_path: Option<&Path>,
    idle_timeout: Duration,
) -> Result<quinn::ServerConfig, String> {
    let server_crypto = build_server_crypto(cert_path, key_path, client_ca_path)?;

    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(server_crypto)
            .map_err(|e| format!("cannot build QUIC server crypto config: {e}"))?,
    ));
    server_config.transport_config(Arc::new(build_transport_config(idle_timeout)));

    Ok(server_config)
}

/// Build the rustls half of the server configuration.
///
/// Separate from `build_server_config` only because quinn's config does not
/// hand its rustls config back, and the ALPN set here is a contract with the
/// extension that deserves a direct test.
///
/// We configure a single ALPN protocol (`pg_log_proto::ALPN`) so that only
/// matching clients complete the handshake.  This avoids accidentally
/// accepting connections from unrelated QUIC services on the same port.
///
/// Client authentication is enforced only when `client_ca_path` is supplied.
/// Without it rustls never *requests* a client certificate, so a certificate
/// the sender offers is discarded at the protocol layer rather than merely
/// left unvalidated — which is why enabling mutual TLS has to change what the
/// server asks for, not just what it checks.
fn build_server_crypto(
    cert_path: &Path,
    key_path: &Path,
    client_ca_path: Option<&Path>,
) -> Result<rustls::ServerConfig, String> {
    // Install the crypto provider explicitly instead of leaving rustls to
    // call get_default_or_install_from_crate_features(). That resolves today
    // only because `ring` happens to be the sole provider enabled in the
    // dependency graph; if any transitive bump ever also enables
    // rustls/aws-lc-rs, both features become active and the implicit path
    // panics at startup. The sender already does this. (Issue #57 item 5,
    // landed here because the client verifier below depends on it too.)
    let _ = rustls::crypto::ring::default_provider().install_default();

    check_key_permissions(key_path)?;

    let cert_pem = std::fs::read(cert_path)
        .map_err(|e| format!("cannot read certificate {}: {e}", cert_path.display()))?;
    let key_pem = std::fs::read(key_path)
        .map_err(|e| format!("cannot read private key {}: {e}", key_path.display()))?;

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("cannot parse certificate {}: {e}", cert_path.display()))?;
    if certs.is_empty() {
        return Err(format!(
            "certificate {} contains no certificates",
            cert_path.display()
        ));
    }

    // NoItemsFound is mapped explicitly: it is the "file contains no key at
    // all" case, which deserves its own message rather than a parser's
    // phrasing of it.
    let key: PrivateKeyDer<'static> =
        PrivateKeyDer::from_pem_slice(&key_pem).map_err(|e| match e {
            PemError::NoItemsFound => format!("no private key found in {}", key_path.display()),
            e => format!("cannot parse private key {}: {e}", key_path.display()),
        })?;

    let client_verifier = match client_ca_path {
        Some(path) => WebPkiClientVerifier::builder(Arc::new(load_root_store(path)?))
            .build()
            .map_err(|e| {
                format!(
                    "cannot build client certificate verifier from {}: {e}",
                    path.display()
                )
            })?,
        // No bundle configured: do not request a client certificate at all.
        None => WebPkiClientVerifier::no_client_auth(),
    };

    let mut server_crypto = rustls::ServerConfig::builder()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(certs, key)
        .map_err(|e| format!("invalid TLS certificate/key pair: {e}"))?;

    server_crypto.alpn_protocols = vec![pg_log_proto::ALPN.to_vec()];

    Ok(server_crypto)
}

// ---------------------------------------------------------------------------
// Entry formatting
// ---------------------------------------------------------------------------

/// Convert a Unix-epoch microsecond timestamp into a human-readable string.
///
/// Uses Howard Hinnant's algorithm for civil date from day count, avoiding
/// a dependency on the chrono crate for this single conversion.  Output is
/// always UTC — there is no local-time option, because logs from a fleet of
/// PG instances are most usefully compared in a single reference frame.
fn format_timestamp(us: i64) -> String {
    let total_secs = us.div_euclid(1_000_000);
    let frac_us = us.rem_euclid(1_000_000) as u32;

    let days = total_secs.div_euclid(86400);
    let day_secs = total_secs.rem_euclid(86400) as u32;

    let (y, m, d) = days_to_ymd(days);
    let h = day_secs / 3600;
    let min = (day_secs % 3600) / 60;
    let s = day_secs % 60;

    format!("{y:04}-{m:02}-{d:02} {h:02}:{min:02}:{s:02}.{frac_us:06}")
}

/// Howard Hinnant's algorithm: convert days since Unix epoch to (year, month, day).
///
/// Reference: http://howardhinnant.github.io/date_algorithms.html#civil_from_days
fn days_to_ymd(days: i64) -> (i64, u32, u32) {
    let z = days + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = (z - era * 146097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}

fn severity_label(s: &Severity) -> &'static str {
    match s {
        Severity::Debug5 => "DEBUG5",
        Severity::Debug4 => "DEBUG4",
        Severity::Debug3 => "DEBUG3",
        Severity::Debug2 => "DEBUG2",
        Severity::Debug1 => "DEBUG1",
        Severity::Log => "LOG",
        Severity::Info => "INFO",
        Severity::Notice => "NOTICE",
        Severity::Warning => "WARNING",
        Severity::Error => "ERROR",
        Severity::Fatal => "FATAL",
        Severity::Panic => "PANIC",
    }
}

/// Escape control characters in a string that arrived over the network.
///
/// Every `String` on a `LogEntry` is peer-supplied. Interpolated raw into a
/// line-oriented format, two characters are dangerous:
///
///   * `\n` (and `\r`) forge an entire additional log line. The forgery is
///     syntactically perfect, so every downstream line-oriented consumer —
///     grep, fluent-bit, journald, a SIEM — parses it as a genuine record.
///     Whoever can trigger a log message can write log entries attributed to
///     the database.
///   * ESC (0x1B) begins an ANSI control sequence that reaches an operator's
///     terminal directly: clear the screen, reposition the cursor to overwrite
///     earlier output, manipulate scrollback.
///
/// The JSON path needs none of this — `serde_json` already escapes all of
/// 0x00–0x1F — so this is a text-format concern specifically.
///
/// Uses `\u{...}` for other dangerous characters rather than dropping them, so
/// the output stays lossless and an operator can still see that something
/// unusual was in the record.
///
/// Backslash is escaped to `\\`, which is what makes the encoding *reversible*.
/// Without it the transform is not injective: an attacker sending the two
/// literal characters `\` `n` produces output identical to a real newline that
/// was escaped, so any consumer that unescapes the text log to recover the
/// original message would turn the attacker's literal into a genuine newline —
/// reintroducing the forgery one layer downstream of the receiver that thought
/// it had prevented it.
///
/// `char::is_control()` is necessary but not sufficient. It covers C0/C1
/// (including U+0085 NEL) but returns false for U+2028 LINE SEPARATOR and
/// U+2029 PARAGRAPH SEPARATOR, which Unicode-aware line splitters — Python's
/// `str.splitlines()`, many JavaScript and Java parsers — do treat as line
/// breaks. Byte-oriented tools like grep are unaffected, but a log pipeline
/// need only contain one Unicode-aware splitter for the forgery to work.
///
/// The explicit bidirectional formatting characters are escaped too. They do
/// not split lines, but they reorder how the rest of the line is *displayed*,
/// which is enough to make a log entry read as something other than what it
/// says. Only the explicit overrides, embeddings and isolates are escaped;
/// ordinary right-to-left text renders correctly through implicit bidi and is
/// left alone.
fn sanitize(s: &str) -> Cow<'_, str> {
    // The overwhelmingly common case is a clean string; don't allocate for it.
    if !s.chars().any(needs_escaping) {
        return Cow::Borrowed(s);
    }

    let mut out = String::with_capacity(s.len() + 16);
    for c in s.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\\' => out.push_str("\\\\"),
            c if needs_escaping(c) => out.push_str(&format!("\\u{{{:04x}}}", c as u32)),
            c => out.push(c),
        }
    }
    Cow::Owned(out)
}

/// Characters that must not appear literally in a line-oriented log record.
fn needs_escaping(c: char) -> bool {
    c.is_control()
        || c == '\\'
        // Line/paragraph separators that is_control() misses.
        || c == '\u{2028}'
        || c == '\u{2029}'
        // Explicit bidirectional formatting: LRE/RLE/PDF/LRO/RLO and the
        // isolate controls LRI/RLI/FSI/PDI.
        || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Sanitize a value that occupies a *positional* field in the text format.
///
/// Beyond the control characters, this escapes space and `/`, the two
/// characters that delimit fields on the line. A database named
/// `x ERROR 00000: fake` would otherwise shift every field after it, letting a
/// peer forge the severity and SQLSTATE of its own record without needing a
/// newline at all. Ordinary identifiers contain neither character and pass
/// through untouched.
fn sanitize_field(s: &str) -> Cow<'_, str> {
    let escaped = sanitize(s);
    if !escaped.contains(' ') && !escaped.contains('/') {
        return escaped;
    }
    Cow::Owned(
        escaped
            .chars()
            .map(|c| match c {
                ' ' => "\\x20".to_string(),
                '/' => "\\x2f".to_string(),
                c => c.to_string(),
            })
            .collect(),
    )
}

/// Render a SQLSTATE for display.
///
/// The wire type is `[u8; 5]` with no validation, so a peer can put arbitrary
/// bytes there — including newlines and ESC. A real SQLSTATE is five ASCII
/// alphanumerics; anything else is shown hex-escaped rather than passed
/// through.
fn format_sqlstate(sqlstate: &[u8; 5]) -> String {
    if sqlstate.iter().all(|b| b.is_ascii_alphanumeric()) {
        // Safe: verified ASCII above.
        String::from_utf8_lossy(sqlstate).into_owned()
    } else {
        sqlstate.iter().map(|b| format!("\\x{b:02x}")).collect()
    }
}

/// Format a LogEntry as a JSON string.
fn format_entry_json(entry: &LogEntry) -> String {
    serde_json::to_string(entry).expect("LogEntry serialization should never fail")
}

/// Format a LogEntry as a human-readable text line, following the PostgreSQL
/// log convention.
///
/// Includes `system_id` and `sqlstate`. Both were decoded, allocated and then
/// discarded by this function: `system_id` exists precisely so a multi-tenant
/// receiver can tell senders apart (see `pg_log_proto`), and without it text
/// output could not say which cluster a record came from in the multi-cluster
/// deployment the project documents. `sqlstate` is the field alerting most
/// commonly keys on.
fn format_entry_text(entry: &LogEntry) -> String {
    let ts = format_timestamp(entry.timestamp);
    // db and user sit in positional fields, so they get the stricter escape.
    let db = sanitize_field(entry.database.as_deref().unwrap_or("?"));
    let user = sanitize_field(entry.username.as_deref().unwrap_or("?"));
    let sev = severity_label(&entry.severity);

    let mut out = format!(
        "{ts} [{sys}/{pid}] {db}/{user} {sev} {state}: {msg}",
        sys = entry.system_id,
        pid = entry.backend_pid,
        state = format_sqlstate(&entry.sqlstate),
        msg = sanitize(&entry.message),
    );

    if let Some(ref detail) = entry.detail {
        out.push_str(&format!("\n  DETAIL: {}", sanitize(detail)));
    }
    if let Some(ref hint) = entry.hint {
        out.push_str(&format!("\n  HINT: {}", sanitize(hint)));
    }
    if let Some(ref context) = entry.context {
        out.push_str(&format!("\n  CONTEXT: {}", sanitize(context)));
    }

    out
}

fn format_entry(entry: &LogEntry, fmt: OutputFormat) -> String {
    match fmt {
        OutputFormat::Json => format_entry_json(entry),
        OutputFormat::Text => format_entry_text(entry),
    }
}

// ---------------------------------------------------------------------------
// Connection / stream handling
// ---------------------------------------------------------------------------

/// Maximum bytes we will read from a single unidirectional stream.
///
/// One frame maps to one stream, so this is the frame-size cap the receiver
/// enforces at the application layer.
///
/// Taken from `pg_log_proto` rather than defined here, because it is a property
/// of the wire contract and not of this process. The two sides previously held
/// separate opinions: the receiver capped a stream at 1 MiB while the sender
/// emitted one frame per drain, up to roughly 8 MiB at default settings, so an
/// error storm produced a frame rejected whole. The sender now splits to this
/// same constant.
///
/// Note `stream_receive_window` in `build_transport_config` must stay *above*
/// this value — see the reasoning there.
const MAX_STREAM_SIZE: usize = pg_log_proto::MAX_FRAME_BYTES;

/// Unidirectional streams a single peer may have open at once.
///
/// One batch is one stream and the receiver reads them serially, so more than
/// a couple in flight is already unusual; this is headroom, not a working
/// limit. quinn's default is 100, which combined with its default per-stream
/// window is what allowed ~125 MB of buffering per peer.
const MAX_CONCURRENT_UNI_STREAMS: u32 = 4;

/// Application close code used when a peer stalls a stream past
/// `--stream-timeout`. Distinct from a clean shutdown so the peer, and anyone
/// reading its logs, can tell why the connection went away.
const STREAM_TIMEOUT_CLOSE: u32 = 1;

/// Per-stream flow-control window.
///
/// Deliberately *larger* than `MAX_STREAM_SIZE`, which looks backwards and is
/// not. Tying the window to the application limit was the first attempt, on the
/// theory that quinn should refuse exactly what `read_to_end` would refuse. It
/// makes an oversized batch fail in the worse of the two available ways: the
/// sender blocks forever waiting for credit that will not come, and the stall
/// is only resolved by the stream timeout tearing down the connection. With
/// headroom, the sender completes its write, `read_to_end` rejects the batch
/// with a clear error, the stream is reset, and the connection carries on.
///
/// The cost of the headroom is bounded by `CONNECTION_RECEIVE_WINDOW`, which is
/// what actually caps per-peer buffering.
const STREAM_RECEIVE_WINDOW: u32 = 2 * 1024 * 1024; // 2 MiB

/// Total unacknowledged bytes a single connection may hold across all its
/// streams. This is the binding constraint on per-peer buffering: it is below
/// `STREAM_RECEIVE_WINDOW * MAX_CONCURRENT_UNI_STREAMS`, so a peer cannot
/// multiply its footprint by opening more streams.
const CONNECTION_RECEIVE_WINDOW: u32 = 2 * 1024 * 1024; // 2 MiB

/// Transport limits applied to every accepted connection.
///
/// quinn's defaults are tuned for general-purpose use and are far too
/// permissive for an endpoint that anyone can reach: `receive_window` defaults
/// to `VarInt::MAX`, i.e. connection-level flow control is effectively
/// unlimited, and 100 concurrent uni streams at ~1.25 MB each allows roughly
/// 125 MB of quinn-internal buffering per peer — none of which
/// `MAX_STREAM_SIZE` can reach, because it bounds only the one stream the
/// application is currently reading.
///
/// The resulting worst-case footprint is deliberately easy to compute:
///
///     max_connections * CONNECTION_RECEIVE_WINDOW
///
/// which at the defaults is 256 * 2 MiB = 512 MiB of peer-controlled buffering.
/// Operators who need a different bound should move `--max-connections`, since
/// it is the term that scales.
///
/// That arithmetic is only honest because the two transport features that
/// bypass `receive_window` are switched off rather than left at their defaults:
///
///   * Bidirectional streams — the protocol never opens one, so allowing them
///     would only create an unused resource to consume.
///   * DATAGRAM frames — likewise never used, and their buffer is accounted
///     separately from `receive_window`. Left at the default it advertises
///     `max_datagram_frame_size` and buffers up to ~1.25 MB per connection that
///     nothing in this process ever drains, silently adding ~60% to the figure
///     above.
fn build_transport_config(idle_timeout: Duration) -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();

    transport.max_concurrent_uni_streams(MAX_CONCURRENT_UNI_STREAMS.into());
    transport.max_concurrent_bidi_streams(0u32.into());

    // Disabling this stops the transport parameter being advertised at all, so
    // a peer cannot send datagrams rather than merely having them dropped.
    transport.datagram_receive_buffer_size(None);

    transport.stream_receive_window(quinn::VarInt::from_u32(STREAM_RECEIVE_WINDOW));
    transport.receive_window(quinn::VarInt::from_u32(CONNECTION_RECEIVE_WINDOW));

    // Reclaims a peer that has gone away without closing. IdleTimeout's
    // conversion only fails above ~2^62 ms, which the CLI cannot express.
    if let Ok(timeout) = quinn::IdleTimeout::try_from(idle_timeout) {
        transport.max_idle_timeout(Some(timeout));
    }

    transport
}

/// Process one accepted QUIC connection: accept uni streams in a loop, decode
/// each batch, and write formatted entries to the configured output.
///
/// Error-handling policy is three-tiered and intentional:
///   * A clean `ApplicationClosed` or any connection-level error is terminal
///     for this task only — we log and return, the endpoint keeps accepting
///     new connections. A crashing/restarting PG instance must not take the
///     receiver with it.
///   * A stream read error or a batch decode error is per-batch: we drop
///     that batch (on decode failure, `decode_batch` already refuses partial
///     results) and `continue` to the next stream. One malformed batch from
///     one sender must not poison the whole connection.
///   * A file-write error is per-entry and logged but non-fatal, so a
///     transient disk issue does not cascade into dropping the connection.
///
/// We assume a single producer per connection (one PG cluster), but nothing
/// in the loop depends on that — it would handle interleaved streams fine.
async fn handle_connection(
    conn: quinn::Connection,
    fmt: OutputFormat,
    mode: OutputMode,
    output_path: Option<PathBuf>,
    stream_timeout: Duration,
) {
    let remote = conn.remote_address();
    eprintln!("accepted connection from {remote}");

    loop {
        let mut stream = match conn.accept_uni().await {
            Ok(s) => s,
            Err(quinn::ConnectionError::ApplicationClosed(_)) => {
                eprintln!("connection from {remote} closed by peer");
                return;
            }
            Err(e) => {
                // Sanitized: ConnectionError::ConnectionClosed renders the
                // peer's CONNECTION_CLOSE reason phrase, which is arbitrary
                // unvalidated wire bytes. Without this it is the same
                // log-forging vector as an unescaped log message, reached
                // without sending a single log record.
                eprintln!(
                    "connection error from {remote}: {}",
                    sanitize(&e.to_string())
                );
                return;
            }
        };

        // Bound the read. `read_to_end` resolves only when the peer finishes
        // the stream, so a peer that opens a stream, sends a byte, and never
        // finishes would otherwise pin this task — and with it the whole
        // connection, since streams are read serially — for as long as it
        // keeps the connection alive.
        let data =
            match tokio::time::timeout(stream_timeout, stream.read_to_end(MAX_STREAM_SIZE)).await {
                Ok(Ok(d)) => d,
                Ok(Err(e)) => {
                    // A read error (oversized frame, peer reset) is per-frame.
                    // The peer's own stack answers our STOP_SENDING with
                    // RESET_STREAM, which returns the stream slot, so the
                    // connection recovers on its own.
                    //
                    // Every record in the frame is lost, which is worth saying
                    // plainly: a frame over MAX_STREAM_SIZE means the sender
                    // did not split to the shared pg_log_proto::MAX_FRAME_BYTES
                    // — an older sender, or something that is not pg_log_streamer.
                    eprintln!(
                        "stream read error from {remote}: {e} \
                         (the whole frame is discarded; a frame over {MAX_STREAM_SIZE} bytes \
                          means the sender did not split it)"
                    );
                    continue;
                }
                Err(_) => {
                    // A timeout is connection-fatal, and `continue` here would
                    // be a bug. Dropping the RecvStream sends STOP_SENDING,
                    // but quinn-proto only returns MAX_STREAMS credit once the
                    // peer answers with FIN or RESET_STREAM. A peer that
                    // answers with neither keeps the slot allocated forever,
                    // so after MAX_CONCURRENT_UNI_STREAMS stalls this task
                    // parks in accept_uni holding its connection slot — a
                    // wedge that outlives the very timeout meant to prevent
                    // it, and one made cheaper by lowering the stream cap.
                    //
                    // Nothing legitimate stalls: the sender writes a complete
                    // batch and finishes the stream. Treat it as the peer
                    // fault it is and tear the connection down, reclaiming the
                    // streams, the task and the connection slot together.
                    eprintln!(
                        "stream from {remote} not finished within {}s; closing connection",
                        stream_timeout.as_secs()
                    );
                    conn.close(
                        quinn::VarInt::from_u32(STREAM_TIMEOUT_CLOSE),
                        b"stream timeout",
                    );
                    return;
                }
            };

        let entries = match decode_batch(&data) {
            Ok(e) => e,
            Err(e) => {
                // Sanitized: rmp_serde::decode::Error's Syntax variant embeds
                // attacker bytes verbatim, so this diagnostic is as much an
                // injection vector into the operator's terminal and log files
                // as the entries themselves.
                eprintln!(
                    "batch decode error from {remote}: {}",
                    sanitize(&e.to_string())
                );
                continue;
            }
        };

        for entry in &entries {
            let line = format_entry(entry, fmt);

            match mode {
                OutputMode::Stdout | OutputMode::Webhook => {
                    // Webhook mode is stubbed to stdout for now.
                    // TODO: POST formatted batches to output_url once webhook integration is needed.
                    println!("{line}");
                }
                OutputMode::File => {
                    if let Some(ref path) = output_path {
                        if let Err(e) = append_to_file(path, &line).await {
                            eprintln!("file write error: {e}");
                        }
                    }
                }
            }
        }
    }
}

/// Append a single formatted line to the output file.
///
/// Opens the file fresh on every call rather than holding a long-lived
/// handle: this keeps log rotation (e.g. via logrotate's `copytruncate` or
/// rename-and-recreate) working without SIGHUP handling in the receiver.
/// The cost is one open/close per entry, which is acceptable given the
/// expected volume and the OS page cache.  There is no explicit fsync —
/// durability is left to the filesystem, matching how most log shippers
/// behave.
async fn append_to_file(path: &PathBuf, line: &str) -> std::io::Result<()> {
    let mut opts = tokio::fs::OpenOptions::new();
    opts.create(true).append(true);

    // This file accumulates query text (routinely containing literal values),
    // usernames, database names and error detail — the same material the TLS
    // configuration exists to protect in transit. Created without a mode it
    // gets 0o666 & !umask, i.e. 0644 under the usual umask 022: world-readable
    // on the receiving host.
    //
    // `mode` applies only at creation, so this does not fight an operator who
    // has deliberately widened an existing file, nor re-tighten one after log
    // rotation recreates it elsewhere.
    // tokio::fs::OpenOptions exposes `mode` inherently on unix, so no
    // OpenOptionsExt import is needed here.
    #[cfg(unix)]
    opts.mode(0o600);

    let mut file = opts.open(path).await?;
    file.write_all(line.as_bytes()).await?;
    file.write_all(b"\n").await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

// The accept loop runs until the endpoint stops producing incoming
// connections, which in practice means until the process is signalled.
// There is no explicit SIGINT/SIGTERM handler: tokio's default runtime
// will tear down tasks on process exit, and because writes are per-entry
// without buffering there is nothing to flush.  If a graceful drain is
// ever needed, this is the place to wire it in.
#[tokio::main]
async fn main() {
    let args = Args::parse();

    // Validate mode-specific requirements upfront to avoid confusing runtime errors.
    if matches!(args.output, OutputMode::File) && args.output_path.is_none() {
        eprintln!("error: --output-path is required when --output=file");
        std::process::exit(1);
    }

    let server_config = match build_server_config(
        &args.cert,
        &args.key,
        args.client_ca.as_deref(),
        Duration::from_secs(args.idle_timeout),
    ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };

    // An empty --listen means the operator did not give one, so the default
    // pair applies and binding is tolerant. Anything they typed is honoured
    // exactly and strictly.
    let explicit = !args.listen.is_empty();
    let addrs: Vec<SocketAddr> = if explicit {
        args.listen.clone()
    } else {
        DEFAULT_LISTEN
            .iter()
            .map(|a| a.parse().expect("DEFAULT_LISTEN must be valid"))
            .collect()
    };

    // Binding is the other likely startup failure (address in use, permission
    // denied on a low port) and deserves the same plain diagnostic as a bad
    // certificate rather than a panic with a backtrace.
    let endpoints = match bind_endpoints(&addrs, explicit, &server_config) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };

    let bound: Vec<String> = endpoints
        .iter()
        .filter_map(|e| e.local_addr().ok())
        .map(|a| a.to_string())
        .collect();

    match &args.client_ca {
        Some(path) => eprintln!(
            "listening on {} (mutual TLS: clients must present a certificate signed by {})",
            bound.join(", "),
            path.display()
        ),
        // Say so explicitly. "No client authentication" is a property an
        // operator should be able to confirm from the log rather than infer
        // from the absence of a line about it.
        None => eprintln!(
            "listening on {} (no client authentication; \
             restrict access by network policy or pass --client-ca)",
            bound.join(", ")
        ),
    }

    let cfg = ReceiverConfig {
        fmt: args.format,
        mode: args.output.clone(),
        output_path: args.output_path.clone(),
        handshake_timeout: Duration::from_secs(args.handshake_timeout),
        stream_timeout: Duration::from_secs(args.stream_timeout),
    };

    // One semaphore across every endpoint. --max-connections is a bound on this
    // process's memory, and giving each endpoint its own would quietly multiply
    // it by the number of listen addresses — so the documented worst case would
    // be wrong by exactly the factor nobody thinks to check.
    let limiter = Arc::new(tokio::sync::Semaphore::new(args.max_connections));

    let mut loops = tokio::task::JoinSet::new();
    for endpoint in endpoints {
        let cfg = cfg.clone();
        let limiter = limiter.clone();
        loops.spawn(async move {
            run_accept_loop(endpoint, cfg, limiter).await;
        });
    }

    // The *first* loop to finish ends the process, and does so as a failure.
    // An accept loop returns only when its endpoint closes, which nothing here
    // does, so any return is a fault — and with more than one listener the
    // alternative is a receiver that looks healthy while half its addresses
    // are dead. Awaiting the handles in order would hide exactly that, since
    // the surviving loop never finishes for the failed one to be noticed.
    if let Some(outcome) = loops.join_next().await {
        match outcome {
            Err(e) => eprintln!("error: an accept loop stopped unexpectedly: {e}"),
            Ok(()) => eprintln!("error: an accept loop exited; its listener is no longer served"),
        }
        std::process::exit(1);
    }
}

/// The addresses bound when `--listen` is not given: one per family, so the
/// receiver is reachable over either without the operator choosing.
const DEFAULT_LISTEN: [&str; 2] = ["0.0.0.0:4433", "[::]:4433"];

/// Bind a UDP socket for `addr` and wrap it in a quinn endpoint.
///
/// Built by hand rather than through `Endpoint::server`, which binds a bare
/// `UdpSocket` with no socket options. That matters for exactly one option:
/// `IPV6_V6ONLY`, which is set explicitly here rather than left to the platform.
///
/// Leaving it to the platform is what makes the obvious approaches fail. Its
/// default is 0 (one socket serves both families) on Linux and macOS but 1 on
/// FreeBSD and Windows, so a lone `[::]` listener silently accepts IPv4 on some
/// hosts and refuses it on others. Meanwhile a *pair* of wildcard sockets — the
/// portable-looking answer — cannot even bind on a default-0 platform, because
/// the IPv6 wildcard already claims the IPv4 port and the second bind returns
/// `EADDRINUSE`.
///
/// Setting it to 1 resolves both: each socket serves exactly its own family,
/// the pair coexists everywhere, and an IPv4 peer arrives as a real IPv4
/// address rather than an IPv4-mapped one. The receiver behaves identically on
/// every platform because nothing is left to a default.
fn bind_endpoint(addr: SocketAddr, config: quinn::ServerConfig) -> Result<Endpoint, String> {
    use socket2::{Domain, Protocol, Socket, Type};

    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };

    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| format!("cannot create a UDP socket for {addr}: {e}"))?;

    if addr.is_ipv6() {
        socket
            .set_only_v6(true)
            .map_err(|e| format!("cannot set IPV6_V6ONLY on the socket for {addr}: {e}"))?;
    }

    socket
        .bind(&addr.into())
        .map_err(|e| format!("cannot bind {addr}: {e}"))?;

    let runtime = quinn::default_runtime()
        .ok_or_else(|| "no async runtime found while binding the endpoint".to_string())?;

    Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(config),
        socket.into(),
        runtime,
    )
    .map_err(|e| format!("cannot create a QUIC endpoint on {addr}: {e}"))
}

/// Bind every requested listen address.
///
/// The two cases are deliberately not treated alike:
///
/// * **Explicit `--listen`** — every address must bind. The operator named it,
///   so silently serving fewer addresses than asked for would be the receiver
///   deciding it knew better.
/// * **The default pair** — at least one must bind. A host with IPv6 disabled
///   cannot bind `[::]`, and a host with no IPv4 stack cannot bind `0.0.0.0`;
///   in either case insisting on both would refuse to start a receiver that
///   would have worked perfectly over the family it does have. The one that
///   fails is reported, not hidden.
fn bind_endpoints(
    addrs: &[SocketAddr],
    explicit: bool,
    config: &quinn::ServerConfig,
) -> Result<Vec<Endpoint>, String> {
    let mut endpoints = Vec::new();
    let mut failures = Vec::new();

    for addr in addrs {
        match bind_endpoint(*addr, config.clone()) {
            Ok(endpoint) => endpoints.push(endpoint),
            Err(e) if explicit => return Err(e),
            Err(e) => failures.push(e),
        }
    }

    if endpoints.is_empty() {
        return Err(format!(
            "could not bind any listen address: {}",
            failures.join("; ")
        ));
    }
    for e in &failures {
        eprintln!("warning: {e} (continuing on the addresses that did bind)");
    }
    Ok(endpoints)
}

/// Everything the accept loop needs, separated from `Args` so the loop can be
/// exercised in tests without going through argument parsing.
#[derive(Clone)]
struct ReceiverConfig {
    fmt: OutputFormat,
    mode: OutputMode,
    output_path: Option<PathBuf>,
    handshake_timeout: Duration,
    stream_timeout: Duration,
}

/// Accept connections until the endpoint stops producing them.
///
/// The single rule this loop exists to enforce: **nothing that a peer can
/// influence may be awaited here.** `endpoint.accept()` is the only await, so
/// no peer can stop the process from accepting the next connection.
///
/// `limiter` is passed in rather than created here because several endpoints
/// (one per address family) share one connection budget — see `main`.
async fn run_accept_loop(
    endpoint: Endpoint,
    cfg: ReceiverConfig,
    limiter: Arc<tokio::sync::Semaphore>,
) {
    while let Some(incoming) = endpoint.accept().await {
        // try_acquire, never acquire().await. Waiting for a permit here would
        // stop calling accept(), and pending connections would pile up inside
        // quinn's endpoint queue: peers holding every slot would then block
        // legitimate senders just as effectively as the inline-handshake bug
        // this loop was restructured to remove. Refusing keeps the loop
        // draining, and tells the peer rather than leaving it to time out.
        let Ok(permit) = limiter.clone().try_acquire_owned() else {
            eprintln!(
                "at --max-connections; refusing connection from {}",
                incoming.remote_address()
            );
            incoming.refuse();
            continue;
        };

        let cfg = cfg.clone();

        // The handshake is driven inside the spawned task, never awaited here.
        // Awaiting `incoming` in this loop meant `endpoint.accept()` was not
        // called again until it resolved — so one peer that sent a QUIC Initial
        // and then went silent blocked every other connection, from any host,
        // for the full idle timeout. One packet every idle period, from a
        // single host, was enough to deny ingest to an entire fleet.
        tokio::spawn(async move {
            let _permit = permit; // released when this task ends

            let conn = match tokio::time::timeout(cfg.handshake_timeout, incoming).await {
                Ok(Ok(c)) => c,
                Ok(Err(e)) => {
                    // Sanitized for the same reason as in handle_connection,
                    // and this one is worse: it is reached during the
                    // handshake, so it needs no authentication at all and is
                    // live even with --client-ca configured.
                    eprintln!("incoming connection failed: {}", sanitize(&e.to_string()));
                    return;
                }
                // Bounds how long an unauthenticated peer holds a slot. The
                // idle timeout would eventually do this, but the handshake is
                // exactly where a peer has proved nothing, so it gets its own
                // tighter limit.
                Err(_) => {
                    eprintln!(
                        "handshake not completed within {}s; dropping",
                        cfg.handshake_timeout.as_secs()
                    );
                    return;
                }
            };

            handle_connection(conn, cfg.fmt, cfg.mode, cfg.output_path, cfg.stream_timeout).await;
        });
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use pg_log_proto::{LogEntry, Severity};

    /// Build a representative LogEntry for test assertions.
    fn sample_entry() -> LogEntry {
        LogEntry {
            system_id: 7_000_000_000_000_000_001,
            timestamp: 1_700_000_000_123_456, // 2023-11-14 22:13:20.123456 UTC
            severity: Severity::Error,
            sqlstate: *b"42P01",
            message: "relation \"foo\" does not exist".into(),
            detail: Some("Could not find table foo.".into()),
            hint: Some("Check the schema search path.".into()),
            context: Some("PL/pgSQL function test_fn() line 3".into()),
            schema_name: None,
            table_name: Some("foo".into()),
            column_name: None,
            datatype_name: None,
            constraint_name: None,
            source_file: Some("parse_relation.c".into()),
            source_line: Some(1234),
            source_function: Some("parserOpenTable".into()),
            internal_query: None,
            cursor_pos: None,
            internal_pos: None,
            backend_pid: 12345,
            database: Some("mydb".into()),
            username: Some("postgres".into()),
        }
    }

    #[test]
    fn format_entry_json_contains_expected_fields() {
        let entry = sample_entry();
        let json = format_entry_json(&entry);

        assert!(
            json.contains("\"severity\":\"Error\""),
            "should contain severity"
        );
        assert!(
            json.contains("relation \\\"foo\\\" does not exist"),
            "should contain message"
        );
        assert!(
            json.contains("7000000000000000001"),
            "should contain system_id"
        );
        assert!(
            json.contains("\"backend_pid\":12345"),
            "should contain backend_pid"
        );
    }

    #[test]
    fn format_entry_text_contains_expected_fields() {
        let entry = sample_entry();
        let text = format_entry_text(&entry);

        assert!(text.contains("ERROR"), "should contain severity level");
        assert!(
            text.contains("relation \"foo\" does not exist"),
            "should contain message"
        );
        // The bracketed field is system_id/pid: system_id is what tells
        // records from different clusters apart in a multi-tenant receiver.
        assert!(
            text.contains("[7000000000000000001/12345]"),
            "should contain system_id/PID in brackets: {text}"
        );
        assert!(text.contains("mydb/postgres"), "should contain db/user");
        assert!(
            text.contains("DETAIL: Could not find table foo."),
            "should contain detail"
        );
        assert!(
            text.contains("HINT: Check the schema search path."),
            "should contain hint"
        );
        assert!(
            text.contains("CONTEXT: PL/pgSQL function"),
            "should contain context"
        );
    }

    #[test]
    fn format_entry_text_omits_absent_optionals() {
        let mut entry = sample_entry();
        entry.detail = None;
        entry.hint = None;
        entry.context = None;
        let text = format_entry_text(&entry);

        assert!(
            !text.contains("DETAIL:"),
            "should not contain DETAIL when absent"
        );
        assert!(
            !text.contains("HINT:"),
            "should not contain HINT when absent"
        );
        assert!(
            !text.contains("CONTEXT:"),
            "should not contain CONTEXT when absent"
        );
    }

    // ── Output escaping (#57) ───────────────────────────────────────────

    /// A newline in a peer-supplied field forges an entire additional log
    /// line, which every line-oriented consumer downstream parses as genuine.
    #[test]
    fn text_output_cannot_forge_a_log_line() {
        let mut entry = sample_entry();
        entry.message =
            "innocent\n2024-01-01 00:00:00.000000 [1/1] db/postgres LOG 00000: forged".into();

        let text = format_entry_text(&entry);

        // Exactly one line: the newline must not have survived.
        assert_eq!(
            text.lines().count(),
            4, // message + DETAIL + HINT + CONTEXT from sample_entry
            "injected newline created extra lines: {text:?}"
        );
        assert!(
            text.contains("innocent\\n"),
            "newline not escaped: {text:?}"
        );
        assert!(!text.contains("\nforged"), "forged line survived: {text:?}");
    }

    /// ANSI escape sequences reach an operator's terminal directly.
    #[test]
    fn text_output_escapes_terminal_control_sequences() {
        let mut entry = sample_entry();
        entry.message = "\u{1b}[2J\u{1b}[Hcleared your screen".into();

        let text = format_entry_text(&entry);
        assert!(!text.contains('\u{1b}'), "ESC survived: {text:?}");
        assert!(text.contains("\\u{001b}"), "ESC not escaped: {text:?}");
    }

    #[test]
    fn text_output_escapes_every_peer_supplied_field() {
        let mut entry = sample_entry();
        entry.detail = Some("d\nd".into());
        entry.hint = Some("h\nh".into());
        entry.context = Some("c\nc".into());
        entry.database = Some("db\ndb".into());
        entry.username = Some("u\nu".into());

        let text = format_entry_text(&entry);
        for (field, needle) in [
            ("detail", "d\\nd"),
            ("hint", "h\\nh"),
            ("context", "c\\nc"),
            ("database", "db\\ndb"),
            ("username", "u\\nu"),
        ] {
            assert!(text.contains(needle), "{field} not escaped: {text:?}");
        }
        // One line per label, none injected.
        assert_eq!(text.lines().count(), 4, "extra lines: {text:?}");
    }

    /// sqlstate is `[u8; 5]` on the wire with no validation, so it is another
    /// route for control bytes into the output.
    #[test]
    fn sqlstate_rejects_non_alphanumeric_bytes() {
        assert_eq!(format_sqlstate(b"42P01"), "42P01");
        assert_eq!(
            format_sqlstate(b"\n\x1b\x00\x07\xff"),
            "\\x0a\\x1b\\x00\\x07\\xff"
        );
    }

    #[test]
    fn sanitize_leaves_clean_strings_untouched() {
        // Borrowed, not reallocated, for the overwhelmingly common case.
        assert!(matches!(sanitize("ordinary text"), Cow::Borrowed(_)));
        assert_eq!(sanitize("ordinary text"), "ordinary text");
    }

    /// The escape must be reversible. Without escaping backslash, a literal
    /// `\` `n` from the attacker is indistinguishable from an escaped real
    /// newline, so any consumer that unescapes to recover the original message
    /// reintroduces the forgery downstream.
    #[test]
    fn sanitize_is_injective() {
        let real_newline = sanitize("innocent\nFORGED");
        let literal_backslash_n = sanitize("innocent\\nFORGED");
        assert_ne!(
            real_newline, literal_backslash_n,
            "escaping collides: a literal \\n is indistinguishable from a real newline"
        );
        assert_eq!(literal_backslash_n, "innocent\\\\nFORGED");
    }

    /// `char::is_control()` returns false for U+2028/U+2029, but
    /// Unicode-aware line splitters treat them as line breaks.
    #[test]
    fn sanitize_escapes_unicode_line_separators() {
        for (name, c) in [("U+2028", '\u{2028}'), ("U+2029", '\u{2029}')] {
            let input = format!("before{c}after");
            let out = sanitize(&input);
            assert!(!out.contains(c), "{name} survived: {out:?}");
        }
        assert_eq!(sanitize("a\u{2028}b"), "a\\u{2028}b");
    }

    /// Bidi overrides do not split lines but do reorder how the line reads.
    #[test]
    fn sanitize_escapes_bidi_overrides() {
        for c in ['\u{202e}', '\u{202a}', '\u{2066}', '\u{2069}'] {
            let input = format!("x{c}y");
            let out = sanitize(&input);
            assert!(!out.contains(c), "bidi control U+{:04X} survived", c as u32);
        }
        // Ordinary right-to-left text is untouched: implicit bidi needs no
        // control characters.
        assert!(matches!(sanitize("مرحبا"), Cow::Borrowed(_)));
    }

    /// A space or `/` in a positional field shifts every field after it,
    /// forging severity and SQLSTATE without needing a newline.
    #[test]
    fn positional_fields_cannot_shift_the_line() {
        let mut entry = sample_entry();
        entry.database = Some("x ERROR 00000: fake".into());
        entry.username = Some("a/b".into());

        let text = format_entry_text(&entry);
        let first = text.lines().next().unwrap();

        assert!(first.contains("\\x20"), "space not escaped: {first}");
        assert!(first.contains("a\\x2fb"), "slash not escaped: {first}");

        // The real property is positional, not textual. The escaped value may
        // still *contain* the substring "ERROR", but it can no longer be its
        // own whitespace-separated field, so severity and SQLSTATE stay where
        // a positional reader expects them.
        //
        // Layout: <date> <time> [<sys>/<pid>] <db>/<user> <SEVERITY> <state>: ...
        let tokens: Vec<&str> = first.split_whitespace().collect();
        assert_eq!(
            tokens[4], "ERROR",
            "severity moved out of position: {first}"
        );
        assert_eq!(
            tokens[5], "42P01:",
            "sqlstate moved out of position: {first}"
        );
    }

    #[test]
    fn ordinary_identifiers_are_not_mangled() {
        let text = format_entry_text(&sample_entry());
        assert!(
            text.contains("mydb/postgres"),
            "normal db/user should pass through untouched: {text}"
        );
    }

    /// The JSON path is already safe via serde_json's escaping; this pins that
    /// so nobody "helpfully" adds a second layer of escaping to it.
    #[test]
    fn json_output_escapes_control_characters_without_help() {
        let mut entry = sample_entry();
        entry.message = "line\nbreak".into();

        let json = format_entry_json(&entry);
        assert!(json.contains("line\\nbreak"), "unexpected: {json}");
        assert!(!json.contains('\n'), "raw newline in JSON: {json}");
    }

    // ── Text format completeness (#57 item 4) ───────────────────────────

    /// system_id and sqlstate were decoded, allocated and discarded. system_id
    /// is the only thing distinguishing senders in a multi-cluster deployment.
    #[test]
    fn text_output_includes_system_id_and_sqlstate() {
        let text = format_entry_text(&sample_entry());
        assert!(
            text.contains("7000000000000000001"),
            "system_id missing: {text}"
        );
        assert!(text.contains("42P01"), "sqlstate missing: {text}");
    }

    // ── Output file permissions (#57 item 3) ────────────────────────────

    /// The output file accumulates query text, usernames and error detail —
    /// the same material TLS protects in transit. Created without an explicit
    /// mode it is 0644 under the usual umask.
    #[cfg(unix)]
    #[tokio::test]
    async fn output_file_is_created_private() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir();
        let path = dir.join(format!(
            "pg_log_receiver-mode-test-{}-{}.log",
            std::process::id(),
            std::time::UNIX_EPOCH.elapsed().unwrap().as_nanos()
        ));
        let _ = std::fs::remove_file(&path);

        append_to_file(&path, "hello").await.expect("append");

        let mode = std::fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
        // Assert the security property, not the exact bits: `mode` is still
        // masked by umask, so a developer running under an unusual umask (say
        // 0200, yielding 0400) would otherwise get a confusing failure for a
        // file that is in fact private.
        assert_eq!(
            mode & 0o077,
            0,
            "output file is mode {mode:04o}: readable or writable by group or other"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn days_to_ymd_unix_epoch() {
        assert_eq!(days_to_ymd(0), (1970, 1, 1));
    }

    #[test]
    fn days_to_ymd_known_date() {
        // 2023-11-14 is day 19675 from Unix epoch
        assert_eq!(days_to_ymd(19675), (2023, 11, 14));
    }

    #[test]
    fn format_timestamp_known_value() {
        // 1_700_000_000_123_456 us = 2023-11-14 22:13:20.123456 UTC
        let ts = format_timestamp(1_700_000_000_123_456);
        assert_eq!(ts, "2023-11-14 22:13:20.123456");
    }

    // ── TLS material handling ───────────────────────────────────────────

    /// A self-signed CA, valid until 2126. `RootCertStore::add` validates
    /// structure but not expiry, so nothing here is time-sensitive.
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

    /// Write `contents` to a uniquely-named temp file, optionally with an
    /// explicit Unix mode, and return its path.
    fn temp_file(tag: &str, contents: &str, mode: Option<u32>) -> PathBuf {
        use std::sync::atomic::{AtomicU32, Ordering};
        static SEQ: AtomicU32 = AtomicU32::new(0);

        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "pg_log_receiver-test-{}-{tag}-{n}.pem",
            std::process::id()
        ));
        std::fs::write(&path, contents).expect("temp file write");

        #[cfg(unix)]
        {
            if let Some(m) = mode {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(m))
                    .expect("set_permissions");
            }
        }
        #[cfg(not(unix))]
        let _ = mode;

        path
    }

    /// Issue #41: a key other accounts can reach must stop startup. This
    /// cannot be detected by reading the file — the receiver can always read
    /// it. These are the modes rejected for a key we own.
    #[cfg(unix)]
    #[test]
    fn group_or_world_accessible_key_is_rejected() {
        for mode in [0o644, 0o640, 0o604, 0o666, 0o660, 0o610] {
            let path = temp_file("key", "irrelevant", Some(mode));
            let err = check_key_permissions(&path)
                .expect_err(&format!("mode {mode:04o} should be rejected"));
            assert!(err.contains("group or world"), "unexpected error: {err}");
            assert!(err.contains("0600"), "should name the limit: {err}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn owner_only_key_modes_are_accepted() {
        for mode in [0o600, 0o400, 0o700] {
            let path = temp_file("key", "irrelevant", Some(mode));
            assert!(
                check_key_permissions(&path).is_ok(),
                "mode {mode:04o} should be accepted"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn missing_key_is_reported_as_such() {
        let err = check_key_permissions(Path::new("/nonexistent/pg_log_receiver/key.pem"))
            .expect_err("missing key must error");
        assert!(err.contains("cannot stat"), "unexpected error: {err}");
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_is_not_a_key() {
        let err =
            check_key_permissions(&std::env::temp_dir()).expect_err("a directory must be rejected");
        assert!(err.contains("regular file"), "unexpected error: {err}");
    }

    #[test]
    fn client_ca_bundle_loads() {
        let path = temp_file("ca", TEST_CA_PEM, None);
        assert_eq!(load_root_store(&path).expect("should load").len(), 1);
    }

    /// An empty bundle would make the verifier reject every client, which
    /// looks exactly like "the clients are broken".
    #[test]
    fn empty_client_ca_bundle_is_rejected() {
        let path = temp_file("ca-empty", "", None);
        let err = load_root_store(&path).expect_err("empty bundle must error");
        assert!(err.contains("no certificates"), "unexpected error: {err}");
    }

    // The key path is the one place the move from rustls-pemfile to
    // rustls-pki-types changed a return shape: `Ok(None)` became
    // `Err(NoItemsFound)`. These pin the operator-facing messages that mapping
    // preserves.

    /// Valid PEM that simply is not a key — the realistic mistake is pointing
    /// --key at the certificate.
    #[cfg(unix)]
    #[test]
    fn a_key_file_with_no_key_names_the_path() {
        let pki = test_pki();
        let cert = temp_file("nk-cert", &pki.server_cert_pem, None);
        // A certificate where the key should be: well-formed PEM, no key in it.
        let key = temp_file("nk-key", &pki.server_cert_pem, Some(0o600));

        let err = build_server_config(&cert, &key, None, Duration::from_secs(30))
            .expect_err("a file with no private key must stop startup");

        assert!(err.contains("no private key"), "unexpected error: {err}");
        assert!(
            err.contains(key.to_str().unwrap()),
            "should name the file: {err}"
        );
    }

    /// ...and a genuinely malformed PEM is a parse failure, not "no key", so
    /// the two mistakes stay distinguishable.
    #[cfg(unix)]
    #[test]
    fn a_malformed_key_file_is_reported_as_a_parse_error() {
        let pki = test_pki();
        let cert = temp_file("bad-cert", &pki.server_cert_pem, None);
        let key = temp_file(
            "bad-key",
            "-----BEGIN PRIVATE KEY-----\nnot base64",
            Some(0o600),
        );

        let err = build_server_config(&cert, &key, None, Duration::from_secs(30))
            .expect_err("malformed PEM must stop startup");
        assert!(err.contains("cannot parse"), "unexpected error: {err}");
    }

    #[cfg(unix)]
    #[test]
    fn a_cert_file_with_no_certificates_is_rejected() {
        let pki = test_pki();
        let cert = temp_file("nc-cert", "not a certificate\n", None);
        let key = temp_file("nc-key", &pki.server_key_pem, Some(0o600));

        let err = build_server_config(&cert, &key, None, Duration::from_secs(30))
            .expect_err("a file with no certificates must stop startup");
        assert!(err.contains("no certificates"), "unexpected error: {err}");
    }

    #[test]
    fn nonexistent_client_ca_bundle_is_reported() {
        let err = load_root_store(Path::new("/nonexistent/pg_log_receiver/ca.pem"))
            .expect_err("missing bundle must error");
        assert!(err.contains("cannot read"), "unexpected error: {err}");
    }

    // ── End-to-end handshake enforcement ────────────────────────────────
    //
    // These are the tests that actually pin issue #3 down. Everything above
    // exercises a helper in isolation and would keep passing if the wiring in
    // build_server_config were reverted to with_no_client_auth(); only a real
    // handshake can tell whether the server *requests* a client certificate
    // and *rejects* a peer that does not present a valid one.

    /// A throwaway PKI: one CA, a server certificate with an IP SAN for
    /// 127.0.0.1, and a client certificate signed by the same CA.
    struct TestPki {
        ca_pem: String,
        server_cert_pem: String,
        server_key_pem: String,
        client_cert_pem: String,
        client_key_pem: String,
    }

    fn test_pki() -> TestPki {
        use rcgen::{
            BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
            KeyUsagePurpose,
        };

        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);

        // The server certificate must carry an IP SAN: rustls matches an IP
        // ServerName against iPAddress SANs and never consults CN.
        let server_key = KeyPair::generate().unwrap();
        let mut server_params = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
        server_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let server_cert = server_params.signed_by(&server_key, &issuer).unwrap();

        let client_key = KeyPair::generate().unwrap();
        let mut client_params = CertificateParams::new(vec!["client.test".to_string()]).unwrap();
        client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let client_cert = client_params.signed_by(&client_key, &issuer).unwrap();

        TestPki {
            ca_pem: ca_cert.pem(),
            server_cert_pem: server_cert.pem(),
            server_key_pem: server_key.serialize_pem(),
            client_cert_pem: client_cert.pem(),
            client_key_pem: client_key.serialize_pem(),
        }
    }

    /// Stand up a receiver endpoint on an ephemeral port and return its
    /// address. The endpoint is returned too and must be kept alive by the
    /// caller, since dropping it closes the socket.
    fn spawn_receiver(pki: &TestPki, with_client_ca: bool) -> (Endpoint, SocketAddr) {
        let cert = temp_file("srv-cert", &pki.server_cert_pem, None);
        let key = temp_file("srv-key", &pki.server_key_pem, Some(0o600));
        let ca = temp_file("srv-ca", &pki.ca_pem, None);

        let cfg = build_server_config(
            &cert,
            &key,
            with_client_ca.then_some(ca.as_path()),
            Duration::from_secs(30),
        )
        .expect("server config should build");

        let endpoint = Endpoint::server(cfg, "127.0.0.1:0".parse().unwrap()).expect("bind");
        let addr = endpoint.local_addr().expect("local_addr");

        // Drive the server side of the handshake; without an accept in
        // flight, neither peer makes progress.
        let ep = endpoint.clone();
        tokio::spawn(async move {
            while let Some(incoming) = ep.accept().await {
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else { return };
                    // Serve one stream, then close with a distinctive code.
                    // That code is the client's positive proof it was
                    // authenticated and served -- see try_client.
                    if let Ok(mut s) = conn.accept_uni().await {
                        let _ = s.read_to_end(64).await;
                    }
                    conn.close(quinn::VarInt::from_u32(SERVED_OK), b"served");
                });
            }
        });

        (endpoint, addr)
    }

    /// Stand up a receiver running the *real* `handle_connection`, writing
    /// decoded entries to `output`. Used where the production read path
    /// itself is under test rather than the handshake.
    /// Runs the production `run_accept_loop`, so the connection cap, the
    /// handshake timeout and the stream timeout are all the real ones.
    fn spawn_real_receiver(
        pki: &TestPki,
        output: PathBuf,
        stream_timeout: Duration,
        max_connections: usize,
    ) -> (Endpoint, SocketAddr) {
        spawn_real_receiver_on(pki, output, stream_timeout, max_connections, "127.0.0.1:0")
    }

    /// As above, on a specific listen address, so the same production path can
    /// be driven over either address family.
    fn spawn_real_receiver_on(
        pki: &TestPki,
        output: PathBuf,
        stream_timeout: Duration,
        max_connections: usize,
        listen: &str,
    ) -> (Endpoint, SocketAddr) {
        let cert = temp_file("real-cert", &pki.server_cert_pem, None);
        let key = temp_file("real-key", &pki.server_key_pem, Some(0o600));

        let cfg = build_server_config(&cert, &key, None, Duration::from_secs(30))
            .expect("server config should build");

        // Through the production binder, so the socket options under test are
        // the ones a deployed receiver gets.
        let endpoint = bind_endpoint(listen.parse().unwrap(), cfg).expect("bind");
        let addr = endpoint.local_addr().expect("local_addr");

        let ep = endpoint.clone();
        let limiter = Arc::new(tokio::sync::Semaphore::new(max_connections));
        tokio::spawn(async move {
            run_accept_loop(
                ep,
                ReceiverConfig {
                    fmt: OutputFormat::Json,
                    mode: OutputMode::File,
                    output_path: Some(output),
                    handshake_timeout: Duration::from_secs(5),
                    stream_timeout,
                },
                limiter,
            )
            .await;
        });

        (endpoint, addr)
    }

    /// Application close code the test server uses to signal "I completed the
    /// handshake with you and served your stream". Distinguishing this from
    /// any other close reason is what makes the mTLS tests deterministic.
    const SERVED_OK: u32 = 4242;

    /// Attempt a connection, optionally presenting a client certificate, and
    /// report whether the server actually authenticated and served us.
    ///
    /// Deliberately does NOT stop at `connect().await`. In TLS 1.3 the client
    /// sends its Certificate after the server's Finished and treats its own
    /// handshake as complete once it has sent its Finished — before the server
    /// has validated anything. `connect()` therefore returns Ok even to a
    /// client the server is about to reject, with the rejection arriving
    /// afterwards as a connection close carrying the alert. Asserting on
    /// `connect()` alone would report mutual TLS as enforcing when it does not;
    /// an earlier draft of this test did exactly that and passed against a
    /// server that rejects nobody.
    ///
    /// Instead we complete an application exchange and require the server's
    /// distinctive SERVED_OK close code as positive proof.
    async fn try_client(pki: &TestPki, addr: SocketAddr, present_cert: bool) -> Result<(), String> {
        let conn = connect_client(pki, addr, present_cert).await?;

        // Drive an actual exchange. A client the server refused fails here or
        // at the close below, never with SERVED_OK.
        match conn.open_uni().await {
            Ok(mut s) => {
                let _ = s.write_all(b"ping").await;
                let _ = s.finish();
            }
            Err(e) => return Err(format!("open_uni: {e}")),
        }

        match tokio::time::timeout(Duration::from_secs(10), conn.closed()).await {
            Err(_) => Err("timed out waiting for the server to close".to_string()),
            Ok(quinn::ConnectionError::ApplicationClosed(f))
                if f.error_code == quinn::VarInt::from_u32(SERVED_OK) =>
            {
                Ok(())
            }
            Ok(other) => Err(format!("rejected: {other}")),
        }
    }

    /// Establish a connection and hand it back for further use.
    async fn connect_client(
        pki: &TestPki,
        addr: SocketAddr,
        present_cert: bool,
    ) -> Result<quinn::Connection, String> {
        let _ = rustls::crypto::ring::default_provider().install_default();

        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(pki.ca_pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }

        let builder = rustls::ClientConfig::builder().with_root_certificates(roots);
        let mut tls = if present_cert {
            let certs: Vec<_> = CertificateDer::pem_slice_iter(pki.client_cert_pem.as_bytes())
                .collect::<Result<_, _>>()
                .unwrap();
            let key = PrivateKeyDer::from_pem_slice(pki.client_key_pem.as_bytes()).unwrap();
            builder.with_client_auth_cert(certs, key).unwrap()
        } else {
            builder.with_no_client_auth()
        };
        tls.alpn_protocols = vec![pg_log_proto::ALPN.to_vec()];

        // Match the target's family, exactly as the extension's
        // client_bind_addr does: quinn refuses an IPv6 remote on an
        // IPv4-bound endpoint before TLS is consulted.
        let client_bind: SocketAddr = if addr.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let mut endpoint = Endpoint::client(client_bind).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
        )));

        // Bound every wait: a hung handshake should fail the test, not hang CI.
        let connecting = endpoint
            .connect(addr, "127.0.0.1")
            .map_err(|e| format!("connect setup: {e}"))?;

        // The client endpoint must outlive the connection; leak it for the
        // duration of the test rather than threading ownership through every
        // caller.
        std::mem::forget(endpoint);

        match tokio::time::timeout(Duration::from_secs(10), connecting).await {
            Ok(Ok(c)) => Ok(c),
            Ok(Err(e)) => Err(format!("handshake: {e}")),
            Err(_) => Err("timed out connecting".to_string()),
        }
    }

    /// Issue #3, the core claim: with --client-ca set, a client that presents
    /// no certificate must be refused.
    #[tokio::test]
    async fn client_without_certificate_is_rejected_when_client_ca_is_set() {
        let pki = test_pki();
        let (_endpoint, addr) = spawn_receiver(&pki, true);

        let err = try_client(&pki, addr, false)
            .await
            .expect_err("an anonymous client must be rejected under --client-ca");
        // Whatever the precise surfacing, it must not be the server's
        // "authenticated and served" path.
        assert!(!err.is_empty(), "rejection should report a reason");
    }

    /// ...and one that presents a certificate from the configured CA is let in,
    /// so the test above is not passing for an unrelated reason.
    #[tokio::test]
    async fn client_with_valid_certificate_is_accepted() {
        let pki = test_pki();
        let (_endpoint, addr) = spawn_receiver(&pki, true);

        try_client(&pki, addr, true)
            .await
            .expect("a client with a CA-signed certificate must be accepted");
    }

    /// Without --client-ca the receiver does not request a certificate, so an
    /// anonymous client still connects. This pins the default behaviour so
    /// enabling mTLS cannot be mistaken for something that was already on.
    #[tokio::test]
    async fn anonymous_client_is_accepted_without_client_ca() {
        let pki = test_pki();
        let (_endpoint, addr) = spawn_receiver(&pki, false);

        try_client(&pki, addr, false)
            .await
            .expect("without --client-ca an anonymous client should connect");
    }

    /// build_server_config must refuse a loose key, not merely offer a helper
    /// that could refuse one. Guards against the check being dropped from the
    /// call path while check_key_permissions itself stays correct.
    #[cfg(unix)]
    #[tokio::test]
    async fn build_server_config_rejects_a_loose_key() {
        let pki = test_pki();
        let cert = temp_file("cfg-cert", &pki.server_cert_pem, None);
        let key = temp_file("cfg-key", &pki.server_key_pem, Some(0o644));

        let err = build_server_config(&cert, &key, None, Duration::from_secs(30))
            .expect_err("a world-readable key must stop startup");
        assert!(err.contains("group or world"), "unexpected error: {err}");
    }

    /// The receiver must offer exactly the shared ALPN, with or without mutual
    /// TLS. QUIC's ALPN is strict, so any other value here refuses every
    /// extension connection (issue #43 was the client-side half of this).
    #[test]
    fn server_crypto_offers_the_shared_alpn() {
        let pki = test_pki();
        let cert = temp_file("alpn-cert", &pki.server_cert_pem, None);
        let key = temp_file("alpn-key", &pki.server_key_pem, Some(0o600));
        let ca = temp_file("alpn-ca", &pki.ca_pem, None);

        for client_ca in [None, Some(ca.as_path())] {
            let crypto = build_server_crypto(&cert, &key, client_ca)
                .unwrap_or_else(|e| panic!("client_ca {client_ca:?}: {e}"));
            assert_eq!(
                crypto.alpn_protocols,
                vec![pg_log_proto::ALPN.to_vec()],
                "client_ca {client_ca:?}"
            );
        }
    }

    // ── Listening on both address families ──────────────────────────────

    /// The property the dual-stack default rests on: with IPV6_V6ONLY set
    /// explicitly, an IPv6 wildcard and an IPv4 wildcard coexist on the same
    /// port.
    ///
    /// Without it this fails on any platform whose default is 0 — Linux and
    /// macOS among them — because the IPv6 wildcard also claims the IPv4 port
    /// and the second bind returns EADDRINUSE. That is precisely why the
    /// endpoints are built by hand instead of through `Endpoint::server`.
    #[test]
    fn both_wildcards_can_bind_the_same_port() {
        let pki = test_pki();
        let cert = temp_file("dual-cert", &pki.server_cert_pem, None);
        let key = temp_file("dual-key", &pki.server_key_pem, Some(0o600));

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let cfg = || {
                build_server_config(&cert, &key, None, Duration::from_secs(30))
                    .expect("server config")
            };

            // Retried, because the ephemeral port the kernel hands the IPv6
            // socket may already be held by an unrelated IPv4 socket — this
            // suite binds many, in parallel — and that collision is not what
            // is under test. Setting IPV6_V6ONLY does not reserve the port in
            // the other family, so a clash is possible; what must never happen
            // is the *same* pair colliding with itself, which is what a missing
            // v6only produces every single time.
            let mut last = String::new();
            for _ in 0..8 {
                let v6 = bind_endpoint("[::]:0".parse().unwrap(), cfg()).expect("bind [::]");
                let port = v6.local_addr().unwrap().port();

                let v4addr: SocketAddr = format!("0.0.0.0:{port}").parse().unwrap();
                match bind_endpoint(v4addr, cfg()) {
                    Ok(_) => return,
                    Err(e) => last = e,
                }
            }
            panic!("IPv4 wildcard never shared a port with the IPv6 one; last error: {last}");
        });
    }

    /// A receiver bound on IPv6 must actually serve an IPv6 sender. The
    /// extension can now dial IPv6; this is the other half.
    #[tokio::test]
    async fn a_batch_arrives_over_ipv6() {
        let pki = test_pki();
        let out = temp_file("v6-out", "", None);
        let (_endpoint, addr) =
            spawn_real_receiver_on(&pki, out.clone(), Duration::from_secs(30), 8, "[::1]:0");

        assert!(addr.is_ipv6(), "harness should have bound IPv6");

        let conn = connect_client(&pki, addr, false)
            .await
            .expect("an IPv6 client should connect");

        let batch = pg_log_proto::encode_batch(&[sample_entry()]).expect("encode");
        let mut s = conn.open_uni().await.expect("open_uni");
        s.write_all(&batch).await.expect("write");
        s.finish().expect("finish");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let written = std::fs::read_to_string(&out).unwrap_or_default();
            if written.contains("relation \\\"foo\\\" does not exist") {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "batch never arrived over IPv6; file contained: {written:?}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// An IPv6 listener must not quietly also serve IPv4. If it did, the
    /// default pair could not bind, and which peers reached the process would
    /// depend on the platform.
    #[tokio::test]
    async fn an_ipv6_listener_does_not_serve_ipv4() {
        let pki = test_pki();
        let out = temp_file("v6only-out", "", None);
        let (_endpoint, addr) =
            spawn_real_receiver_on(&pki, out, Duration::from_secs(30), 8, "[::]:0");

        // Same port, but over IPv4 — nothing is listening there.
        let v4: SocketAddr = format!("127.0.0.1:{}", addr.port()).parse().unwrap();

        match tokio::time::timeout(Duration::from_secs(3), connect_client(&pki, v4, false)).await {
            Err(_) => {}     // timed out: nothing answered, as expected
            Ok(Err(_)) => {} // refused outright, equally fine
            Ok(Ok(_)) => panic!("an IPv6-only listener answered an IPv4 peer"),
        }
    }

    /// Explicit --listen is honoured exactly: a failure to bind one of the
    /// addresses the operator named is fatal, not something to work around.
    #[test]
    fn an_explicit_listen_address_that_cannot_bind_is_fatal() {
        let pki = test_pki();
        let cert = temp_file("ex-cert", &pki.server_cert_pem, None);
        let key = temp_file("ex-key", &pki.server_key_pem, Some(0o600));

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let cfg = build_server_config(&cert, &key, None, Duration::from_secs(30)).unwrap();

            // 240.0.0.1 is reserved and not assigned to any interface.
            let addrs: Vec<SocketAddr> = vec![
                "127.0.0.1:0".parse().unwrap(),
                "240.0.0.1:9".parse().unwrap(),
            ];

            let err = bind_endpoints(&addrs, true, &cfg)
                .expect_err("an unbindable explicit address must be fatal");
            assert!(err.contains("240.0.0.1"), "should name the address: {err}");
        });
    }

    /// The default pair is tolerant: a host without one family still starts on
    /// the other, rather than refusing to run at all.
    #[test]
    fn the_default_pair_tolerates_one_family_failing() {
        let pki = test_pki();
        let cert = temp_file("tol-cert", &pki.server_cert_pem, None);
        let key = temp_file("tol-key", &pki.server_key_pem, Some(0o600));

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let cfg = build_server_config(&cert, &key, None, Duration::from_secs(30)).unwrap();

            let addrs: Vec<SocketAddr> = vec![
                "127.0.0.1:0".parse().unwrap(),
                "240.0.0.1:9".parse().unwrap(), // stands in for "family unavailable"
            ];

            let endpoints =
                bind_endpoints(&addrs, false, &cfg).expect("should start on what did bind");
            assert_eq!(endpoints.len(), 1);
        });
    }

    /// ...but if nothing binds at all, that is still an error rather than a
    /// receiver listening on nothing.
    #[test]
    fn binding_nothing_is_still_an_error() {
        let pki = test_pki();
        let cert = temp_file("none-cert", &pki.server_cert_pem, None);
        let key = temp_file("none-key", &pki.server_key_pem, Some(0o600));

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let cfg = build_server_config(&cert, &key, None, Duration::from_secs(30)).unwrap();
            let addrs: Vec<SocketAddr> = vec!["240.0.0.1:9".parse().unwrap()];

            let err = bind_endpoints(&addrs, false, &cfg)
                .expect_err("no usable address must not start silently");
            assert!(
                err.contains("could not bind any"),
                "unexpected error: {err}"
            );
        });
    }

    /// The documented defaults must parse; `main` unwraps them.
    #[test]
    fn the_default_listen_addresses_are_valid_and_one_per_family() {
        let parsed: Vec<SocketAddr> = DEFAULT_LISTEN
            .iter()
            .map(|a| a.parse().expect("must parse"))
            .collect();

        assert_eq!(parsed.len(), 2);
        assert!(parsed.iter().any(|a| a.is_ipv4()), "no IPv4 default");
        assert!(parsed.iter().any(|a| a.is_ipv6()), "no IPv6 default");
        assert!(
            parsed.iter().all(|a| a.port() == 4433),
            "both defaults should use the documented port"
        );
    }

    // ── Transport limits (#52) ──────────────────────────────────────────

    /// The three window constants have to stay in a specific relationship.
    /// Each of these is a way a later tuning change could silently break
    /// either the memory bound or the ability to receive a full-size batch.
    #[test]
    fn transport_window_constants_are_consistent() {
        // build_transport_config casts MAX_STREAM_SIZE to u32; above 4 GiB
        // that would silently truncate into a tiny window.
        assert!(
            u32::try_from(MAX_STREAM_SIZE).is_ok(),
            "MAX_STREAM_SIZE must fit in the u32 a VarInt window takes"
        );

        // A single maximum-size batch has to fit within the connection-level
        // window, or a legitimate sender at the size limit would stall
        // forever waiting for credit that never arrives.
        assert!(
            u64::from(CONNECTION_RECEIVE_WINDOW) >= MAX_STREAM_SIZE as u64,
            "connection window must admit one full-size batch"
        );

        // ...but it must bind before the per-stream windows can sum, so a
        // peer cannot multiply its buffered footprint by opening more streams.
        assert!(
            u64::from(CONNECTION_RECEIVE_WINDOW)
                < MAX_STREAM_SIZE as u64 * u64::from(MAX_CONCURRENT_UNI_STREAMS),
            "connection window should bind before the per-stream windows sum"
        );
    }

    /// Constructing the limits is not the same as applying them. Guards
    /// against the `transport_config()` call being dropped from
    /// build_server_config while build_transport_config stays correct.
    #[test]
    fn server_config_applies_the_transport_limits() {
        let pki = test_pki();
        let cert = temp_file("tc-cert", &pki.server_cert_pem, None);
        let key = temp_file("tc-key", &pki.server_key_pem, Some(0o600));

        let cfg = build_server_config(&cert, &key, None, Duration::from_secs(30))
            .expect("config should build");
        let rendered = format!("{:?}", cfg.transport);

        assert!(
            rendered.contains("max_concurrent_bidi_streams: 0"),
            "transport limits were not applied to the server config: {rendered}"
        );
        assert!(
            rendered.contains(&format!("receive_window: {CONNECTION_RECEIVE_WINDOW}")),
            "connection-level flow control left at quinn's unlimited default: {rendered}"
        );
    }

    /// quinn's defaults are the vulnerability: unlimited connection-level flow
    /// control and 100 concurrent uni streams. Pin that we override both, so a
    /// future refactor cannot quietly fall back to them.
    #[test]
    fn transport_config_overrides_the_permissive_defaults() {
        let cfg = build_transport_config(Duration::from_secs(30));
        let rendered = format!("{cfg:?}");

        // TransportConfig exposes no getters, but its Debug output carries the
        // effective values.
        assert!(
            rendered.contains(&format!(
                "max_concurrent_uni_streams: {MAX_CONCURRENT_UNI_STREAMS}"
            )),
            "uni stream cap not applied: {rendered}"
        );
        assert!(
            rendered.contains("max_concurrent_bidi_streams: 0"),
            "bidi streams should be disabled outright: {rendered}"
        );
        assert!(
            rendered.contains(&format!("receive_window: {CONNECTION_RECEIVE_WINDOW}")),
            "connection-level flow control still unbounded: {rendered}"
        );
        assert!(
            rendered.contains(&format!("stream_receive_window: {STREAM_RECEIVE_WINDOW}")),
            "per-stream window not applied: {rendered}"
        );
        // DATAGRAM frames bypass receive_window entirely, so leaving this at
        // its default would silently add ~1.25 MB per connection to a bound
        // documented as max_connections * CONNECTION_RECEIVE_WINDOW.
        assert!(
            rendered.contains("datagram_receive_buffer_size: None"),
            "datagram buffering left enabled, breaking the memory bound: {rendered}"
        );
    }

    /// Baseline: an ordinary batch travels the real read path to the output.
    /// Without this, the stall tests below could pass merely because nothing
    /// works at all.
    #[tokio::test]
    async fn a_valid_batch_reaches_the_output() {
        let pki = test_pki();
        let out = temp_file("good-out", "", None);
        let (_endpoint, addr) = spawn_real_receiver(&pki, out.clone(), Duration::from_secs(30), 8);

        let conn = connect_client(&pki, addr, false)
            .await
            .expect("should connect");

        let batch = pg_log_proto::encode_batch(&[sample_entry()]).expect("encode");
        let mut s = conn.open_uni().await.expect("open_uni");
        s.write_all(&batch).await.expect("write batch");
        s.finish().expect("finish");

        // Poll rather than sleeping a fixed interval: the assertion is that it
        // arrives at all, not how quickly.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let written = std::fs::read_to_string(&out).unwrap_or_default();
            if written.contains("relation \\\"foo\\\" does not exist") {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "batch never reached the output; file contained: {written:?}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// A peer that opens a stream and never finishes it must not pin the
    /// connection's task. `read_to_end` resolves only on FIN, and streams are
    /// read serially, so an unfinished stream would otherwise park the task
    /// for as long as the peer keeps the connection alive.
    ///
    /// The receiver responds by tearing the connection down rather than
    /// abandoning the stream and carrying on — see the next test for why
    /// carrying on is not actually an available option.
    #[tokio::test]
    async fn a_stalled_stream_closes_the_connection() {
        let pki = test_pki();
        let out = temp_file("stall-out", "", None);
        let (_endpoint, addr) = spawn_real_receiver(&pki, out, Duration::from_millis(200), 8);

        let conn = connect_client(&pki, addr, false)
            .await
            .expect("should connect");

        let mut stalled = conn.open_uni().await.expect("open_uni");
        stalled.write_all(b"partial").await.expect("write");

        match tokio::time::timeout(Duration::from_secs(10), conn.closed()).await {
            Ok(quinn::ConnectionError::ApplicationClosed(f)) => assert_eq!(
                f.error_code,
                quinn::VarInt::from_u32(STREAM_TIMEOUT_CLOSE),
                "closed for the wrong reason: {f:?}"
            ),
            Ok(other) => panic!("unexpected close reason: {other}"),
            Err(_) => panic!("stalled stream pinned the task; no timeout fired"),
        }
    }

    /// Stalling MAX_CONCURRENT_UNI_STREAMS streams at once must not leave the
    /// connection permanently unable to accept another.
    ///
    /// Dropping a RecvStream sends STOP_SENDING, but quinn-proto returns the
    /// stream slot only once the peer answers with FIN or RESET_STREAM. A peer
    /// that answers with neither pins every slot, so a receiver that merely
    /// abandoned the stream and continued would park in accept_uni forever —
    /// holding a connection slot — despite the timeout having fired on each
    /// stream. The connection must be torn down instead.
    #[tokio::test]
    async fn stalling_every_stream_slot_closes_the_connection() {
        let pki = test_pki();
        let out = temp_file("wedge-out", "", None);
        let (_endpoint, addr) = spawn_real_receiver(&pki, out, Duration::from_millis(200), 8);

        let conn = connect_client(&pki, addr, false)
            .await
            .expect("should connect");

        // Fill every slot with a stream that is written but never finished.
        let mut held = Vec::new();
        for _ in 0..MAX_CONCURRENT_UNI_STREAMS {
            let mut s = conn.open_uni().await.expect("open_uni");
            s.write_all(b"partial").await.expect("write");
            held.push(s);
        }

        // The receiver must close rather than wedge. Without the close, this
        // waits out the timeout and fails.
        match tokio::time::timeout(Duration::from_secs(10), conn.closed()).await {
            Ok(quinn::ConnectionError::ApplicationClosed(f)) => assert_eq!(
                f.error_code,
                quinn::VarInt::from_u32(STREAM_TIMEOUT_CLOSE),
                "closed for the wrong reason: {f:?}"
            ),
            Ok(other) => panic!("unexpected close reason: {other}"),
            Err(_) => panic!(
                "connection wedged: every stream slot is stalled and the receiver \
                 neither reclaimed them nor closed"
            ),
        }
    }

    /// At the connection cap the loop must refuse and keep draining. Awaiting
    /// a permit instead would stop calling accept(), leaving later peers stuck
    /// behind whoever holds the slots — the same denial the spawned handshake
    /// was meant to remove, one layer down.
    #[tokio::test]
    async fn at_capacity_connections_are_refused_not_queued() {
        let pki = test_pki();
        let out = temp_file("cap-out", "", None);
        // One slot only, so the second connection is necessarily at capacity.
        let (_endpoint, addr) = spawn_real_receiver(&pki, out, Duration::from_secs(30), 1);

        let first = connect_client(&pki, addr, false)
            .await
            .expect("first connection should be accepted");

        // Keep it open and occupying the only slot.
        let mut s = first.open_uni().await.expect("open_uni");
        s.write_all(b"hold").await.expect("write");

        // The second must be refused promptly rather than hanging until some
        // timeout. If the loop awaited a permit, this would block until the
        // first connection ended.
        match tokio::time::timeout(Duration::from_secs(5), connect_client(&pki, addr, false)).await
        {
            Ok(Err(_)) => {}
            Ok(Ok(_)) => panic!("second connection should not have been accepted at cap 1"),
            Err(_) => panic!("second connection hung: the loop is queueing rather than refusing"),
        }
    }
}
