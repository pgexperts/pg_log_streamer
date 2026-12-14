// GUC (Grand Unified Configuration) parameter definitions for pg_log_streamer.
//
// All parameters use the `pg_log_streamer.` prefix in postgresql.conf / SET.
// Parameters that affect shared memory layout (buffer_size, max_message_size)
// require a full restart (Postmaster context) — the ring-buffer region is
// sized from their values in shmem_request_hook, which runs once during
// postmaster startup. The rest are Sighup-scoped and can be reloaded via
// `pg_reload_conf()` without downtime.
//
// pgrx 0.17 GUC API notes: string GUCs must use `GucSetting<Option<CString>>`
// (older pgrx used `&'static str`), and the name/short/long descriptions
// passed to GucRegistry are `c"..."` CStr literals. _PG_init must call
// register_gucs() before any code reads these settings.
//
// _PG_init must also reserve the `pg_log_streamer` prefix immediately after
// register_gucs() returns. Without that, PostgreSQL accepts any
// `pg_log_streamer.<anything>` in postgresql.conf as an unrecognised
// placeholder, so a misspelled security setting reads as applied while the
// real GUC keeps its default. Reserving the prefix turns that into a startup
// warning naming the offending parameter.
//
// Severity levels follow PostgreSQL's internal numbering (see utils/elog.h):
//   DEBUG5=0 .. DEBUG1=4, LOG=5, INFO=6, NOTICE=7, WARNING=8, ERROR=9 ..
// The default min_severity of 8 (WARNING) avoids flooding the QUIC channel
// with routine messages while still capturing actionable events.

use std::ffi::CString;

use pgrx::{GucContext, GucFlags, GucRegistry, GucSetting};

// ── Boolean GUCs ────────────────────────────────────────────────────────────

/// Master kill-switch. When false the hook and bgworker become no-ops,
/// letting an operator disable streaming without unloading the extension.
pub static ENABLED: GucSetting<bool> = GucSetting::<bool>::new(true);

/// Disables server certificate verification entirely. Development only.
///
/// This exists so that insecurity is something an operator *asserts*, never
/// something the extension infers. The previous design treated "no TLS paths
/// configured" as dev mode, which made every unconfigured installation — and
/// every installation whose TLS configuration failed to arrive for any reason,
/// including a typo in the GUC name — silently accept any certificate. A
/// boolean cannot be reached by accident: it is off unless someone typed `on`.
///
/// Setting this alongside any of the tls_*_path GUCs is rejected at connect
/// time rather than silently resolved, because either interpretation of that
/// combination would surprise half the operators who wrote it.
pub static TLS_INSECURE_SKIP_VERIFY: GucSetting<bool> = GucSetting::<bool>::new(false);

// ── String GUCs ─────────────────────────────────────────────────────────────

/// Address (host:port) the QUIC bgworker connects to. Using a string rather
/// than separate host/port GUCs keeps the configuration surface small and
/// mirrors how most network tools accept endpoints.
pub static SERVER_ADDR: GucSetting<Option<CString>> =
    GucSetting::<Option<CString>>::new(Some(c"127.0.0.1:4433"));

/// Path to the TLS client certificate (PEM). Optional, but tls_cert_path and
/// tls_key_path must be set together — half a client identity is a
/// misconfiguration, not a valid state, and is rejected rather than ignored.
pub static TLS_CERT_PATH: GucSetting<Option<CString>> = GucSetting::<Option<CString>>::new(None);

pub static TLS_KEY_PATH: GucSetting<Option<CString>> = GucSetting::<Option<CString>>::new(None);

pub static TLS_CA_PATH: GucSetting<Option<CString>> = GucSetting::<Option<CString>>::new(None);

// ── Integer GUCs ────────────────────────────────────────────────────────────

/// Number of slots in the shared-memory ring buffer. Power-of-two values are
/// ideal (cheaper modular indexing) but not enforced here.
/// Postmaster-scoped: read once during shmem_request to size shared memory,
/// so changes require a full PG restart.
pub static BUFFER_SIZE: GucSetting<i32> = GucSetting::<i32>::new(1024);

/// Maximum serialised message size in bytes. Messages exceeding this are
/// dropped (see ring_buffer::try_write) rather than truncated, to avoid
/// silently corrupting the MessagePack payload. Sized to comfortably hold a
/// typical error string plus metadata.
/// Postmaster-scoped: also used to size per-slot storage in shared memory,
/// so changes require a full PG restart.
pub static MAX_MESSAGE_SIZE: GucSetting<i32> = GucSetting::<i32>::new(8192);

/// Minimum severity level to capture (maps to PG elog levels, see header).
pub static MIN_SEVERITY: GucSetting<i32> = GucSetting::<i32>::new(8);

/// How long the bgworker waits (ms) before flushing a partial batch. Lower
/// values reduce latency; higher values improve throughput via batching.
pub static BATCH_TIMEOUT_MS: GucSetting<i32> = GucSetting::<i32>::new(100);

/// Initial delay (seconds) before the bgworker retries a failed QUIC connection.
pub static RECONNECT_INTERVAL: GucSetting<i32> = GucSetting::<i32>::new(5);

/// Upper bound (seconds) on exponential-backoff reconnect delay.
pub static RECONNECT_MAX_INTERVAL: GucSetting<i32> = GucSetting::<i32>::new(300);

/// Registers every GUC with PostgreSQL. Must be called exactly once from
/// `_PG_init`, before any code reads these settings.
pub fn register_gucs() {
    GucRegistry::define_bool_guc(
        c"pg_log_streamer.enabled",
        c"Enable or disable log streaming.",
        c"When false, the emit_log_hook and background worker become no-ops.",
        &ENABLED,
        GucContext::Sighup,
        GucFlags::default(),
    );

    GucRegistry::define_bool_guc(
        c"pg_log_streamer.tls_insecure_skip_verify",
        c"Accept any receiver certificate without verification (DEVELOPMENT ONLY).",
        c"Disables all server authentication, so log records -- including query text and error detail -- may be delivered to any host that answers on server_addr. Cannot be combined with tls_ca_path, tls_cert_path, or tls_key_path.",
        &TLS_INSECURE_SKIP_VERIFY,
        GucContext::Sighup,
        GucFlags::default(),
    );

    GucRegistry::define_string_guc(
        c"pg_log_streamer.server_addr",
        c"QUIC server address to stream logs to.",
        c"Format: host:port",
        &SERVER_ADDR,
        GucContext::Sighup,
        GucFlags::default(),
    );

    GucRegistry::define_int_guc(
        c"pg_log_streamer.buffer_size",
        c"Number of slots in the shared-memory ring buffer.",
        c"Requires a restart. Power-of-two values are recommended.",
        &BUFFER_SIZE,
        16,
        65536,
        GucContext::Postmaster,
        GucFlags::default(),
    );

    GucRegistry::define_int_guc(
        c"pg_log_streamer.max_message_size",
        c"Maximum serialised log message size in bytes.",
        c"Messages exceeding this limit are truncated. Requires a restart.",
        &MAX_MESSAGE_SIZE,
        256,
        65536,
        GucContext::Postmaster,
        GucFlags::default(),
    );

    GucRegistry::define_int_guc(
        c"pg_log_streamer.min_severity",
        c"Minimum severity level to capture (0=DEBUG5 .. 8=WARNING .. 11=PANIC).",
        c"Messages below this level are silently dropped by the hook.",
        &MIN_SEVERITY,
        0,
        11,
        GucContext::Sighup,
        GucFlags::default(),
    );

    GucRegistry::define_int_guc(
        c"pg_log_streamer.batch_timeout_ms",
        c"Milliseconds before the background worker flushes a partial batch.",
        c"Lower values reduce latency; higher values improve throughput.",
        &BATCH_TIMEOUT_MS,
        10,
        10000,
        GucContext::Sighup,
        GucFlags::default(),
    );

    GucRegistry::define_int_guc(
        c"pg_log_streamer.reconnect_interval",
        c"Initial reconnect delay in seconds after a QUIC connection failure.",
        c"Exponential backoff increases this up to reconnect_max_interval.",
        &RECONNECT_INTERVAL,
        1,
        3600,
        GucContext::Sighup,
        GucFlags::default(),
    );

    GucRegistry::define_int_guc(
        c"pg_log_streamer.reconnect_max_interval",
        c"Maximum reconnect delay in seconds (backoff ceiling).",
        c"Must be >= reconnect_interval for backoff to make sense.",
        &RECONNECT_MAX_INTERVAL,
        1,
        86400,
        GucContext::Sighup,
        GucFlags::default(),
    );

    GucRegistry::define_string_guc(
        c"pg_log_streamer.tls_cert_path",
        c"Path to the TLS client certificate (PEM).",
        c"Optional. Required for mutual TLS with the receiver. Must be set together with tls_key_path.",
        &TLS_CERT_PATH,
        GucContext::Sighup,
        GucFlags::default(),
    );

    GucRegistry::define_string_guc(
        c"pg_log_streamer.tls_key_path",
        c"Path to the TLS client private key (PEM).",
        c"Optional. Must correspond to tls_cert_path, and must be set together with it.",
        &TLS_KEY_PATH,
        GucContext::Sighup,
        GucFlags::default(),
    );

    GucRegistry::define_string_guc(
        c"pg_log_streamer.tls_ca_path",
        c"Path to the CA certificate bundle (PEM) for verifying the receiver.",
        c"Optional. When omitted, the platform trust store is used. The receiver is always verified unless tls_insecure_skip_verify is explicitly enabled.",
        &TLS_CA_PATH,
        GucContext::Sighup,
        GucFlags::default(),
    );
}
