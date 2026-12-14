// pg_log_streamer extension entry point.
// This is the top-level module that PostgreSQL loads. It wires together GUC
// registration, the shared-memory ring buffer, the emit_log_hook, and the
// background worker that drains logs over QUIC.
//
// Initialization order in _PG_init matters:
// 1. GUCs first (everything else reads them).
// 2. Shared memory hooks (shmem_request_hook runs later during postmaster
//    startup to reserve space; shmem_startup_hook runs after allocation to
//    initialize the ring buffer).
// 3. emit_log_hook installation.
// 4. Background worker registration.
//
// The global mutable statics below are written once during _PG_init or the
// shmem_startup_hook (both single-threaded postmaster context) and thereafter
// read-only from forked backends, so the values are effectively immutable
// from each backend's perspective.

use std::time::Duration;

use pgrx::bgworkers::{BackgroundWorkerBuilder, BgWorkerStartTime};
use pgrx::prelude::*;

mod bgworker;
mod guc;
pub(crate) mod hook;
pub(crate) mod ring_buffer;

pgrx::pg_module_magic!();

// ── Globals shared between _PG_init, the hook, and the BGW ─────────────────

pub(crate) static mut RING_BUFFER_HEADER: *mut ring_buffer::RingBufferHeader = std::ptr::null_mut();
pub(crate) static mut RING_BUFFER_DATA: *mut u8 = std::ptr::null_mut();
pub(crate) static mut RING_BUFFER_DATA_SIZE: usize = 0;
pub(crate) static mut PREV_EMIT_LOG_HOOK: Option<
    unsafe extern "C-unwind" fn(edata: *mut pgrx::pg_sys::ErrorData),
> = None;

// Hook chain pointers — saved so we can call the previous hook in each chain.
// shmem_request_hook was added in PG 15; on PG 14 we call
// RequestAddinShmemSpace directly in _PG_init instead.
#[cfg(not(feature = "pg14"))]
static mut PREV_SHMEM_REQUEST_HOOK: Option<unsafe extern "C-unwind" fn()> = None;
static mut PREV_SHMEM_STARTUP_HOOK: Option<unsafe extern "C-unwind" fn()> = None;

/// Called by PostgreSQL when the extension shared library is loaded.
/// Ordering matters: GUCs must be registered before anything that reads them,
/// and shared memory must be requested before _PG_init returns (PG allocates
/// shmem only during postmaster startup).
#[pg_guard]
pub unsafe extern "C-unwind" fn _PG_init() {
    guc::register_gucs();

    // Claim the `pg_log_streamer.` prefix now that every real GUC under it is
    // defined. PostgreSQL otherwise treats an unknown `pg_log_streamer.foo` in
    // postgresql.conf as a placeholder for a not-yet-loaded extension and
    // accepts it silently, so `pg_log_streamer.tls_ca = '/etc/ca.pem'` (note
    // the missing `_path`) looks applied while tls_ca_path stays unset. That
    // is a security setting failing open on a typo. Reserving the prefix makes
    // PostgreSQL emit a WARNING naming the unrecognised parameter instead.
    //
    // Renamed in PG 15; PG 14 spells the same operation
    // EmitWarningsOnPlaceholders.
    #[cfg(feature = "pg14")]
    pg_sys::EmitWarningsOnPlaceholders(c"pg_log_streamer".as_ptr());
    #[cfg(not(feature = "pg14"))]
    pg_sys::MarkGUCPrefixReserved(c"pg_log_streamer".as_ptr());

    // Install shared-memory hooks. shmem_request_hook (PG 15+) tells PG how
    // much space we need; on PG 14, we call RequestAddinShmemSpace directly.
    // shmem_startup_hook initialises the ring buffer once space is allocated.
    // Both chains are preserved so other extensions still work.
    #[cfg(not(feature = "pg14"))]
    {
        PREV_SHMEM_REQUEST_HOOK = pg_sys::shmem_request_hook;
        pg_sys::shmem_request_hook = Some(shmem_request);
    }
    #[cfg(feature = "pg14")]
    {
        pg_sys::RequestAddinShmemSpace(shmem_size());
    }

    PREV_SHMEM_STARTUP_HOOK = pg_sys::shmem_startup_hook;
    pg_sys::shmem_startup_hook = Some(shmem_startup);

    // Save and replace the emit_log_hook. The previous hook (if any) is called
    // first inside our hook so the chain is preserved.
    PREV_EMIT_LOG_HOOK = pgrx::pg_sys::emit_log_hook;
    pgrx::pg_sys::emit_log_hook = Some(hook::emit_log_hook);

    // Register the background worker that drains the ring buffer over QUIC.
    // RecoveryFinished ensures the system identifier is available when the
    // BGW starts. 10-second restart delay guards against crash loops.
    BackgroundWorkerBuilder::new("pg_log_streamer BGW")
        .set_function("bgworker_main")
        .set_library("pg_log_streamer")
        .set_type("pg_log_streamer")
        .enable_shmem_access(None)
        .set_start_time(BgWorkerStartTime::RecoveryFinished)
        .set_restart_time(Some(Duration::from_secs(10)))
        .load();
}

// ── Shared memory hooks ─────────────────────────────────────────────────────

/// Total bytes of shared memory needed: the RingBufferHeader struct followed
/// by the contiguous slot data region. Both GUCs (buffer_size, max_message_size)
/// are Postmaster-context, so their values are fixed for the lifetime of the
/// postmaster and safe to read here.
fn shmem_size() -> usize {
    let slot_count = guc::BUFFER_SIZE.get() as u32;
    let slot_size = guc::MAX_MESSAGE_SIZE.get() as u32;
    std::mem::size_of::<ring_buffer::RingBufferHeader>()
        + ring_buffer::RingBufferHeader::total_data_size(slot_count, slot_size)
}

/// shmem_request_hook (PG 15+) — called during postmaster startup to declare
/// how much shared memory the extension needs. Must chain to the previous hook.
/// On PG 14 this hook doesn't exist; RequestAddinShmemSpace is called directly
/// in _PG_init instead.
#[cfg(not(feature = "pg14"))]
#[pg_guard]
unsafe extern "C-unwind" fn shmem_request() {
    if let Some(prev) = PREV_SHMEM_REQUEST_HOOK {
        prev();
    }
    pg_sys::RequestAddinShmemSpace(shmem_size());
}

/// shmem_startup_hook — called after PG has allocated shared memory. We carve
/// out our region via ShmemInitStruct, then initialise the ring buffer header
/// and zero the data region. The `found` flag from ShmemInitStruct tells us
/// whether another process already initialised the struct (e.g., after a
/// postmaster restart with an already-attached segment); in that case we skip
/// re-initialisation.
#[pg_guard]
unsafe extern "C-unwind" fn shmem_startup() {
    if let Some(prev) = PREV_SHMEM_STARTUP_HOOK {
        prev();
    }

    let size = shmem_size();
    let mut found = false;

    let raw = pg_sys::ShmemInitStruct(c"pg_log_streamer".as_ptr(), size, &mut found);

    if raw.is_null() {
        pgrx::error!("pg_log_streamer: ShmemInitStruct returned NULL");
    }

    let slot_count = guc::BUFFER_SIZE.get() as u32;
    let slot_size = guc::MAX_MESSAGE_SIZE.get() as u32;
    let header_size = std::mem::size_of::<ring_buffer::RingBufferHeader>();

    let header_ptr = raw as *mut ring_buffer::RingBufferHeader;
    let data_ptr = (raw as *mut u8).add(header_size);
    let data_size = ring_buffer::RingBufferHeader::total_data_size(slot_count, slot_size);

    if !found {
        // First time: write a fresh header and zero the data region.
        std::ptr::write(
            header_ptr,
            ring_buffer::RingBufferHeader::init(slot_count, slot_size),
        );
        std::ptr::write_bytes(data_ptr, 0, data_size);
    }

    RING_BUFFER_HEADER = header_ptr;
    RING_BUFFER_DATA = data_ptr;
    RING_BUFFER_DATA_SIZE = data_size;
}

/// Exposes ring buffer counters to SQL for external monitoring.
/// Returns a single-row table so callers can use it in queries or dashboards.
/// All counters are read with Relaxed ordering — they are approximate but
/// non-blocking, which is intentional for a monitoring function.
///
/// Two of the counters are both "lost log records" and are deliberately
/// separate, because they are lost at opposite ends of the pipeline and point
/// at different fixes:
/// * `messages_dropped` — a backend could not enqueue, i.e. the ring was full
///   because the worker is not draining fast enough. Raise `buffer_size`, or
///   look at why the worker is slow.
/// * `messages_undelivered` — the worker consumed the record but never
///   delivered it, because the receiver stayed unreachable long enough to fill
///   the retry backlog. Look at the receiver, not the ring.
#[pg_extern]
fn pg_log_streamer_stats() -> pgrx::iter::TableIterator<
    'static,
    (
        name!(messages_sent, i64),
        name!(messages_dropped, i64),
        name!(messages_undelivered, i64),
        name!(bytes_sent, i64),
        name!(connection_errors, i64),
        name!(current_buffer_usage, i64),
        name!(connected, bool),
    ),
> {
    let (sent, dropped, undelivered, bytes, errors, usage, connected) = unsafe {
        if RING_BUFFER_HEADER.is_null() {
            // Shared memory not yet initialised (e.g. called before postmaster
            // runs shmem_startup_hook, or in a non-postmaster context).
            (0, 0, 0, 0, 0, 0, false)
        } else {
            let h = &*RING_BUFFER_HEADER;
            (
                h.messages_sent.load(std::sync::atomic::Ordering::Relaxed) as i64,
                h.drop_count() as i64,
                h.undelivered_count() as i64,
                h.bytes_sent.load(std::sync::atomic::Ordering::Relaxed) as i64,
                h.connection_errors
                    .load(std::sync::atomic::Ordering::Relaxed) as i64,
                h.current_usage() as i64,
                // connected is AtomicU8; non-zero means the BGW has an active connection.
                h.connected.load(std::sync::atomic::Ordering::Relaxed) != 0,
            )
        }
    };
    pgrx::iter::TableIterator::once((sent, dropped, undelivered, bytes, errors, usage, connected))
}

#[cfg(test)]
pub mod pg_test {
    pub fn setup(_options: Vec<&str>) {
        // noop — required by pgrx test framework
    }

    pub fn postgresql_conf_options() -> Vec<&'static str> {
        vec![]
    }
}
