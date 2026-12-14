// emit_log_hook implementation -- called by every backend on every ereport/elog.
//
// THE cardinal rule for everything in this file: we are running inside an
// arbitrary PostgreSQL backend, on the hot error-reporting path, with no
// control over when or how often we are invoked. That means:
//   * Never block. No mutexes, no network I/O, no .await, no waiting on locks.
//   * Never panic. A panic here unwinds through PG's ereport machinery and
//     is likely to terminate the backend abnormally.
//   * Drop, don't queue. On ring-buffer pressure we increment drop_count and
//     return immediately; we never stall the producing backend.
//   * Keep allocations minimal. One rmp_serde encode plus the LogEntry
//     String fields is the current budget; adding more is a regression.
//
// Performance is critical: the fast path (severity below threshold) does minimal
// work -- just a pointer check, a GUC read, and an integer comparison. The slow
// path (above threshold) serializes ErrorData to MessagePack and writes into the
// shared-memory ring buffer.
//
// Safety invariants:
// - A re-entrance guard prevents infinite recursion if our serialization or
//   ring-buffer code triggers an elog internally.
// - catch_unwind wraps the entire slow path so a panic never propagates back
//   into PostgreSQL's error-reporting machinery (which would likely FATAL).
// - The previous hook in the chain is always called first, regardless of our
//   filtering decisions, so other extensions' hooks still fire.

use std::cell::Cell;
use std::ffi::CStr;
use std::os::raw::c_char;
use std::panic;

use pg_log_proto::{LogEntry, Severity};
use pgrx::pg_sys;

use crate::guc;

// Re-entrance guard. PostgreSQL backends are single-threaded, so thread_local
// is effectively "per-backend" here. This prevents infinite recursion if our
// own code path (serialization, ring buffer write) triggers an elog/ereport.
thread_local! {
    static IN_HOOK: Cell<bool> = const { Cell::new(false) };
}

/// The emit_log_hook callback installed by _PG_init. Called for every ereport/elog.
///
/// # Safety
/// Must only be called by PostgreSQL's error-reporting machinery with a valid
/// ErrorData pointer. The pointer is guaranteed non-null by PostgreSQL but we
/// check defensively.
pub unsafe extern "C-unwind" fn emit_log_hook(edata: *mut pg_sys::ErrorData) {
    // Reminder: this function runs on arbitrary backends. Must be allocation-
    // light, lock-free, never blocking, and never panicking. On overflow we
    // drop the message and bump a counter — we never wait for the BGW to
    // catch up.

    // Always chain to previous hook first -- other extensions must still see
    // every log event regardless of our filtering.
    if let Some(prev) = crate::PREV_EMIT_LOG_HOOK {
        prev(edata);
    }

    // Re-entrance guard: bail if we're already inside the hook.
    let reentrant = IN_HOOK.with(|flag| flag.get());
    if reentrant {
        return;
    }

    // Fast-path exits: check cheap conditions before doing any real work.
    if !guc::ENABLED.get() {
        return;
    }

    let header_ptr = crate::RING_BUFFER_HEADER;
    if header_ptr.is_null() {
        return;
    }

    if edata.is_null() {
        return;
    }

    let edata_ref = &*edata;

    let severity = match pg_elevel_to_severity(edata_ref.elevel) {
        Some(s) => s,
        None => return,
    };

    // Compare severity discriminant against the configured minimum. The repr(u8)
    // values on Severity are ordered to match PostgreSQL's severity ordering.
    if (severity as u8) < (guc::MIN_SEVERITY.get() as u8) {
        return;
    }

    // --- slow path: serialize and write to ring buffer ---

    IN_HOOK.with(|flag| flag.set(true));

    // Wrap everything in catch_unwind so a panic in serialization or ring-buffer
    // code never unwinds back into PostgreSQL's ereport machinery. A panic
    // escaping this hook would very likely terminate the backend, which is
    // precisely the failure mode we are built to avoid.
    let _ = panic::catch_unwind(|| {
        let header = &*header_ptr;
        let system_id = header.system_id;

        let message = c_str_to_option(edata_ref.message as *const c_char).unwrap_or_default();

        let entry = LogEntry {
            system_id,
            timestamp: current_timestamp_usec(),
            severity,
            sqlstate: unpack_sqlstate(edata_ref.sqlerrcode),
            message,
            detail: c_str_to_option(edata_ref.detail as *const c_char),
            hint: c_str_to_option(edata_ref.hint as *const c_char),
            context: c_str_to_option(edata_ref.context as *const c_char),
            schema_name: c_str_to_option(edata_ref.schema_name as *const c_char),
            table_name: c_str_to_option(edata_ref.table_name as *const c_char),
            column_name: c_str_to_option(edata_ref.column_name as *const c_char),
            datatype_name: c_str_to_option(edata_ref.datatype_name as *const c_char),
            constraint_name: c_str_to_option(edata_ref.constraint_name as *const c_char),
            source_file: c_str_to_option(edata_ref.filename),
            source_line: if edata_ref.lineno > 0 {
                Some(edata_ref.lineno as u32)
            } else {
                None
            },
            source_function: c_str_to_option(edata_ref.funcname),
            internal_query: c_str_to_option(edata_ref.internalquery as *const c_char),
            cursor_pos: if edata_ref.cursorpos > 0 {
                Some(edata_ref.cursorpos)
            } else {
                None
            },
            internal_pos: if edata_ref.internalpos > 0 {
                Some(edata_ref.internalpos)
            } else {
                None
            },
            backend_pid: pg_sys::MyProcPid as u32,
            // TODO: database and username require being in a transaction context
            // to safely call GetDatabaseEncodingName / GetUserNameFromId.
            // Deferring to Task 5 (BGW) or a future enhancement.
            database: None,
            username: None,
        };

        // try_write is non-blocking: on a full ring or an oversized message
        // it returns Err and has already bumped drop_count. We intentionally
        // ignore the result — there is no retry, no queueing, no fallback.
        if let Ok(encoded) = rmp_serde::to_vec(&entry) {
            let data_ptr = crate::RING_BUFFER_DATA;
            let data_size = crate::RING_BUFFER_DATA_SIZE;
            if !data_ptr.is_null() && data_size > 0 {
                let data_slice = std::slice::from_raw_parts_mut(data_ptr, data_size);
                let _ = header.try_write(&encoded, data_slice);
            }
        }
    });

    IN_HOOK.with(|flag| flag.set(false));
}

/// Map PostgreSQL's internal elevel integer to our protocol Severity enum.
/// Returns None for levels we don't recognize, which causes the hook to
/// skip the message.
///
/// PG18 defines LOG_SERVER_ONLY (16) and WARNING_CLIENT_ONLY (20) as
/// variant levels; we map them to Log and Warning respectively since they
/// carry the same semantic severity.
fn pg_elevel_to_severity(elevel: i32) -> Option<Severity> {
    // PG18 elevel constants: DEBUG5=10..DEBUG1=14, LOG=15, LOG_SERVER_ONLY=16,
    // INFO=17, NOTICE=18, WARNING=19, WARNING_CLIENT_ONLY=20, ERROR=21,
    // FATAL=22, PANIC=23.
    //
    // pgrx intentionally omits the ERROR constant (it intercepts ERROR-level
    // ereports and converts them to Rust panics), so we use the raw value 21.
    // LOG_SERVER_ONLY and WARNING_CLIENT_ONLY map to their base severity.
    const PG_ERROR: u32 = 21;

    match elevel as u32 {
        pg_sys::DEBUG5 => Some(Severity::Debug5),
        pg_sys::DEBUG4 => Some(Severity::Debug4),
        pg_sys::DEBUG3 => Some(Severity::Debug3),
        pg_sys::DEBUG2 => Some(Severity::Debug2),
        pg_sys::DEBUG1 => Some(Severity::Debug1),
        pg_sys::LOG => Some(Severity::Log),
        pg_sys::LOG_SERVER_ONLY => Some(Severity::Log),
        pg_sys::INFO => Some(Severity::Info),
        pg_sys::NOTICE => Some(Severity::Notice),
        pg_sys::WARNING => Some(Severity::Warning),
        pg_sys::WARNING_CLIENT_ONLY => Some(Severity::Warning),
        PG_ERROR => Some(Severity::Error),
        pg_sys::FATAL => Some(Severity::Fatal),
        pg_sys::PANIC => Some(Severity::Panic),
        _ => None,
    }
}

/// Convert a C string pointer to Option<String>. Returns None for null
/// pointers and empty strings (PostgreSQL often uses empty strings
/// interchangeably with NULL for optional error fields).
///
/// # Safety
/// The pointer must either be null or point to a valid NUL-terminated C string.
unsafe fn c_str_to_option(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let cstr = CStr::from_ptr(ptr);
    let bytes = cstr.to_bytes();
    if bytes.is_empty() {
        return None;
    }
    // Lossy conversion: PostgreSQL strings are in server encoding (usually
    // UTF-8) but may contain invalid sequences in edge cases. Replacing
    // invalid bytes is safer than panicking inside the hook.
    Some(String::from_utf8_lossy(bytes).into_owned())
}

/// Unpack a PostgreSQL SQLSTATE code from its packed 30-bit representation
/// back to 5 ASCII characters.
///
/// PostgreSQL's MAKE_SQLSTATE macro packs each character into 6 bits:
/// digits '0'-'9' map to 0-9, letters 'A'-'Z' map to 10-35. Five 6-bit
/// fields are packed into bits 29..0 of a 32-bit integer.
fn unpack_sqlstate(sqlerrcode: i32) -> [u8; 5] {
    let code = sqlerrcode as u32;
    let unpack_char = |sixbit: u32| -> u8 {
        if sixbit < 10 {
            b'0' + sixbit as u8
        } else {
            b'A' + (sixbit - 10) as u8
        }
    };
    [
        unpack_char((code >> 24) & 0x3F),
        unpack_char((code >> 18) & 0x3F),
        unpack_char((code >> 12) & 0x3F),
        unpack_char((code >> 6) & 0x3F),
        unpack_char(code & 0x3F),
    ]
}

/// Current time as microseconds since the Unix epoch.
///
/// Uses PostgreSQL's GetCurrentTimestamp() which returns microseconds since
/// 2000-01-01 00:00:00 UTC. We add the offset to convert to Unix epoch.
fn current_timestamp_usec() -> i64 {
    // Offset between Unix epoch (1970-01-01) and PostgreSQL epoch (2000-01-01)
    // in microseconds: 30 years * 365.25 days * 86400 seconds * 1_000_000.
    const PG_EPOCH_OFFSET_USEC: i64 = 946_684_800_000_000;

    unsafe { pg_sys::GetCurrentTimestamp() + PG_EPOCH_OFFSET_USEC }
}
