// pg_log_proto — shared protocol library for pg_log_streamer.
//
// This crate defines the wire format exchanged between the PostgreSQL background
// worker (sender) and the standalone receiver over QUIC streams.  It is
// deliberately free of any PostgreSQL dependency so both sides can link it —
// this is a hard rule: adding a pgrx or PG dep here would break the receiver
// build. This file is the single source of truth for the producer/consumer
// contract; readers on either side come here to understand the wire format.
//
// Wire layout of a batch (sent as a single QUIC stream frame):
//   [version: u8][flags: u8][entry_count: u16 BE]
//   followed by `entry_count` entries, each length-prefixed:
//   [len: u32 BE][msgpack-encoded LogEntry bytes]
//
// All multi-byte integers on the wire are big-endian (network byte order);
// MessagePack handles its own endianness internally for the entry payloads.
//
// MessagePack was chosen over alternatives (bincode, protobuf) for compact
// encoding with self-describing field names, which eases cross-version compat
// without a separate schema file.  Because serde(msgpack) tags each field by
// name, adding optional fields at the end of LogEntry is generally
// backward-compatible without a version bump; renames, type changes, or
// removals are not.  When in doubt, bump PROTOCOL_VERSION.

use serde::{Deserialize, Serialize};
use std::fmt;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Bump this when the batch header or entry encoding changes in an
/// incompatible way.  The receiver rejects anything != PROTOCOL_VERSION.
///
/// Incompatible changes include: altering the header layout, changing the
/// length-prefix width, swapping the entry encoding away from msgpack, or
/// renaming/retyping/removing a LogEntry field.  Purely additive optional
/// fields on LogEntry do *not* require a bump because msgpack is
/// self-describing by field name.  Any bump must be accompanied by a
/// receiver change that still accepts the previous version — the receiver
/// is the cross-version compatibility boundary.
pub const PROTOCOL_VERSION: u8 = 1;

/// The QUIC application protocol (ALPN) identifier both ends must offer.
///
/// QUIC makes ALPN mandatory (RFC 9001 §8.1) and rustls enforces that
/// strictly: a server configured with a protocol aborts any handshake in which
/// the client offers none, with `no_application_protocol`. So this is part of
/// the producer/consumer contract just as much as the batch framing is, and it
/// lives here rather than as a literal on each side because the literals were
/// once allowed to drift — the extension offered nothing at all, and every
/// connection it attempted failed before a byte of log data was sent.
///
/// This is deliberately *not* versioned: wire compatibility is negotiated by
/// `PROTOCOL_VERSION` inside each frame, and a versioned ALPN string would
/// turn every protocol bump into a handshake failure against older receivers.
pub const ALPN: &[u8] = b"pg-log-streamer";

// ---------------------------------------------------------------------------
// Severity
// ---------------------------------------------------------------------------

/// Maps 1-to-1 with PostgreSQL's `ereport` severity levels.
/// The `repr(u8)` discriminants are *not* part of the wire format (msgpack
/// serialises by variant name); they exist only so the enum has a predictable
/// in-memory layout if we later need to pass it across FFI boundaries.
///
/// Because msgpack uses variant names, renaming any variant is a protocol
/// change that requires a PROTOCOL_VERSION bump.  Adding a new variant at
/// the end is safe for newer receivers but unknown to older ones, so treat
/// that as a bump too.  The numeric ordering is intentionally ascending by
/// severity so `as u8` comparisons match PG's notion of "more severe".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum Severity {
    Debug5 = 0,
    Debug4 = 1,
    Debug3 = 2,
    Debug2 = 3,
    Debug1 = 4,
    Log = 5,
    Info = 6,
    Notice = 7,
    Warning = 8,
    Error = 9,
    Fatal = 10,
    Panic = 11,
}

// ---------------------------------------------------------------------------
// LogEntry
// ---------------------------------------------------------------------------

/// One structured log event from PostgreSQL.
///
/// Field naming follows the PostgreSQL error-reporting conventions
/// (`errdetail`, `errhint`, etc.).  `sqlstate` is stored as raw bytes rather
/// than a String to avoid allocation for a fixed-width value that callers
/// typically pattern-match rather than display.
///
/// `timestamp` is microseconds since the Unix epoch, matching PostgreSQL's
/// internal `TimestampTz` resolution.
///
/// Field names are load-bearing: they are the msgpack map keys on the wire.
/// Do not rename a field without bumping PROTOCOL_VERSION.  `system_id` is
/// the PG cluster identity (from pg_control) so a multi-tenant receiver can
/// distinguish senders.  `Option<String>` fields encode to msgpack nil when
/// absent, so they cost one byte on the wire in the common case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    pub system_id: u64,
    pub timestamp: i64,
    pub severity: Severity,
    pub sqlstate: [u8; 5],
    pub message: String,
    pub detail: Option<String>,
    pub hint: Option<String>,
    pub context: Option<String>,
    pub schema_name: Option<String>,
    pub table_name: Option<String>,
    pub column_name: Option<String>,
    pub datatype_name: Option<String>,
    pub constraint_name: Option<String>,
    pub source_file: Option<String>,
    pub source_line: Option<u32>,
    pub source_function: Option<String>,
    pub internal_query: Option<String>,
    pub cursor_pos: Option<i32>,
    pub internal_pos: Option<i32>,
    pub backend_pid: u32,
    pub database: Option<String>,
    pub username: Option<String>,
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Errors that can occur while decoding a batch frame.
#[derive(Debug)]
pub enum BatchDecodeError {
    /// The input is shorter than the 4-byte batch header.
    TooShort,
    /// The version byte does not match `PROTOCOL_VERSION`.
    UnsupportedVersion(u8),
    /// An individual entry failed msgpack deserialization.
    Deserialize(rmp_serde::decode::Error),
}

impl fmt::Display for BatchDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => write!(f, "batch data too short for header"),
            Self::UnsupportedVersion(v) => {
                write!(
                    f,
                    "unsupported protocol version {v} (expected {PROTOCOL_VERSION})"
                )
            }
            Self::Deserialize(e) => write!(f, "msgpack deserialization error: {e}"),
        }
    }
}

impl std::error::Error for BatchDecodeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Deserialize(e) => Some(e),
            _ => None,
        }
    }
}

impl From<rmp_serde::decode::Error> for BatchDecodeError {
    fn from(e: rmp_serde::decode::Error) -> Self {
        Self::Deserialize(e)
    }
}

/// Errors that can occur while encoding a batch frame.
#[derive(Debug)]
pub enum BatchEncodeError {
    /// More entries than the 16-bit count field can express.
    TooManyEntries(usize),
    /// An individual entry failed msgpack serialization.
    Serialize(rmp_serde::encode::Error),
}

impl fmt::Display for BatchEncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyEntries(n) => write!(
                f,
                "batch of {n} entries exceeds the {} the frame header can express",
                MAX_ENTRIES_PER_FRAME
            ),
            Self::Serialize(e) => write!(f, "msgpack serialization error: {e}"),
        }
    }
}

impl std::error::Error for BatchEncodeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Serialize(e) => Some(e),
            _ => None,
        }
    }
}

impl From<rmp_serde::encode::Error> for BatchEncodeError {
    fn from(e: rmp_serde::encode::Error) -> Self {
        Self::Serialize(e)
    }
}

// ---------------------------------------------------------------------------
// Encode / Decode
// ---------------------------------------------------------------------------

/// Maximum entries one frame's 16-bit count field can express.
pub const MAX_ENTRIES_PER_FRAME: usize = u16::MAX as usize;

/// Maximum bytes in one batch frame on the wire.
///
/// This is the wire contract, which is why it lives here rather than on either
/// side of it. The sender splits batches to stay under it; the receiver refuses
/// a stream that exceeds it. Previously each side had its own idea of the
/// limit — the receiver capped a stream at 1 MiB while the sender would happily
/// emit one batch per drain, up to `buffer_size * max_message_size` (about
/// 8 MiB at default settings). An error storm therefore produced a batch the
/// receiver rejected whole, losing roughly a thousand records at exactly the
/// moment they mattered, and the sender counted them as sent.
///
/// Changing this value changes what a receiver will accept, so an older
/// receiver paired with a newer sender must still be considered: raising it is
/// a compatibility break in the sender's favour and needs a protocol version
/// bump; lowering it is always safe.
pub const MAX_FRAME_BYTES: usize = 1024 * 1024; // 1 MiB

/// Bytes of framing overhead per entry: the 4-byte length prefix.
const ENTRY_OVERHEAD: usize = 4;

/// Bytes of framing overhead per frame: version, flags, entry count.
const FRAME_HEADER: usize = 4;

/// Serialize log entries into as many wire frames as they need.
///
/// Each returned frame is independently decodable by `decode_batch` and stays
/// within `max_frame_bytes` and `MAX_ENTRIES_PER_FRAME`. Splitting is the
/// sender's job because the sender is the only side that can see an oversized
/// batch coming; the receiver can only reject one after the fact, and rejecting
/// it costs every record in it.
///
/// Entries are packed greedily in order, so a frame boundary never reorders
/// records. An entry whose own framed size exceeds `max_frame_bytes` is emitted
/// alone rather than silently dropped — it will be rejected by the receiver,
/// but only that one record is affected instead of everything batched with it.
/// With `max_message_size` capped at 64 KiB this is unreachable in practice.
pub fn encode_batches(
    entries: &[LogEntry],
    max_frame_bytes: usize,
) -> Result<Vec<Vec<u8>>, BatchEncodeError> {
    if entries.is_empty() {
        return Ok(Vec::new());
    }

    // Encode once, then pack: entry sizes vary, so the split points cannot be
    // known without serializing, and serializing twice would double the cost of
    // the one operation this worker exists to perform.
    let encoded: Vec<Vec<u8>> = entries
        .iter()
        .map(rmp_serde::to_vec)
        .collect::<Result<_, _>>()?;

    let budget = max_frame_bytes.max(FRAME_HEADER + ENTRY_OVERHEAD + 1);

    let mut frames = Vec::new();
    let mut current: Vec<&[u8]> = Vec::new();
    let mut current_bytes = FRAME_HEADER;

    for payload in &encoded {
        let cost = ENTRY_OVERHEAD + payload.len();
        let would_overflow_bytes = current_bytes + cost > budget;
        let would_overflow_count = current.len() >= MAX_ENTRIES_PER_FRAME;

        if !current.is_empty() && (would_overflow_bytes || would_overflow_count) {
            frames.push(pack_frame(&current));
            current.clear();
            current_bytes = FRAME_HEADER;
        }

        current.push(payload);
        current_bytes += cost;
    }

    if !current.is_empty() {
        frames.push(pack_frame(&current));
    }
    Ok(frames)
}

/// Assemble one frame from already-encoded entry payloads.
fn pack_frame(payloads: &[&[u8]]) -> Vec<u8> {
    debug_assert!(payloads.len() <= MAX_ENTRIES_PER_FRAME);

    let size = FRAME_HEADER
        + payloads
            .iter()
            .map(|p| ENTRY_OVERHEAD + p.len())
            .sum::<usize>();
    let mut buf = Vec::with_capacity(size);

    buf.push(PROTOCOL_VERSION);
    buf.push(0); // flags — reserved
    buf.extend_from_slice(&(payloads.len() as u16).to_be_bytes());

    for payload in payloads {
        buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        buf.extend_from_slice(payload);
    }
    buf
}

/// Serialize a batch of log entries into a single wire frame.
///
/// Returns `TooManyEntries` rather than panicking when the batch exceeds what
/// the 16-bit count field can express. It used to assert, which made a
/// reachable configuration (`buffer_size` at its 65536 maximum, with a full
/// ring) abort the background worker rather than report a problem. Prefer
/// `encode_batches`, which cannot construct that case.
///
/// The flags byte is currently reserved (always 0) and exists so a future
/// compression or checksum bit can be introduced without a full version
/// bump, provided older receivers are taught to reject unknown flag bits.
///
/// Encoding is best-effort in allocation: the capacity hint assumes roughly
/// 128 bytes per entry.  This function is called from the bgworker, *not*
/// the hook path, so allocations here are fine.
pub fn encode_batch(entries: &[LogEntry]) -> Result<Vec<u8>, BatchEncodeError> {
    if entries.len() > MAX_ENTRIES_PER_FRAME {
        return Err(BatchEncodeError::TooManyEntries(entries.len()));
    }

    // Pre-allocate: header (4 bytes) + a rough estimate per entry.
    let mut buf = Vec::with_capacity(4 + entries.len() * 128);

    // Header
    buf.push(PROTOCOL_VERSION);
    buf.push(0); // flags — reserved
    buf.extend_from_slice(&(entries.len() as u16).to_be_bytes());

    for entry in entries {
        let encoded = rmp_serde::to_vec(entry)?;
        buf.extend_from_slice(&(encoded.len() as u32).to_be_bytes());
        buf.extend_from_slice(&encoded);
    }

    Ok(buf)
}

/// Deserialize a batch from the wire format produced by `encode_batch`.
///
/// Expects `data` to hold exactly one complete batch frame — this function
/// does not do stream reassembly; the QUIC layer is responsible for
/// delivering a full frame before calling in.  All bounds checks return
/// `TooShort` rather than panicking, so a truncated or malicious frame
/// cannot take down the receiver.  On an entry deserialization error we
/// abort the whole batch: partial batches are not surfaced to the caller.
pub fn decode_batch(data: &[u8]) -> Result<Vec<LogEntry>, BatchDecodeError> {
    if data.len() < 4 {
        return Err(BatchDecodeError::TooShort);
    }

    let version = data[0];
    if version != PROTOCOL_VERSION {
        return Err(BatchDecodeError::UnsupportedVersion(version));
    }
    // data[1] is flags — ignored for now.

    let entry_count = u16::from_be_bytes([data[2], data[3]]) as usize;

    // Never allocate on the peer's word alone. `entry_count` is attacker-chosen
    // and `size_of::<LogEntry>()` is 392 bytes, so a bare
    // `Vec::with_capacity(entry_count)` turns the four bytes
    // `01 00 FF FF` into a 24.5 MiB reservation — a ~6.4-million-fold
    // amplification — before any check that the frame contains that many
    // entries.
    //
    // Each entry costs at least a 4-byte length prefix plus one byte of
    // payload, so the remaining bytes bound how many can possibly be present.
    // Taking the smaller of the two keeps the honest case exact (the hint is
    // still `entry_count` for a well-formed frame) while making the lie cheap.
    //
    // On its own this is a transient spike rather than a kill: the allocation
    // is freed the moment `TooShort` returns, and one connection decodes one
    // stream at a time. It matters composed with connection concurrency.
    let max_possible = (data.len() - 4) / 5;
    let mut entries = Vec::with_capacity(entry_count.min(max_possible));
    let mut offset: usize = 4;

    for _ in 0..entry_count {
        // Checked arithmetic throughout: `len` is a peer-supplied u32, and on a
        // 32-bit target `offset + len` could otherwise wrap and turn a bounds
        // check into a pass.
        let len_end = offset.checked_add(4).ok_or(BatchDecodeError::TooShort)?;
        if len_end > data.len() {
            return Err(BatchDecodeError::TooShort);
        }
        let len = u32::from_be_bytes([
            data[offset],
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
        ]) as usize;
        offset = len_end;

        let entry_end = offset.checked_add(len).ok_or(BatchDecodeError::TooShort)?;
        if entry_end > data.len() {
            return Err(BatchDecodeError::TooShort);
        }
        let entry: LogEntry = rmp_serde::from_slice(&data[offset..entry_end])?;
        entries.push(entry);
        offset = entry_end;
    }

    Ok(entries)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Counts allocations at or above `LARGE_ALLOCATION_THRESHOLD`, so a test can
/// assert on what `decode_batch` actually asked the allocator for rather than
/// on a bound the test recomputed for itself.
///
/// The counter is **per thread**, which is load-bearing rather than incidental.
/// A process-global counter was the first version and made the suite flaky:
/// `cargo test` runs tests concurrently, and this crate's frame-splitting tests
/// legitimately allocate several MiB, so their allocations landed between
/// another test's reset and its assertion and failed it. Scoping the count to
/// the allocating thread means a test observes its own work and nothing else's.
///
/// `const`-initialised so the thread-local needs no lazy allocation of its own,
/// which inside a global allocator would recurse; `try_with` because the slot
/// is gone during thread teardown, and an allocation then must not panic.
#[cfg(test)]
const LARGE_ALLOCATION_THRESHOLD: usize = 1024 * 1024;

#[cfg(test)]
thread_local! {
    static LARGE_ALLOCATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn note_large_allocation(size: usize) {
    if size >= LARGE_ALLOCATION_THRESHOLD {
        let _ = LARGE_ALLOCATIONS.try_with(|c| c.set(c.get() + 1));
    }
}

#[cfg(test)]
fn large_allocations() -> usize {
    LARGE_ALLOCATIONS.with(|c| c.get())
}

#[cfg(test)]
fn reset_large_allocations() {
    LARGE_ALLOCATIONS.with(|c| c.set(0));
}

#[cfg(test)]
struct CountingAllocator;

#[cfg(test)]
unsafe impl std::alloc::GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        note_large_allocation(layout.size());
        std::alloc::System.alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: std::alloc::Layout) {
        std::alloc::System.dealloc(ptr, layout)
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: std::alloc::Layout, new_size: usize) -> *mut u8 {
        note_large_allocation(new_size);
        std::alloc::System.realloc(ptr, layout, new_size)
    }
}

#[cfg(test)]
#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

#[cfg(test)]
mod tests {
    use super::*;

    /// All twelve severity variants survive a msgpack round-trip.
    #[test]
    fn severity_round_trip() {
        let all = [
            Severity::Debug5,
            Severity::Debug4,
            Severity::Debug3,
            Severity::Debug2,
            Severity::Debug1,
            Severity::Log,
            Severity::Info,
            Severity::Notice,
            Severity::Warning,
            Severity::Error,
            Severity::Fatal,
            Severity::Panic,
        ];
        for sev in &all {
            let bytes = rmp_serde::to_vec(sev).unwrap();
            let decoded: Severity = rmp_serde::from_slice(&bytes).unwrap();
            assert_eq!(*sev, decoded);
        }
    }

    /// Helper: build a LogEntry with every optional field populated.
    fn full_entry() -> LogEntry {
        LogEntry {
            system_id: 123_456_789,
            timestamp: 1_700_000_000_000_000,
            severity: Severity::Error,
            sqlstate: *b"42P01",
            message: "relation \"foo\" does not exist".into(),
            detail: Some("detail text".into()),
            hint: Some("hint text".into()),
            context: Some("PL/pgSQL function".into()),
            schema_name: Some("public".into()),
            table_name: Some("foo".into()),
            column_name: Some("id".into()),
            datatype_name: Some("integer".into()),
            constraint_name: Some("foo_pkey".into()),
            source_file: Some("parse_relation.c".into()),
            source_line: Some(1234),
            source_function: Some("parserOpenTable".into()),
            internal_query: Some("SELECT * FROM foo".into()),
            cursor_pos: Some(15),
            internal_pos: Some(7),
            backend_pid: 42,
            database: Some("mydb".into()),
            username: Some("postgres".into()),
        }
    }

    /// Helper: build a LogEntry with every optional field as None.
    fn minimal_entry() -> LogEntry {
        LogEntry {
            system_id: 1,
            timestamp: 0,
            severity: Severity::Log,
            sqlstate: *b"00000",
            message: "ok".into(),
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
            backend_pid: 0,
            database: None,
            username: None,
        }
    }

    #[test]
    fn log_entry_round_trip_all_fields() {
        let entry = full_entry();
        let bytes = rmp_serde::to_vec(&entry).unwrap();
        let decoded: LogEntry = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(entry, decoded);
    }

    #[test]
    fn log_entry_round_trip_minimal_fields() {
        let entry = minimal_entry();
        let bytes = rmp_serde::to_vec(&entry).unwrap();
        let decoded: LogEntry = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(entry, decoded);
    }

    #[test]
    fn batch_encode_decode_round_trip() {
        let entries = vec![full_entry(), minimal_entry()];
        let data = encode_batch(&entries).unwrap();
        let decoded = decode_batch(&data).unwrap();
        assert_eq!(entries, decoded);
    }

    #[test]
    fn batch_encode_empty() {
        let entries: Vec<LogEntry> = vec![];
        let data = encode_batch(&entries).unwrap();
        let decoded = decode_batch(&data).unwrap();
        assert!(decoded.is_empty());
    }

    /// A frame claiming 65535 entries in four bytes must not reserve capacity
    /// for 65535 entries. `LogEntry` is 392 bytes, so the naive hint is a
    /// 24.5 MiB allocation from a 4-byte input.
    ///
    /// This observes the allocator rather than recomputing the bound: asserting
    /// on an expression the test itself wrote proves nothing about what
    /// `decode_batch` did, and an earlier version of this test passed happily
    /// against the unfixed code.
    #[test]
    fn batch_decode_does_not_preallocate_on_the_peers_word() {
        let data = [PROTOCOL_VERSION, 0x00, 0xFF, 0xFF];

        reset_large_allocations();
        let err = decode_batch(&data).expect_err("frame claims entries it does not contain");
        let large = large_allocations();

        assert!(matches!(err, BatchDecodeError::TooShort));
        assert_eq!(
            large, 0,
            "decode_batch made {large} allocation(s) of >= {LARGE_ALLOCATION_THRESHOLD} bytes \
             from a 4-byte frame; it is trusting the peer's entry count"
        );
    }

    /// The bound must not clip a well-formed frame: every entry still decodes,
    /// and the capacity hint stays exact for honest input.
    #[test]
    fn batch_decode_bound_does_not_truncate_honest_frames() {
        let entries: Vec<LogEntry> = (0..64).map(|_| full_entry()).collect();
        let data = encode_batch(&entries).unwrap();

        let decoded = decode_batch(&data).unwrap();
        assert_eq!(decoded, entries);
        // An honest frame is large enough that the physical bound never binds,
        // so the Vec was sized once and never had to grow.
        assert_eq!(decoded.capacity(), entries.len());
    }

    /// A frame claiming a per-entry length larger than the frame must be
    /// refused, without panicking and without allocating on that length.
    #[test]
    fn batch_decode_rejects_an_oversized_entry_length() {
        let mut data = vec![PROTOCOL_VERSION, 0x00, 0x00, 0x01];
        data.extend_from_slice(&u32::MAX.to_be_bytes()); // entry length
        data.push(0x00); // one byte of "payload"

        reset_large_allocations();
        let err = decode_batch(&data).expect_err("entry length exceeds the frame");
        let large = large_allocations();

        assert!(matches!(err, BatchDecodeError::TooShort));
        assert_eq!(large, 0, "oversized entry length caused a large allocation");
    }

    // ── Frame splitting ─────────────────────────────────────────────────

    /// Every frame must independently decode, and the records must come back
    /// in order across the split — a frame boundary is not allowed to reorder
    /// or lose anything.
    #[test]
    fn batches_split_and_reassemble_in_order() {
        let entries: Vec<LogEntry> = (0..200)
            .map(|i| {
                let mut e = full_entry();
                e.timestamp = i;
                e
            })
            .collect();

        // A budget far below one batch, forcing many frames.
        let frames = encode_batches(&entries, 2048).unwrap();
        assert!(frames.len() > 1, "budget should have forced a split");

        let mut round_tripped = Vec::new();
        for frame in &frames {
            assert!(
                frame.len() <= 2048,
                "frame of {} bytes over budget",
                frame.len()
            );
            round_tripped.extend(decode_batch(frame).expect("each frame decodes alone"));
        }
        assert_eq!(round_tripped, entries);
    }

    /// The regression this exists for: a batch the sender could once emit whole
    /// and the receiver would reject whole, losing every record in it.
    #[test]
    fn a_batch_larger_than_the_frame_limit_is_split_not_lost() {
        // ~1200 entries of ~1 KiB is the error-storm shape: over 1 MiB in one
        // drain at default GUC settings.
        let entries: Vec<LogEntry> = (0..1200)
            .map(|i| {
                let mut e = minimal_entry();
                e.timestamp = i;
                e.message = "x".repeat(1024);
                e
            })
            .collect();

        let single = encode_batch(&entries).unwrap();
        assert!(
            single.len() > MAX_FRAME_BYTES,
            "precondition: this batch overflows one frame ({} bytes)",
            single.len()
        );

        let frames = encode_batches(&entries, MAX_FRAME_BYTES).unwrap();
        assert!(frames.len() > 1);
        for frame in &frames {
            assert!(
                frame.len() <= MAX_FRAME_BYTES,
                "frame of {} bytes exceeds the receiver's limit",
                frame.len()
            );
        }
        let total: usize = frames.iter().map(|f| decode_batch(f).unwrap().len()).sum();
        assert_eq!(total, entries.len(), "records lost in the split");
    }

    /// A batch that fits stays one frame — splitting must not fragment the
    /// common case into a stream per record.
    #[test]
    fn a_small_batch_is_a_single_frame() {
        let entries = vec![full_entry(), minimal_entry()];
        let frames = encode_batches(&entries, MAX_FRAME_BYTES).unwrap();
        assert_eq!(frames.len(), 1);
        assert_eq!(decode_batch(&frames[0]).unwrap(), entries);
    }

    #[test]
    fn no_entries_produce_no_frames() {
        assert!(encode_batches(&[], MAX_FRAME_BYTES).unwrap().is_empty());
    }

    /// The entry-count field is 16 bits; splitting must respect that
    /// independently of the byte budget, or the count silently wraps.
    #[test]
    fn frames_respect_the_entry_count_limit() {
        let entries: Vec<LogEntry> = (0..MAX_ENTRIES_PER_FRAME + 100)
            .map(|_| minimal_entry())
            .collect();

        // A byte budget large enough that only the count limit can split it.
        let frames = encode_batches(&entries, usize::MAX / 2).unwrap();
        assert_eq!(frames.len(), 2, "should split on the count limit alone");

        let mut total = 0;
        for frame in &frames {
            let decoded = decode_batch(frame).unwrap();
            assert!(decoded.len() <= MAX_ENTRIES_PER_FRAME);
            total += decoded.len();
        }
        assert_eq!(total, entries.len());
    }

    /// encode_batch used to assert here, aborting the background worker for a
    /// configuration an operator can actually set (buffer_size = 65536).
    #[test]
    fn encode_batch_reports_too_many_entries_instead_of_panicking() {
        let entries: Vec<LogEntry> = (0..MAX_ENTRIES_PER_FRAME + 1)
            .map(|_| minimal_entry())
            .collect();

        match encode_batch(&entries) {
            Err(BatchEncodeError::TooManyEntries(n)) => assert_eq!(n, entries.len()),
            other => panic!("expected TooManyEntries, got {other:?}"),
        }
    }

    #[test]
    fn batch_decode_rejects_wrong_version() {
        let entries = vec![minimal_entry()];
        let mut data = encode_batch(&entries).unwrap();
        // Corrupt the version byte.
        data[0] = 0xFF;
        match decode_batch(&data) {
            Err(BatchDecodeError::UnsupportedVersion(0xFF)) => {} // expected
            other => panic!("expected UnsupportedVersion(0xFF), got {other:?}"),
        }
    }
}
