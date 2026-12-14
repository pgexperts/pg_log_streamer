// MPSC ring buffer for passing log entries from PostgreSQL backends to the
// background worker. In production this struct lives in PG shared memory;
// the data slice occupies a contiguous region immediately after it. Multiple
// backends write concurrently (via emit_log_hook) and a single BGW reads.
//
// Concurrency asymmetry: MPSC from the system's point of view (many backend
// producers, one BGW consumer). From the ring's point of view the producer
// side is multi-writer (fetch_add + per-slot CAS) while the consumer side is
// effectively single-reader — we rely on that to let read_pos be a plain
// non-atomic u64 and try_read take &mut self.
//
// Layout note: RingBufferHeader is placed at the start of a PG shared-memory
// segment, followed immediately by slot_count * (SLOT_HEADER_SIZE + slot_size)
// bytes of slot storage. #[repr(C)] is mandatory because multiple OS processes
// attach to the same segment and all must agree on field offsets.
//
// Key design choices:
// - Lock-free write path using atomic fetch_add to claim slots, then CAS to
//   transition slot state. This avoids contention on a global mutex, which
//   matters because the producer side runs inside emit_log_hook on arbitrary
//   backends and MUST NOT block (see hook.rs).
// - Overflow drops messages (increments drop_count) rather than blocking,
//   because blocking inside emit_log_hook would stall the backend. This is
//   the core "drop, don't queue" invariant of the whole extension.
// - Slot state machine: EMPTY -> WRITING -> READY -> READING -> EMPTY.
//   The two intermediate states prevent the reader from seeing partial writes
//   and prevent a new writer from clobbering data the reader is consuming.
// - Memory orderings: Release on state stores (publish written data),
//   Acquire on CAS success (read published data), Relaxed on counters.
//   The Release/Acquire pair on the per-slot state byte is what makes the
//   payload bytes visible to the consumer without a heavier fence.

use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};

const SLOT_EMPTY: u8 = 0;
const SLOT_WRITING: u8 = 1;
const SLOT_READY: u8 = 2;
const SLOT_READING: u8 = 3;

/// Metadata prefix per slot: 1 byte state + 4 bytes length.
const SLOT_HEADER_SIZE: usize = 5;

// repr(C) is load-bearing: this header lives in PG shared memory and is
// accessed from multiple OS processes (every backend plus the BGW). Rust's
// default layout offers no cross-process stability.
#[repr(C)]
pub struct RingBufferHeader {
    // Monotonically increasing write cursor. Producers claim slots with
    // fetch_add; the modulo by slot_count gives the actual slot index.
    // Never decreases — wrap is handled by the per-slot CAS refusing to
    // overwrite a slot that is not EMPTY.
    write_pos: AtomicU64,
    // read_pos is only touched by the single consumer, so no atomic needed.
    // Enforced by try_read taking &mut self.
    read_pos: u64,
    drop_count: AtomicU64,
    /// Entries the background worker consumed from the ring but never
    /// delivered, because the retry backlog was already full during an
    /// outage.
    ///
    /// Distinct from `drop_count`, which counts messages a *backend* could not
    /// enqueue. Both are lost log records, but they are lost at opposite ends
    /// and for opposite reasons — a full ring versus an unreachable receiver —
    /// and an operator needs to tell them apart to know which end to fix.
    undelivered_count: AtomicU64,
    pub messages_sent: AtomicU64,
    pub bytes_sent: AtomicU64,
    pub connection_errors: AtomicU64,
    pub connected: AtomicU8,
    slot_count: u32,
    slot_size: u32,
    pub system_id: u64,
}

impl RingBufferHeader {
    /// Create a new header for a buffer with the given geometry.
    /// The caller is responsible for allocating `total_data_size()` bytes
    /// of zeroed memory for the slot data region.
    pub fn init(slot_count: u32, slot_size: u32) -> Self {
        Self {
            write_pos: AtomicU64::new(0),
            read_pos: 0,
            drop_count: AtomicU64::new(0),
            undelivered_count: AtomicU64::new(0),
            messages_sent: AtomicU64::new(0),
            bytes_sent: AtomicU64::new(0),
            connection_errors: AtomicU64::new(0),
            connected: AtomicU8::new(0),
            slot_count,
            slot_size,
            system_id: 0,
        }
    }

    /// Total bytes needed for the slot data region (excludes the header).
    pub fn total_data_size(slot_count: u32, slot_size: u32) -> usize {
        slot_count as usize * Self::slot_stride(slot_size)
    }

    /// Stride in bytes for one slot: state byte + length u32 + payload.
    fn slot_stride(slot_size: u32) -> usize {
        SLOT_HEADER_SIZE + slot_size as usize
    }

    /// Byte offset of slot `index` within the data region.
    fn slot_offset(&self, index: u32) -> usize {
        index as usize * Self::slot_stride(self.slot_size)
    }

    /// Get a pointer to the AtomicU8 state byte of a slot. Returns a raw
    /// pointer to avoid holding a borrow on the data slice, which would
    /// conflict with the mutable borrow needed to write payload bytes.
    /// The caller must ensure `data` lives long enough.
    fn slot_state_ptr(&self, data: *const u8, index: u32) -> *const AtomicU8 {
        let off = self.slot_offset(index);
        // SAFETY: AtomicU8 is #[repr(transparent)] over u8, same layout.
        unsafe { data.add(off) as *const AtomicU8 }
    }

    /// Write `msg` into the next available slot. Returns Err(()) if the
    /// message is too large or the buffer is full (message is dropped in
    /// both cases). Takes `&self` because multiple backends call this
    /// concurrently.
    pub fn try_write(&self, msg: &[u8], data: &mut [u8]) -> Result<(), ()> {
        // Oversized messages are dropped rather than truncated — truncation
        // would silently corrupt the payload, and the operator can raise
        // max_message_size if they see a growing drop count.
        if msg.len() > self.slot_size as usize {
            self.drop_count.fetch_add(1, Ordering::Relaxed);
            return Err(());
        }

        // Claim the next write position. Relaxed is fine — the slot state
        // CAS below provides the real happens-before edge with the consumer;
        // write_pos itself is just a slot-selection counter, not a
        // synchronization primitive for payload data.
        let pos = self.write_pos.fetch_add(1, Ordering::Relaxed);
        let index = (pos % self.slot_count as u64) as u32;

        // Use a raw pointer to avoid borrowing `data` immutably (which would
        // conflict with the mutable slice writes below).
        // SAFETY: the pointer is derived from a valid mutable slice and the
        // AtomicU8 at byte 0 of each slot is never written via non-atomic ops.
        let state = unsafe { &*self.slot_state_ptr(data.as_ptr(), index) };
        // The CAS enforces the core invariant: only one producer may hold
        // WRITING on a slot at a time, and a slot may not be reused until
        // the consumer has taken it back to EMPTY. Failure here is the
        // overflow path — the consumer hasn't drained this slot yet, so we
        // drop. Acquire on success pairs with the consumer's Release store
        // of EMPTY, so we see the empty slot body before overwriting it.
        if state
            .compare_exchange(
                SLOT_EMPTY,
                SLOT_WRITING,
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .is_err()
        {
            self.drop_count.fetch_add(1, Ordering::Relaxed);
            return Err(());
        }

        // Write length (native endian) and payload into the slot body.
        let off = self.slot_offset(index);
        let len_bytes = (msg.len() as u32).to_ne_bytes();
        data[off + 1..off + 5].copy_from_slice(&len_bytes);
        data[off + SLOT_HEADER_SIZE..off + SLOT_HEADER_SIZE + msg.len()].copy_from_slice(msg);

        // Publish the slot. Release ensures the payload is visible before
        // the reader sees READY — matched by the Acquire CAS in try_read.
        state.store(SLOT_READY, Ordering::Release);
        Ok(())
    }

    /// Read the next message from the buffer into `out`, returning the
    /// message length. Returns None if no message is ready. Takes `&mut self`
    /// because only the single consumer (BGW) calls this — the &mut is how
    /// we statically forbid a second concurrent reader and let read_pos
    /// stay non-atomic.
    pub fn try_read(&mut self, out: &mut [u8], data: &[u8]) -> Option<usize> {
        let index = (self.read_pos % self.slot_count as u64) as u32;

        // SAFETY: same as try_write — use raw pointer to avoid borrow conflict.
        let state = unsafe { &*self.slot_state_ptr(data.as_ptr(), index) };
        if state
            .compare_exchange(
                SLOT_READY,
                SLOT_READING,
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .is_err()
        {
            return None;
        }

        let off = self.slot_offset(index);
        let len = u32::from_ne_bytes(data[off + 1..off + 5].try_into().unwrap()) as usize;

        out[..len].copy_from_slice(&data[off + SLOT_HEADER_SIZE..off + SLOT_HEADER_SIZE + len]);

        // Release the slot back to EMPTY so writers can reclaim it. Release
        // pairs with the Acquire CAS on SLOT_EMPTY in try_write, ensuring a
        // future producer sees our "done reading" signal before it
        // overwrites the payload bytes.
        state.store(SLOT_EMPTY, Ordering::Release);
        self.read_pos += 1;
        Some(len)
    }

    pub fn drop_count(&self) -> u64 {
        self.drop_count.load(Ordering::Relaxed)
    }

    /// Record entries the worker consumed but could not deliver.
    pub fn add_undelivered(&self, n: u64) {
        self.undelivered_count.fetch_add(n, Ordering::Relaxed);
    }

    pub fn undelivered_count(&self) -> u64 {
        self.undelivered_count.load(Ordering::Relaxed)
    }

    /// Approximate number of unread messages. This is a snapshot —
    /// concurrent writers may change it immediately after reading.
    pub fn current_usage(&self) -> u64 {
        let w = self.write_pos.load(Ordering::Relaxed);
        w.saturating_sub(self.read_pos)
    }

    pub fn slot_count(&self) -> u32 {
        self.slot_count
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use std::thread;

    fn make_buffer(slot_count: u32, slot_size: u32) -> (RingBufferHeader, Vec<u8>) {
        let data_size = RingBufferHeader::total_data_size(slot_count, slot_size);
        let data = vec![0u8; data_size];
        let header = RingBufferHeader::init(slot_count, slot_size);
        (header, data)
    }

    #[test]
    fn write_and_read_single_message() {
        let (mut header, mut data) = make_buffer(4, 64);
        let msg = b"hello world";
        header.try_write(msg, &mut data).unwrap();

        let mut out = vec![0u8; 64];
        let len = header.try_read(&mut out, &data).unwrap();
        assert_eq!(&out[..len], msg);
    }

    #[test]
    fn write_fills_buffer_then_drops() {
        let (header, mut data) = make_buffer(2, 64);
        header.try_write(b"one", &mut data).unwrap();
        header.try_write(b"two", &mut data).unwrap();
        assert!(header.try_write(b"three", &mut data).is_err());
        assert_eq!(header.drop_count(), 1);
        // A backend enqueue failure is not an undelivered record: the two
        // counters point at different ends of the pipeline and must not alias.
        assert_eq!(header.undelivered_count(), 0);
        header.add_undelivered(3);
        assert_eq!(header.undelivered_count(), 3);
        assert_eq!(header.drop_count(), 1, "add_undelivered must not touch it");
    }

    #[test]
    fn read_empty_returns_none() {
        let (mut header, data) = make_buffer(4, 64);
        let mut out = vec![0u8; 64];
        assert!(header.try_read(&mut out, &data).is_none());
    }

    #[test]
    fn write_read_wrap_around() {
        let (mut header, mut data) = make_buffer(2, 64);
        // Several full cycles through a 2-slot buffer.
        for round in 0..5 {
            let a = format!("round-{}-a", round);
            let b = format!("round-{}-b", round);
            header.try_write(a.as_bytes(), &mut data).unwrap();
            header.try_write(b.as_bytes(), &mut data).unwrap();

            let mut out = vec![0u8; 64];
            let len = header.try_read(&mut out, &data).unwrap();
            assert_eq!(&out[..len], a.as_bytes());

            let len = header.try_read(&mut out, &data).unwrap();
            assert_eq!(&out[..len], b.as_bytes());
        }
        assert_eq!(header.drop_count(), 0);
    }

    #[test]
    fn concurrent_writers() {
        let (header, data) = make_buffer(128, 64);
        let header = Arc::new(Mutex::new(header));
        // Shared data protected by mutex — in production the PG shared
        // memory region is the synchronization boundary instead.
        let data = Arc::new(Mutex::new(data));

        let num_threads = 8;
        let msgs_per_thread = 100;
        let mut handles = Vec::new();

        for t in 0..num_threads {
            let h = Arc::clone(&header);
            let d = Arc::clone(&data);
            handles.push(thread::spawn(move || {
                let mut written = 0u64;
                for i in 0..msgs_per_thread {
                    let msg = format!("t{}-m{}", t, i);
                    let header = h.lock().unwrap();
                    let mut data = d.lock().unwrap();
                    if header.try_write(msg.as_bytes(), &mut data).is_ok() {
                        written += 1;
                    }
                }
                written
            }));
        }

        let total_written: u64 = handles.into_iter().map(|h| h.join().unwrap()).sum();
        let header = header.lock().unwrap();
        let total_attempted = (num_threads * msgs_per_thread) as u64;
        assert_eq!(total_written + header.drop_count(), total_attempted);
    }

    #[test]
    fn message_too_large_is_dropped() {
        let (header, mut data) = make_buffer(4, 8);
        let big = vec![0xAA; 9]; // one byte over slot_size
        assert!(header.try_write(&big, &mut data).is_err());
        assert_eq!(header.drop_count(), 1);
    }

    #[test]
    fn current_usage_tracks_occupancy() {
        let (mut header, mut data) = make_buffer(4, 64);
        assert_eq!(header.current_usage(), 0);

        header.try_write(b"a", &mut data).unwrap();
        header.try_write(b"b", &mut data).unwrap();
        assert_eq!(header.current_usage(), 2);

        let mut out = vec![0u8; 64];
        header.try_read(&mut out, &data).unwrap();
        assert_eq!(header.current_usage(), 1);
    }
}
