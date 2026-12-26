#![forbid(unsafe_code)]
//! Layer 1 lock-free crash flight recorder ring buffer and telemetry serializer (`S06`, `docs/05`).

use core::sync::atomic::{AtomicU64, Ordering};

/// Default power-of-2 ring capacity (`65,536 * 64 B = 4 MiB` flat memory).
pub const FLIGHT_RING_CAPACITY: usize = 65_536;

/// Event kind tags matching `docs/05_CLI_TELEMETRY_AND_TESTS.md §1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum EventKind {
    SyscallEnter = 1,
    SyscallExit = 2,
    MissingSymbol = 3,
    UnimplementedSyscall = 4,
    PageFault = 5,
    SmcInvalidate = 6,
    UnalignedRecover = 7,
    WatchpointHit = 8,
    BlockCompileCold = 9,
    BlockCompileHot = 10,
    DeoptCheckpoint = 11,
    GpuSubmit = 12,
    NetPacketDrop = 13,
    FuelExhausted = 14,
    GuestCrash = 15,
}

/// Fixed 64-byte flight event payload with zero uninitialized bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C, align(64))]
pub struct FlightEvent {
    pub seq: u64,
    pub vtime_ns: u64,
    pub thread_id: u32,
    pub kind: u16,
    pub personality: u8,
    pub flags: u8,
    pub guest_ip: u64,
    pub arg0: u64,
    pub arg1: u64,
    pub arg2: u64,
    pub _reserved: u64,
}

impl FlightEvent {
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        seq: u64,
        vtime_ns: u64,
        thread_id: u32,
        kind: EventKind,
        personality: u8,
        flags: u8,
        guest_ip: u64,
        arg0: u64,
        arg1: u64,
        arg2: u64,
    ) -> Self {
        Self {
            seq,
            vtime_ns,
            thread_id,
            kind: kind as u16,
            personality,
            flags,
            guest_ip,
            arg0,
            arg1,
            arg2,
            _reserved: 0,
        }
    }

    #[inline]
    fn pack_meta(&self) -> u64 {
        u64::from(self.thread_id)
            | (u64::from(self.kind) << 32)
            | (u64::from(self.personality) << 48)
            | (u64::from(self.flags) << 56)
    }

    #[inline]
    fn from_words(words: [u64; 8]) -> Self {
        let meta = words[2];
        Self {
            seq: words[0],
            vtime_ns: words[1],
            thread_id: meta as u32,
            kind: (meta >> 32) as u16,
            personality: (meta >> 48) as u8,
            flags: (meta >> 56) as u8,
            guest_ip: words[3],
            arg0: words[4],
            arg1: words[5],
            arg2: words[6],
            _reserved: words[7],
        }
    }
}

/// Safe, `unsafe`-free 64-byte aligned atomic slot preventing false sharing (`AGENTS.md §4`).
///
/// Layout:
/// - `[0]`: sequence stamp (`0` = empty/writing, `seq + 1` = committed; `Release` store / `Acquire` load)
/// - `[1]`: `vtime_ns`
/// - `[2]`: packed `(thread_id | kind<<32 | personality<<48 | flags<<56)`
/// - `[3]`: `guest_ip`
/// - `[4]`: `arg0`
/// - `[5]`: `arg1`
/// - `[6]`: `arg2`
/// - `[7]`: `_reserved` (`0`)
#[repr(C, align(64))]
pub struct FlightSlot(pub [AtomicU64; 8]);

impl FlightSlot {
    #[must_use]
    pub const fn empty() -> Self {
        Self([
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
        ])
    }
}

const _: () = assert!(core::mem::size_of::<FlightEvent>() == 64);
const _: () = assert!(core::mem::align_of::<FlightEvent>() == 64);
const _: () = assert!(core::mem::size_of::<FlightSlot>() == 64);
const _: () = assert!(core::mem::align_of::<FlightSlot>() == 64);

/// Lock-free fixed-capacity power-of-2 ring buffer (`S06`).
///
/// Recording executes zero heap allocations, zero mutex locks, and zero `unsafe`.
pub struct FlightRecorder {
    slots: Box<[FlightSlot]>,
    mask: usize,
    next_seq: AtomicU64,
}

impl FlightRecorder {
    /// Allocates a new recorder with power-of-2 capacity (defaults to `FLIGHT_RING_CAPACITY` if invalid).
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        let cap = if capacity >= 2 && capacity.is_power_of_two() {
            capacity
        } else {
            FLIGHT_RING_CAPACITY
        };
        let mut slots = Vec::with_capacity(cap);
        for _ in 0..cap {
            slots.push(FlightSlot::empty());
        }
        Self {
            slots: slots.into_boxed_slice(),
            mask: cap - 1,
            next_seq: AtomicU64::new(1),
        }
    }

    /// Creates a recorder with the default `65,536`-event (`4 MiB`) ring.
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(FLIGHT_RING_CAPACITY)
    }

    /// Returns the ring slot count.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    /// Returns total committed/attempted event sequence count.
    #[must_use]
    pub fn total_recorded(&self) -> u64 {
        self.next_seq.load(Ordering::Acquire).saturating_sub(1)
    }

    /// Records a single event lock-free with zero heap allocation.
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        vtime_ns: u64,
        thread_id: u32,
        kind: EventKind,
        personality: u8,
        flags: u8,
        guest_ip: u64,
        arg0: u64,
        arg1: u64,
        arg2: u64,
    ) -> u64 {
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let idx = (seq.wrapping_sub(1) as usize) & self.mask;
        let slot = &self.slots[idx];
        let event = FlightEvent::new(
            seq,
            vtime_ns,
            thread_id,
            kind,
            personality,
            flags,
            guest_ip,
            arg0,
            arg1,
            arg2,
        );

        // Publish order: mark writing (0), store payload, then Release-commit `seq`.
        slot.0[0].store(0, Ordering::Release);
        slot.0[1].store(event.vtime_ns, Ordering::Relaxed);
        slot.0[2].store(event.pack_meta(), Ordering::Relaxed);
        slot.0[3].store(event.guest_ip, Ordering::Relaxed);
        slot.0[4].store(event.arg0, Ordering::Relaxed);
        slot.0[5].store(event.arg1, Ordering::Relaxed);
        slot.0[6].store(event.arg2, Ordering::Relaxed);
        slot.0[7].store(0, Ordering::Relaxed);
        slot.0[0].store(seq, Ordering::Release);
        seq
    }

    /// Reads committed, non-torn events sorted chronologically (`oldest..newest`).
    #[must_use]
    pub fn snapshot(&self) -> Vec<FlightEvent> {
        let mut events = Vec::with_capacity(self.slots.len());
        for slot in &self.slots {
            let seq_before = slot.0[0].load(Ordering::Acquire);
            if seq_before == 0 {
                continue;
            }
            let words = [
                seq_before,
                slot.0[1].load(Ordering::Relaxed),
                slot.0[2].load(Ordering::Relaxed),
                slot.0[3].load(Ordering::Relaxed),
                slot.0[4].load(Ordering::Relaxed),
                slot.0[5].load(Ordering::Relaxed),
                slot.0[6].load(Ordering::Relaxed),
                slot.0[7].load(Ordering::Relaxed),
            ];
            let seq_after = slot.0[0].load(Ordering::Acquire);
            if seq_before == seq_after {
                events.push(FlightEvent::from_words(words));
            }
        }
        events.sort_unstable_by_key(|ev| ev.seq);
        events
    }

    /// Serializes the current chronological snapshot to deterministic JSON (`docs/05 §1`).
    #[must_use]
    pub fn dump_json(&self) -> String {
        let events = self.snapshot();
        let mut out = String::with_capacity(64 + events.len().saturating_mul(128));
        out.push_str("{\"schema_version\":1,\"total_recorded\":");
        out.push_str(&self.total_recorded().to_string());
        out.push_str(",\"events\":[");
        for (i, ev) in events.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"seq\":{},\"vtime_ns\":{},\"thread_id\":{},\"kind\":{},\"personality\":{},\"flags\":{},\"guest_ip\":\"0x{:x}\",\"arg0\":{},\"arg1\":{},\"arg2\":{}}}",
                ev.seq,
                ev.vtime_ns,
                ev.thread_id,
                ev.kind,
                ev.personality,
                ev.flags,
                ev.guest_ip,
                ev.arg0,
                ev.arg1,
                ev.arg2
            ));
        }
        out.push_str("]}");
        out
    }
}

impl Default for FlightRecorder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;

    #[test]
    fn flight_layouts_are_exact_64_bytes() {
        assert_eq!(core::mem::size_of::<FlightEvent>(), 64);
        assert_eq!(core::mem::align_of::<FlightEvent>(), 64);
        assert_eq!(core::mem::size_of::<FlightSlot>(), 64);
        assert_eq!(core::mem::align_of::<FlightSlot>(), 64);
        assert_eq!(EventKind::GuestCrash as u16, 15);
    }

    #[test]
    fn records_100k_events_across_4_threads_and_dumps_json() {
        let recorder = Arc::new(FlightRecorder::with_capacity(4096));
        let mut handles = Vec::with_capacity(4);
        for tid in 0..4u32 {
            let rec = Arc::clone(&recorder);
            handles.push(thread::spawn(move || {
                for i in 0..25_000u64 {
                    rec.record(
                        i,
                        tid,
                        EventKind::SyscallEnter,
                        1,
                        0,
                        0x4000 + i,
                        i,
                        u64::from(tid),
                        0,
                    );
                }
            }));
        }
        for h in handles {
            let _ = h.join();
        }

        assert_eq!(recorder.total_recorded(), 100_000);
        let snap = recorder.snapshot();
        assert!(!snap.is_empty());
        assert!(snap.len() <= 4096);
        for pair in snap.windows(2) {
            assert!(pair[0].seq < pair[1].seq);
        }

        let json = recorder.dump_json();
        assert!(json.starts_with("{\"schema_version\":1,\"total_recorded\":100000,\"events\":["));
        assert!(json.ends_with("]}"));
    }
}
