#![forbid(unsafe_code)]
//! Layer 1 lock-free crash flight recorder ring layout (`S06`, `docs/05`).

use core::sync::atomic::AtomicU64;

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

/// Safe, `unsafe`-free 64-byte aligned atomic slot preventing false sharing (`AGENTS.md §4`).
#[repr(C, align(64))]
pub struct FlightSlot(pub [AtomicU64; 8]);

const _: () = assert!(core::mem::size_of::<FlightEvent>() == 64);
const _: () = assert!(core::mem::align_of::<FlightEvent>() == 64);
const _: () = assert!(core::mem::size_of::<FlightSlot>() == 64);
const _: () = assert!(core::mem::align_of::<FlightSlot>() == 64);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flight_layouts_are_exact_64_bytes() {
        assert_eq!(core::mem::size_of::<FlightEvent>(), 64);
        assert_eq!(core::mem::align_of::<FlightEvent>(), 64);
        assert_eq!(core::mem::size_of::<FlightSlot>(), 64);
        assert_eq!(core::mem::align_of::<FlightSlot>(), 64);
        assert_eq!(EventKind::GuestCrash as u16, 15);
    }
}
