#![forbid(unsafe_code)]
//! Layer 5 virtual hardware, VFS, CoW snapshots, file locks, clock, HID, and keychain contracts (`docs/04`).

pub use sylix_flight::EventKind;
pub use sylix_hal::PageSize;

/// Per-personality file lock semantics (`S28`, `docs/04 §1.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockKind {
    PosixFcntl,
    PosixOfd,
    BsdFlock,
    WindowsRange,
}

/// Sub-page permission flags for `4 KB` guests on `16 KB` / `64 KB` hosts (`S08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PagePerm(pub u8);

impl PagePerm {
    pub const READ: u8 = 1 << 0;
    pub const WRITE: u8 = 1 << 1;
    pub const EXEC: u8 = 1 << 2;
}
