#![forbid(unsafe_code)]
//! Layer 5 virtual hardware, VFS, CoW snapshots, `< 4 GiB` allocator, locks, clock, RNG, and watchdog (`docs/04`).

pub mod alloc32;
pub mod blake3;
pub mod clock_rng;
pub mod cow;
pub mod hid_audio;
pub mod locks;
pub mod page_table;
pub mod vfs;

pub use alloc32::{ALLOC32_MAX, ALLOC32_MIN, Allocator32};
pub use clock_rng::{
    ChaCha20Rng, DEFAULT_LOCALE, DEFAULT_TZ, FuelWatchdog, VirtualClock, VirtualKeychain,
};
pub use cow::{SnapshotManifest, SnapshotStore};
pub use hid_audio::{A11yBackend, A11yNode, HidEvent, HidQueue, NullAudioSink};
pub use locks::{FileLockTable, LockError, LockKind};
pub use page_table::{PagePerm, SubPageTable};
pub use sylix_flight::EventKind;
pub use sylix_hal::PageSize;
pub use vfs::{
    VfsPolicy, canonical_lookup_key, is_windows_reserved_name, normalize_nfc, normalize_nfd,
};

/// Structured errors returned by `sylix-vhw` subsystems.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VhwError {
    InvalidArgument(&'static str),
    QuotaExceeded,
    IntegrityMismatch,
    NotFound,
    IoError,
}
