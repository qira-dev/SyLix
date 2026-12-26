#![forbid(unsafe_code)]
//! Layer 3 Windows NT guest OS personality and `WaitForAll`/`NTSYNC` contracts (`S22`, `S31`, `docs/03 §3`).

pub use sylix_dbt::MAX_BLOCK_INSNS;
pub use sylix_gpu_vk::GpuMode;
pub use sylix_hal::{CanonicalErr, NtSyncStatus, PageSize};
pub use sylix_loader::PersonalityId;
pub use sylix_vm::ExitReason;
pub use sylix_vnet::NetMode;

/// Windows personality identifier.
pub const PERSONALITY: PersonalityId = PersonalityId::Windows;

/// Selected synchronization backend for `WaitForMultipleObjects(waitAll=true)` (`S22`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncBackend {
    NtSyncKernel,
    InProcArbiter,
}

impl SyncBackend {
    #[must_use]
    pub const fn from_probe(status: NtSyncStatus) -> Self {
        match status {
            NtSyncStatus::Available => Self::NtSyncKernel,
            NtSyncStatus::Unavailable => Self::InProcArbiter,
        }
    }
}

/// Maps canonical errors to Win32 / `NTSTATUS` values (`docs/03 §6`).
#[must_use]
pub const fn map_win32_error(err: CanonicalErr) -> i32 {
    match err {
        CanonicalErr::Perm | CanonicalErr::Acces => 5,
        CanonicalErr::NoEnt => 2,
        CanonicalErr::Exist => 183,
        CanonicalErr::Inval => 87,
        CanonicalErr::NoMem => 14,
        CanonicalErr::NoSys => 120,
        CanonicalErr::TimedOut => 1460,
        CanonicalErr::Again => 10035,
        CanonicalErr::Intr => 10004,
        CanonicalErr::Io => 1117,
        CanonicalErr::Fault => 998,
    }
}
