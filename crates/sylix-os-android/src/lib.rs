#![forbid(unsafe_code)]
//! Layer 3 Android guest OS personality (`Bionic`/`Binder`, `16 KB` alignment) (`S08`, `docs/03 §4`).

pub use sylix_dbt::MAX_BLOCK_INSNS;
pub use sylix_gpu_vk::GpuMode;
pub use sylix_hal::{CanonicalErr, PageSize};
pub use sylix_loader::PersonalityId;
pub use sylix_vm::ExitReason;
pub use sylix_vnet::NetMode;

/// Android personality identifier.
pub const PERSONALITY: PersonalityId = PersonalityId::Android;

/// Required native `.so` alignment for Android 15+ (`S08`).
pub const ANDROID_16K_PAGE_SIZE: PageSize = PageSize::P16K;

/// Maps canonical errors to Bionic/Linux `errno` values (`docs/03 §6`).
#[must_use]
pub const fn map_errno(err: CanonicalErr) -> i32 {
    match err {
        CanonicalErr::Perm => 1,
        CanonicalErr::NoEnt => 2,
        CanonicalErr::Intr => 4,
        CanonicalErr::Io => 5,
        CanonicalErr::Again => 11,
        CanonicalErr::NoMem => 12,
        CanonicalErr::Acces => 13,
        CanonicalErr::Fault => 14,
        CanonicalErr::Exist => 17,
        CanonicalErr::Inval => 22,
        CanonicalErr::NoSys => 38,
        CanonicalErr::TimedOut => 110,
    }
}
