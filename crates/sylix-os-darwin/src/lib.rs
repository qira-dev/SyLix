#![forbid(unsafe_code)]
//! Layer 3 shared Darwin (`macOS` & unsigned `iOS`) personality contracts (`S10`, `S23`, `S31`, `docs/03 §5`).

pub use sylix_dbt::MAX_BLOCK_INSNS;
pub use sylix_gpu_vk::GpuMode;
pub use sylix_hal::{CanonicalErr, PageSize};
pub use sylix_loader::PersonalityId;
pub use sylix_vm::ExitReason;
pub use sylix_vnet::NetMode;

/// Shared Darwin personality identifiers.
pub const MACOS_PERSONALITY: PersonalityId = PersonalityId::MacOs;
pub const IOS_PERSONALITY: PersonalityId = PersonalityId::Ios;

/// Maps canonical errors to Darwin `errno` values (`EAGAIN = 35`, `ENOSYS = 78`, `docs/03 §6`).
#[must_use]
pub const fn map_errno(err: CanonicalErr) -> i32 {
    match err {
        CanonicalErr::Perm => 1,
        CanonicalErr::NoEnt => 2,
        CanonicalErr::Intr => 4,
        CanonicalErr::Io => 5,
        CanonicalErr::Again => 35,
        CanonicalErr::NoMem => 12,
        CanonicalErr::Acces => 13,
        CanonicalErr::Fault => 14,
        CanonicalErr::Exist => 17,
        CanonicalErr::Inval => 22,
        CanonicalErr::NoSys => 78,
        CanonicalErr::TimedOut => 60,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn darwin_eagain_is_35() {
        assert_eq!(map_errno(CanonicalErr::Again), 35);
        assert_eq!(map_errno(CanonicalErr::NoSys), 78);
        assert_eq!(map_errno(CanonicalErr::TimedOut), 60);
    }
}
