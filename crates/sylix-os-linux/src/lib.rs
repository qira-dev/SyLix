#![forbid(unsafe_code)]
//! Layer 3 Linux guest OS personality and `errno` mapping (`S31`, `docs/03 §2`, `§6`).

pub use sylix_dbt::MAX_BLOCK_INSNS;
pub use sylix_gpu_vk::GpuMode;
pub use sylix_hal::{CanonicalErr, PageSize};
pub use sylix_loader::PersonalityId;
pub use sylix_vm::ExitReason;
pub use sylix_vnet::NetMode;

/// Linux personality identifier.
pub const PERSONALITY: PersonalityId = PersonalityId::Linux;

/// Maps canonical errors to Linux `errno` values (`docs/03 §6`).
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_eagain_is_11() {
        assert_eq!(map_errno(CanonicalErr::Again), 11);
        assert_eq!(map_errno(CanonicalErr::NoSys), 38);
    }
}
