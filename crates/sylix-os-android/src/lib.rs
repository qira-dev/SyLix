#![forbid(unsafe_code)]
//! Layer 3 Android guest OS personality (`Bionic`/`Binder`, `16 KB` alignment, hardened ZIP guard) (`S08`, `docs/03 §4`).

pub mod alignment;
pub mod binder;

pub use alignment::{
    SoAlignment, ZipArchiveGuard, ZipGuardConfig, ZipGuardError, check_so_alignment,
};
pub use binder::{BinderRegistry, BinderService, BionicNamespace};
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

#[cfg(test)]
mod tests {
    use super::*;
    use sylix_loader::{SymbolResolver, SymbolSource};
    use sylix_vhw::{PagePerm, page_table::SubPageTable};

    #[test]
    fn page_shadow_bitmask_4k_on_16k_and_so_alignment() {
        let mut map = SubPageTable::new(PageSize::P16K, PageSize::P4K);
        map.set_perm(0x1_0000, PagePerm(PagePerm::READ | PagePerm::WRITE));
        assert!(map.check_access(0x1_0000, PagePerm::WRITE));
        assert!(!map.check_access(0x1_1000, PagePerm::WRITE));

        let mut elf = vec![0u8; 64 + 56];
        elf[0..4].copy_from_slice(b"\x7FELF");
        elf[4] = 2;
        elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&1u16.to_le_bytes());
        elf[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        elf[80..88].copy_from_slice(&0x1_0000u64.to_le_bytes());
        elf[104..112].copy_from_slice(&0x4000u64.to_le_bytes());
        elf[112..120].copy_from_slice(&16_384u64.to_le_bytes()); // 16 KB
        assert_eq!(check_so_alignment(&elf), Ok(SoAlignment::Aligned16K));

        elf[112..120].copy_from_slice(&4096u64.to_le_bytes()); // 4 KB only
        assert_eq!(check_so_alignment(&elf), Ok(SoAlignment::Unaligned4KOnly));

        let mut sym = SymbolResolver::new();
        sym.insert(SymbolSource::GuestBinary, "JNI_OnLoad", 0x1_0200);
        assert_eq!(
            sym.resolve("JNI_OnLoad"),
            Some((SymbolSource::GuestBinary, 0x1_0200))
        );
    }

    #[test]
    fn zip_guard_rejects_slip_duplicates_and_bombs() {
        let mut g = ZipArchiveGuard::new(ZipGuardConfig::default());
        assert_eq!(
            g.validate_entry("lib/arm64-v8a/libapp.so", 100, 1000),
            Ok(())
        );
        assert_eq!(
            g.validate_entry("../evil.so", 10, 10),
            Err(ZipGuardError::ZipSlipPath)
        );
        assert_eq!(
            g.validate_entry("lib/arm64-v8a/libapp.so", 100, 1000),
            Err(ZipGuardError::DuplicateEntry)
        );
        assert_eq!(
            g.validate_entry("bomb.bin", 1, 10_000),
            Err(ZipGuardError::CompressionRatioExceeded)
        );
    }

    #[test]
    fn binder_registry_and_bionic_namespace() {
        let reg = BinderRegistry::new();
        assert_eq!(reg.lookup(BinderService::ActivityManager), Some(1));
        assert_eq!(reg.lookup(BinderService::SurfaceFlinger), Some(4));

        let mut ns = BionicNamespace::new("app_ns", true);
        assert!(ns.isolated);
        assert!(ns.load_lib("libc++_shared.so"));
        assert!(ns.contains_lib("libc++_shared.so"));
    }
}
