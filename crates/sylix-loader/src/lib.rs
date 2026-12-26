#![forbid(unsafe_code)]
//! Layer 2 binary format loader contracts (`ELF`, `PE`, `Mach-O`, `APK`, `AAB`, `IPA`) & FairPlay gate (`docs/03`).

pub use sylix_asm::AbiKind;
pub use sylix_flight::EventKind;
pub use sylix_hal::PageSize;
pub use sylix_vhw::PagePerm;

/// Supported executable and archive formats (`docs/03 §1.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryFormat {
    Elf32,
    Elf64,
    Pe32,
    Pe32Plus,
    MachO32,
    MachO64,
    FatMachO,
    Apk,
    Aab,
    Ipa,
}

/// Hard cryptographic wall check for Apple `FairPlay` binaries (`docs/03 §1.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FairPlayStatus {
    Unencrypted,
    Encrypted { cryptid: u32 },
}

/// Guest OS personality identifiers shared across `sylix-os-*` (`BLUEPRINT.md §6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PersonalityId {
    Linux = 1,
    Windows = 2,
    Android = 3,
    MacOs = 4,
    Ios = 5,
}
