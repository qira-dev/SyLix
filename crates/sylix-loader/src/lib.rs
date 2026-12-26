#![forbid(unsafe_code)]
//! Layer 2 binary format loader (`ELF`, `PE`, `Mach-O`, `APK`, `AAB`, `IPA`), `FairPlay` gate,
//! strict symbol interposition (`S19`), and `TLSDESC` model (`S25`, `docs/03`).

use std::collections::BTreeMap;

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
    ZipArchive,
    Unknown,
}

impl BinaryFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Elf32 => "elf32",
            Self::Elf64 => "elf64",
            Self::Pe32 => "pe32",
            Self::Pe32Plus => "pe32+",
            Self::MachO32 => "macho32",
            Self::MachO64 => "macho64",
            Self::FatMachO => "fat_macho",
            Self::ZipArchive => "zip_archive",
            Self::Unknown => "unknown",
        }
    }
}

/// Hard cryptographic wall check for Apple `FairPlay` binaries (`docs/03 §1.2`, exit code `40`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FairPlayStatus {
    Unencrypted,
    Encrypted { cryptid: u32 },
}

/// Guest OS personality identifiers (`BLUEPRINT.md §6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PersonalityId {
    Linux = 1,
    Windows = 2,
    Android = 3,
    MacOs = 4,
    Ios = 5,
}

impl PersonalityId {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
            Self::Android => "android",
            Self::MacOs => "macos",
            Self::Ios => "ios",
        }
    }
}

/// Errors emitted during binary parsing and validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoaderError {
    Truncated,
    InvalidMagic,
    OverlappingLoadSegments,
    InvalidHeader(&'static str),
}

/// Parsed `ELF64` `PT_LOAD` segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElfLoadSegment {
    pub vaddr: u64,
    pub memsz: u64,
    pub filesz: u64,
    pub align: u64,
    pub flags: u32,
}

/// Parsed `ELF64` metadata (`docs/03 §1.1`, `§6`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Elf64Info {
    pub machine: u16,
    pub entry_point: u64,
    pub aligned_16k: bool,
    pub load_segments: Vec<ElfLoadSegment>,
}

/// Parsed `Mach-O 64` inspection result including `FairPlay` check (`docs/03 §1.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MachO64Info {
    pub cputype: u32,
    pub ncmds: u32,
    pub fairplay: FairPlayStatus,
}

/// Unified inspection report emitted by `sylix inspect`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectReport {
    pub format: BinaryFormat,
    pub arch: &'static str,
    pub fairplay: FairPlayStatus,
    pub aligned_16k: bool,
    pub entry_point: u64,
}

/// Magic-byte format detection (`docs/03 §1.1`).
#[must_use]
pub fn detect_format(bytes: &[u8]) -> BinaryFormat {
    if bytes.len() < 4 {
        return BinaryFormat::Unknown;
    }
    let m4 = [bytes[0], bytes[1], bytes[2], bytes[3]];
    if m4 == [0x7F, b'E', b'L', b'F'] {
        return match bytes.get(4).copied() {
            Some(1) => BinaryFormat::Elf32,
            Some(2) => BinaryFormat::Elf64,
            _ => BinaryFormat::Unknown,
        };
    }
    if bytes[0] == b'M' && bytes[1] == b'Z' {
        if bytes.len() >= 0x40 {
            let pe_off =
                u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
            if let Some(opt_magic) = bytes.get(pe_off + 24..pe_off + 26) {
                return match u16::from_le_bytes([opt_magic[0], opt_magic[1]]) {
                    0x010B => BinaryFormat::Pe32,
                    0x020B => BinaryFormat::Pe32Plus,
                    _ => BinaryFormat::Unknown,
                };
            }
        }
        return BinaryFormat::Unknown;
    }
    match u32::from_le_bytes(m4) {
        0xFEED_FACE => BinaryFormat::MachO32,
        0xFEED_FACF => BinaryFormat::MachO64,
        0xBEBA_FECA | 0xCAFE_BABE => BinaryFormat::FatMachO,
        _ => {
            if m4 == [b'P', b'K', 0x03, 0x04] {
                BinaryFormat::ZipArchive
            } else {
                BinaryFormat::Unknown
            }
        }
    }
}

fn read_u16_le(bytes: &[u8], off: usize) -> Result<u16, LoaderError> {
    let end = off.checked_add(2).ok_or(LoaderError::Truncated)?;
    let s = bytes.get(off..end).ok_or(LoaderError::Truncated)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32, LoaderError> {
    let end = off.checked_add(4).ok_or(LoaderError::Truncated)?;
    let s = bytes.get(off..end).ok_or(LoaderError::Truncated)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(bytes: &[u8], off: usize) -> Result<u64, LoaderError> {
    let end = off.checked_add(8).ok_or(LoaderError::Truncated)?;
    let s = bytes.get(off..end).ok_or(LoaderError::Truncated)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

/// Parses an `ELF64` little-endian binary and checks for `PT_LOAD` overlaps and `16 KB` alignment.
pub fn parse_elf64(bytes: &[u8]) -> Result<Elf64Info, LoaderError> {
    if bytes.len() < 64 || &bytes[0..4] != b"\x7FELF" || bytes[4] != 2 {
        return Err(LoaderError::InvalidMagic);
    }
    let machine = read_u16_le(bytes, 18)?;
    let entry_point = read_u64_le(bytes, 24)?;
    let phoff = read_u64_le(bytes, 32)? as usize;
    let phentsize = read_u16_le(bytes, 54)? as usize;
    let phnum = read_u16_le(bytes, 56)? as usize;

    let mut load_segments: Vec<ElfLoadSegment> = Vec::new();
    let mut aligned_16k = true;
    for i in 0..phnum {
        let base = phoff
            .checked_add(i.checked_mul(phentsize).ok_or(LoaderError::Truncated)?)
            .ok_or(LoaderError::Truncated)?;
        if phentsize < 56 {
            return Err(LoaderError::InvalidHeader("ELF64 phentsize < 56"));
        }
        let p_type = read_u32_le(bytes, base)?;
        if p_type == 1 {
            // PT_LOAD
            let flags = read_u32_le(bytes, base + 4)?;
            let vaddr = read_u64_le(bytes, base + 16)?;
            let filesz = read_u64_le(bytes, base + 32)?;
            let memsz = read_u64_le(bytes, base + 40)?;
            let align = read_u64_le(bytes, base + 48)?;
            if align < 16_384 {
                aligned_16k = false;
            }
            load_segments.push(ElfLoadSegment {
                vaddr,
                memsz,
                filesz,
                align,
                flags,
            });
        }
    }

    // Reject overlapping PT_LOAD segments (`docs/03 §6`).
    let mut sorted = load_segments.clone();
    sorted.sort_unstable_by_key(|s| s.vaddr);
    for pair in sorted.windows(2) {
        let end_a = pair[0].vaddr.saturating_add(pair[0].memsz);
        if end_a > pair[1].vaddr {
            return Err(LoaderError::OverlappingLoadSegments);
        }
    }

    Ok(Elf64Info {
        machine,
        entry_point,
        aligned_16k,
        load_segments,
    })
}

/// Parses a `Mach-O 64` header and checks `LC_ENCRYPTION_INFO` / `LC_ENCRYPTION_INFO_64` (`cryptid != 0`).
pub fn parse_macho64(bytes: &[u8]) -> Result<MachO64Info, LoaderError> {
    const MH_MAGIC_64: u32 = 0xFEED_FACF;
    const LC_ENCRYPTION_INFO: u32 = 0x21;
    const LC_ENCRYPTION_INFO_64: u32 = 0x2C;

    if bytes.len() < 32 {
        return Err(LoaderError::Truncated);
    }
    let magic = read_u32_le(bytes, 0)?;
    if magic != MH_MAGIC_64 {
        return Err(LoaderError::InvalidMagic);
    }
    let cputype = read_u32_le(bytes, 4)?;
    let ncmds = read_u32_le(bytes, 16)?;
    let mut offset = 32usize;
    let mut fairplay = FairPlayStatus::Unencrypted;

    for _ in 0..ncmds {
        let cmd = read_u32_le(bytes, offset)?;
        let cmdsize = read_u32_le(bytes, offset + 4)? as usize;
        if cmdsize < 8 {
            return Err(LoaderError::InvalidHeader("Mach-O load command < 8 bytes"));
        }
        if (cmd == LC_ENCRYPTION_INFO || cmd == LC_ENCRYPTION_INFO_64) && cmdsize >= 20 {
            let cryptid = read_u32_le(bytes, offset + 16)?;
            if cryptid != 0 {
                fairplay = FairPlayStatus::Encrypted { cryptid };
            }
        }
        offset = offset.checked_add(cmdsize).ok_or(LoaderError::Truncated)?;
    }

    Ok(MachO64Info {
        cputype,
        ncmds,
        fairplay,
    })
}

/// Inspects an artifact buffer and produces a structured report (used by `sylix inspect`).
#[must_use]
pub fn inspect_bytes(bytes: &[u8]) -> InspectReport {
    let format = detect_format(bytes);
    match format {
        BinaryFormat::Elf64 => match parse_elf64(bytes) {
            Ok(info) => InspectReport {
                format,
                arch: match info.machine {
                    62 => "x86_64",
                    183 => "aarch64",
                    _ => "unknown",
                },
                fairplay: FairPlayStatus::Unencrypted,
                aligned_16k: info.aligned_16k,
                entry_point: info.entry_point,
            },
            Err(_) => InspectReport {
                format,
                arch: "unknown",
                fairplay: FairPlayStatus::Unencrypted,
                aligned_16k: false,
                entry_point: 0,
            },
        },
        BinaryFormat::MachO64 => match parse_macho64(bytes) {
            Ok(info) => InspectReport {
                format,
                arch: match info.cputype {
                    0x0100_0007 => "x86_64",
                    0x0100_000C => "aarch64",
                    _ => "unknown",
                },
                fairplay: info.fairplay,
                aligned_16k: info.cputype == 0x0100_000C,
                entry_point: 0,
            },
            Err(_) => InspectReport {
                format,
                arch: "unknown",
                fairplay: FairPlayStatus::Unencrypted,
                aligned_16k: false,
                entry_point: 0,
            },
        },
        _ => InspectReport {
            format,
            arch: "unknown",
            fairplay: FairPlayStatus::Unencrypted,
            aligned_16k: false,
            entry_point: 0,
        },
    }
}

/// Source layer for strict symbol interposition (`S19`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolSource {
    PreloadOverride,
    GuestBinary,
    HostThunk,
}

/// Strict interposition resolver: `preload -> guest -> host_thunk` (`S19`, `docs/03 §1.3`).
#[derive(Default)]
pub struct SymbolResolver {
    preload: BTreeMap<String, u64>,
    guest: BTreeMap<String, u64>,
    host_thunk: BTreeMap<String, u64>,
}

impl SymbolResolver {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, source: SymbolSource, name: impl Into<String>, addr: u64) {
        match source {
            SymbolSource::PreloadOverride => self.preload.insert(name.into(), addr),
            SymbolSource::GuestBinary => self.guest.insert(name.into(), addr),
            SymbolSource::HostThunk => self.host_thunk.insert(name.into(), addr),
        };
    }

    #[must_use]
    pub fn resolve(&self, name: &str) -> Option<(SymbolSource, u64)> {
        if let Some(&addr) = self.preload.get(name) {
            return Some((SymbolSource::PreloadOverride, addr));
        }
        if let Some(&addr) = self.guest.get(name) {
            return Some((SymbolSource::GuestBinary, addr));
        }
        if let Some(&addr) = self.host_thunk.get(name) {
            return Some((SymbolSource::HostThunk, addr));
        }
        None
    }

    /// Resolves a `TLSDESC` relocation safely (`S25`): weak-undef returns `0`.
    #[must_use]
    pub fn resolve_tlsdesc(&self, name: &str, weak_undef: bool) -> Option<u64> {
        if let Some((_, addr)) = self.resolve(name) {
            Some(addr)
        } else if weak_undef {
            Some(0)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_macho64_triggers_fairplay_wall() {
        let mut buf = vec![0u8; 32 + 24];
        buf[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes()); // MH_MAGIC_64
        buf[4..8].copy_from_slice(&0x0100_000Cu32.to_le_bytes()); // ARM64
        buf[16..20].copy_from_slice(&1u32.to_le_bytes()); // ncmds = 1
        // LC_ENCRYPTION_INFO_64 at offset 32
        buf[32..36].copy_from_slice(&0x2Cu32.to_le_bytes());
        buf[36..40].copy_from_slice(&24u32.to_le_bytes()); // cmdsize = 24
        buf[48..52].copy_from_slice(&1u32.to_le_bytes()); // cryptid = 1

        let rep = inspect_bytes(&buf);
        assert_eq!(rep.format, BinaryFormat::MachO64);
        assert_eq!(rep.fairplay, FairPlayStatus::Encrypted { cryptid: 1 });
    }

    #[test]
    fn elf64_parse_and_pt_load_overlap_rejection() {
        let mut buf = vec![0u8; 64 + 2 * 56];
        buf[0..4].copy_from_slice(b"\x7FELF");
        buf[4] = 2; // ELF64
        buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        buf[24..32].copy_from_slice(&0x40_1000u64.to_le_bytes()); // entry
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
        buf[56..58].copy_from_slice(&2u16.to_le_bytes()); // phnum

        // Segment 0: [0x400000, 0x404000) align 16KB
        buf[64..68].copy_from_slice(&1u32.to_le_bytes());
        buf[80..88].copy_from_slice(&0x40_0000u64.to_le_bytes());
        buf[104..112].copy_from_slice(&0x4000u64.to_le_bytes());
        buf[112..120].copy_from_slice(&16_384u64.to_le_bytes());

        // Segment 1: non-overlapping [0x404000, 0x408000) align 16KB
        buf[120..124].copy_from_slice(&1u32.to_le_bytes());
        buf[136..144].copy_from_slice(&0x40_4000u64.to_le_bytes());
        buf[160..168].copy_from_slice(&0x4000u64.to_le_bytes());
        buf[168..176].copy_from_slice(&16_384u64.to_le_bytes());

        let info = parse_elf64(&buf);
        assert!(info.is_ok());
        if let Ok(info) = info {
            assert!(info.aligned_16k);
            assert_eq!(info.entry_point, 0x40_1000);
        }

        // Now force overlap at 0x402000 -> must reject.
        buf[136..144].copy_from_slice(&0x40_2000u64.to_le_bytes());
        assert_eq!(parse_elf64(&buf), Err(LoaderError::OverlappingLoadSegments));
    }

    #[test]
    fn symbol_interposition_chain_and_weak_tlsdesc() {
        let mut res = SymbolResolver::new();
        res.insert(SymbolSource::HostThunk, "malloc", 0x3000);
        res.insert(SymbolSource::GuestBinary, "malloc", 0x2000);
        res.insert(SymbolSource::PreloadOverride, "malloc", 0x1000);
        assert_eq!(
            res.resolve("malloc"),
            Some((SymbolSource::PreloadOverride, 0x1000))
        );
        assert_eq!(res.resolve_tlsdesc("__tls_weak", true), Some(0));
        assert_eq!(res.resolve_tlsdesc("__tls_strong", false), None);
    }
}
