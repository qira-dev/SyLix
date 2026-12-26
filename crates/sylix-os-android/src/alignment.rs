//! Android `16 KB` `.so` alignment validator (`S08`) & hardened `APK`/`AAB` ZIP guard (`docs/03 §4`, `§6`).

use std::collections::BTreeSet;

use sylix_loader::{LoaderError, parse_elf64};

/// Result of checking a native Android `.so` library for Android 15+ `16 KB` page alignment (`S08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SoAlignment {
    Aligned16K,
    Unaligned4KOnly,
}

/// Validates an Android `ELF64` `.so` buffer for `PT_LOAD` overlaps and `16 KB` alignment (`S08`).
pub fn check_so_alignment(bytes: &[u8]) -> Result<SoAlignment, LoaderError> {
    let info = parse_elf64(bytes)?;
    if info.aligned_16k {
        Ok(SoAlignment::Aligned16K)
    } else {
        Ok(SoAlignment::Unaligned4KOnly)
    }
}

/// Security limits for `APK`/`AAB`/`IPA` archive extraction (`docs/03 §6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZipGuardConfig {
    pub max_entries: usize,
    pub max_compression_ratio: u64,
    pub max_uncompressed_bytes: u64,
}

impl Default for ZipGuardConfig {
    fn default() -> Self {
        Self {
            max_entries: 65_536,
            max_compression_ratio: 100,
            max_uncompressed_bytes: 2 * 1024 * 1024 * 1024, // 2 GiB
        }
    }
}

/// Archive security violation detected before extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZipGuardError {
    ZipSlipPath,
    DuplicateEntry,
    TooManyEntries,
    CompressionRatioExceeded,
    UncompressedSizeExceeded,
}

/// Validates archive entry metadata against Zip Slip, shadow duplicates, and Zip Bombs (`docs/03 §6`).
pub struct ZipArchiveGuard {
    cfg: ZipGuardConfig,
    seen: BTreeSet<String>,
    total_uncompressed: u64,
}

impl ZipArchiveGuard {
    #[must_use]
    pub fn new(cfg: ZipGuardConfig) -> Self {
        Self {
            cfg,
            seen: BTreeSet::new(),
            total_uncompressed: 0,
        }
    }

    pub fn validate_entry(
        &mut self,
        path: &str,
        compressed_bytes: u64,
        uncompressed_bytes: u64,
    ) -> Result<(), ZipGuardError> {
        if path.is_empty()
            || path.contains('\0')
            || path.starts_with('/')
            || path.starts_with('\\')
            || path.split(['/', '\\']).any(|seg| seg == "..")
        {
            return Err(ZipGuardError::ZipSlipPath);
        }
        if self.seen.len() >= self.cfg.max_entries {
            return Err(ZipGuardError::TooManyEntries);
        }
        if !self.seen.insert(path.to_string()) {
            return Err(ZipGuardError::DuplicateEntry);
        }
        self.total_uncompressed = self.total_uncompressed.saturating_add(uncompressed_bytes);
        if self.total_uncompressed > self.cfg.max_uncompressed_bytes {
            return Err(ZipGuardError::UncompressedSizeExceeded);
        }
        let denom = compressed_bytes.max(1);
        if uncompressed_bytes / denom > self.cfg.max_compression_ratio {
            return Err(ZipGuardError::CompressionRatioExceeded);
        }
        Ok(())
    }
}
