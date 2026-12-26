//! Synthetic `.app` bundle injector, `Info.plist` metadata, `APFS` case-insensitive lookup,
//! and cross-ABI `va_list` argument marshaling (`S23`, `docs/03 §5`, `§6`).

use std::collections::BTreeMap;

/// Synthetic `.app` bundle metadata guaranteeing valid `Info.plist` queries without unbundled `abort()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppBundleMetadata {
    pub bundle_identifier: String,
    pub bundle_executable: String,
    pub bundle_version: String,
    pub bundle_short_version: String,
    pub usage_descriptions: BTreeMap<String, String>,
}

impl AppBundleMetadata {
    /// Builds a valid synthetic `.app` bundle context with default privacy usage strings.
    #[must_use]
    pub fn synthetic(bundle_identifier: &str, executable_name: &str) -> Self {
        let mut usage_descriptions = BTreeMap::new();
        usage_descriptions.insert(
            "NSCameraUsageDescription".to_string(),
            "SyLix headless virtual camera".to_string(),
        );
        usage_descriptions.insert(
            "NSLocationWhenInUseUsageDescription".to_string(),
            "SyLix virtual location context".to_string(),
        );
        usage_descriptions.insert(
            "NSMicrophoneUsageDescription".to_string(),
            "SyLix virtual audio sink".to_string(),
        );
        Self {
            bundle_identifier: bundle_identifier.to_string(),
            bundle_executable: executable_name.to_string(),
            bundle_version: "1".to_string(),
            bundle_short_version: "1.0.0".to_string(),
            usage_descriptions,
        }
    }

    /// Queries an `Info.plist` string key (`CFBundleIdentifier`, `CFBundleExecutable`, usage strings, etc.).
    #[must_use]
    pub fn info_plist_value(&self, key: &str) -> Option<&str> {
        match key {
            "CFBundleIdentifier" => Some(&self.bundle_identifier),
            "CFBundleExecutable" => Some(&self.bundle_executable),
            "CFBundleVersion" => Some(&self.bundle_version),
            "CFBundleShortVersionString" => Some(&self.bundle_short_version),
            _ => self.usage_descriptions.get(key).map(String::as_str),
        }
    }

    /// Validates that required bundle identifiers exist so frameworks never abort on unbundled launch.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        !self.bundle_identifier.is_empty()
            && !self.bundle_executable.is_empty()
            && !self.bundle_version.is_empty()
    }
}

/// Default `APFS` case-insensitive path lookup helper for case-sensitive Linux hosts (`docs/03 §6`).
#[must_use]
pub fn apfs_find_path<'a>(entries: &'a [String], target: &str) -> Option<&'a str> {
    let target_lower = target.to_ascii_lowercase();
    entries
        .iter()
        .find(|e| e.to_ascii_lowercase() == target_lower)
        .map(String::as_str)
}

/// Cross-ABI variadic argument value (`va_list` thunk model, `S23`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaArg {
    Int(i64),
    Uint(u64),
    Ptr(u64),
}

/// Portable `va_list` cursor marshaling between `SysV AMD64`, `Windows x64`, and `AAPCS64` (`S23`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossAbiVaList {
    args: Vec<VaArg>,
    cursor: usize,
}

impl CrossAbiVaList {
    #[must_use]
    pub fn new(args: Vec<VaArg>) -> Self {
        Self { args, cursor: 0 }
    }

    /// Consumes the next variadic integer argument in call order.
    pub fn next_int(&mut self) -> Option<i64> {
        let val = self.args.get(self.cursor).copied()?;
        self.cursor += 1;
        match val {
            VaArg::Int(v) => Some(v),
            VaArg::Uint(v) => Some(v as i64),
            VaArg::Ptr(v) => Some(v as i64),
        }
    }

    /// Consumes the next variadic pointer argument in call order.
    pub fn next_ptr(&mut self) -> Option<u64> {
        let val = self.args.get(self.cursor).copied()?;
        self.cursor += 1;
        match val {
            VaArg::Ptr(v) => Some(v),
            VaArg::Uint(v) => Some(v),
            VaArg::Int(v) => Some(v as u64),
        }
    }

    #[must_use]
    pub fn remaining(&self) -> usize {
        self.args.len().saturating_sub(self.cursor)
    }
}
