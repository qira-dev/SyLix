//! Clean-room Darwin syscall bridge, `_tlv_bootstrap` TLS table (`S25`), and missing-symbol
//! JSON telemetry (`exit 20`, `docs/03 §5`, `§6`).

use std::collections::BTreeMap;

use sylix_hal::CanonicalErr;
use sylix_loader::{FairPlayStatus, inspect_bytes};

use crate::bundle::AppBundleMetadata;
use crate::mach::MachServer;
use crate::map_errno;
use crate::pac::{ObjCMessage, PacConfig, PacEngine};

/// Exit code for missing symbol / unimplemented syscall / missing `dyld_shared_cache`.
pub const EXIT_MISSING_API: i32 = 20;
/// Exit code for hard cryptographic walls (`FairPlay`, `App Attest`, `DeviceCheck`).
pub const EXIT_CRYPTO_WALL: i32 = 40;

/// Outcome of dispatching a Darwin BSD syscall or Objective-C selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DarwinResult {
    Ok(i64),
    Err(i32),
    Exit(i32),
    MissingSymbol { json: String, exit_code: i32 },
}

/// Darwin `S_THREAD_LOCAL_VARIABLES` descriptor (`_tlv_bootstrap`, `S25`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlvDescriptor {
    pub thunk_id: u32,
    pub key: u32,
    pub offset: u64,
}

/// Per-instance clean-room Darwin (`macOS` / unsigned `iOS`) runtime sandbox.
pub struct DarwinSandbox {
    pub mach: MachServer,
    pub bundle: AppBundleMetadata,
    pub pac: PacEngine,
    tlv_slots: BTreeMap<u32, u64>,
    stdout_buf: Vec<u8>,
    pid: i64,
}

impl DarwinSandbox {
    #[must_use]
    pub fn new(bundle: AppBundleMetadata, pac_cfg: PacConfig) -> Self {
        Self {
            mach: MachServer::new(),
            bundle,
            pac: PacEngine::new(pac_cfg),
            tlv_slots: BTreeMap::new(),
            stdout_buf: Vec::new(),
            pid: 1000,
        }
    }

    /// Resolves a Darwin `_tlv_bootstrap` descriptor safely (`S25`).
    /// Weak/uninitialized keys return `0` without trapping.
    pub fn tlv_get_addr(&mut self, desc: TlvDescriptor, base_addr: u64) -> u64 {
        let entry = self
            .tlv_slots
            .entry(desc.key)
            .or_insert_with(|| base_addr.wrapping_add(desc.offset));
        *entry
    }

    /// Minimal Darwin BSD syscall dispatcher (`exit=1`, `write=4`, `getpid=20`, `sandbox_init=900`).
    pub fn dispatch_syscall(
        &mut self,
        num: u64,
        arg0: u64,
        _arg1: u64,
        _arg2: u64,
        payload: &[u8],
    ) -> DarwinResult {
        match num {
            1 => DarwinResult::Exit(arg0 as i32), // SYS_exit
            4 => {
                // SYS_write
                if arg0 == 1 || arg0 == 2 {
                    self.stdout_buf.extend_from_slice(payload);
                    DarwinResult::Ok(payload.len() as i64)
                } else {
                    DarwinResult::Err(map_errno(CanonicalErr::Inval))
                }
            }
            20 => DarwinResult::Ok(self.pid), // SYS_getpid
            900 => DarwinResult::Ok(i64::from(self.mach.guest_sandbox_init("guest"))), // sandbox_init no-op
            _ => DarwinResult::Err(map_errno(CanonicalErr::NoSys)),
        }
    }

    /// Returns bytes written to stdout/stderr inside the sandbox.
    #[must_use]
    pub fn captured_output(&self) -> &[u8] {
        &self.stdout_buf
    }

    /// Emits exact structured missing-symbol JSON (`exit 20`) for `Foundation`/`CoreFoundation`/`UIKit`.
    #[must_use]
    pub fn missing_objc_symbol_json(msg: &ObjCMessage) -> DarwinResult {
        let json = format!(
            "{{\"status\":\"missing_symbol\",\"class\":\"{}\",\"selector\":\"{}\",\"dylib\":\"{}\",\"guest_ip\":{}}}",
            msg.class_name, msg.selector, msg.dylib, msg.caller_guest_ip
        );
        DarwinResult::MissingSymbol {
            json,
            exit_code: EXIT_MISSING_API,
        }
    }

    /// Reports missing Apple `dyld_shared_cache` on non-Apple hosts (`exit 20`, never downloads proprietary caches).
    #[must_use]
    pub fn missing_dyld_shared_cache_json(requested_dylib: &str) -> DarwinResult {
        let json = format!(
            "{{\"status\":\"missing_dyld_shared_cache\",\"dylib\":\"{}\",\"exit_code\":{}}}",
            requested_dylib, EXIT_MISSING_API
        );
        DarwinResult::MissingSymbol {
            json,
            exit_code: EXIT_MISSING_API,
        }
    }

    /// Pre-flights a `Mach-O` artifact: rejects `FairPlay` (`exit 40`), validates synthetic `.app` bundle,
    /// and returns clean exit code `0` for valid unsigned headers.
    #[must_use]
    pub fn preflight_macho(&self, bytes: &[u8]) -> i32 {
        let report = inspect_bytes(bytes);
        if matches!(report.fairplay, FairPlayStatus::Encrypted { .. }) {
            return EXIT_CRYPTO_WALL;
        }
        if !self.bundle.is_valid() {
            return EXIT_MISSING_API;
        }
        0
    }
}
