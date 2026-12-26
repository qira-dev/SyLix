//! SDK-configurable `arm64e` Pointer Authentication (`PAC`) & non-pointer `isa` helpers (`S10`, `docs/03 §1.5`, `§6`).

/// User-space canonical VA mask (`47-bit` user VA on `arm64e`).
pub const DEFAULT_VA_MASK: u64 = 0x0000_7FFF_FFFF_FFFF;

/// PAC signature bits mask (`[55:48]`).
const PAC_TAG_SHIFT: u32 = 48;
const PAC_TAG_MASK: u64 = 0x00FF_0000_0000_0000;

/// SDK-configurable `arm64e` `PAC` and `isa` layout parameters (`docs/03 §6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacConfig {
    /// Secret deterministic guest seed for reversible software PAC tags.
    pub secret_seed: u64,
    /// Canonical user virtual address mask.
    pub va_mask: u64,
    /// SDK-configurable Objective-C non-pointer `isa` class-pointer shift/mask.
    pub objc_isa_mask: u64,
}

impl PacConfig {
    /// Returns a deterministic SDK configuration; callers may override `objc_isa_mask` per SDK version.
    #[must_use]
    pub const fn new(secret_seed: u64, objc_isa_mask: u64) -> Self {
        Self {
            secret_seed,
            va_mask: DEFAULT_VA_MASK,
            objc_isa_mask,
        }
    }
}

/// Errors emitted when `PAC` authentication fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacError {
    TagMismatch,
}

/// Deterministic software `PAC` signer/authenticator (`PAC*`, `AUT*`, `XPAC*`).
#[derive(Debug, Clone, Copy)]
pub struct PacEngine {
    cfg: PacConfig,
}

impl PacEngine {
    #[must_use]
    pub const fn new(cfg: PacConfig) -> Self {
        Self { cfg }
    }

    /// Computes a deterministic 8-bit authentication tag in bits `[55:48]`.
    #[must_use]
    const fn compute_tag(&self, canonical_va: u64, context_salt: u64) -> u64 {
        // SplitMix64-style mixing suitable for const deterministic tag generation.
        let mut x = canonical_va ^ self.cfg.secret_seed ^ context_salt.rotate_left(17);
        x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        x ^= x >> 30;
        x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
        x ^= x >> 31;
        (x & 0xFF) << PAC_TAG_SHIFT
    }

    /// Strips any PAC bits and returns the canonical virtual address (`XPAC*`).
    #[must_use]
    pub const fn strip_ptr(&self, ptr: u64) -> u64 {
        ptr & self.cfg.va_mask
    }

    /// Signs a canonical pointer with a context salt (`PAC*`).
    #[must_use]
    pub const fn sign_ptr(&self, ptr: u64, context_salt: u64) -> u64 {
        let canonical = self.strip_ptr(ptr);
        let tag = self.compute_tag(canonical, context_salt);
        canonical | tag
    }

    /// Authenticates a signed pointer (`AUT*`) and returns the canonical VA on success.
    pub const fn auth_ptr(&self, signed_ptr: u64, context_salt: u64) -> Result<u64, PacError> {
        let canonical = self.strip_ptr(signed_ptr);
        let expected_tag = self.compute_tag(canonical, context_salt);
        let actual_tag = signed_ptr & PAC_TAG_MASK;
        if actual_tag == expected_tag {
            Ok(canonical)
        } else {
            Err(PacError::TagMismatch)
        }
    }

    /// Extracts a class pointer from a non-pointer Objective-C `isa` word using the configured SDK mask.
    #[must_use]
    pub const fn decode_objc_isa(&self, isa_word: u64) -> u64 {
        isa_word & self.cfg.objc_isa_mask
    }
}

/// Swift ABI callee-preserved error & context registers across thunks (`docs/03 §6`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SwiftThunkRegs {
    /// ARM64 `x21` / x86_64 `r12`.
    pub error_reg: u64,
    /// ARM64 `x20` / x86_64 `r13`.
    pub context_reg: u64,
}

/// Objective-C `objc_msgSend` dispatch descriptor (`S10`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjCMessage {
    pub receiver: u64,
    pub class_name: String,
    pub selector: String,
    pub dylib: String,
    pub caller_guest_ip: u64,
}
