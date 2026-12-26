#![deny(unsafe_op_in_unsafe_fn)]
//! Layer 1 ABI trampolines, shadow return stack (`S09`), TLS, and barrier contracts (`docs/01`).

pub use sylix_hal::{Arch, PageSize};

/// Fixed shadow return-address stack capacity (`4096 * 32 B = 128 KiB`).
pub const SHADOW_STACK_CAPACITY: usize = 4096;

/// Shadow return-address frame (`S09`, `docs/01 §2.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C, align(32))]
pub struct ShadowFrame {
    pub guest_ret_ip: u64,
    pub host_ret_ip: u64,
    pub guest_sp: u64,
    pub guest_fp: u64,
}

const _: () = assert!(core::mem::size_of::<ShadowFrame>() == 32);
const _: () = assert!(core::mem::align_of::<ShadowFrame>() == 32);
const _: () = assert!(SHADOW_STACK_CAPACITY * core::mem::size_of::<ShadowFrame>() == 131_072);

/// Supported ABI calling conventions (`docs/01 §2.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbiKind {
    SysVAmd64,
    WindowsX64,
    Aapcs64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shadow_frame_layout_locked() {
        assert_eq!(core::mem::size_of::<ShadowFrame>(), 32);
        assert_eq!(core::mem::align_of::<ShadowFrame>(), 32);
        assert_eq!(
            SHADOW_STACK_CAPACITY * core::mem::size_of::<ShadowFrame>(),
            128 * 1024
        );
    }
}
