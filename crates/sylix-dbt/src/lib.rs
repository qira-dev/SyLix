#![deny(unsafe_op_in_unsafe_fn)]
//! Layer 1 cross-ISA dynamic binary translator contracts & `GuestCpuState` layout (`S02`, `S03`, `S16`–`S21`, `docs/02`).

pub use sylix_asm::ShadowFrame;
pub use sylix_flight::EventKind;
pub use sylix_hal::{Arch, PageSize};

/// Maximum basic-block instruction count for fuel-bounded translation (`docs/02 §5`).
pub const MAX_BLOCK_INSNS: usize = 64;

/// Unified guest thread state shared between Rust and `global_asm!` (`docs/02 §2`).
///
/// Field offsets are strictly locked through `fpsr` ending at `0x5E8` (`1,512` bytes);
/// `align(64)` rounds total struct size to `0x600` (`1,536` bytes).
#[repr(C, align(64))]
pub struct GuestCpuState {
    pub gpr: [u64; 32],           // 0x000
    pub ip: u64,                  // 0x100
    pub sp: u64,                  // 0x108
    pub flags: u64,               // 0x110
    pub _pad_pre_vec: u64,        // 0x118
    pub vec: [[u64; 4]; 32],      // 0x120
    pub x87_stack: [[u8; 10]; 8], // 0x520
    pub x87_tag: u16,             // 0x570
    pub x87_sw: u16,              // 0x572
    pub x87_cw: u16,              // 0x574
    pub _pad0: u16,               // 0x576
    pub x87_fip: u64,             // 0x578
    pub x87_fdp: u64,             // 0x580
    pub dr: [u64; 8],             // 0x588
    pub guest_tls: u64,           // 0x5C8
    pub host_tls: u64,            // 0x5D0
    pub fuel_remaining: u64,      // 0x5D8
    pub fpcr: u32,                // 0x5E0
    pub fpsr: u32,                // 0x5E4
}

/// Precise fault/deopt checkpoint entry (`S21`, `docs/02 §7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct CheckpointEntry {
    pub host_offset: u32,
    pub guest_ip: u64,
    pub live_reg_map: u64,
    pub flags_valid: u8,
    pub _pad: [u8; 7],
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, offset_of, size_of};

    #[test]
    fn guest_cpu_state_offsets_match_spec() {
        assert_eq!(align_of::<GuestCpuState>(), 64);
        assert_eq!(offset_of!(GuestCpuState, gpr), 0x000);
        assert_eq!(offset_of!(GuestCpuState, ip), 0x100);
        assert_eq!(offset_of!(GuestCpuState, sp), 0x108);
        assert_eq!(offset_of!(GuestCpuState, flags), 0x110);
        assert_eq!(offset_of!(GuestCpuState, _pad_pre_vec), 0x118);
        assert_eq!(offset_of!(GuestCpuState, vec), 0x120);
        assert_eq!(offset_of!(GuestCpuState, x87_stack), 0x520);
        assert_eq!(offset_of!(GuestCpuState, x87_tag), 0x570);
        assert_eq!(offset_of!(GuestCpuState, x87_sw), 0x572);
        assert_eq!(offset_of!(GuestCpuState, x87_cw), 0x574);
        assert_eq!(offset_of!(GuestCpuState, x87_fip), 0x578);
        assert_eq!(offset_of!(GuestCpuState, x87_fdp), 0x580);
        assert_eq!(offset_of!(GuestCpuState, dr), 0x588);
        assert_eq!(offset_of!(GuestCpuState, guest_tls), 0x5C8);
        assert_eq!(offset_of!(GuestCpuState, host_tls), 0x5D0);
        assert_eq!(offset_of!(GuestCpuState, fuel_remaining), 0x5D8);
        assert_eq!(offset_of!(GuestCpuState, fpcr), 0x5E0);
        assert_eq!(offset_of!(GuestCpuState, fpsr), 0x5E4);
        assert_eq!(offset_of!(GuestCpuState, fpsr) + size_of::<u32>(), 0x5E8);
        assert_eq!(size_of::<GuestCpuState>(), 0x600);
    }
}
