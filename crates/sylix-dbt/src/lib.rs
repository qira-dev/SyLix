#![deny(unsafe_op_in_unsafe_fn)]
//! Layer 1 cross-ISA dynamic binary translator (`S02`, `S03`, `S07`, `S09`, `S16`–`S21`, `docs/02`).

pub mod ops;

use std::collections::BTreeMap;

pub use ops::{
    AF, CF, OF, PF, SF, X87Meta, ZF, check_debug_registers, compute_eflags_add8, crc32c,
    load_u64_unaligned, mxcsr_rc_to_fpcr_rmode, sdiv128_divmod, store_u64_unaligned,
    udiv128_divmod,
};
pub use sylix_asm::{ShadowFrame, ShadowStack, barrier_seq_cst};
pub use sylix_flight::EventKind;
pub use sylix_hal::{Arch, PageSize};

/// Maximum basic-block instruction count for fuel-bounded translation (`docs/02 §5`).
pub const MAX_BLOCK_INSNS: usize = 64;
/// Hot promotion threshold (`docs/02 §3`).
pub const HOT_THRESHOLD: u32 = 100;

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

/// Safe binary-search lookup for `CheckpointEntry` guarding `0`-length and `1`-entry slices (`docs/02 §5`).
#[must_use]
pub fn lookup_checkpoint(entries: &[CheckpointEntry], host_offset: u32) -> Option<CheckpointEntry> {
    if entries.is_empty() {
        return None;
    }
    if entries.len() == 1 {
        return if entries[0].host_offset <= host_offset {
            Some(entries[0])
        } else {
            None
        };
    }
    match entries.binary_search_by_key(&host_offset, |e| e.host_offset) {
        Ok(idx) => Some(entries[idx]),
        Err(0) => None,
        Err(idx) => Some(entries[idx - 1]),
    }
}

/// Translation tier (`S21`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockTier {
    Cold,
    Hot,
}

/// Cached translated basic block metadata with exact `SMC` overlap tracking (`S07`, `S21`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TranslatedBlock {
    pub guest_start: u64,
    pub guest_end: u64,
    pub insn_count: usize,
    pub exec_count: u32,
    pub tier: BlockTier,
    pub generation: u64,
}

/// Byte-granularity tagged translation cache with `SMC` write-invalidation (`S07`, `S21`).
#[derive(Default)]
pub struct BlockCache {
    blocks: BTreeMap<u64, TranslatedBlock>,
    generation: u64,
}

impl BlockCache {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, guest_start: u64, guest_end: u64, insn_count: usize) {
        let clamped_insns = insn_count.min(MAX_BLOCK_INSNS);
        self.blocks.insert(
            guest_start,
            TranslatedBlock {
                guest_start,
                guest_end: guest_end.max(guest_start.saturating_add(1)),
                insn_count: clamped_insns,
                exec_count: 0,
                tier: BlockTier::Cold,
                generation: self.generation,
            },
        );
    }

    /// Looks up a block by exact 64-bit `guest_ip` tag and promotes Cold -> Hot at `HOT_THRESHOLD`.
    pub fn lookup_and_hit(&mut self, guest_ip: u64) -> Option<&TranslatedBlock> {
        let blk = self.blocks.get_mut(&guest_ip)?;
        blk.exec_count = blk.exec_count.saturating_add(1);
        if blk.exec_count >= HOT_THRESHOLD {
            blk.tier = BlockTier::Hot;
        }
        Some(blk)
    }

    /// Invalidates all blocks overlapping the written guest address range (`S07` SMC guard).
    pub fn invalidate_write(&mut self, write_start: u64, write_len: u64) -> usize {
        let write_end = write_start.saturating_add(write_len.max(1));
        let before = self.blocks.len();
        self.blocks
            .retain(|_, blk| blk.guest_end <= write_start || blk.guest_start >= write_end);
        let removed = before - self.blocks.len();
        if removed > 0 {
            self.generation = self.generation.wrapping_add(1);
        }
        removed
    }

    /// Clears all translated blocks (mandatory on `fork()`, `docs/02 §5`).
    pub fn reset_for_fork(&mut self) {
        self.blocks.clear();
        self.generation = self.generation.wrapping_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, offset_of, size_of};
    use core::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::thread;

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

    #[test]
    fn smc_invalidation_and_hot_promotion_work() {
        let mut cache = BlockCache::new();
        cache.insert(0x40_1000, 0x40_1020, 80); // clamped to MAX_BLOCK_INSNS=64
        for _ in 0..99 {
            let b = cache.lookup_and_hit(0x40_1000);
            assert_eq!(b.map(|x| x.tier), Some(BlockTier::Cold));
            assert_eq!(b.map(|x| x.insn_count), Some(MAX_BLOCK_INSNS));
        }
        assert_eq!(
            cache.lookup_and_hit(0x40_1000).map(|x| x.tier),
            Some(BlockTier::Hot)
        );
        // SMC write overlapping [0x40_1010..0x40_1014) MUST invalidate the block.
        assert_eq!(cache.invalidate_write(0x40_1010, 4), 1);
        assert!(cache.lookup_and_hit(0x40_1000).is_none());
    }

    #[test]
    fn checkpoint_lookup_handles_empty_single_and_midblock() {
        assert_eq!(lookup_checkpoint(&[], 12), None);
        let one = [CheckpointEntry {
            host_offset: 10,
            guest_ip: 0x100,
            live_reg_map: 0,
            flags_valid: 1,
            _pad: [0; 7],
        }];
        assert_eq!(lookup_checkpoint(&one, 5), None);
        assert_eq!(lookup_checkpoint(&one, 12).map(|e| e.guest_ip), Some(0x100));

        let many = [
            one[0],
            CheckpointEntry {
                host_offset: 32,
                guest_ip: 0x120,
                live_reg_map: 1,
                flags_valid: 1,
                _pad: [0; 7],
            },
        ];
        assert_eq!(
            lookup_checkpoint(&many, 25).map(|e| e.guest_ip),
            Some(0x100)
        );
        assert_eq!(
            lookup_checkpoint(&many, 32).map(|e| e.guest_ip),
            Some(0x120)
        );
    }

    #[test]
    fn atomic_stress_zero_lost_updates() {
        let counter = Arc::new(AtomicU64::new(0));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let c = Arc::clone(&counter);
            handles.push(thread::spawn(move || {
                for _ in 0..10_000 {
                    c.fetch_add(1, Ordering::SeqCst);
                    barrier_seq_cst();
                }
            }));
        }
        for h in handles {
            let _ = h.join();
        }
        assert_eq!(counter.load(Ordering::SeqCst), 40_000);
    }
}
