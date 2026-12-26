//! Userspace `< 4 GiB` two-level virtual address bitmap allocator (`S15`, `docs/01 §1.6`).

use crate::VhwError;

/// Reserved start address (skips null-guard first `1 MiB`).
pub const ALLOC32_MIN: u64 = 0x0010_0000;
/// Reserved exclusive end address (skips top `64 KiB` guard).
pub const ALLOC32_MAX: u64 = 0xFFFF_0000;
/// Page granularity for the `< 4 GiB` bitmap.
pub const ALLOC32_PAGE: usize = 4096;

const FIRST_PAGE: usize = (ALLOC32_MIN as usize) / ALLOC32_PAGE;
const END_PAGE: usize = (ALLOC32_MAX as usize) / ALLOC32_PAGE;
const TOTAL_PAGES: usize = END_PAGE - FIRST_PAGE;
const L1_WORDS: usize = TOTAL_PAGES.div_ceil(64);
const L2_WORDS: usize = L1_WORDS.div_ceil(64);

/// Two-level bitmap allocator guaranteeing addresses strictly inside `[1 MiB, 4 GiB - 64 KiB)`.
pub struct Allocator32 {
    l1: Box<[u64]>,
    l2_full: Box<[u64]>,
}

impl Allocator32 {
    #[must_use]
    pub fn new() -> Self {
        Self {
            l1: vec![0u64; L1_WORDS].into_boxed_slice(),
            l2_full: vec![0u64; L2_WORDS].into_boxed_slice(),
        }
    }

    #[inline]
    fn is_used(&self, page_idx: usize) -> bool {
        (self.l1[page_idx / 64] & (1u64 << (page_idx % 64))) != 0
    }

    #[inline]
    fn set_used(&mut self, page_idx: usize, used: bool) {
        let word_idx = page_idx / 64;
        let bit = 1u64 << (page_idx % 64);
        if used {
            self.l1[word_idx] |= bit;
            if self.l1[word_idx] == u64::MAX {
                self.l2_full[word_idx / 64] |= 1u64 << (word_idx % 64);
            }
        } else {
            self.l1[word_idx] &= !bit;
            self.l2_full[word_idx / 64] &= !(1u64 << (word_idx % 64));
        }
    }

    /// Allocates a contiguous `4 KiB`-aligned region strictly below `4 GiB`.
    pub fn alloc(&mut self, len_bytes: usize) -> Result<u32, VhwError> {
        if len_bytes == 0 {
            return Err(VhwError::InvalidArgument("allocation length must be > 0"));
        }
        let pages_needed = len_bytes.div_ceil(ALLOC32_PAGE);
        if pages_needed > TOTAL_PAGES {
            return Err(VhwError::QuotaExceeded);
        }

        let mut run_start = 0usize;
        let mut run_len = 0usize;
        let mut word_idx = 0usize;
        while word_idx < self.l1.len() {
            if self.l1[word_idx] == u64::MAX {
                run_len = 0;
                word_idx += 1;
                continue;
            }
            let base_page = word_idx * 64;
            let limit = (base_page + 64).min(TOTAL_PAGES);
            for p in base_page..limit {
                if !self.is_used(p) {
                    if run_len == 0 {
                        run_start = p;
                    }
                    run_len += 1;
                    if run_len == pages_needed {
                        for k in run_start..run_start + pages_needed {
                            self.set_used(k, true);
                        }
                        let addr = ALLOC32_MIN + (run_start * ALLOC32_PAGE) as u64;
                        return u32::try_from(addr).map_err(|_| VhwError::QuotaExceeded);
                    }
                } else {
                    run_len = 0;
                }
            }
            word_idx += 1;
        }
        Err(VhwError::QuotaExceeded)
    }

    /// Releases a previously allocated `< 4 GiB` range.
    pub fn free(&mut self, addr: u32, len_bytes: usize) -> Result<(), VhwError> {
        let addr64 = u64::from(addr);
        if !(ALLOC32_MIN..ALLOC32_MAX).contains(&addr64) || addr64 % (ALLOC32_PAGE as u64) != 0 {
            return Err(VhwError::InvalidArgument("unaligned or out-of-range addr"));
        }
        let start = ((addr64 - ALLOC32_MIN) as usize) / ALLOC32_PAGE;
        let pages = len_bytes.div_ceil(ALLOC32_PAGE);
        if start + pages > TOTAL_PAGES {
            return Err(VhwError::InvalidArgument("free range overflows arena"));
        }
        for p in start..start + pages {
            self.set_used(p, false);
        }
        Ok(())
    }

    /// Reserves a specific `< 4 GiB` range (e.g., to test allocating outside `[1 GiB..2 GiB]`).
    pub fn reserve_range(&mut self, start_addr: u32, len_bytes: usize) -> Result<(), VhwError> {
        let s = u64::from(start_addr);
        if !(ALLOC32_MIN..ALLOC32_MAX).contains(&s) || s % (ALLOC32_PAGE as u64) != 0 {
            return Err(VhwError::InvalidArgument("invalid reserve start"));
        }
        let start = ((s - ALLOC32_MIN) as usize) / ALLOC32_PAGE;
        let pages = len_bytes.div_ceil(ALLOC32_PAGE);
        if start + pages > TOTAL_PAGES {
            return Err(VhwError::InvalidArgument("reserve overflows arena"));
        }
        for p in start..start + pages {
            self.set_used(p, true);
        }
        Ok(())
    }
}

impl Default for Allocator32 {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_outside_linux_map_32bit_1g_2g_window() {
        let mut alloc = Allocator32::new();
        // Mark [1 MiB .. 2 GiB] busy to prove allocator is NOT stuck in MAP_32BIT's window.
        let lower_len = (0x8000_0000u64 - ALLOC32_MIN) as usize;
        assert_eq!(alloc.reserve_range(ALLOC32_MIN as u32, lower_len), Ok(()));
        let ptr = alloc.alloc(65_536);
        assert!(ptr.is_ok());
        if let Ok(addr) = ptr {
            assert!(addr >= 0x8000_0000);
            assert!(u64::from(addr) < ALLOC32_MAX);
            assert_eq!(alloc.free(addr, 65_536), Ok(()));
        }
    }
}
