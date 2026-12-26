//! Dual `4 KB` / `16 KB` / `64 KB` sub-page shadow permission tracker (`S08`, `docs/04 §1.1`).

use std::collections::BTreeMap;

use sylix_hal::PageSize;

/// Sub-page permission bitflags (`S08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PagePerm(pub u8);

impl PagePerm {
    pub const NONE: u8 = 0;
    pub const READ: u8 = 1 << 0;
    pub const WRITE: u8 = 1 << 1;
    pub const EXEC: u8 = 1 << 2;

    #[must_use]
    pub const fn allows(self, required: u8) -> bool {
        (self.0 & required) == required
    }
}

/// Software sub-page shadow bitmask isolating `4 KB` guest pages on `16 KB` / `64 KB` hosts (`S08`).
pub struct SubPageTable {
    host_page: PageSize,
    guest_page: PageSize,
    sub_per_host: usize,
    entries: BTreeMap<u64, Vec<PagePerm>>,
}

impl SubPageTable {
    #[must_use]
    pub fn new(host_page: PageSize, guest_page: PageSize) -> Self {
        let host = host_page as usize;
        let guest = guest_page as usize;
        let sub_per_host = (host / guest).max(1);
        Self {
            host_page,
            guest_page,
            sub_per_host,
            entries: BTreeMap::new(),
        }
    }

    pub fn set_perm(&mut self, guest_addr: u64, perm: PagePerm) {
        let host_size = self.host_page as u64;
        let guest_size = self.guest_page as u64;
        let host_base = guest_addr & !(host_size - 1);
        let sub_idx = ((guest_addr - host_base) / guest_size) as usize;
        let row = self
            .entries
            .entry(host_base)
            .or_insert_with(|| vec![PagePerm(PagePerm::NONE); self.sub_per_host]);
        if sub_idx < row.len() {
            row[sub_idx] = perm;
        }
    }

    /// Effective host `mprotect` permission = bitwise union of all sub-pages inside the host page.
    #[must_use]
    pub fn effective_host_perm(&self, guest_addr: u64) -> PagePerm {
        let host_base = guest_addr & !((self.host_page as u64) - 1);
        let Some(row) = self.entries.get(&host_base) else {
            return PagePerm(PagePerm::NONE);
        };
        let mut union = 0u8;
        for p in row {
            union |= p.0;
        }
        PagePerm(union)
    }

    /// Checks whether a guest access at `guest_addr` is permitted by its exact sub-page entry.
    #[must_use]
    pub fn check_access(&self, guest_addr: u64, required: u8) -> bool {
        let host_size = self.host_page as u64;
        let guest_size = self.guest_page as u64;
        let host_base = guest_addr & !(host_size - 1);
        let sub_idx = ((guest_addr - host_base) / guest_size) as usize;
        self.entries
            .get(&host_base)
            .and_then(|row| row.get(sub_idx))
            .is_some_and(|p| p.allows(required))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isolates_4k_subpages_on_16k_host() {
        let mut tbl = SubPageTable::new(PageSize::P16K, PageSize::P4K);
        tbl.set_perm(0x1_0000, PagePerm(PagePerm::READ | PagePerm::WRITE));
        tbl.set_perm(0x1_1000, PagePerm(PagePerm::READ));
        tbl.set_perm(0x1_2000, PagePerm(PagePerm::NONE));

        assert_eq!(
            tbl.effective_host_perm(0x1_0000),
            PagePerm(PagePerm::READ | PagePerm::WRITE)
        );
        assert!(tbl.check_access(0x1_0000, PagePerm::WRITE));
        assert!(tbl.check_access(0x1_1000, PagePerm::READ));
        assert!(!tbl.check_access(0x1_1000, PagePerm::WRITE));
        assert!(!tbl.check_access(0x1_2000, PagePerm::READ));
    }
}
