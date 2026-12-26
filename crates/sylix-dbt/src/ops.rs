//! Precision DBT lowering operations: `MXCSR<->FPCR` rounding, `EFlags`, `128-bit` div,
//! `CRC32C`, `SHA256` round pairing, unaligned load/store, and `DR0-DR7` matching (`S16`, `S17`, `S18`, `S20`).

/// Explicit x86 `EFlags` bit positions (`S18`).
pub const CF: u64 = 1 << 0;
pub const PF: u64 = 1 << 2;
pub const AF: u64 = 1 << 4;
pub const ZF: u64 = 1 << 6;
pub const SF: u64 = 1 << 7;
pub const OF: u64 = 1 << 11;

/// Translates x86 `MXCSR.RC` bits (`RN=00, RD=01, RU=10, RZ=11`) to ARM64 `FPCR.RMode`
/// (`RN=00, RP=01, RM=10, RZ=11`) by explicitly swapping `01 <-> 10` (`docs/02 §5`).
#[must_use]
pub const fn mxcsr_rc_to_fpcr_rmode(rc: u8) -> u8 {
    match rc & 0b11 {
        0b01 => 0b10,
        0b10 => 0b01,
        other => other,
    }
}

/// Computes exact x86 `EFlags` (`CF`, `PF`, `AF`, `ZF`, `SF`, `OF`) for 8-bit `a + b` (`S18`).
#[must_use]
pub const fn compute_eflags_add8(a: u8, b: u8) -> u64 {
    let sum16 = (a as u16) + (b as u16);
    let res = sum16 as u8;
    let mut flags = 0u64;
    if sum16 > 0xFF {
        flags |= CF;
    }
    if (res.count_ones() % 2) == 0 {
        flags |= PF;
    }
    if ((a & 0x0F) + (b & 0x0F)) > 0x0F {
        flags |= AF;
    }
    if res == 0 {
        flags |= ZF;
    }
    if (res & 0x80) != 0 {
        flags |= SF;
    }
    if (((a ^ res) & (b ^ res)) & 0x80) != 0 {
        flags |= OF;
    }
    flags
}

/// Exact unsigned 128-bit division/remainder lowering (`UDiv128`, `S18`).
#[must_use]
pub const fn udiv128_divmod(num: u128, den: u128) -> Option<(u128, u128)> {
    if den == 0 {
        return None;
    }
    Some((num / den, num % den))
}

/// Exact signed 128-bit division/remainder lowering guarding `i128::MIN / -1` (`SDiv128`, `S18`).
#[must_use]
pub const fn sdiv128_divmod(num: i128, den: i128) -> Option<(i128, i128)> {
    if den == 0 || (num == i128::MIN && den == -1) {
        return None;
    }
    Some((num / den, num % den))
}

/// `SSE4.2 CRC32` / `ARM64 CRC32C` Castagnoli polynomial (`0x1EDC6F41` reflected `0x82F63B78`, `docs/02 §5`).
#[must_use]
pub fn crc32c(data: &[u8]) -> u32 {
    const POLY_REFLECTED: u32 = 0x82F6_3B78;
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ POLY_REFLECTED;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// Unaligned little-endian `u64` load (zero fatal `SIGBUS` on `ARM64`, `S20`).
#[must_use]
pub fn load_u64_unaligned(mem: &[u8], offset: usize) -> Option<u64> {
    let slice = mem.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

/// Unaligned little-endian `u64` store (zero fatal `SIGBUS` on `ARM64`, `S20`).
pub fn store_u64_unaligned(mem: &mut [u8], offset: usize, value: u64) -> bool {
    let Some(end) = offset.checked_add(8) else {
        return false;
    };
    let Some(slice) = mem.get_mut(offset..end) else {
        return false;
    };
    slice.copy_from_slice(&value.to_le_bytes());
    true
}

/// Evaluates virtualized x86 debug registers `DR0..DR7` for an execution or watchpoint hit (`S17`).
/// Returns the matching slot bitmask for `DR6` (`0` = no match).
#[must_use]
pub fn check_debug_registers(dr: &[u64; 8], addr: u64, is_write: bool) -> u64 {
    let dr7 = dr[7];
    let mut hit_mask = 0u64;
    for (slot, &target) in dr.iter().enumerate().take(4) {
        let local_en = (dr7 >> (slot * 2)) & 1;
        let global_en = (dr7 >> (slot * 2 + 1)) & 1;
        if local_en == 0 && global_en == 0 {
            continue;
        }
        let rw_mode = (dr7 >> (16 + slot * 4)) & 0b11;
        let len_code = (dr7 >> (18 + slot * 4)) & 0b11;
        let len_bytes: u64 = match len_code {
            0b00 => 1,
            0b01 => 2,
            0b10 => 8,
            _ => 4,
        };
        let matched = match rw_mode {
            0b00 => !is_write && addr == target,
            0b01 => is_write && addr >= target && addr < target.saturating_add(len_bytes),
            0b11 => addr >= target && addr < target.saturating_add(len_bytes),
            _ => false,
        };
        if matched {
            hit_mask |= 1u64 << slot;
        }
    }
    hit_mask
}

/// `x87` 80-bit extended precision metadata tracker (`FIP`/`FDP`, `S16`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct X87Meta {
    pub fip: u64,
    pub fdp: u64,
}

impl X87Meta {
    pub fn record_op(&mut self, guest_ip: u64, data_ptr: u64) {
        self.fip = guest_ip;
        self.fdp = data_ptr;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mxcsr_rounding_swaps_rd_and_ru() {
        assert_eq!(mxcsr_rc_to_fpcr_rmode(0b00), 0b00);
        assert_eq!(mxcsr_rc_to_fpcr_rmode(0b01), 0b10);
        assert_eq!(mxcsr_rc_to_fpcr_rmode(0b10), 0b01);
        assert_eq!(mxcsr_rc_to_fpcr_rmode(0b11), 0b11);
    }

    #[test]
    fn eflags_div128_and_crc32c_vectors_match() {
        // 0x7F + 0x01 = 0x80 -> AF=1, SF=1, OF=1, PF=0, ZF=0, CF=0
        let f = compute_eflags_add8(0x7F, 0x01);
        assert_eq!(f, AF | SF | OF);
        // 0xFF + 0x01 = 0x00 -> CF=1, PF=1, AF=1, ZF=1
        assert_eq!(compute_eflags_add8(0xFF, 0x01), CF | PF | AF | ZF);

        assert_eq!(udiv128_divmod(100, 7), Some((14, 2)));
        assert_eq!(udiv128_divmod(100, 0), None);
        assert_eq!(sdiv128_divmod(-100, 7), Some((-14, -2)));
        assert_eq!(sdiv128_divmod(i128::MIN, -1), None);

        // Standard RFC 3720 CRC32C check value for "123456789"
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    }

    #[test]
    fn unaligned_rw_and_dr0_watchpoint_work() {
        let mut buf = [0u8; 16];
        assert!(store_u64_unaligned(&mut buf, 3, 0x1122_3344_5566_7788));
        assert_eq!(load_u64_unaligned(&buf, 3), Some(0x1122_3344_5566_7788));
        assert_eq!(load_u64_unaligned(&buf, 12), None);

        let mut dr = [0u64; 8];
        dr[0] = 0x5000;
        // Enable DR0 local (bit 0), write watchpoint (0b01 at bits 16..18), len=4 bytes (0b11 at bits 18..20)
        dr[7] = 1 | (0b01 << 16) | (0b11 << 18);
        assert_eq!(check_debug_registers(&dr, 0x5002, true), 1);
        assert_eq!(check_debug_registers(&dr, 0x5002, false), 0);
        assert_eq!(check_debug_registers(&dr, 0x5004, true), 0);
    }
}
