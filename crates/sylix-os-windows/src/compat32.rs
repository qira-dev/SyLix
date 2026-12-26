//! `Compat32` struct marshaling (`S15`), Win32 `TlsAlloc` (`>= 1088` slots), `WTF-16 ↔ UTF-8`,
//! and reentrant `ntdll` loader lock (`docs/03 §3.2`, `§6`).

/// Minimum Win32 TLS slots required (`64` base + `1024` expansion = `1088`, `docs/03 §6`).
pub const MIN_TLS_SLOTS: usize = 1088;

/// 32-bit guest `iovec` layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct Iovec32 {
    pub base: u32,
    pub len: u32,
}

/// 64-bit host `iovec` layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct Iovec64 {
    pub base: u64,
    pub len: u64,
}

/// Converts a 32-bit guest `iovec` into a typed 64-bit host buffer descriptor (`S15`).
#[must_use]
pub const fn marshal_iovec_32_to_64(src: Iovec32) -> Iovec64 {
    Iovec64 {
        base: src.base as u64,
        len: src.len as u64,
    }
}

/// Win32 TLS slot bank enforcing at least `1088` slots (`docs/03 §6`).
pub struct WinTlsBank {
    used: Vec<bool>,
    values: Vec<u64>,
}

impl WinTlsBank {
    #[must_use]
    pub fn new() -> Self {
        Self {
            used: vec![false; MIN_TLS_SLOTS],
            values: vec![0; MIN_TLS_SLOTS],
        }
    }

    #[must_use]
    pub fn capacity(&self) -> usize {
        self.used.len()
    }

    pub fn tls_alloc(&mut self) -> Option<usize> {
        let idx = self.used.iter().position(|&u| !u)?;
        self.used[idx] = true;
        self.values[idx] = 0;
        Some(idx)
    }

    pub fn tls_set_value(&mut self, idx: usize, val: u64) -> bool {
        if let Some(true) = self.used.get(idx).copied()
            && let Some(slot) = self.values.get_mut(idx)
        {
            *slot = val;
            return true;
        }
        false
    }

    #[must_use]
    pub fn tls_get_value(&self, idx: usize) -> Option<u64> {
        if let Some(true) = self.used.get(idx).copied() {
            self.values.get(idx).copied()
        } else {
            None
        }
    }
}

impl Default for WinTlsBank {
    fn default() -> Self {
        Self::new()
    }
}

/// Reentrant per-process `ntdll` loader lock (`docs/03 §6`).
#[derive(Debug, Default)]
pub struct LoaderLock {
    owner_tid: Option<u64>,
    depth: u32,
}

impl LoaderLock {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            owner_tid: None,
            depth: 0,
        }
    }

    /// Acquires the loader lock reentrantly for the same thread; rejects foreign contention.
    pub fn try_acquire(&mut self, tid: u64) -> bool {
        match self.owner_tid {
            None => {
                self.owner_tid = Some(tid);
                self.depth = 1;
                true
            }
            Some(owner) if owner == tid => {
                self.depth = self.depth.saturating_add(1);
                true
            }
            Some(_) => false,
        }
    }

    pub fn release(&mut self, tid: u64) -> bool {
        if self.owner_tid == Some(tid) {
            self.depth = self.depth.saturating_sub(1);
            if self.depth == 0 {
                self.owner_tid = None;
            }
            true
        } else {
            false
        }
    }
}

/// Encodes UTF-16 code units (including lone surrogates) losslessly into `WTF-8` bytes (`docs/03 §6`).
#[must_use]
pub fn wtf16_to_wtf8(units: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(units.len());
    let mut i = 0;
    while i < units.len() {
        let u = units[i];
        let code_point = if (0xD800..=0xDBFF).contains(&u)
            && i + 1 < units.len()
            && (0xDC00..=0xDFFF).contains(&units[i + 1])
        {
            let hi = u32::from(u - 0xD800);
            let lo = u32::from(units[i + 1] - 0xDC00);
            i += 2;
            0x10000 + ((hi << 10) | lo)
        } else {
            i += 1;
            u32::from(u)
        };
        if code_point <= 0x7F {
            out.push(code_point as u8);
        } else if code_point <= 0x7FF {
            out.push((0xC0 | (code_point >> 6)) as u8);
            out.push((0x80 | (code_point & 0x3F)) as u8);
        } else if code_point <= 0xFFFF {
            out.push((0xE0 | (code_point >> 12)) as u8);
            out.push((0x80 | ((code_point >> 6) & 0x3F)) as u8);
            out.push((0x80 | (code_point & 0x3F)) as u8);
        } else {
            out.push((0xF0 | (code_point >> 18)) as u8);
            out.push((0x80 | ((code_point >> 12) & 0x3F)) as u8);
            out.push((0x80 | ((code_point >> 6) & 0x3F)) as u8);
            out.push((0x80 | (code_point & 0x3F)) as u8);
        }
    }
    out
}
