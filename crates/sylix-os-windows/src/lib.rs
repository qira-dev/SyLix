#![forbid(unsafe_code)]
//! Layer 3 Windows NT guest OS personality (`PE`/`PE32+`, `Compat32`, `WaitForAll`/`NTSYNC`) (`S15`, `S22`, `S28`, `S31`, `docs/03 §3`).

pub mod compat32;
pub mod ntsync;
pub mod pe;

pub use compat32::{
    Iovec32, Iovec64, LoaderLock, MIN_TLS_SLOTS, WinTlsBank, marshal_iovec_32_to_64, wtf16_to_wtf8,
};
pub use ntsync::{NtSyncArbiter, SyncObject, WaitResult, WinHandle};
pub use pe::{PeError, PeInfo, parse_pe};
pub use sylix_dbt::MAX_BLOCK_INSNS;
pub use sylix_gpu_vk::GpuMode;
pub use sylix_hal::{CanonicalErr, NtSyncStatus, PageSize};
pub use sylix_loader::PersonalityId;
pub use sylix_vm::ExitReason;
pub use sylix_vnet::NetMode;

/// Windows personality identifier.
pub const PERSONALITY: PersonalityId = PersonalityId::Windows;

/// Selected synchronization backend for `WaitForMultipleObjects(waitAll=true)` (`S22`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncBackend {
    NtSyncKernel,
    InProcArbiter,
}

impl SyncBackend {
    #[must_use]
    pub const fn from_probe(status: NtSyncStatus) -> Self {
        match status {
            NtSyncStatus::Available => Self::NtSyncKernel,
            NtSyncStatus::Unavailable => Self::InProcArbiter,
        }
    }
}

/// Maps canonical errors to Win32 / `NTSTATUS` values (`docs/03 §6`).
#[must_use]
pub const fn map_win32_error(err: CanonicalErr) -> i32 {
    match err {
        CanonicalErr::Perm | CanonicalErr::Acces => 5,
        CanonicalErr::NoEnt => 2,
        CanonicalErr::Exist => 183,
        CanonicalErr::Inval => 87,
        CanonicalErr::NoMem => 14,
        CanonicalErr::NoSys => 120,
        CanonicalErr::TimedOut => 1460,
        CanonicalErr::Again => 10035,
        CanonicalErr::Intr => 10004,
        CanonicalErr::Io => 1117,
        CanonicalErr::Fault => 998,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sylix_vhw::alloc32::{ALLOC32_MAX, ALLOC32_MIN, Allocator32};

    #[test]
    fn wait_for_all_ntsync_and_fallback() {
        assert_eq!(
            SyncBackend::from_probe(NtSyncStatus::Available),
            SyncBackend::NtSyncKernel
        );
        assert_eq!(
            SyncBackend::from_probe(NtSyncStatus::Unavailable),
            SyncBackend::InProcArbiter
        );

        let mut arb = NtSyncArbiter::new();
        let mtx = arb.create_mutex(None);
        let sem = arb.create_semaphore(1, 2);
        let ev = arb.create_event(false, false);

        // Event is unsignaled -> WAIT_ALL must return Timeout and leave mtx/sem untouched!
        assert_eq!(
            arb.wait_multiple(&[mtx, sem, ev], true, 10),
            WaitResult::Timeout
        );
        // Verify mtx is still unowned and sem still has count 1 (zero partial lock leak).
        assert_eq!(
            arb.wait_multiple(&[mtx, sem], true, 10),
            WaitResult::Signaled(0)
        );
        assert!(arb.release_mutex(mtx, 10));
        assert!(arb.release_semaphore(sem, 1));

        // Duplicate handle rejected in WAIT_ALL.
        assert_eq!(
            arb.wait_multiple(&[mtx, mtx], true, 10),
            WaitResult::InvalidHandle
        );

        // Signal event -> all three acquire atomically.
        assert!(arb.set_event(ev));
        assert_eq!(
            arb.wait_multiple(&[mtx, sem, ev], true, 10),
            WaitResult::Signaled(0)
        );

        // Abnormal owner exit marks mutex abandoned -> WAIT_ABANDONED_0 + index.
        arb.notify_thread_abandoned(10);
        assert!(arb.release_semaphore(sem, 1));
        assert!(arb.set_event(ev));
        assert_eq!(
            arb.wait_multiple(&[ev, mtx, sem], true, 20),
            WaitResult::Abandoned(1)
        );
    }

    #[test]
    fn alloc_32bit_outside_1g_2g_window_and_compat32() {
        let mut alloc = Allocator32::new();
        // Reserve [1 MiB .. 2 GiB] to verify allocation succeeds outside Linux MAP_32BIT window.
        let lower_len = (0x8000_0000u64 - ALLOC32_MIN) as usize;
        assert_eq!(alloc.reserve_range(ALLOC32_MIN as u32, lower_len), Ok(()));
        let addr = alloc.alloc(8192);
        assert!(addr.is_ok());
        if let Ok(a) = addr {
            assert!(a >= 0x8000_0000);
            assert!(u64::from(a) < ALLOC32_MAX);
            let iov64 = marshal_iovec_32_to_64(Iovec32 { base: a, len: 8192 });
            assert_eq!(iov64.base, u64::from(a));
            assert_eq!(iov64.len, 8192);
        }

        let mut tls = WinTlsBank::new();
        assert!(tls.capacity() >= 1088);
        let slot = tls.tls_alloc();
        assert_eq!(slot, Some(0));
        assert!(tls.tls_set_value(0, 0xCAFE));
        assert_eq!(tls.tls_get_value(0), Some(0xCAFE));

        let mut lock = LoaderLock::new();
        assert!(lock.try_acquire(1));
        assert!(lock.try_acquire(1)); // reentrant
        assert!(!lock.try_acquire(2)); // foreign thread blocked
        assert!(lock.release(1));
        assert!(!lock.try_acquire(2));
        assert!(lock.release(1));
        assert!(lock.try_acquire(2));
    }

    #[test]
    fn pe32_pe32plus_wtf16_and_win32_errors() {
        assert_eq!(map_win32_error(CanonicalErr::NoEnt), 2);
        assert_eq!(map_win32_error(CanonicalErr::Again), 10035);
        assert_eq!(map_win32_error(CanonicalErr::NoSys), 120);

        // Minimal PE32+ image.
        let mut buf = vec![0u8; 0x100];
        buf[0..2].copy_from_slice(b"MZ");
        buf[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        buf[0x80..0x84].copy_from_slice(b"PE\0\0");
        buf[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
        let opt = 0x80 + 24;
        buf[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+
        buf[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[opt + 24..opt + 32].copy_from_slice(&0x0000_0001_4000_0000u64.to_le_bytes());
        buf[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());

        let info = parse_pe(&buf);
        assert_eq!(
            info,
            Ok(PeInfo {
                is_pe32: false,
                machine: 0x8664,
                entry_rva: 0x1000,
                image_base: 0x0000_0001_4000_0000,
                section_alignment: 0x1000,
            })
        );

        // WTF-16 preserves lone high surrogate U+D800 as 3-byte ED A0 80.
        let wtf8 = wtf16_to_wtf8(&[b'A' as u16, 0xD800]);
        assert_eq!(wtf8, vec![b'A', 0xED, 0xA0, 0x80]);
    }
}
