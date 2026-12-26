//! Linux `PlatformHal` backend: dual-mapped `W^X`, `mprotect` traps, `sigaltstack`, and completion reactor.

use core::ffi::{c_char, c_int, c_void};
use core::ptr;
use core::sync::atomic::{AtomicUsize, Ordering};
use std::collections::VecDeque;
use std::sync::Mutex;

use crate::{
    AltStackGuard, AsyncSignalSafeFn, Completion, CompletionReactor, HalError, IoOp, IoToken,
    PageSize, PlatformHal, WxPair,
};

const PROT_NONE: c_int = 0;
const PROT_READ: c_int = 1;
const PROT_WRITE: c_int = 2;
const PROT_EXEC: c_int = 4;

const MAP_SHARED: c_int = 0x01;
const MAP_PRIVATE: c_int = 0x02;
const MAP_ANONYMOUS: c_int = 0x20;
const MAP_FAILED: *mut c_void = !0usize as *mut c_void;

const MFD_CLOEXEC: u32 = 0x0001;
const SIGBUS: c_int = 7;
const SIGSEGV: c_int = 11;
const SA_SIGINFO: c_int = 0x0000_0004;
const SA_ONSTACK: c_int = 0x0800_0000;
const SS_DISABLE: c_int = 2;
const MIN_ALT_STACK_BYTES: usize = 65_536;

/// Stores the active async-signal-safe callback pointer (zero heap allocation, zero mutex).
static ACTIVE_TRAP_HANDLER: AtomicUsize = AtomicUsize::new(0);

#[repr(C)]
struct StackT {
    ss_sp: *mut c_void,
    ss_flags: c_int,
    _pad: c_int,
    ss_size: usize,
}

#[repr(C)]
struct SigAction {
    sa_sigaction: usize,
    sa_mask: [u64; 16],
    sa_flags: c_int,
    _pad: c_int,
    sa_restorer: usize,
}

unsafe extern "C" {
    fn memfd_create(name: *const c_char, flags: u32) -> c_int;
    fn ftruncate(fd: c_int, length: i64) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn mmap(
        addr: *mut c_void,
        length: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, length: usize) -> c_int;
    fn mprotect(addr: *mut c_void, length: usize, prot: c_int) -> c_int;
    fn sigaltstack(ss: *const StackT, old_ss: *mut StackT) -> c_int;
    fn sigaction(signum: c_int, act: *const SigAction, oldact: *mut SigAction) -> c_int;
}

extern "C" fn linux_signal_trampoline(signum: c_int, info: *mut c_void, _ucontext: *mut c_void) {
    // Async-signal-safe ONLY: zero allocation, zero mutex, zero I/O (`S30`).
    let handler_addr = ACTIVE_TRAP_HANDLER.load(Ordering::Acquire);
    if handler_addr == 0 {
        return;
    }
    let fault_addr = if !info.is_null() {
        // SAFETY: On Linux `x86_64` and `aarch64`, `siginfo_t::si_addr` sits at byte offset 16.
        unsafe { info.cast::<u8>().add(16).cast::<usize>().read_unaligned() }
    } else {
        0
    };
    // SAFETY: `handler_addr` was stored only from a valid `AsyncSignalSafeFn` pointer.
    let handler: AsyncSignalSafeFn = unsafe { core::mem::transmute(handler_addr) };
    handler(signum, fault_addr);
}

/// Calls `mprotect` to restore `PROT_READ | PROT_WRITE` on a page (async-signal-safe on Linux).
///
/// # Safety
/// `addr` must be page-aligned and belong to a valid mapped region of length `len`.
pub unsafe fn protect_rw(addr: *mut u8, len: usize) -> Result<(), HalError> {
    // SAFETY: Caller guarantees `addr..addr+len` is a valid page-aligned mapping.
    let rc = unsafe { mprotect(addr.cast(), len, PROT_READ | PROT_WRITE) };
    if rc == 0 {
        Ok(())
    } else {
        Err(HalError::OsError(rc))
    }
}

/// Calls `mprotect` to mark a page read-only (`PROT_READ`) for `SMC` / trap testing (`S27`).
///
/// # Safety
/// `addr` must be page-aligned and belong to a valid mapped region of length `len`.
pub unsafe fn protect_ro(addr: *mut u8, len: usize) -> Result<(), HalError> {
    // SAFETY: Caller guarantees `addr..addr+len` is a valid page-aligned mapping.
    let rc = unsafe { mprotect(addr.cast(), len, PROT_READ) };
    if rc == 0 {
        Ok(())
    } else {
        Err(HalError::OsError(rc))
    }
}

pub(crate) fn unmap_wx_pair(backing_fd: i32, rw_ptr: *mut u8, rx_ptr: *const u8, len: usize) {
    if !rw_ptr.is_null() && len > 0 {
        // SAFETY: `rw_ptr..rw_ptr+len` was created by `mmap` in `alloc_wx_pair`.
        unsafe {
            let _ = munmap(rw_ptr.cast(), len);
        }
    }
    if !rx_ptr.is_null() && len > 0 {
        // SAFETY: `rx_ptr..rx_ptr+len` was created by `mmap` in `alloc_wx_pair`.
        unsafe {
            let _ = munmap(rx_ptr.cast_mut().cast(), len);
        }
    }
    if backing_fd >= 0 {
        // SAFETY: `backing_fd` is owned exclusively by this `WxPair`.
        unsafe {
            let _ = close(backing_fd);
        }
    }
}

pub(crate) fn teardown_alt_stack(alloc_base: *mut u8, alloc_len: usize) {
    let disabled = StackT {
        ss_sp: ptr::null_mut(),
        ss_flags: SS_DISABLE,
        _pad: 0,
        ss_size: 0,
    };
    // SAFETY: Disables the thread-local alternate stack before unmapping its backing pages.
    unsafe {
        let _ = sigaltstack(&disabled, ptr::null_mut());
    }
    if !alloc_base.is_null() && alloc_len > 0 {
        // SAFETY: `alloc_base..alloc_base+alloc_len` was allocated by `mmap` in `setup_alt_stack`.
        unsafe {
            let _ = munmap(alloc_base.cast(), alloc_len);
        }
    }
}

fn round_up(val: usize, align: usize) -> Option<usize> {
    let rem = val % align;
    if rem == 0 {
        Some(val)
    } else {
        val.checked_add(align - rem)
    }
}

/// Portable completion-driven reactor core for Linux (`S29`).
#[derive(Default)]
pub struct LinuxReactor {
    queue: Mutex<VecDeque<(IoToken, IoOp)>>,
}

impl LinuxReactor {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl CompletionReactor for LinuxReactor {
    fn submit(&self, token: IoToken, op: IoOp) -> Result<(), HalError> {
        let mut q = self.queue.lock().map_err(|_| HalError::OsError(-1))?;
        if let IoOp::Cancel { target } = op {
            q.retain(|(t, _)| *t != target);
            q.push_back((token, IoOp::Cancel { target }));
        } else {
            q.push_back((token, op));
        }
        Ok(())
    }

    fn poll(&self, out: &mut [Completion], _max_wait_ns: u64) -> Result<usize, HalError> {
        let mut q = self.queue.lock().map_err(|_| HalError::OsError(-1))?;
        let mut count = 0;
        while count < out.len() {
            let Some((token, op)) = q.pop_front() else {
                break;
            };
            let result = match op {
                IoOp::Timer { .. } | IoOp::Cancel { .. } => 0,
                IoOp::WaitReadable { .. } | IoOp::WaitWritable { .. } => 0,
                IoOp::Read { .. } | IoOp::Write { .. } => -38, // ENOSYS until Phase 2 VFS fd table
            };
            out[count] = Completion {
                token,
                result,
                flags: 0,
            };
            count += 1;
        }
        Ok(count)
    }
}

/// Linux `PlatformHal` implementation (`S01`, `S13`, `S27`, `S29`, `S30`).
pub struct LinuxHal {
    reactor: LinuxReactor,
}

impl LinuxHal {
    #[must_use]
    pub fn new() -> Self {
        Self {
            reactor: LinuxReactor::new(),
        }
    }
}

impl Default for LinuxHal {
    fn default() -> Self {
        Self::new()
    }
}

impl PlatformHal for LinuxHal {
    fn alloc_wx_pair(&self, len: usize, guest_page: PageSize) -> Result<WxPair, HalError> {
        if len == 0 {
            return Err(HalError::InvalidArgument("WxPair length must be non-zero"));
        }
        let host_page = crate::probe_host().host_page_size.max(4096);
        let mapped_len =
            round_up(len, host_page).ok_or(HalError::InvalidArgument("WxPair length overflow"))?;
        let mapped_len_i64 =
            i64::try_from(mapped_len).map_err(|_| HalError::InvalidArgument("WxPair too large"))?;

        let name = c"sylix-jit";
        // SAFETY: `name` is a valid NUL-terminated string literal; `MFD_CLOEXEC` is a valid flag.
        let fd = unsafe { memfd_create(name.as_ptr(), MFD_CLOEXEC) };
        if fd < 0 {
            return Err(HalError::OsError(fd));
        }

        // SAFETY: `fd` is a freshly created valid `memfd` descriptor.
        if unsafe { ftruncate(fd, mapped_len_i64) } != 0 {
            // SAFETY: Closing owned descriptor on error path.
            unsafe {
                let _ = close(fd);
            }
            return Err(HalError::OutOfMemory);
        }

        // SAFETY: Maps `mapped_len` bytes from owned `fd` as `RW` (no execute permission).
        let rw_raw = unsafe {
            mmap(
                ptr::null_mut(),
                mapped_len,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                fd,
                0,
            )
        };
        if rw_raw == MAP_FAILED {
            // SAFETY: Closing owned descriptor on error path.
            unsafe {
                let _ = close(fd);
            }
            return Err(HalError::OutOfMemory);
        }

        // SAFETY: Maps the same backing `fd` as `RX` (no write permission — strict `W^X`).
        let rx_raw = unsafe {
            mmap(
                ptr::null_mut(),
                mapped_len,
                PROT_READ | PROT_EXEC,
                MAP_SHARED,
                fd,
                0,
            )
        };
        if rx_raw == MAP_FAILED {
            // SAFETY: Unmapping valid `rw_raw` and closing owned `fd` on error path.
            unsafe {
                let _ = munmap(rw_raw, mapped_len);
                let _ = close(fd);
            }
            return Err(HalError::OutOfMemory);
        }

        Ok(WxPair::from_raw(
            fd,
            rw_raw.cast(),
            rx_raw.cast(),
            mapped_len,
            guest_page,
        ))
    }

    fn install_trap_handler(&self, handler: AsyncSignalSafeFn) -> Result<(), HalError> {
        ACTIVE_TRAP_HANDLER.store(handler as usize, Ordering::Release);
        let sa = SigAction {
            sa_sigaction: linux_signal_trampoline as *const () as usize,
            sa_mask: [0; 16],
            sa_flags: SA_SIGINFO | SA_ONSTACK,
            _pad: 0,
            sa_restorer: 0,
        };
        // SAFETY: Installs async-signal-safe `linux_signal_trampoline` on `SIGSEGV` and `SIGBUS`.
        let r1 = unsafe { sigaction(SIGSEGV, &sa, ptr::null_mut()) };
        // SAFETY: Installs async-signal-safe `linux_signal_trampoline` on `SIGBUS`.
        let r2 = unsafe { sigaction(SIGBUS, &sa, ptr::null_mut()) };
        if r1 == 0 && r2 == 0 {
            Ok(())
        } else {
            Err(HalError::OsError(if r1 != 0 { r1 } else { r2 }))
        }
    }

    fn setup_alt_stack(&self, bytes: usize) -> Result<AltStackGuard, HalError> {
        let host_page = crate::probe_host().host_page_size.max(4096);
        let usable = round_up(bytes.max(MIN_ALT_STACK_BYTES), host_page)
            .ok_or(HalError::InvalidArgument("altstack size overflow"))?;
        let total = usable
            .checked_add(host_page)
            .ok_or(HalError::InvalidArgument("altstack guard overflow"))?;

        // SAFETY: Anonymous private mapping for 1 guard page + `usable` alternate stack bytes.
        let raw = unsafe {
            mmap(
                ptr::null_mut(),
                total,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw == MAP_FAILED {
            return Err(HalError::OutOfMemory);
        }

        // SAFETY: Marks the lowest page `PROT_NONE` as the stack-overflow guard page (`S30`).
        if unsafe { mprotect(raw, host_page, PROT_NONE) } != 0 {
            // SAFETY: Unmapping newly allocated region on failure path.
            unsafe {
                let _ = munmap(raw, total);
            }
            return Err(HalError::OsError(-1));
        }

        // SAFETY: `usable_ptr` is strictly inside `raw..raw+total` after the `PROT_NONE` guard page.
        let usable_ptr = unsafe { raw.cast::<u8>().add(host_page) };
        let ss = StackT {
            ss_sp: usable_ptr.cast(),
            ss_flags: 0,
            _pad: 0,
            ss_size: usable,
        };
        // SAFETY: Registers valid, writable, non-overlapping alternate signal stack on current thread.
        if unsafe { sigaltstack(&ss, ptr::null_mut()) } != 0 {
            // SAFETY: Unmapping newly allocated region on failure path.
            unsafe {
                let _ = munmap(raw, total);
            }
            return Err(HalError::OsError(-1));
        }

        Ok(AltStackGuard::from_raw(
            raw.cast(),
            total,
            usable_ptr as usize,
            usable,
        ))
    }

    fn reactor(&self) -> &dyn CompletionReactor {
        &self.reactor
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicBool, AtomicUsize};

    static FAULT_CAUGHT: AtomicBool = AtomicBool::new(false);
    static FAULT_ADDR_SEEN: AtomicUsize = AtomicUsize::new(0);
    static FAULT_PAGE_BASE: AtomicUsize = AtomicUsize::new(0);

    extern "C" fn test_trap_handler(_signum: i32, fault_addr: usize) {
        let base = FAULT_PAGE_BASE.load(Ordering::Acquire);
        FAULT_ADDR_SEEN.store(fault_addr, Ordering::Release);
        FAULT_CAUGHT.store(true, Ordering::Release);
        if base != 0 {
            // SAFETY: `base` is the single test page allocated in `mprotect_trap_catches_write_fault`.
            let _ = unsafe { protect_rw(base as *mut u8, 4096) };
        }
    }

    #[test]
    fn wx_dual_map_executes_without_rwx_in_proc_maps() {
        let hal = LinuxHal::new();
        let arena = hal.alloc_wx_pair(4096, PageSize::P4K);
        assert!(arena.is_ok());
        let Ok(arena) = arena else {
            return;
        };

        #[cfg(target_arch = "x86_64")]
        let stub: &[u8] = &[0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3]; // mov eax, 42; ret
        #[cfg(target_arch = "aarch64")]
        let stub: &[u8] = &[0x40, 0x05, 0x80, 0x52, 0xC0, 0x03, 0x5F, 0xD6]; // mov w0, #42; ret

        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            // SAFETY: `rw_ptr` is a valid writable 4 KiB page and `stub` fits easily inside it.
            unsafe {
                ptr::copy_nonoverlapping(stub.as_ptr(), arena.rw_ptr(), stub.len());
            }
            arena.flush_icache();
            // SAFETY: `rx_ptr` maps the exact backing page containing our valid `() -> u64` return stub.
            let func: extern "C" fn() -> u64 = unsafe { core::mem::transmute(arena.rx_ptr()) };
            assert_eq!(func(), 42);
        }

        let maps = std::fs::read_to_string("/proc/self/maps");
        assert!(maps.is_ok());
        if let Ok(maps) = maps {
            assert!(
                !maps.lines().any(|line| line.contains("rwxp")),
                "found forbidden RWX mapping in /proc/self/maps"
            );
        }
    }

    #[test]
    fn mprotect_trap_and_sigaltstack_catch_write_fault() {
        let hal = LinuxHal::new();
        let alt = hal.setup_alt_stack(65_536);
        assert!(alt.is_ok());
        let Ok(alt) = alt else {
            return;
        };
        assert!(alt.size() >= 65_536);

        // SAFETY: Allocates one private anonymous page solely for controlled write-fault test.
        let page = unsafe {
            mmap(
                ptr::null_mut(),
                4096,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(page, MAP_FAILED);

        FAULT_CAUGHT.store(false, Ordering::Release);
        FAULT_ADDR_SEEN.store(0, Ordering::Release);
        FAULT_PAGE_BASE.store(page as usize, Ordering::Release);
        assert_eq!(hal.install_trap_handler(test_trap_handler), Ok(()));

        // SAFETY: Marks our private test page read-only to trigger a single recoverable SIGSEGV.
        assert_eq!(unsafe { protect_ro(page.cast(), 4096) }, Ok(()));
        // SAFETY: Handler immediately restores `PROT_READ | PROT_WRITE` on `page`, allowing write to succeed.
        unsafe {
            page.cast::<u8>().write_volatile(0x7F);
        }
        assert!(FAULT_CAUGHT.load(Ordering::Acquire));
        assert_eq!(FAULT_ADDR_SEEN.load(Ordering::Acquire), page as usize);

        // SAFETY: Clean up our private test page.
        unsafe {
            assert_eq!(page.cast::<u8>().read_volatile(), 0x7F);
            let _ = munmap(page, 4096);
        }
        FAULT_PAGE_BASE.store(0, Ordering::Release);
    }

    #[test]
    fn reactor_completion_contract_timer_and_cancel() {
        let hal = LinuxHal::new();
        let r = hal.reactor();
        assert_eq!(
            r.submit(IoToken(1), IoOp::Timer { deadline_vns: 100 }),
            Ok(())
        );
        assert_eq!(
            r.submit(IoToken(2), IoOp::Timer { deadline_vns: 200 }),
            Ok(())
        );
        assert_eq!(
            r.submit(IoToken(3), IoOp::Cancel { target: IoToken(1) }),
            Ok(())
        );
        let mut out = [Completion {
            token: IoToken(0),
            result: -1,
            flags: 0,
        }; 4];
        let n = r.poll(&mut out, 0);
        assert_eq!(n, Ok(2));
        assert_eq!(out[0].token, IoToken(2));
        assert_eq!(out[0].result, 0);
        assert_eq!(out[1].token, IoToken(3));
        assert_eq!(out[1].result, 0);
    }
}
