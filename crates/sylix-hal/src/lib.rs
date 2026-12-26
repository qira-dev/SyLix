#![deny(unsafe_op_in_unsafe_fn)]
//! Layer 0 `PlatformHAL` host abstraction, dual-mapped `W^X`, `sigaltstack`, reactor, and live host probe (`S01`, `S13`, `S27`, `S29`, `S30`).

pub mod probe;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod kvm;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(not(target_os = "linux"))]
pub mod stub;

#[cfg(target_os = "linux")]
pub use linux::LinuxHal;
pub use probe::{
    HostCapabilities, HypervisorStatus, NtSyncStatus, UserfaultFdStatus, VulkanStatus, probe_host,
};
#[cfg(not(target_os = "linux"))]
pub use stub::PortableHal;

/// Virtual page granularity supported by SyLix (`S08`, `docs/01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
pub enum PageSize {
    P4K = 4096,
    P16K = 16384,
    P64K = 65536,
}

/// Supported host operating systems (`BLUEPRINT.md §1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostOs {
    Linux,
    Windows,
    MacOs,
}

impl HostOs {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
            Self::MacOs => "macos",
        }
    }
}

/// Supported CPU ISAs (`BLUEPRINT.md §1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    X86_64,
    AArch64,
}

impl Arch {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::AArch64 => "aarch64",
        }
    }
}

/// Memory fault trap backend (`S27`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrapBackend {
    MprotectSignal,
    UserfaultFd,
}

/// Errors returned by `PlatformHal` operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HalError {
    Unsupported,
    PermissionDenied,
    InvalidArgument(&'static str),
    OutOfMemory,
    OsError(i32),
}

/// Dual-mapped `W^X` arena (`S13`): never holds simultaneous write + execute.
#[derive(Debug)]
pub struct WxPair {
    backing_fd: i32,
    rw_ptr: *mut u8,
    rx_ptr: *const u8,
    len: usize,
    guest_page: PageSize,
}

impl WxPair {
    #[cfg(target_os = "linux")]
    pub(crate) fn from_raw(
        backing_fd: i32,
        rw_ptr: *mut u8,
        rx_ptr: *const u8,
        len: usize,
        guest_page: PageSize,
    ) -> Self {
        Self {
            backing_fd,
            rw_ptr,
            rx_ptr,
            len,
            guest_page,
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub fn guest_page(&self) -> PageSize {
        self.guest_page
    }

    #[must_use]
    pub fn rw_ptr(&self) -> *mut u8 {
        self.rw_ptr
    }

    #[must_use]
    pub fn rx_ptr(&self) -> *const u8 {
        self.rx_ptr
    }

    /// Flushes instruction cache for the `RX` view after writing machine code into `RW`.
    pub fn flush_icache(&self) {
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        // SAFETY: `rx_ptr..rx_ptr+len` is a valid mapped executable region owned by `self`.
        unsafe {
            unsafe extern "C" {
                fn __clear_cache(beg: *mut core::ffi::c_void, end: *mut core::ffi::c_void);
            }
            let beg = self.rx_ptr.cast_mut().cast();
            let end = self.rx_ptr.add(self.len).cast_mut().cast();
            __clear_cache(beg, end);
        }
        #[cfg(not(all(target_os = "linux", target_arch = "aarch64")))]
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    }
}

impl Drop for WxPair {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        linux::unmap_wx_pair(self.backing_fd, self.rw_ptr, self.rx_ptr, self.len);
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (self.backing_fd, self.rw_ptr, self.rx_ptr, self.len);
        }
    }
}

/// Guard handle for a dedicated alternate signal stack (`S30`).
#[derive(Debug)]
pub struct AltStackGuard {
    alloc_base: *mut u8,
    alloc_len: usize,
    usable_base: usize,
    usable_size: usize,
}

impl AltStackGuard {
    #[cfg(target_os = "linux")]
    pub(crate) fn from_raw(
        alloc_base: *mut u8,
        alloc_len: usize,
        usable_base: usize,
        usable_size: usize,
    ) -> Self {
        Self {
            alloc_base,
            alloc_len,
            usable_base,
            usable_size,
        }
    }

    #[must_use]
    pub const fn base(&self) -> usize {
        self.usable_base
    }

    #[must_use]
    pub const fn size(&self) -> usize {
        self.usable_size
    }
}

impl Drop for AltStackGuard {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        linux::teardown_alt_stack(self.alloc_base, self.alloc_len);
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (self.alloc_base, self.alloc_len);
        }
    }
}

/// Async-signal-safe trap callback signature (`S30`).
pub type AsyncSignalSafeFn = extern "C" fn(signum: i32, fault_addr: usize);

/// Generation-tagged completion token (`S29`, prevents ABA stale handles).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IoToken(pub u64);

/// Unified completion-driven async I/O operations (`S29`).
#[derive(Debug, Clone)]
pub enum IoOp {
    Read {
        fd: i64,
        buf_ptr: usize,
        len: usize,
        offset: u64,
    },
    Write {
        fd: i64,
        buf_ptr: usize,
        len: usize,
        offset: u64,
    },
    WaitReadable {
        fd: i64,
    },
    WaitWritable {
        fd: i64,
    },
    Timer {
        deadline_vns: u64,
    },
    Cancel {
        target: IoToken,
    },
}

/// Result returned by `CompletionReactor::poll`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Completion {
    pub token: IoToken,
    pub result: i64,
    pub flags: u32,
}

/// Unified completion-driven reactor trait (`S29`).
pub trait CompletionReactor: Send + Sync {
    fn submit(&self, token: IoToken, op: IoOp) -> Result<(), HalError>;
    fn poll(&self, out: &mut [Completion], max_wait_ns: u64) -> Result<usize, HalError>;
}

/// Primary host abstraction boundary (`S01`, `BLUEPRINT.md §6`).
pub trait PlatformHal: Send + Sync {
    fn alloc_wx_pair(&self, len: usize, guest_page: PageSize) -> Result<WxPair, HalError>;
    fn install_trap_handler(&self, handler: AsyncSignalSafeFn) -> Result<(), HalError>;
    fn setup_alt_stack(&self, bytes: usize) -> Result<AltStackGuard, HalError>;
    fn reactor(&self) -> &dyn CompletionReactor;
}

/// Canonical error kinds mapped per guest OS personality (`S31`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanonicalErr {
    Perm,
    NoEnt,
    Intr,
    Io,
    Again,
    NoMem,
    Acces,
    Fault,
    Exist,
    Inval,
    NoSys,
    TimedOut,
}
