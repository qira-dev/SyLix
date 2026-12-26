#![deny(unsafe_op_in_unsafe_fn)]
//! Layer 0 `PlatformHAL` contracts, fundamental types, and live host capability probing.

pub mod probe;

pub use probe::{
    HostCapabilities, HypervisorStatus, NtSyncStatus, UserfaultFdStatus, VulkanStatus, probe_host,
};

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

/// Dual-mapped `W^X` arena contract (`S13`): never holds simultaneous write + execute.
#[derive(Debug)]
pub struct WxPair {
    rw_ptr: *mut u8,
    rx_ptr: *const u8,
    len: usize,
    guest_page: PageSize,
}

impl WxPair {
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
}

/// Guard handle for a dedicated alternate signal stack (`S30`).
#[derive(Debug)]
pub struct AltStackGuard {
    base: usize,
    size: usize,
}

impl AltStackGuard {
    #[must_use]
    pub const fn base(&self) -> usize {
        self.base
    }

    #[must_use]
    pub const fn size(&self) -> usize {
        self.size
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
