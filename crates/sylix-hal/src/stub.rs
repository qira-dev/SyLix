//! Compile-verified non-Linux `PlatformHal` backend contracts (full Win32/macOS impl lands in Phase 4/5).

use crate::{
    AltStackGuard, AsyncSignalSafeFn, Completion, CompletionReactor, HalError, IoOp, IoToken,
    PageSize, PlatformHal, WxPair,
};

/// Default no-op completion reactor on non-Linux hosts prior to IOCP/kqueue wiring.
#[derive(Default)]
pub struct PortableReactor;

impl CompletionReactor for PortableReactor {
    fn submit(&self, _token: IoToken, _op: IoOp) -> Result<(), HalError> {
        Err(HalError::Unsupported)
    }

    fn poll(&self, _out: &mut [Completion], _max_wait_ns: u64) -> Result<usize, HalError> {
        Err(HalError::Unsupported)
    }
}

/// Compile-verified `PlatformHal` implementation for Windows/macOS hosts.
#[derive(Default)]
pub struct PortableHal {
    reactor: PortableReactor,
}

impl PortableHal {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl PlatformHal for PortableHal {
    fn alloc_wx_pair(&self, _len: usize, _guest_page: PageSize) -> Result<WxPair, HalError> {
        Err(HalError::Unsupported)
    }

    fn install_trap_handler(&self, _handler: AsyncSignalSafeFn) -> Result<(), HalError> {
        Err(HalError::Unsupported)
    }

    fn setup_alt_stack(&self, _bytes: usize) -> Result<AltStackGuard, HalError> {
        Err(HalError::Unsupported)
    }

    fn reactor(&self) -> &dyn CompletionReactor {
        &self.reactor
    }
}
