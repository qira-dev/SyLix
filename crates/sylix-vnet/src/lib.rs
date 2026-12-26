#![forbid(unsafe_code)]
//! Layer 4 rootless pure-Rust user-space network stack contracts (`S05`, `docs/04`).

pub use sylix_flight::EventKind;
pub use sylix_hal::HalError;

/// Per-instance virtual network mode (`S05`, `docs/04 §2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetMode {
    Offline,
    Loopback,
    LossPercent(u8),
    LatencyMs(u32),
}
