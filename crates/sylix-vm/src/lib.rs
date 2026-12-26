#![deny(unsafe_op_in_unsafe_fn)]
//! Layer 1 same-ISA hypervisor engine (`KVM` / `WHPX` / `HVF`) contracts (`S02`, `docs/02`).

pub use sylix_asm::ShadowFrame;
pub use sylix_flight::EventKind;
pub use sylix_hal::{Arch, HalError};

/// Reason returned by `ExecutionEngine::run`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitReason {
    GuestExit(i32),
    MissingApi,
    FuelExhausted,
    CryptoWall,
    InternalError,
}

/// Errors returned by `ExecutionEngine` lifecycle methods.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineError {
    Hal(HalError),
    UnsupportedArch,
    InvalidImage(&'static str),
}

/// Mapped executable image handed to an execution engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappedImage {
    pub entry_ip: u64,
    pub arch: Arch,
}

/// Serializable guest execution checkpoint (`S21`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestCheckpoint {
    pub guest_ip: u64,
    pub guest_sp: u64,
    pub flags: u64,
}

/// Frozen execution engine trait (`BLUEPRINT.md §6`).
pub trait ExecutionEngine {
    fn load_image(&mut self, image: &MappedImage) -> Result<(), EngineError>;
    fn run(&mut self, fuel_budget: u64) -> ExitReason;
    fn checkpoint(&self) -> GuestCheckpoint;
    fn restore(&mut self, cp: &GuestCheckpoint) -> Result<(), EngineError>;
}
