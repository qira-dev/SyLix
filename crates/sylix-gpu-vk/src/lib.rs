#![deny(unsafe_op_in_unsafe_fn)]
//! Layer 4 unified `SPIR-V -> Vulkan` headless pipeline contracts (`S04`, `S26`, `docs/04`).

pub use sylix_flight::EventKind;
pub use sylix_hal::VulkanStatus;

/// CLI GPU selection mode (`docs/04 §4`, `docs/05 §5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpuMode {
    Auto,
    Hardware,
    Software,
    None,
}
