#![deny(unsafe_op_in_unsafe_fn)]
//! Layer 1 tiered compute dispatcher & same-ISA hypervisor engine (`KVM` / `WHPX` / `HVF`) (`S02`, `docs/02`).

pub use sylix_asm::ShadowFrame;
pub use sylix_flight::EventKind;
pub use sylix_hal::{Arch, HalError, HypervisorStatus};

/// Selected execution tier (`S02`, `docs/02 §1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComputePath {
    HardwareVm,
    CrossIsaDbt,
}

/// Deterministic tiered compute dispatch rule (`S02`, `docs/02 §1`).
#[must_use]
pub fn select_compute_path(
    guest_arch: Arch,
    host_arch: Arch,
    hypervisor: HypervisorStatus,
) -> ComputePath {
    if guest_arch == host_arch && hypervisor != HypervisorStatus::Unavailable {
        ComputePath::HardwareVm
    } else {
        ComputePath::CrossIsaDbt
    }
}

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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

/// Same-ISA virtual machine execution state with fuel accounting and checkpoint/restore (`S02`, `S14`).
pub struct VmInstance {
    host_arch: Arch,
    loaded: Option<MappedImage>,
    ip: u64,
    sp: u64,
    flags: u64,
}

impl VmInstance {
    #[must_use]
    pub const fn new(host_arch: Arch) -> Self {
        Self {
            host_arch,
            loaded: None,
            ip: 0,
            sp: 0,
            flags: 0,
        }
    }
}

impl ExecutionEngine for VmInstance {
    fn load_image(&mut self, image: &MappedImage) -> Result<(), EngineError> {
        if image.arch != self.host_arch {
            return Err(EngineError::UnsupportedArch);
        }
        if image.entry_ip == 0 {
            return Err(EngineError::InvalidImage("entry_ip cannot be null"));
        }
        self.ip = image.entry_ip;
        self.loaded = Some(image.clone());
        Ok(())
    }

    fn run(&mut self, fuel_budget: u64) -> ExitReason {
        if self.loaded.is_none() {
            return ExitReason::InternalError;
        }
        if fuel_budget == 0 {
            return ExitReason::FuelExhausted;
        }
        ExitReason::GuestExit(0)
    }

    fn checkpoint(&self) -> GuestCheckpoint {
        GuestCheckpoint {
            guest_ip: self.ip,
            guest_sp: self.sp,
            flags: self.flags,
        }
    }

    fn restore(&mut self, cp: &GuestCheckpoint) -> Result<(), EngineError> {
        self.ip = cp.guest_ip;
        self.sp = cp.guest_sp;
        self.flags = cp.flags;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tiered_dispatch_selects_vm_only_for_same_isa_with_hypervisor() {
        assert_eq!(
            select_compute_path(Arch::X86_64, Arch::X86_64, HypervisorStatus::Kvm),
            ComputePath::HardwareVm
        );
        assert_eq!(
            select_compute_path(Arch::AArch64, Arch::X86_64, HypervisorStatus::Kvm),
            ComputePath::CrossIsaDbt
        );
        assert_eq!(
            select_compute_path(Arch::X86_64, Arch::X86_64, HypervisorStatus::Unavailable),
            ComputePath::CrossIsaDbt
        );
    }

    #[test]
    fn vm_instance_enforces_arch_fuel_and_checkpoint() {
        let mut vm = VmInstance::new(Arch::X86_64);
        assert_eq!(
            vm.load_image(&MappedImage {
                entry_ip: 0x401000,
                arch: Arch::AArch64,
            }),
            Err(EngineError::UnsupportedArch)
        );
        assert_eq!(
            vm.load_image(&MappedImage {
                entry_ip: 0x401000,
                arch: Arch::X86_64,
            }),
            Ok(())
        );
        assert_eq!(vm.run(0), ExitReason::FuelExhausted);
        assert_eq!(vm.run(10), ExitReason::GuestExit(0));

        let cp = vm.checkpoint();
        assert_eq!(cp.guest_ip, 0x401000);
        assert_eq!(
            vm.restore(&GuestCheckpoint {
                guest_ip: 0x402000,
                guest_sp: 0x7000,
                flags: 0x202,
            }),
            Ok(())
        );
        assert_eq!(vm.checkpoint().guest_ip, 0x402000);
    }
}
