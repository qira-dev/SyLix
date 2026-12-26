//! Clean-room `Mach` IPC port server and core XNU task/VM/semaphore primitives (`docs/03 §5`).

use std::collections::{BTreeMap, VecDeque};

use sylix_hal::CanonicalErr;

/// `Mach` port name (`mach_port_name_t`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MachPort(pub u32);

/// Sentinel for `MACH_PORT_NULL`.
pub const MACH_PORT_NULL: MachPort = MachPort(0);

/// `Mach` port right kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachPortRight {
    Receive,
    Send,
    SendOnce,
}

/// `Mach` IPC message payload (`mach_msg_header_t` + inline body).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachMsg {
    pub id: u32,
    pub local_port: MachPort,
    pub remote_port: MachPort,
    pub reply_port: MachPort,
    pub body: Vec<u8>,
}

/// Virtual memory region tracked by `mach_vm_allocate` / `mach_vm_protect`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MachVmRegion {
    pub addr: u64,
    pub size: u64,
    pub prot: u32,
}

/// Simplified `task_info` snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskInfo {
    pub virtual_size: u64,
    pub resident_size: u64,
    pub port_count: usize,
    pub semaphore_count: usize,
    pub sandbox_confined: bool,
}

/// Per-instance `Mach` IPC & task state server.
pub struct MachServer {
    next_port: u32,
    next_sem: u32,
    next_vm_addr: u64,
    ports: BTreeMap<MachPort, (MachPortRight, VecDeque<MachMsg>)>,
    vm_regions: BTreeMap<u64, MachVmRegion>,
    semaphores: BTreeMap<u32, i64>,
    sandbox_confined: bool,
}

impl MachServer {
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_port: 1,
            next_sem: 1,
            next_vm_addr: 0x0001_0000_0000,
            ports: BTreeMap::new(),
            vm_regions: BTreeMap::new(),
            semaphores: BTreeMap::new(),
            sandbox_confined: true,
        }
    }

    /// Allocates a new `Mach` port right (`mach_port_allocate`).
    pub fn allocate_port(&mut self, right: MachPortRight) -> MachPort {
        let port = MachPort(self.next_port);
        self.next_port = self.next_port.wrapping_add(1).max(1);
        self.ports.insert(port, (right, VecDeque::new()));
        port
    }

    /// Enqueues a `Mach` message onto `msg.remote_port` (`mach_msg` send).
    pub fn send_msg(&mut self, msg: MachMsg) -> Result<(), CanonicalErr> {
        let (_, queue) = self
            .ports
            .get_mut(&msg.remote_port)
            .ok_or(CanonicalErr::Inval)?;
        queue.push_back(msg);
        Ok(())
    }

    /// Dequeues the next `Mach` message from `port` (`mach_msg` receive).
    pub fn recv_msg(&mut self, port: MachPort) -> Result<MachMsg, CanonicalErr> {
        let (_, queue) = self.ports.get_mut(&port).ok_or(CanonicalErr::Inval)?;
        queue.pop_front().ok_or(CanonicalErr::Again)
    }

    /// Reserves a `16 KB`-aligned virtual region (`mach_vm_allocate`).
    pub fn vm_allocate(&mut self, size: u64, prot: u32) -> Result<u64, CanonicalErr> {
        if size == 0 {
            return Err(CanonicalErr::Inval);
        }
        let aligned_size = (size + 0x3FFF) & !0x3FFF;
        let addr = self.next_vm_addr;
        self.next_vm_addr = self
            .next_vm_addr
            .checked_add(aligned_size)
            .ok_or(CanonicalErr::NoMem)?;
        self.vm_regions.insert(
            addr,
            MachVmRegion {
                addr,
                size: aligned_size,
                prot,
            },
        );
        Ok(addr)
    }

    /// Updates protection bits on a previously allocated region (`mach_vm_protect`).
    /// Rejects simultaneous `W+X` (`prot & 0x6 == 0x6`) to preserve `W^X` (`S13`).
    pub fn vm_protect(&mut self, addr: u64, prot: u32) -> Result<(), CanonicalErr> {
        const VM_PROT_WRITE: u32 = 0x2;
        const VM_PROT_EXECUTE: u32 = 0x4;
        if (prot & (VM_PROT_WRITE | VM_PROT_EXECUTE)) == (VM_PROT_WRITE | VM_PROT_EXECUTE) {
            return Err(CanonicalErr::Acces);
        }
        let region = self.vm_regions.get_mut(&addr).ok_or(CanonicalErr::Fault)?;
        region.prot = prot;
        Ok(())
    }

    /// Creates a `Mach` semaphore (`semaphore_create`).
    pub fn semaphore_create(&mut self, initial: i64) -> Result<u32, CanonicalErr> {
        if initial < 0 {
            return Err(CanonicalErr::Inval);
        }
        let id = self.next_sem;
        self.next_sem = self.next_sem.wrapping_add(1).max(1);
        self.semaphores.insert(id, initial);
        Ok(id)
    }

    /// Signals a `Mach` semaphore (`semaphore_signal`).
    pub fn semaphore_signal(&mut self, id: u32) -> Result<(), CanonicalErr> {
        let count = self.semaphores.get_mut(&id).ok_or(CanonicalErr::Inval)?;
        *count = count.checked_add(1).ok_or(CanonicalErr::Inval)?;
        Ok(())
    }

    /// Non-blocking wait on a `Mach` semaphore (`semaphore_wait`).
    pub fn semaphore_try_wait(&mut self, id: u32) -> Result<(), CanonicalErr> {
        let count = self.semaphores.get_mut(&id).ok_or(CanonicalErr::Inval)?;
        if *count <= 0 {
            return Err(CanonicalErr::Again);
        }
        *count -= 1;
        Ok(())
    }

    /// Returns a snapshot of task resources (`task_info`).
    #[must_use]
    pub fn task_info(&self) -> TaskInfo {
        let total_vm: u64 = self.vm_regions.values().map(|r| r.size).sum();
        TaskInfo {
            virtual_size: total_vm,
            resident_size: total_vm,
            port_count: self.ports.len(),
            semaphore_count: self.semaphores.len(),
            sandbox_confined: self.sandbox_confined,
        }
    }

    /// Guest `sandbox_init()` succeeds harmlessly while outer SyLix confinement stays enforced (`docs/03 §6`).
    #[must_use]
    pub const fn guest_sandbox_init(&self, _profile: &str) -> i32 {
        0
    }
}

impl Default for MachServer {
    fn default() -> Self {
        Self::new()
    }
}
