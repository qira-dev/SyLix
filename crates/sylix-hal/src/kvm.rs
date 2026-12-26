//! Pure-Rust `/dev/kvm` ioctl backend for same-ISA `x86_64` guest execution (`S01`, `S02`, Step C).
//! Zero external crates, zero `cc`/`bindgen`/`kvm-sys` build dependencies.

use core::ffi::{c_char, c_int, c_long, c_void};

use crate::HalError;

const O_RDWR: c_int = 2;
const O_CLOEXEC: c_int = 0x8_0000;
const PROT_READ: c_int = 0x1;
const PROT_WRITE: c_int = 0x2;
const MAP_SHARED: c_int = 0x01;
const MAP_PRIVATE: c_int = 0x02;
const MAP_ANONYMOUS: c_int = 0x20;
const MAP_FAILED: *mut c_void = !0usize as *mut c_void;

// Linux x86_64 KVM ioctl request numbers (`include/uapi/linux/kvm.h`).
const KVM_GET_API_VERSION: c_long = 0xAE00;
const KVM_CREATE_VM: c_long = 0xAE01;
const KVM_GET_VCPU_MMAP_SIZE: c_long = 0xAE04;
const KVM_CREATE_VCPU: c_long = 0xAE41;
const KVM_SET_USER_MEMORY_REGION: c_long = 0x4020_AE46;
const KVM_RUN: c_long = 0xAE80;
const KVM_GET_REGS: c_long = 0x8090_AE81_u32 as i32 as c_long;
const KVM_SET_REGS: c_long = 0x4090_AE82;
const KVM_GET_SREGS: c_long = 0x8138_AE83_u32 as i32 as c_long;
const KVM_SET_SREGS: c_long = 0x4138_AE84;

/// `KVM_EXIT_HLT` reason code.
pub const KVM_EXIT_HLT: u32 = 5;

unsafe extern "C" {
    fn open(pathname: *const c_char, flags: c_int, ...) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn ioctl(fd: c_int, request: c_long, ...) -> c_int;
    fn mmap(
        addr: *mut c_void,
        length: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, length: usize) -> c_int;
}

/// `struct kvm_userspace_memory_region` (32 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct KvmUserspaceMemoryRegion {
    slot: u32,
    flags: u32,
    guest_phys_addr: u64,
    memory_size: u64,
    userspace_addr: u64,
}

const _: () = assert!(core::mem::size_of::<KvmUserspaceMemoryRegion>() == 32);

/// `struct kvm_regs` (144 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KvmRegs {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rsp: u64,
    pub rbp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub rflags: u64,
}

const _: () = assert!(core::mem::size_of::<KvmRegs>() == 144);

/// `struct kvm_segment` (24 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct KvmSegment {
    base: u64,
    limit: u32,
    selector: u16,
    seg_type: u8,
    present: u8,
    dpl: u8,
    db: u8,
    s: u8,
    l: u8,
    g: u8,
    avl: u8,
    unusable: u8,
    padding: u8,
}

/// `struct kvm_dtable` (16 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct KvmDtable {
    base: u64,
    limit: u16,
    padding: [u16; 3],
}

/// `struct kvm_sregs` (312 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct KvmSregs {
    cs: KvmSegment,
    ds: KvmSegment,
    es: KvmSegment,
    fs: KvmSegment,
    gs: KvmSegment,
    ss: KvmSegment,
    tr: KvmSegment,
    ldt: KvmSegment,
    gdt: KvmDtable,
    idt: KvmDtable,
    cr0: u64,
    cr2: u64,
    cr3: u64,
    cr4: u64,
    cr8: u64,
    efer: u64,
    apic_base: u64,
    interrupt_bitmap: [u64; 4],
}

const _: () = assert!(core::mem::size_of::<KvmSregs>() == 312);

/// Outcome of a single real-hardware `KVM_RUN` execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KvmRunResult {
    pub exit_reason: u32,
    pub regs: KvmRegs,
}

struct OwnedFd(c_int);

impl Drop for OwnedFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: `self.0` is an owned file descriptor created by `open`/`ioctl`.
            unsafe {
                close(self.0);
            }
        }
    }
}

struct OwnedMap {
    ptr: *mut c_void,
    len: usize,
}

impl Drop for OwnedMap {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.ptr != MAP_FAILED && self.len > 0 {
            // SAFETY: `self.ptr..self.ptr+self.len` is an owned `mmap` region.
            unsafe {
                munmap(self.ptr, self.len);
            }
        }
    }
}

/// Executes raw `x86_64` real-mode guest bytes at `guest_ip = 0x1000` inside hardware `/dev/kvm`.
/// Returns `Err(HalError::Unsupported | HalError::PermissionDenied)` when `/dev/kvm` is unavailable.
pub fn run_x86_real_mode_snippet(code: &[u8]) -> Result<KvmRunResult, HalError> {
    const GUEST_MEM_SIZE: usize = 0x10000; // 64 KiB
    const GUEST_ENTRY: usize = 0x1000;
    if code.is_empty() || GUEST_ENTRY + code.len() > GUEST_MEM_SIZE {
        return Err(HalError::InvalidArgument("guest snippet out of bounds"));
    }

    // SAFETY: NUL-terminated static path string passed to POSIX `open`.
    let kvm_fd = OwnedFd(unsafe { open(c"/dev/kvm".as_ptr(), O_RDWR | O_CLOEXEC) });
    if kvm_fd.0 < 0 {
        return Err(HalError::PermissionDenied);
    }

    // SAFETY: `kvm_fd` is a valid `/dev/kvm` descriptor.
    let api_ver = unsafe { ioctl(kvm_fd.0, KVM_GET_API_VERSION, 0usize) };
    if api_ver != 12 {
        return Err(HalError::Unsupported);
    }

    // SAFETY: `KVM_CREATE_VM` takes `0` for default x86 machine type.
    let vm_fd = OwnedFd(unsafe { ioctl(kvm_fd.0, KVM_CREATE_VM, 0usize) });
    if vm_fd.0 < 0 {
        return Err(HalError::OsError(vm_fd.0));
    }

    // Allocate 64 KiB anonymous RW guest RAM (never RWX).
    // SAFETY: Valid anonymous private mapping with checked non-zero length.
    let guest_ptr = unsafe {
        mmap(
            core::ptr::null_mut(),
            GUEST_MEM_SIZE,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if guest_ptr == MAP_FAILED || guest_ptr.is_null() {
        return Err(HalError::OutOfMemory);
    }
    let guest_mem = OwnedMap {
        ptr: guest_ptr,
        len: GUEST_MEM_SIZE,
    };

    // SAFETY: Bounds checked above (`GUEST_ENTRY + code.len() <= GUEST_MEM_SIZE`).
    unsafe {
        let dst = guest_mem.ptr.cast::<u8>().add(GUEST_ENTRY);
        core::ptr::copy_nonoverlapping(code.as_ptr(), dst, code.len());
    }

    let region = KvmUserspaceMemoryRegion {
        slot: 0,
        flags: 0,
        guest_phys_addr: 0,
        memory_size: GUEST_MEM_SIZE as u64,
        userspace_addr: guest_mem.ptr as u64,
    };
    // SAFETY: `region` points to live owned guest RAM valid for the lifetime of `vm_fd`.
    if unsafe { ioctl(vm_fd.0, KVM_SET_USER_MEMORY_REGION, &region) } < 0 {
        return Err(HalError::OsError(-1));
    }

    // SAFETY: `KVM_CREATE_VCPU` creates vCPU 0 on a valid `vm_fd`.
    let vcpu_fd = OwnedFd(unsafe { ioctl(vm_fd.0, KVM_CREATE_VCPU, 0usize) });
    if vcpu_fd.0 < 0 {
        return Err(HalError::OsError(vcpu_fd.0));
    }

    // SAFETY: `KVM_GET_VCPU_MMAP_SIZE` returns required `kvm_run` shared mapping size.
    let mmap_size = unsafe { ioctl(kvm_fd.0, KVM_GET_VCPU_MMAP_SIZE, 0usize) };
    if mmap_size <= 0 {
        return Err(HalError::OsError(mmap_size));
    }
    let run_len = mmap_size as usize;

    // SAFETY: Valid `MAP_SHARED` mapping of `vcpu_fd`'s `kvm_run` structure.
    let run_ptr = unsafe {
        mmap(
            core::ptr::null_mut(),
            run_len,
            PROT_READ | PROT_WRITE,
            MAP_SHARED,
            vcpu_fd.0,
            0,
        )
    };
    if run_ptr == MAP_FAILED || run_ptr.is_null() {
        return Err(HalError::OutOfMemory);
    }
    let run_map = OwnedMap {
        ptr: run_ptr,
        len: run_len,
    };

    // Configure CS.base = 0, CS.selector = 0 (real mode entry at 0x0000:0x1000).
    let mut sregs = KvmSregs::default();
    // SAFETY: `sregs` is a valid 312-byte stack buffer matching `struct kvm_sregs`.
    if unsafe { ioctl(vcpu_fd.0, KVM_GET_SREGS, &mut sregs) } < 0 {
        return Err(HalError::OsError(-2));
    }
    sregs.cs.base = 0;
    sregs.cs.selector = 0;
    // SAFETY: `sregs` is initialized from `KVM_GET_SREGS` with only CS adjusted.
    if unsafe { ioctl(vcpu_fd.0, KVM_SET_SREGS, &sregs) } < 0 {
        return Err(HalError::OsError(-3));
    }

    let regs = KvmRegs {
        rip: GUEST_ENTRY as u64,
        rflags: 0x2,
        ..KvmRegs::default()
    };
    // SAFETY: `regs` is a valid 144-byte `struct kvm_regs`.
    if unsafe { ioctl(vcpu_fd.0, KVM_SET_REGS, &regs) } < 0 {
        return Err(HalError::OsError(-4));
    }

    // Execute real guest machine code on hardware CPU virtualization!
    // SAFETY: `vcpu_fd` has guest memory, `kvm_run`, `sregs`, and `regs` initialized.
    if unsafe { ioctl(vcpu_fd.0, KVM_RUN, 0usize) } < 0 {
        return Err(HalError::OsError(-5));
    }

    // `exit_reason` sits at byte offset 8 inside `struct kvm_run`.
    // SAFETY: `run_map.len >= mmap_size` (typically >= 4096 bytes), so offset 8..12 is in bounds.
    let exit_reason = if run_map.len >= 12 {
        unsafe { core::ptr::read_unaligned(run_map.ptr.cast::<u8>().add(8).cast::<u32>()) }
    } else {
        return Err(HalError::OsError(-6));
    };

    let mut out_regs = KvmRegs::default();
    // SAFETY: `out_regs` is a valid 144-byte buffer matching `struct kvm_regs`.
    if unsafe { ioctl(vcpu_fd.0, KVM_GET_REGS, &mut out_regs) } < 0 {
        return Err(HalError::OsError(-7));
    }

    Ok(KvmRunResult {
        exit_reason,
        regs: out_regs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kvm_executes_real_mov_eax_42_hlt_when_available() {
        // Real x86_64/real-mode bytes: `66 B8 2A 00 00 00` (mov eax, 42) + `F4` (hlt).
        let code = [0x66, 0xB8, 0x2A, 0x00, 0x00, 0x00, 0xF4];
        match run_x86_real_mode_snippet(&code) {
            Ok(res) => {
                eprintln!(
                    "LIVE_KVM_EXECUTED: exit_reason={} rax={}",
                    res.exit_reason, res.regs.rax
                );
                assert_eq!(res.exit_reason, KVM_EXIT_HLT);
                assert_eq!(res.regs.rax, 42);
            }
            Err(HalError::PermissionDenied | HalError::Unsupported) => {
                // Gracefully skip on CI runners without nested `/dev/kvm`.
            }
            Err(other) => panic!("unexpected KVM execution error: {other:?}"),
        }
    }
}
