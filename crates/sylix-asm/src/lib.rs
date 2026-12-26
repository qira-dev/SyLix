#![deny(unsafe_op_in_unsafe_fn)]
//! Layer 1 ABI trampolines, shadow return stack (`S09`), TLS context, and memory barrier primitives (`docs/01`).

pub use sylix_hal::{Arch, PageSize};

/// Fixed shadow return-address stack capacity (`4096 * 32 B = 128 KiB`).
pub const SHADOW_STACK_CAPACITY: usize = 4096;

/// Shadow return-address frame (`S09`, `docs/01 §2.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C, align(32))]
pub struct ShadowFrame {
    pub guest_ret_ip: u64,
    pub host_ret_ip: u64,
    pub guest_sp: u64,
    pub guest_fp: u64,
}

const _: () = assert!(core::mem::size_of::<ShadowFrame>() == 32);
const _: () = assert!(core::mem::align_of::<ShadowFrame>() == 32);
const _: () = assert!(SHADOW_STACK_CAPACITY * core::mem::size_of::<ShadowFrame>() == 131_072);

/// Errors emitted by `ShadowStack` operations (`S09`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShadowStackError {
    Overflow,
    Underflow,
}

/// Fixed-size per-thread shadow return-address stack (`128 KiB`, `S09`).
pub struct ShadowStack {
    frames: Box<[ShadowFrame]>,
    top: usize,
}

impl ShadowStack {
    #[must_use]
    pub fn new() -> Self {
        let frames = vec![
            ShadowFrame {
                guest_ret_ip: 0,
                host_ret_ip: 0,
                guest_sp: 0,
                guest_fp: 0,
            };
            SHADOW_STACK_CAPACITY
        ];
        Self {
            frames: frames.into_boxed_slice(),
            top: 0,
        }
    }

    #[must_use]
    pub fn depth(&self) -> usize {
        self.top
    }

    #[must_use]
    pub fn capacity(&self) -> usize {
        self.frames.len()
    }

    pub fn push(&mut self, frame: ShadowFrame) -> Result<(), ShadowStackError> {
        if self.top >= self.frames.len() {
            return Err(ShadowStackError::Overflow);
        }
        self.frames[self.top] = frame;
        self.top += 1;
        Ok(())
    }

    pub fn pop(&mut self) -> Result<ShadowFrame, ShadowStackError> {
        if self.top == 0 {
            return Err(ShadowStackError::Underflow);
        }
        self.top -= 1;
        Ok(self.frames[self.top])
    }
}

impl Default for ShadowStack {
    fn default() -> Self {
        Self::new()
    }
}

/// Supported ABI calling conventions (`docs/01 §2.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbiKind {
    SysVAmd64,
    WindowsX64,
    Aapcs64,
}

/// Guest/host TLS save/restore context (`S25`, `docs/01 §2.2`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[repr(C)]
pub struct TlsContext {
    pub host_tls: u64,
    pub guest_tls: u64,
    pub guest_sp: u64,
    pub guest_fp: u64,
}

/// Full sequential-consistency memory barrier primitive (`S03`, `docs/01 §2.5`).
#[inline]
pub fn barrier_seq_cst() {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `mfence` is a non-faulting memory ordering barrier with zero register side effects.
    unsafe {
        core::arch::asm!("mfence", options(nostack, preserves_flags));
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `dmb ish` is a non-faulting inner-shareable memory barrier with zero register side effects.
    unsafe {
        core::arch::asm!("dmb ish", options(nostack, preserves_flags));
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
}

/// Load-load / acquire barrier primitive (`S03`, `docs/01 §2.5`).
#[inline]
pub fn barrier_load_acquire() {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: `lfence` is a non-faulting load barrier with zero register side effects.
    unsafe {
        core::arch::asm!("lfence", options(nostack, preserves_flags));
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: `dmb ishld` is a non-faulting inner-shareable load barrier with zero register side effects.
    unsafe {
        core::arch::asm!("dmb ishld", options(nostack, preserves_flags));
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
}

// Built-in `global_asm!` trampoline calling a zero-argument guest code pointer (`rx_ptr`)
// while preserving host callee-saved registers across `System V AMD64`, `Windows x64`, and `AAPCS64`.
#[cfg(all(target_arch = "x86_64", unix))]
core::arch::global_asm!(
    ".globl sylix_trampoline_call0",
    "sylix_trampoline_call0:",
    "push rbp",
    "mov rbp, rsp",
    "push rbx",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "sub rsp, 8", // maintain 16-byte stack alignment before call
    "call rdi",
    "add rsp, 8",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rbx",
    "pop rbp",
    "ret",
);

#[cfg(all(target_arch = "x86_64", windows))]
core::arch::global_asm!(
    ".globl sylix_trampoline_call0",
    "sylix_trampoline_call0:",
    "push rbp",
    "mov rbp, rsp",
    "push rbx",
    "push rdi",
    "push rsi",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "sub rsp, 40", // 32B shadow space + 8B alignment
    "call rcx",
    "add rsp, 40",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rsi",
    "pop rdi",
    "pop rbx",
    "pop rbp",
    "ret",
);

#[cfg(all(target_arch = "aarch64", target_os = "macos"))]
core::arch::global_asm!(
    ".globl _sylix_trampoline_call0",
    "_sylix_trampoline_call0:",
    "stp x29, x30, [sp, #-16]!",
    "mov x29, sp",
    "blr x0",
    "ldp x29, x30, [sp], #16",
    "ret",
);

#[cfg(all(target_arch = "aarch64", not(target_os = "macos")))]
core::arch::global_asm!(
    ".globl sylix_trampoline_call0",
    "sylix_trampoline_call0:",
    "stp x29, x30, [sp, #-16]!",
    "mov x29, sp",
    "blr x0",
    "ldp x29, x30, [sp], #16",
    "ret",
);

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
unsafe extern "C" {
    fn sylix_trampoline_call0(rx_ptr: *const u8) -> u64;
}

/// Calls a zero-argument guest function through the `global_asm!` ABI trampoline.
///
/// # Safety
/// `rx_ptr` must point to valid, executable machine code matching the host ABI returning `u64`
/// with no extra required parameters and without unwinding across the assembly frame.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[inline]
pub unsafe fn call_guest_noargs(rx_ptr: *const u8) -> u64 {
    // SAFETY: Caller guarantees `rx_ptr` is executable code honoring the zero-arg host ABI.
    unsafe { sylix_trampoline_call0(rx_ptr) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shadow_frame_layout_locked() {
        assert_eq!(core::mem::size_of::<ShadowFrame>(), 32);
        assert_eq!(core::mem::align_of::<ShadowFrame>(), 32);
        assert_eq!(
            SHADOW_STACK_CAPACITY * core::mem::size_of::<ShadowFrame>(),
            128 * 1024
        );
    }

    #[test]
    fn shadow_stack_push_pop_and_overflow_guard() {
        let mut ss = ShadowStack::new();
        assert_eq!(ss.pop(), Err(ShadowStackError::Underflow));
        for i in 0..SHADOW_STACK_CAPACITY {
            let f = ShadowFrame {
                guest_ret_ip: i as u64,
                host_ret_ip: 0x1000 + i as u64,
                guest_sp: 0x2000,
                guest_fp: 0x3000,
            };
            assert_eq!(ss.push(f), Ok(()));
        }
        assert_eq!(ss.depth(), SHADOW_STACK_CAPACITY);
        assert_eq!(
            ss.push(ShadowFrame {
                guest_ret_ip: 0,
                host_ret_ip: 0,
                guest_sp: 0,
                guest_fp: 0,
            }),
            Err(ShadowStackError::Overflow)
        );
        let top = ss.pop();
        assert!(top.is_ok());
        assert_eq!(
            top.map(|f| f.guest_ret_ip),
            Ok((SHADOW_STACK_CAPACITY - 1) as u64)
        );
    }

    #[test]
    fn memory_barriers_execute_cleanly() {
        barrier_seq_cst();
        barrier_load_acquire();
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn global_asm_trampoline_invokes_fn_pointer() {
        extern "C" fn returns_42() -> u64 {
            42
        }
        let ptr = returns_42 as *const () as *const u8;
        // SAFETY: `returns_42` is a valid zero-arg `extern "C" fn() -> u64` matching the host ABI.
        let val = unsafe { call_guest_noargs(ptr) };
        assert_eq!(val, 42);
    }
}
