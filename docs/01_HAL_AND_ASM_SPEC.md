# 01 — `sylix-hal` & `sylix-asm` Deep Technical Specification

- **Parent Authority:** `../BLUEPRINT.md` (`v1.0.0-blueprint`)
- **Specs Owned:** `S01`, `S03` (barrier primitives), `S09` (shadow stack), `S10` (`objc_msgSend` stub), `S13`, `S23` (`va_list` thunks), `S25` (TLS slot bank), `S27`, `S29`, `S30`
- **Unsafe Policy:** Quarantined here with mandatory `// SAFETY:` proof comments on every block.

---

## 1. `sylix-hal` — Exact Host Abstraction Contract

### 1.1 Fundamental Types
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageSize {
    P4K = 4096,
    P16K = 16384,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostOs {
    Linux,
    Windows,
    MacOs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    X86_64,
    AArch64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrapBackend {
    MprotectSignal, // Primary portable path (S27)
    UserfaultFd,    // Accelerated backend only when permitted by host
}
```

### 1.2 Dual-Mapped `W^X` Arena (`S13`)
**Invariant:** No page in any SyLix process may EVER hold simultaneous `WRITE | EXECUTE` permissions.

```rust
pub struct WxPair {
    backing_handle: HostMemHandle, // Linux: memfd_create; Windows: CreateFileMapping; macOS: vm_remap
    rw_ptr: *mut u8,               // PROT_READ | PROT_WRITE (translator view)
    rx_ptr: *const u8,             // PROT_READ | PROT_EXEC  (executor view)
    len: usize,                    // Multiple of host page size
    guest_page: PageSize,
}
```

| Host OS | Backing Store | `RW` View | `RX` View | Flush Instruction Cache |
| :--- | :--- | :--- | :--- | :--- |
| **Linux** | `memfd_create("sylix-jit", MFD_CLOEXEC)` + `ftruncate` | `mmap(..., PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0)` | `mmap(..., PROT_READ|PROT_EXEC, MAP_SHARED, fd, 0)` | `x86_64`: coherent; `aarch64`: `__builtin___clear_cache` (`dc cvau` + `dsb ish` + `ic ivau` + `isb`) |
| **Windows** | `CreateFileMappingW(INVALID_HANDLE_VALUE, ..., PAGE_EXECUTE_READWRITE)` *(backing section only)* | `MapViewOfFile(..., FILE_MAP_WRITE, ...)` | `MapViewOfFile(..., FILE_MAP_READ|FILE_MAP_EXECUTE, ...)` | `FlushInstructionCache(GetCurrentProcess(), rx_ptr, len)` |
| **macOS** | `mach_vm_allocate` + `mach_vm_remap` | `VM_PROT_READ | VM_PROT_WRITE` | `VM_PROT_READ | VM_PROT_EXECUTE` (with `MAP_JIT` fallback if SIP blocks dual remap) | `sys_icache_invalidate(rx_ptr, len)` |

**Verification invariant:** Reading `/proc/self/maps` on Linux during JIT execution MUST return **zero** lines containing `rwxp`.

### 1.3 `mprotect` Primary Trap Path (`S27`) & `userfaultfd` Probe
- **Primary path (always works unprivileged):**
  - Linux/macOS: `mprotect(addr, len, PROT_READ)` for write-protected code pages (`SMC`), `PROT_NONE` for guard pages. Handle `SIGSEGV`/`SIGBUS` via `sigaction` with `SA_SIGINFO | SA_ONSTACK`.
  - Windows: `VirtualProtect(addr, len, PAGE_READONLY, &old)` + `AddVectoredExceptionHandler(1, veh_entry)`.
- **Accelerated `userfaultfd` probe (`Linux` only):**
  - Check `open("/dev/userfaultfd")` or `syscall(SYS_userfaultfd, O_CLOEXEC | O_NONBLOCK)` without `CAP_SYS_PTRACE`.
  - If kernel returns `EPERM`/`ENOSYS` (common when `vm.unprivileged_userfaultfd = 0`), silently stay on `TrapBackend::MprotectSignal` and record `userfaultfd: "unavailable"` in `sylix doctor`.
  - Never treat missing `userfaultfd` as an error.

### 1.4 `sigaltstack` & Async-Signal-Safety (`S30`)
- Every guest thread allocates a dedicated **`64 KiB` alternate signal stack** (`SIGSTKSZ.max(65536)`), surrounded by a **`1-page PROT_NONE` guard page** below it.
- Registered at thread birth via `sigaltstack(&ss, null_mut())`.
- **Strict Rules inside Signal/Trap Handlers:**
  - **ALLOWED:** atomic loads/stores (`Ordering::Relaxed`/`Acquire`/`Release`), writing into pre-allocated `sylix-flight` lock-free ring buffer slot, inspecting `ucontext_t` / `EXCEPTION_RECORD`, toggling `mprotect` (only on Linux via raw syscall, never glibc wrapper), jumping to pre-compiled recovery trampoline.
  - **FORBIDDEN:** `malloc`/`free`/Rust `Box`/`Vec`/`String`, `Mutex`/`RwLock`, `println!`/`format!`, file I/O, panicking (`unwrap`).

### 1.5 Unified Completion-Driven Async I/O Reactor (`S29`)
```rust
#[derive(Debug, Clone, Copy)]
pub struct IoToken(pub u64);

#[derive(Debug, Clone)]
pub enum IoOp {
    Read { fd: i64, buf_ptr: usize, len: usize, offset: u64 },
    Write { fd: i64, buf_ptr: usize, len: usize, offset: u64 },
    WaitReadable { fd: i64 },
    WaitWritable { fd: i64 },
    Timer { deadline_vns: u64 }, // Virtual clock nanoseconds (S12)
    Cancel { target: IoToken },
}

#[derive(Debug, Clone, Copy)]
pub struct Completion {
    pub token: IoToken,
    pub result: i64, // bytes transferred or negative canonical errno
    pub flags: u32,
}

pub trait CompletionReactor: Send + Sync {
    fn submit(&self, token: IoToken, op: IoOp) -> Result<(), HalError>;
    fn poll(&self, out: &mut [Completion], max_wait_ns: u64) -> Result<usize, HalError>;
}
```
- **Host Mapping:** Linux `io_uring` (with `epoll` readiness-to-completion shim when restricted in containers), Windows native `IOCP`, macOS `kqueue` (mapped to completion structs inside `sylix-hal`).
- **Guest Mapping:** `epoll`/`io_uring` (Linux), `kqueue`/`Mach port` (Darwin), `IOCP` (Windows) all lower to `CompletionReactor`.

### 1.6 `< 4 GiB` Virtual Address Bitmap Allocator (`S15`)
- Reserves address range `[0x0010_0000, 0xFFFF_0000)` (skipping null-guard first `1 MiB` and top `64 KiB` guard).
- Tracks occupancy with a **2-level bitmap**:
  - Level 1: `u64` words covering `4 KiB` pages (1,048,576 bits = `128 KiB` metadata for full `4 GiB`!).
  - Level 2: summary bit per `256 KiB` superblock for `O(1)` free-region search.
- Guarantees allocations for 32-bit `PE`, `armeabi-v7a`, and `x86` Linux guests ALWAYS land inside `< 4 GiB` on **both `x86_64` and `aarch64` hosts** (never uses `MAP_32BIT`).

---

## 2. `sylix-asm` — Exact Calling Conventions, Trampolines & `global_asm!`

### 2.1 ABI Register Mapping Matrix

| Role | `System V AMD64` (Linux/macOS `x86_64`) | `Windows x64` | `AAPCS64` (Linux/Android/Darwin `arm64`) |
| :--- | :--- | :--- | :--- |
| Int Args 1–6 | `RDI, RSI, RDX, RCX, R8, R9` | `RCX, RDX, R8, R9` + stack (+32B shadow) | `X0–X7` |
| Return Val | `RAX` (`RDX` high) | `RAX` | `X0` (`X1` high) |
| Callee-Saved | `RBX, RBP, R12–R15` | `RBX, RBP, RDI, RSI, R12–R15, XMM6–XMM15` | `X19–X29, V8–V15` (low 64b) |
| Frame/Link | `RBP`, `RSP` (16B aligned before `call`) | `RBP`, `RSP` (16B aligned + 32B shadow) | `X29` (FP), `X30` (LR), `SP` (16B aligned) |
| TLS Base | `%fs:0` (Linux), `%gs:0` (macOS) | `%gs:0x30` (`TEB` linear self-ptr) | `TPIDR_EL0` (`TPIDRRO_EL0` Darwin RO) |
| Syscall Trap | `RAX`=num, `RDI,RSI,RDX,R10,R8,R9`, `syscall` | `RAX`=SSN, `R10,RDX,R8,R9`, `syscall` | `X8`(Linux)/`X16`(Darwin)=num, `X0–X5`, `svc #0` |

### 2.2 Guest↔Host Trampoline Contract (`S09`, `S23`)
Every trampoline function has a deterministic frame:
1. Push callee-saved host registers onto host stack.
2. Save current host TLS pointer into `GuestThreadCtx.host_tls`.
3. Load `GuestThreadCtx.guest_tls` (per-thread slot bank, `S25`).
4. Marshal integer/float arguments according to target ABI table above.
5. For **variadic (`va_list`)** crossings (`printf`, `NSLog`, `open`, `fcntl`, `ioctl` — `S23`): execute hand-written arg-count/format-aware stubs (NEVER auto-generated blindly).
6. Jump/call guest target via `rx_ptr`.
7. On return: restore host TLS, restore callee-saved registers, preserve exact return registers (`RAX`/`RDX` or `X0`/`X1`).

### 2.3 Shadow Return Address Stack (`S09`)
```rust
#[repr(C, align(32))]
pub struct ShadowFrame {
    pub guest_ret_ip: u64,
    pub host_ret_ip: u64,
    pub guest_sp: u64,
    pub guest_fp: u64,
}
```
- Exact size: `32 bytes` per frame; fixed ring/stack capacity: `4096` frames per thread (`4096 × 32 B = 128 KiB`).
- Overflow triggers controlled unwind trap into `sylix-flight` (never corrupts host stack).

### 2.4 `objc_msgSend` Fast-Path Stub (`S10`)
- On Darwin `arm64`: receives `X0 = self`, `X1 = _cmd (SEL)`.
- Loads class pointer from `[X0]` (stripping `PAC`/non-pointer `isa` bits using the SDK-configurable `isa_mask` field — e.g., `0x0000_000F_FFFF_FFF8` baseline on `arm64e`, never hardcoded).
- Checks inline 16-entry direct-mapped cache `(isa, sel) -> IMP`; on hit, tail-jumps (`br X17`) with zero stack frame overhead.
- On miss, jumps to Rust slow-path resolver (`sylix_objc_lookup_imp`) which emits exit-code-`20` missing-symbol JSON telemetry if unresolved.

### 2.5 Exact Memory Barrier Lowering Primitives (`S03`)
| Guest `ARM64` Op | `x86_64` Lowering (`TSO`) | Guest `x86_64` Op | `ARM64` Lowering (Weak) |
| :--- | :--- | :--- | :--- |
| `ldar` (acquire load) | plain `mov` (TSO guarantees load-load/store) | `mov` (load) | `ldar` (when strict TSO mode active) |
| `stlr` (release store) | plain `mov` (TSO guarantees store-store) | `mov` (store) | `stlr` (when strict TSO mode active) |
| `dmb ishld` | compiler barrier only (`lfence` if WC) | `mfence` | `dmb ish` |
| `dmb ish` | `mfence` (or `lock add [rsp], 0`) | `lock cmpxchg` | `casal` (LSE) or `ldaxr`/`stlxr` loop |
| `seq_cst` store→load (`stlr → ldar`) | `mfence` (StoreLoad fence) | `seq_cst` store→load | `dmb ish` (plain `stlr`+`ldar` alone insufficient on ARM64) |

## 3. Audit Reconciliation Addendum (`Decision_MCP` Batches 1–23)
- **`PageSize` Enum:** Explicitly supports `P4K = 4096`, `P16K = 16384`, and `P64K = 65536` (Linux ARM64 64 KiB host pages).
- **macOS `W^X` Policy:** Hardened Runtime / SIP blocks `mach_vm_remap` RX aliasing without `allow-jit` entitlement; macOS hosts **must** use `mmap(MAP_JIT)` paired with per-thread `pthread_jit_write_protect_np`.
- **ABI Clobber & Reserved Registers:**
  - `x86_64` syscall thunks explicitly declare `RCX` and `R11` clobbers in inline/global `asm!`.
  - `ARM64` (Windows/macOS) treats **`X18`** as a reserved platform register; guest `X18` is spilled to `GuestCpuState` and never left in host `X18` across OS/thunk boundaries.
  - `Darwin AAPCS64 va_list` uses **stack-only** contiguous variadic layout (distinct from Linux `AAPCS64` register-save struct).
- **Fault, Reactor & Resource Probes:**
  - `ARM64` signal fault extraction preserves full 64-bit `si_addr` honoring `SA_EXPOSE_TAGBITS` where set.
  - `CompletionReactor` uses generation-tagged `user_data` tokens to prevent ABA stale-handle bugs and falls back seamlessly from `io_uring` → `epoll` when host seccomp or older kernels return `ENOSYS`/`EPERM`.
  - Host confinement probes run read-only for `SELinux` status, `cgroups v2` limits (Linux), and `Job Object` limits (Windows), degrading gracefully if unreadable without requesting elevation.
  - `Darwin kqueue` `EVFILT_SIGNAL` integrates with guest signal mask, and host `sigaltstack` stays `>= 64 KiB + guard page` with zero heap allocation / mutex locks inside host signal handlers.
