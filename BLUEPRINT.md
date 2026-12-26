# SyLix — Master Technical Blueprint (Authoritative Source of Truth)

- **Project Name:** `SyLix` (CLI binary: `sylix`, crate prefix: `sylix-*`)
- **Workspace Path:** `/home/km-abdullah/Work_Project/SyLix/`
- **License:** `PolyForm Noncommercial License 1.0.0` (see `LICENSE` & `COMMERCIAL.md`; 100% clean-room, zero GPL/LGPL/C/C++ legacy code)
- **Status:** `ARCHITECTURE LOCKED — NO PRODUCTION CODE YET`
- **Version:** `1.0.0-blueprint` (2026-12-26)
- **Authority Rule:** If any code, comment, or external suggestion conflicts with this file, `BLUEPRINT.md` wins. All 32 core specs (`S01`–`S32`) are **NON-OPTIONAL** and mandatory from Day 1 of their owning crate.

---

## 1. Mission & Hard Identity

**SyLix** is a **pure headless CLI-based Multi-OS Micro-Execution Engine** written in **Pure Rust + Rust inline/global assembly (`core::arch::asm!`, `core::arch::global_asm!`)**.

- **3 Host Operating Systems:**
  1. `Linux` (distribution-independent; `x86_64` and `aarch64`)
  2. `Windows` (`x86_64` and `aarch64`)
  3. `macOS` (`aarch64` Apple Silicon and `x86_64` Intel)
- **5 Target Platforms (Isolated Guest Personalities):**
  1. `Linux` (any distribution: `.deb`, `.rpm`, `.pkg.tar.zst`, `AppImage`, `ELF` / `OCI` root)
  2. `Windows` (`PE`/`COFF` `.exe`, `.msi`, `Win32`/`NT`, `32-bit` & `64-bit`)
  3. `Android` (`.apk`, `.aab`, `Bionic`/`Binder`, `16 KB` & `4 KB` native `.so`)
  4. `macOS` (`Mach-O`, `.app`/`.dmg`, `Darwin`/`Mach IPC`, `x86_64` & `arm64`/`arm64e`)
  5. `iOS` (unsigned / developer-built `Mach-O arm64`/`arm64e`, `.ipa`, `UIKit`/`CoreAnimation`)
- **Execution Model:** Shared-nothing parallel sandboxes. When host resources permit, `1` to `5` (or more) target instances execute concurrently with **zero shared mutable state**. A crash or fault inside one instance cannot corrupt the host or any other instance.

### Hard Non-Goals (Zero-Bloat Ban List)
- **NO** GUI, Electron, Tauri, or web dashboard in the core engine.
- **NO** heavy database or ORM (only flat binary manifests + lock-free ring buffers + `blake3` CoW objects).
- **NO** copied/forked C/C++ legacy runtimes (`Darling`, `Wine`, `QEMU`, `FEX`, `Box64` code may NEVER be copied or linked; public specs/documentation only).
- **NO** fake stubs, `TODO` placeholders, or silent no-ops for unimplemented syscalls/symbols (every missing API emits structured JSON telemetry).
- **NO** bypass claims against mathematical cryptography (`FairPlay` DRM or server-verified hardware attestation).

---

## 2. Feasibility Envelope & Unbreakable Physics Walls

| Target Platform | Local Accuracy | Primary Execution Path | Unbreakable Wall (Honest Limit) |
| :--- | :--- | :--- | :--- |
| **Linux** (any distro) | `99–100%` | Native `VM`/`EPT` or `ELF` + `VFS` CoW | Host CPU IPC; Spectre/Meltdown on shared physical cores |
| **Android** | `90–95%` | `Bionic`/`Binder` + `VM`/`DBT` + `Vulkan` | Server-verified `Play Integrity` / `StrongBox` / `Widevine L1` |
| **Windows** | `90–95%` | `PE` + `NT` + `NTSYNC`/`WaitForAll` + `VM`/`DBT` | Kernel-level anti-cheat drivers, hardware TPM attestation |
| **macOS** (unsigned/dev) | `60–85%` (grows via AI loop) | `Mach-O` + `Darwin`/`Mach` + `Metal→SPIR-V→Vulkan` | `FairPlay` App Store encryption, `Secure Enclave` attestation |
| **iOS** (unsigned/dev) | `60–80%` (grows via AI loop) | `Mach-O arm64` + `UIKit` runtime + `Metal→Vulkan` | `FairPlay` App Store `.ipa`, `APNs`, `Apple Pay`, `App Attest` |

**Compute Floor:** Same-ISA native VM `~1.02–1.08×`; Cross-ISA DBT best-case `~1.3–2.5×`.  
**GPU Floor:** Host GPU VRAM/ALU + PCIe bandwidth (shader stutter mitigated by persistent on-disk `SPIR-V` cache).  
**Cryptographic Wall:** `FairPlay`-encrypted binaries and server-verified `ECDSA` hardware attestation cannot be broken by software simulation; SyLix contains zero fake bypasses for them.

---

## 3. Three-Dimensional Layered Architecture (6 Layers)

```text
+-------------------------------------------------------------------------+
| Layer 6: sylix-cli       Headless CLI, Scheduler, AI JSON Telemetry     |
+-------------------------------------------------------------------------+
| Layer 5: sylix-vhw       blake3 CoW, VFS, Lock Table, Clock, Keychain   |
+-------------------------------------------------------------------------+
| Layer 4: sylix-gpu-vk    Metal/DX12/GLES -> SPIR-V -> Vulkan (+llvmpipe)|
|          sylix-vnet      Pure-Rust user-space TCP/UDP/DNS + pcap/fault  |
+-------------------------------------------------------------------------+
| Layer 3: sylix-os-*      Linux | Windows | Android | Darwin (macOS/iOS) |
+-------------------------------------------------------------------------+
| Layer 2: sylix-loader    ELF | PE/COFF | Mach-O | APK + TLSDESC + PAC   |
+-------------------------------------------------------------------------+
| Layer 1: sylix-vm        KVM / WHPX / HVF (EPT / NPT / Stage-2)         |
|          sylix-dbt       ARM64 <-> x86_64 Cold/Hot IR + SIMD + TSO/Weak |
|          sylix-asm       global_asm! trampolines, stubs, sigaltstack    |
|          sylix-flight    Lock-free crash ring buffer & post-mortem dump |
+-------------------------------------------------------------------------+
| Layer 0: sylix-hal       PlatformHAL (Linux / Windows / macOS host)     |
+-------------------------------------------------------------------------+
```

---

## 4. Complete 32 Silicon-Locked Core Specs (`S01`–`S32`)

Every spec below is **MANDATORY** (zero optional core features):

### Group A — Core Silicon & Architectural Foundation (`S01`–`S06`)
- **`S01` (`sylix-hal`) — Strict `PlatformHAL` Isolation Boundary:** Core crates never invoke host `libc`/Win32/Darwin APIs directly. All memory (`mmap`/`VirtualAlloc`/`mach_vm_allocate`), trap (`sigaction`/`VEH`/`Mach Exception Ports`), quota (`cgroups`/`Job Objects`), and hypervisor (`KVM`/`WHPX`/`HVF`) calls pass through `PlatformHAL`.
- **`S02` (`sylix-vm` + `sylix-dbt`) — Tiered Compute Engine:** Same-ISA (`x86_64↔x86_64`, `aarch64↔aarch64`) runs on hardware page tables (`EPT`/`NPT`/`Stage-2`) with guard pages. Cross-ISA (`aarch64↔x86_64`) runs on `global_asm!` DBT with Software TLB and Direct Block Chaining.
- **`S03` (`sylix-dbt` + `sylix-asm`) — Memory Ordering & Atomic Fidelity:** Explicit lowering between `ARM64` weak memory model and `x86_64` `TSO` (`ldar`/`stlr`/`dmb` ↔ `mfence`/`lfence`/`lock cmpxchg`) plus hardware LSE atomic mapping.
- **`S04` (`sylix-gpu-vk`) — Unified `SPIR-V → Vulkan` Headless Pipeline:** All guest graphics (`Metal`, `DX12`, `OpenGL ES`, `Vulkan`) lower to `SPIR-V` and execute on `Vulkan` (`ash`). Output writes to zero-copy `DMA-BUF`/linear host ring buffers with persistent on-disk `SPIR-V` cache.
- **`S05` (`sylix-vnet`) — Rootless User-Space Network Stack:** Pure-Rust TCP/UDP/DNS stack over a shared ring buffer. Zero `sudo`/`iptables`/bridge hacks. Built-in `pcap` capture, latency injection, packet loss, and offline toggle.
- **`S06` (`sylix-flight` + `sylix-cli`) — Lock-Free Flight Recorder & AI Telemetry:** Fixed-size per-instance lock-free ring buffer records the last `N` instructions/syscalls/GPU commands at ~0% hot-path overhead. Missing symbols, unimplemented syscalls, and crashes emit deterministic JSON diagnostics.

### Group B — Hardware, ABI & Security Guardrails (`S07`–`S14`)
- **`S07` (`sylix-dbt` + `sylix-hal`) — Self-Modifying Code (`SMC`) & JIT-inside-JIT:** Translated code pages are write-protected. Any guest write triggers a trap that invalidates affected cached blocks and flushes instruction caches (`dc cvau`/`ic ivau`) so `V8`, `WebKit`, `Hermes`, `Flutter`, `ART`, and `.NET` JITs never execute stale code.
- **`S08` (`sylix-vhw` + `sylix-loader`) — Dual Page-Size Granularity (`4 KB` / `16 KB`):** Each guest instance tracks its own virtual page granularity (`16 KB` for Apple Silicon/Android 15+, `4 KB` for `x86_64`). Running `4 KB` guests on `16 KB` hosts uses a software sub-page shadow bitmask so `mprotect` never over-protects adjacent pages.
- **`S09` (`sylix-asm` + `sylix-dbt`) — Exception, Signal & Stack Unwinding:** Dedicated shadow return-address stack and per-personality unwind bridge (`DWARF`, Apple `Compact Unwind`, Windows `SEH`) so `C++`, `Swift`, `Rust`, and `Objective-C` exceptions never corrupt DBT host frames.
- **`S10` (`sylix-loader` + `sylix-asm`) — `arm64e` PAC & `objc_msgSend` Fast-Path:** Pointer Authentication Code (`PAC`) stripping/emulation in `sylix-loader` plus hand-written `global_asm!` `objc_msgSend` dispatch stubs.
- **`S11` (`sylix-vhw` + `sylix-cli`) — Virtual HID & Accessibility Tree Bridge:** Per-instance synthetic input queue (multi-touch, mouse, keyboard, IME/text) paired with structured accessibility tree export (`AT-SPI`, `UIA`, `AccessibilityNodeInfo`, `AXUIElement`) so headless automated testing is never blind.
- **`S12` (`sylix-vhw`) — Deterministic Virtual Clock, Audio Sink & Pure-Rust Codec Boundary:** Virtual `TSC`/`CNTVCT` hardware timer and fixed RNG seed per instance. Null/headless PCM ring-buffer audio sink locked to the virtual clock (not wall-clock) plus a **pure-Rust codec boundary** (zero `ffmpeg`, zero `libavcodec`, zero `*-sys` media wrappers; unsupported compressed video/audio codecs return structured `UNSUPPORTED_CODEC` JSON diagnostics rather than silently faking frames).
- **`S13` (`sylix-hal` + `sylix-asm`) — Dual-Mapped `W^X` Memory (Zero `RWX`):** JIT code arenas NEVER map a single page as `RWX`. Each arena maps two virtual views over the same physical backing pages: one `RW` (translator) and one `RX` (executor). Satisfies Linux `SELinux`, macOS `MAP_JIT`, and avoids Windows Defender/SmartScreen packer heuristics.
- **`S14` (`sylix-vhw` + `sylix-cli`) — Virtual Keychain & Fuel Watchdog:** Sandboxed per-instance credential vault/keychain prevents auth-storage crashes. Instruction/fuel budget watchdog cleanly terminates infinite loops and dumps flight-recorder state.

### Group C — Production DBT & Emulation Locks (`S15`–`S21`)
- **`S15` (`sylix-hal` + `sylix-vhw`) — `< 4 GiB` Address Space Allocator & `Compat32` Marshaling:** Userspace bitmap allocator reserves true `0..4 GiB` address space for 32-bit guests (never relies on Linux `MAP_32BIT`, which fails on `ARM64` and only maps `1 GiB` on `x86_64`). Explicit `32↔64` struct rewriting for `ioctl`, `mremap`, `shmat`, `getdents`, `sendmsg`/`recvmsg`, and `futex`/`robust_list`.
- **`S16` (`sylix-dbt`) — `x87` 80-bit Extended Precision Float & `FIP` Metadata:** IR natively models 80-bit stack-based FPU with static stack promotion to host FP registers and tracks floating-point instruction pointer (`FIP`) metadata for anti-tamper/legacy 32-bit binary correctness.
- **`S17` (`sylix-dbt`) — Virtualized Debug Registers (`DR0–DR7`):** Per-thread virtual `DR0–DR7` state with instruction breakpoint and data watchpoint hooks integrated directly into the DBT IR from Day 1.
- **`S18` (`sylix-dbt`) — `128-bit` Div, `EFlags` Liveness & `SHA256` Semantics:** Explicit block-to-block `EFlags` (`AF`/`PF`/`OF`/`CF`/`ZF`/`SF`) liveness tracking, inline `128-bit` integer division lowering (absent natively on `ARM64`), and exact round-count `SHA256` lowering (`x86` 2-round vs `ARM` 4-round).
- **`S19` (`sylix-loader`) — Strict Symbol Interposition Chain:** Dynamic linker resolves symbols in strict order: `override/preload (LD_PRELOAD)` → `guest symbols` → `host thunks`. Host thunks never bypass guest/preload overrides.
- **`S20` (`sylix-dbt`) — Unaligned Memory Access & Trap Recovery:** Alignment-safe memory lowering with trap-recovery fast path so `x86` unaligned loads/stores/atomics never trigger fatal `SIGBUS` on `ARM64`.
- **`S21` (`sylix-dbt`) — Two-Phase Cold/Hot JIT & Precise Deopt Checkpoints:** Cold template emission for instant app startup; hot trace IR compilation after threshold hits. Every memory-store and branch boundary carries a precise guest register/IP checkpoint for exact signal/fault recovery.

### Group D — Cross-OS Corner-Case Locks (`S22`–`S26`)
- **`S22` (`sylix-os-windows`) — Native `WaitForAll` Sync Engine (`NTSYNC`):** Never approximates Windows `WaitForMultipleObjects(waitAll=true)` with naive Linux `futex`. Uses `/dev/ntsync` fast-path on Linux `6.14+` hosts and an exact in-process sync arbiter on older Linux, Windows, and macOS hosts.
- **`S23` (`sylix-asm` + `sylix-os-darwin`) — Hand-Written `va_list` Thunks & Synthetic `.app` Bundle:** Explicit cross-ABI `va_list`/variadic marshaling stubs in `sylix-asm`. `sylix-os-darwin` injects synthetic `.app` bundle metadata (`CFBundleIdentifier`, usage strings) so notification/camera/location APIs do not immediately `abort()`.
- **`S24` (`sylix-vhw`) — Unicode Normalization (`NFC↔NFD`) & Reserved Names:** VFS lookup normalizes transparently between `macOS NFD` and `Linux/Windows NFC` with per-personality case-sensitivity and virtualizes Windows reserved device names (`CON`, `NUL`, `AUX`, `PRN`, `COM1`–`COM9`, `LPT1`–`LPT9`).
- **`S25` (`sylix-loader` + `sylix-asm`) — Full Static + Dynamic `TLSDESC` Relocations:** Per-guest TLS slot bank supporting `FS`/`GS` base, `TPIDR_EL0`, Windows `TEB`/`PEB`, and dynamic `TLSDESC` relocations required by modern `musl`/`glibc`/`bionic`/`Darwin`.
- **`S26` (`sylix-cli` + `sylix-gpu-vk`) — Same-Instance Process Tree & `llvmpipe` Fallback:** Child processes (`fork+exec`, `posix_spawn`, `CreateProcess`, `XPCService`, `#!` shebangs) inherit the parent's sandbox `InstanceId` and CoW root. When no hardware `Vulkan ICD` exists, `sylix-gpu-vk` falls back automatically to headless `llvmpipe` CPU Vulkan.

### Group E — Host-Kernel & I/O Trap Locks (`S27`–`S29`)
- **`S27` (`sylix-hal`) — `mprotect` Primary Trap Path (No Hard `userfaultfd` Dependency):** Because Linux distros default `vm.unprivileged_userfaultfd = 0`, `mprotect` + `sigaction`/`VEH` is the universal primary fault path. `userfaultfd` is used strictly as an accelerated backend when explicitly permitted by host capabilities.
- **`S28` (`sylix-vhw`) — Internal Per-Personality File Lock Table:** VFS maintains exact lock semantics independently for: (1) classic POSIX `fcntl` record locks (close-any-fd drops all inode locks), (2) POSIX `OFD` locks (`F_OFD_SETLK`), (3) BSD `flock`, and (4) Windows share-access + mandatory byte-range locks (including blocking write/delete on running executables).
- **`S29` (`sylix-hal`) — Unified Completion-Driven Async I/O Reactor:** Single completion-driven reactor core in `sylix-hal`. Guest `epoll`/`io_uring`, `kqueue`/`Mach port wait`, and `IOCP` all map downward onto this reactor (readiness lowers cleanly to completion; the reverse does not).

### Group F — Final Sealed Invariants (`S30`–`S32`)
- **`S30` (`sylix-asm` + `sylix-hal`) — `sigaltstack` & 100% Async-Signal-Safe Handlers:** Every guest thread allocates a dedicated alternate signal stack (`sigaltstack`). Signal/trap handlers execute **zero** heap allocations (`malloc`), mutex locks, or file I/O.
- **`S31` (`sylix-os-*` + `sylix-vhw`) — `errno`/`NTSTATUS` Mapping & Deterministic Locale/`TZDB`:** Complete per-personality `errno` ↔ `NTSTATUS` translation tables (e.g., `EAGAIN` Linux `11` vs macOS `35`). Guest environment defaults to fixed `UTC` `TZDB` and `C.UTF-8` locale unless explicitly overridden by CLI flags.
- **`S32` (`sylix-vhw`) — Atomic Power-Loss-Safe CoW Snapshots:** All `blake3` CoW snapshot manifests and object writes follow strict `temp-write → blake3 verify → fsync → atomic rename` sequencing. A mid-write crash can never corrupt an existing snapshot.

---

## 5. Cargo Workspace Structure & Strict Dependency DAG

```text
/home/km-abdullah/Work_Project/SyLix/
├── BLUEPRINT.md               # Authoritative architecture & S01-S32 specs
├── ROADMAP.md                 # Sequential gated execution phases (0-7)
├── PLANNING.md                # Cold-start resume, gate commands, traceability
├── docs/                      # Deep implementation specs (zero guesswork)
│   ├── 01_HAL_AND_ASM_SPEC.md
│   ├── 02_COMPUTE_VM_DBT_SPEC.md
│   ├── 03_LOADERS_AND_OS_SPEC.md
│   ├── 04_VHW_VNET_GPU_SPEC.md
│   └── 05_CLI_TELEMETRY_AND_TESTS.md
├── Cargo.toml                 # Workspace manifest (resolver = "2")
└── crates/
    ├── sylix-hal/             # Layer 0: PlatformHAL, W^X, reactor, sigaltstack
    ├── sylix-flight/          # Layer 1: Lock-free ring buffer & JSON telemetry
    ├── sylix-asm/             # Layer 1: global_asm! trampolines, va_list, TLS, unwind
    ├── sylix-vhw/             # Layer 5: blake3 CoW, VFS, locks, clock, HID, keychain
    ├── sylix-vnet/            # Layer 4: Pure-Rust TCP/UDP/DNS + pcap/fault
    ├── sylix-gpu-vk/          # Layer 4: SPIR-V -> Vulkan headless ring (+llvmpipe)
    ├── sylix-vm/              # Layer 1: KVM / WHPX / HVF same-ISA runner
    ├── sylix-dbt/             # Layer 1: Cold/Hot IR, x87/FIP, DR0-7, TSO<->Weak, SMC
    ├── sylix-loader/          # Layer 2: ELF, PE/COFF, Mach-O, APK, TLSDESC, PAC
    ├── sylix-os-linux/        # Layer 3: Linux syscalls & OCI/distro personality
    ├── sylix-os-windows/      # Layer 3: Win32/NT, Compat32, WaitForAll/NTSYNC
    ├── sylix-os-android/      # Layer 3: Bionic/Binder personality
    ├── sylix-os-darwin/       # Layer 3: Shared Mach IPC / Darwin core (macOS + iOS)
    └── sylix-cli/             # Layer 6: Headless CLI & parallel scheduler
```

### Strict DAG Rules (Zero Circular Dependencies)
1. `sylix-hal` and `sylix-flight` depend on **zero** internal `sylix-*` crates.
2. `sylix-asm` depends only on `sylix-hal`.
3. `sylix-vhw`, `sylix-vnet`, `sylix-gpu-vk` depend only on `sylix-hal`, `sylix-flight`.
4. `sylix-vm`, `sylix-dbt` depend only on `sylix-hal`, `sylix-asm`, `sylix-flight`.
5. `sylix-loader` depends on `sylix-hal`, `sylix-asm`, `sylix-vhw`, `sylix-flight`.
6. `sylix-os-*` depend on `sylix-hal`, `sylix-asm`, `sylix-vhw`, `sylix-vnet`, `sylix-gpu-vk`, `sylix-vm`, `sylix-dbt`, `sylix-loader`, `sylix-flight` — and **never** depend on each other.
7. `sylix-cli` is the sole binary crate integrating all crates.

---

## 6. Core Trait Contracts (Frozen Interfaces)

```rust
// sylix-hal
pub trait PlatformHal: Send + Sync {
    fn alloc_wx_pair(&self, len: usize, guest_page: PageSize) -> Result<WxPair, HalError>;
    fn install_trap_handler(&self, handler: AsyncSignalSafeFn) -> Result<(), HalError>;
    fn setup_alt_stack(&self, bytes: usize) -> Result<AltStackGuard, HalError>;
    fn reactor(&self) -> &dyn CompletionReactor;
}

// sylix-vm / sylix-dbt
pub trait ExecutionEngine {
    fn load_image(&mut self, image: &MappedImage) -> Result<(), EngineError>;
    fn run(&mut self, fuel_budget: u64) -> ExitReason;
    fn checkpoint(&self) -> GuestCheckpoint;
    fn restore(&mut self, cp: &GuestCheckpoint) -> Result<(), EngineError>;
}

// sylix-os-*
pub trait OsPersonality: Send {
    fn id(&self) -> PersonalityId;
    fn page_size(&self) -> PageSize; // 4KB or 16KB
    fn map_errno(&self, canonical: CanonicalErr) -> i32;
    fn handle_syscall(&mut self, frame: &mut SyscallFrame) -> SyscallAction;
}
```

### Fixed CLI Surface (`sylix`)
- `sylix doctor` — Probes host ISA, hypervisor (`KVM`/`WHPX`/`HVF`), `Vulkan ICD`/`llvmpipe`, `/dev/ntsync`, and `userfaultfd` availability.

### Final Audit-Locked Engineering Contracts (`Decision_MCP` Batches 24–27)
- **Complete 14-Crate `unsafe` Classification (`9` forbid + `5` permitted):**
  - **`#![forbid(unsafe_code)]` (`9` crates):** `sylix-cli`, `sylix-flight`, `sylix-vhw`, `sylix-vnet`, `sylix-loader`, `sylix-os-linux`, `sylix-os-windows`, `sylix-os-android`, `sylix-os-darwin` (guest memory uses checked `GuestMem` APIs; zero raw pointer deref or inline asm).
  - **`unsafe` PERMITTED (`5` crates, `#![deny(unsafe_op_in_unsafe_fn)]` + `// SAFETY:` required):** `sylix-hal`, `sylix-asm`, `sylix-vm`, `sylix-dbt`, `sylix-gpu-vk` (confined strictly to OS/FFI/`asm!`/`ash` ICD adapters).
  - *(Synced with `AGENTS.md §4` per explicit owner approval on `2026-12-26`.)*
- **Workspace `Cargo.toml` Profile & Supply-Chain Contract:**
  - **`panic = "unwind"`** mandatory in `[profile.dev]`, `[profile.test]`, and `[profile.release]` so `catch_unwind` works at `extern "C"` / `global_asm!` boundaries and writes structured exit-`50` FlightRecorder dumps (unwinding must NEVER cross FFI/asm boundaries).
  - **`overflow-checks = true`** mandatory in `[profile.release]` (intentional wraparound math uses explicit `wrapping_*`).
  - `Cargo.lock` committed, CI builds with `--locked`, `blake3` checked for pure-Rust feature (zero accidental `cc` build-dep), zero `cc`/`cmake`/`bindgen`/`nasm-rs` in transitive `build-dependencies`, and `SOURCE_DATE_EPOCH` + `--remap-path-prefix` for reproducible path-redacted binaries.
- `sylix inspect <artifact>` — Detects target OS, ISA, page alignment, `PAC`/`TLSDESC`, missing symbols, and FairPlay encryption status (JSON output).
- `sylix install <artifact> --instance <id>` — Installs into isolated `blake3` CoW root (normalizes `NFC↔NFD`, validates `16 KB`/`4 KB`).
- `sylix run <instance> [--snap <name>] [--fuel <n>] [--clock fixed] [--net offline|loss:N]` — Runs headless instance with watchdog and flight recorder.
- `sylix snap create|restore|verify <instance> <name>` — Atomic `blake3` CoW snapshots.
- `sylix trace <instance> [--json]` — Streams flight-recorder events & AI-ready missing-symbol diagnostics.
- `sylix verify <instance>` — Runs integrity & determinism self-check.

### Fixed Process Exit Codes
- `0` — Clean guest exit (`status == 0`)
- `10` — Guest exited non-zero (guest exit code preserved in JSON telemetry)
- `20` — Missing symbol / unimplemented syscall halted run (emitted in JSON)
- `30` — Fuel/timeout watchdog terminated run
- `40` — Hard cryptographic wall detected (`FairPlay` encrypted / attestation required)
- `50` — Internal engine invariant violation (flight recorder dump written)

---

## 7. Security, `unsafe` Quarantine & Quality Rules
1. `unsafe` is **forbidden** (`#![forbid(unsafe_code)]`) in `sylix-cli`, `sylix-vnet`, `sylix-flight`, and `sylix-vhw` business logic.
2. `unsafe` is **quarantined** strictly to `sylix-hal`, `sylix-asm`, `sylix-vm`, `sylix-dbt`, and `sylix-gpu-vk` FFI/ASM boundaries; every block MUST carry a `// SAFETY:` proof comment.
3. Zero `.unwrap()` or `.expect()` in runtime execution paths (tests excepted).
4. Every snapshot uses `temp-write → blake3 → fsync → atomic rename` (`S32`).
5. Signal handlers MUST remain 100% async-signal-safe (`S30`).
