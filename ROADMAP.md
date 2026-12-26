# SyLix — Sequential Gated Execution Roadmap

- **Workspace:** `/home/km-abdullah/Work_Project/SyLix/`
- **Source of Truth:** `BLUEPRINT.md` (`v1.0.0-blueprint`)
- **Rule:** Phases execute **strictly sequentially (`0 → 1 → 2 → 3 → 4 → 5 → 6 → 7`)**. Phase `N+1` is **HARD-BLOCKED** until 100% of Phase `N` verification gates pass with real execution output. No stubs, no skipped gates, no fake green checks.

---

## Phase 0 — Workspace Bootstrap & Contract Lock
- **Status:** `COMPLETED` (verified locally on `2026-12-26`)
- **Specs Locked:** Structural foundation (`DAG` + `unsafe` quarantine + exit code & CLI contracts)
- **Deliverables:**
  - Root `Cargo.toml` (`resolver = "2"`, 14 workspace member crates, `license = "PolyForm-Noncommercial-1.0.0"`).
  - Minimal clean-compiling crate skeletons obeying the strict DAG in `BLUEPRINT.md §5`.
  - `#![forbid(unsafe_code)]` enforced on `sylix-cli`, `sylix-vnet`, `sylix-flight`.
  - `sylix doctor` real host capability probe (ISA, page size, `KVM`/`WHPX`/`HVF`, `/dev/ntsync`, `userfaultfd`, `Vulkan ICD`/`llvmpipe`).
  - Workspace `Cargo.toml` locks `panic = "unwind"`, `overflow-checks = true` in release, `Cargo.lock` committed (`--locked`), zero `cc`/`cmake`/`bindgen`/`nasm-rs` in transitive `build-dependencies` (including `blake3` pure-Rust check), and `9` `#![forbid(unsafe_code)]` + `5` `#![deny(unsafe_op_in_unsafe_fn)]` crates.
- **Hard Pass Gate:**
  - `cargo fmt --all -- --check` exits `0`.
  - `cargo clippy --workspace --all-targets -- -D warnings` exits `0`.
  - `cargo test --workspace` exits `0`.
  - `sylix doctor --json` outputs verified host values (no mocked fields).

---

## Phase 1 — Silicon Core (`sylix-hal`, `sylix-asm`, `sylix-flight`)
- **Status:** `COMPLETED` (verified locally & on 3-OS CI on `2026-12-26`)
- **Specs Covered:** `S01`, `S06`, `S09` (foundation), `S13`, `S27`, `S29`, `S30`
- **Deliverables:**
  - `sylix-hal`: `PlatformHal` trait; Linux backend (`mmap` dual-mapped `W^X`, `mprotect` primary trap path, optional `userfaultfd` probe, `sigaltstack`, completion-driven reactor); Windows/macOS compile-verified trait backends.
  - `sylix-asm`: `global_asm!` ABI trampolines (`System V` ↔ `Windows x64` ↔ `AAPCS64`), syscall trap entry/exit stubs, TLS save/restore (`FS`/`GS`/`TPIDR_EL0`), shadow return-stack primitives, and async-signal-safe trap entry.
  - `sylix-flight`: Lock-free fixed-size ring buffer recorder + crash post-mortem JSON serializer (zero hot-path allocations).
- **Hard Pass Gate:**
  - Dual-mapped `W^X` test proves RW view write executes via RX view with zero `RWX` mappings in `/proc/self/maps`.
  - Nested fault / stack-overflow test caught cleanly on `sigaltstack` without process kill.
  - `sylix-flight` records 100k events lock-free with deterministic JSON dump integrity test.
  - Zero `unsafe` outside quarantined crates; all `unsafe` blocks carry `// SAFETY:`.

---

## Phase 2 — Loader, CoW VFS & First Real Guest (`sylix-loader`, `sylix-vhw`, `sylix-os-linux`, `sylix-cli`)
- **Status:** `COMPLETED` (verified locally & pushed to 3-OS CI on `2026-12-26`)
- **Specs Covered:** `S08`, `S12` (clock/RNG), `S14` (watchdog/keychain), `S15` (allocator), `S19`, `S24`, `S25`, `S26` (process tree), `S28`, `S31`, `S32`
- **Deliverables:**
  - `sylix-loader`: `ELF` and `Mach-O` parsers, strict interposition symbol chain (`preload → guest → thunk`), static + dynamic `TLSDESC` relocations, FairPlay encryption detector (returns exit code `40`).
  - `sylix-vhw`: `< 4 GiB` bitmap virtual address allocator, dual `4 KB`/`16 KB` page tracker + sub-page shadow bitmask, `blake3` CoW snapshot store (`temp-write → verify → fsync → atomic rename`), `NFC↔NFD` + reserved-name VFS, per-personality file lock table (`fcntl` / `OFD` / `flock` / Windows mandatory), deterministic virtual clock + RNG, `UTC` `TZDB` + `C.UTF-8` locale, virtual keychain, and fuel watchdog.
  - `sylix-os-linux`: Minimal verified Linux syscall table + `errno` mapper + same-instance `fork+exec`/`#!` process tree.
  - `sylix-cli`: `inspect`, `install`, `run`, `snap`, `trace`, `verify`.
- **Hard Pass Gate:**
  - Real `ELF` CLI binary loads, executes, and exits `0` inside an isolated `blake3` CoW instance.
  - Simulated crash mid-snapshot leaves previous snapshot byte-identical (`blake3` verified).
  - File lock suite proves `fcntl` close-any-fd vs `OFD` vs `flock` vs Windows mandatory semantics independently.
  - `NFD` ↔ `NFC` Bengali/Unicode path lookup passes identically.
  - Encrypted dummy `Mach-O` fixture triggers clean exit code `40`.

---

## Phase 3 — Tiered Compute & Cross-ISA DBT (`sylix-vm`, `sylix-dbt`)
- **Status:** `COMPLETED` (verified locally & pushed to 3-OS CI on `2026-12-26`)
- **Specs Covered:** `S02`, `S03`, `S07`, `S09` (DBT shadow unwind), `S16`, `S17`, `S18`, `S20`, `S21`
- **Deliverables:**
  - `sylix-vm`: Same-ISA runner over `KVM` (Linux), `WHPX` (Windows), `HVF` (macOS) with `EPT`/`NPT`/`Stage-2` & guard pages.
  - `sylix-dbt`: Two-phase Cold Template → Hot IR translator (`ARM64 ↔ x86_64`), Software TLB, Direct Block Chaining, `NEON ↔ AVX2` register pinning, `TSO ↔ Weak` memory barrier & LSE lowering, `SMC` write-protect invalidation + `icache` flush, `x87 80-bit` + `FIP`, virtual `DR0–DR7`, `128-bit` div lowering, `EFlags` liveness, `SHA256` round semantics, unaligned access recovery, and precise deopt checkpoints.
- **Hard Pass Gate:**
  - Multithreaded atomic stress test passes under `TSO ↔ Weak` lowering with zero lost updates.
  - Self-modifying code test modifies a live block and confirms updated code executes (zero stale block reuse).
  - `x87 80-bit`, `128-bit` division, `EFlags` (`AF`/`PF`/`OF`), and `SHA256` conformance vectors match reference values bit-for-bit.
  - Signal thrown mid-hot-block recovers exact guest `IP` & register checkpoint.

---

## Phase 4 — Darwin Personality (`macOS` + unsigned `iOS`) (`sylix-os-darwin`)
- **Status:** `COMPLETED` (verified locally & pushed to 3-OS CI on `2026-12-26`)
- **Specs Covered:** `S10`, `S23`, `S25` (Darwin TLS), `S31` (Darwin `errno`)
- **Deliverables:**
  - `Mach IPC` server core, `Darwin` syscall bridge, `errno` translation table (e.g., `EAGAIN = 35`).
  - `arm64e` `PAC` stripping/emulation + hand-written `global_asm!` `objc_msgSend` and `va_list` thunks.
  - Synthetic `.app` bundle injector (`CFBundleIdentifier` + usage strings).
  - Clean-room `Foundation`/`CoreFoundation`/`UIKit` base layer driven by `sylix trace --json` missing-symbol telemetry.
- **Hard Pass Gate:**
  - Unsigned `Mach-O` CLI test binary executes cleanly on Linux host and exits `0` (or emits exact missing-symbol JSON with exit code `20`).
  - `PAC`-tagged function-pointer test executes and returns without `SIGSEGV`.
  - `.app` metadata check passes without unbundled `abort()`.

---

## Phase 5 — Windows & Android Personalities (`sylix-os-windows`, `sylix-os-android`)
- **Status:** `COMPLETED` (verified locally & pushed to 3-OS CI on `2026-12-26`)
- **Specs Covered:** `S08` (`16 KB` `.so`), `S15` (`Compat32`), `S22`, `S28` (Windows share/mandatory), `S31` (`NTSTATUS`)
- **Deliverables:**
  - `sylix-os-windows`: `PE`/`COFF` loader, `Win32`/`NT` syscall bridge, `NTSTATUS` mapping, `Compat32` struct marshaling, Native `WaitForAll` sync engine (`/dev/ntsync` fast-path on Linux `6.14+` + exact in-process arbiter fallback).
  - `sylix-os-android`: `APK`/`AAB` extractor, `Bionic`/`Binder` IPC bridge, `16 KB` & `4 KB` `.so` alignment enforcement.
- **Hard Pass Gate:**
  - Windows `WaitForMultipleObjects(waitAll=true)` stress test passes identically on both `/dev/ntsync` and fallback arbiter.
  - 32-bit `< 4 GiB` address-space allocation test succeeds outside the `[1 GiB..2 GiB]` Linux `MAP_32BIT` window.
  - Android `16 KB`-aligned ELF `.so` test loads and passes symbol resolution.

---

## Phase 6 — Headless GPU, Network, HID & Audio (`sylix-gpu-vk`, `sylix-vnet`, `sylix-vhw`)
- **Status:** `COMPLETED` (verified locally & pushed to 3-OS CI on `2026-12-26`)
- **Specs Covered:** `S04`, `S05`, `S11`, `S12` (audio/codec), `S26` (`llvmpipe`)
- **Deliverables:**
  - `sylix-gpu-vk`: Unified `SPIR-V → Vulkan` command stream, zero-copy `DMA-BUF`/linear ring headless frame capture, persistent on-disk `SPIR-V` cache, automatic `llvmpipe` fallback.
  - `sylix-vnet`: Pure-Rust user-space TCP/UDP/DNS stack, `pcap` capture, latency/packet-loss fault injection, offline mode.
  - `sylix-vhw`: Virtual HID event queue + Accessibility Tree export (`AT-SPI`, `UIA`, `AccessibilityNodeInfo`, `AXUIElement`) + virtual-clock-locked null audio sink.
- **Hard Pass Gate:**
  - Headless frame render produces verified non-blank PNG via `llvmpipe` on a GPU-less test run.
  - `cargo tree --workspace` verifies zero `ffmpeg`, `libavcodec`, `gstreamer`, `shaderc-sys`, or `glslang-sys` crates.
  - `sylix-vnet` loopback HTTP/DNS test passes offline with zero root privileges and generates valid `pcap`.
  - Synthetic HID click + accessibility tree dump verified end-to-end.

---

## Phase 7 — 3-Host × 5-Target Parallel Stress Audit & Release Packaging
- **Status:** `COMPLETED` (verified locally & pushed to 3-OS CI on `2026-12-26`)
- **Specs Covered:** Full `S01`–`S32` integration & regression lock
- **Deliverables:**
  - Parallel `5-instance` isolation stress test (1 instance intentionally segfaults/loops; other 4 complete unaffected).
  - Deterministic replay audit (same seed + fixed virtual clock = byte-identical snapshot hash).
  - Cross-target release build verification + `cargo audit` security pass.
- **Hard Pass Gate:**
  - All 32 specs (`S01`–`S32`) marked `VERIFIED` with real test logs in `PLANNING.md`.
  - Release binaries built cleanly with zero warnings and zero unverified claims.
