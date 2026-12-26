# AGENTS.md — Mandatory Operating Contract for SyLix

- **Project:** `SyLix` (`/home/km-abdullah/Work_Project/SyLix/`)
- **Owner:** KM Abdullah (ছোট ভাই / final authority)
- **Executor:** Primary AI Agent (মেজো ভাই / implementation)
- **Audit Authority:** `Decision_MCP` (`d1.3-ultra`, বড় ভাই / final technical audit)
- **Scope:** This file binds **EVERY** AI agent, account, subagent, or human contributor working inside this repository. Violating any rule below is a **hard stop / rejected change**.

---

## 1. Zero-External-Binary Law (ABSOLUTE)

**NOT A SINGLE external binary, runtime, helper executable, or copied foreign library may be introduced, bundled, spawned, downloaded, or linked into `SyLix` unless it is explicitly listed in `BLUEPRINT.md`, `ROADMAP.md`, `PLANNING.md`, or `docs/01_*.md`–`docs/05_*.md`.**

Explicitly **FORBIDDEN** external binaries/runtimes (even as "temporary shortcuts"):
- **NO** `qemu`, `qemu-system-*`, `qemu-user`
- **NO** `wine`, `wineserver`, `proton`, `dxvk`, `vkd3d`
- **NO** `darling`, `darlingserver`, `osxcross`, `theos`
- **NO** `fex-emu`, `box64`, `box86`, `rosetta`
- **NO** `docker`, `podman`, `distrobox`, `waydroid`, `android-emulator`, `adb`
- **NO** `ffmpeg`, `ffprobe`, `libavcodec`, `dxc`, `spirv-cross`, `MoltenVK`, `electron`, `tauri`, `chromium`, `node`, `python` runtime bundled inside the engine
- **NO** `sudo`, `iptables`, `ip`, `mount`, or privileged root helper scripts

**Sole permitted OS/driver interfaces (explicitly named in `BLUEPRINT.md` & `docs/01–04`):**
- Host kernel syscalls/APIs via `sylix-hal` (`mmap`/`VirtualAlloc`/`mach_vm_allocate`, `mprotect`/`VirtualProtect`, `sigaction`/`VEH`, `sigaltstack`, `io_uring`/`epoll`/`IOCP`/`kqueue`, optional `userfaultfd`, optional `/dev/ntsync` on Linux `6.14+`)
- Host hypervisor kernel APIs via `sylix-vm` (`KVM`, `WHPX`, `HVF`)
- Host `Vulkan 1.2+` driver ICD (or system Mesa `llvmpipe` fallback when GPU-less) via `sylix-gpu-vk` (`ash`)

**Forbidden `build.rs` & Cargo Supply-Chain Loopholes:**
- **NO** C/C++ compilers (`gcc`, `clang`, `msvc`), external assemblers (`nasm`, `yasm`, `gas`), `cmake`, or `bindgen` invoked from `build.rs` — including transitive `build-dependencies` (`cc`, `cmake`, `pkg-config`, `bindgen`, `nasm-rs`; verify `blake3` pure-Rust feature). All assembly uses Rust's built-in `core::arch::asm!` and `core::arch::global_asm!`.
- **NO** network fetches (`curl`, `wget`, `git clone`) inside `build.rs` or runtime code.
- **NO** `*-sys` Cargo crates wrapping C/C++ libraries (e.g., `openssl-sys`, `ffmpeg-sys`, `gstreamer-sys`, `opus-sys`, `shaderc-sys`, `glslang-sys`, `libffi-sys`) — pure-Rust crates only (except `ash` for Vulkan ICD loading).

> If you believe ANY extra external binary, `*-sys` crate, or build tool is needed: **STOP immediately**, explain the exact gap to the owner, wait for explicit approval, and update `BLUEPRINT.md` + the owning `docs/0X_*.md` spec **before** adding a single line.

---

## 2. Authoritative Document Hierarchy & Cold-Start Read Order

When context compresses or a new AI account opens this repo, **NEVER guess**. Follow this strict order before editing or creating ANY file:

1. Read **`AGENTS.md`** (this file — hard rules & bans).
2. Read **`BLUEPRINT.md`** (canonical architecture, `S01`–`S32`, 14-crate DAG, Rust traits, exit codes).
3. Read **`ROADMAP.md`** (confirm the **single active phase** — never jump ahead).
4. Read **`PLANNING.md`** (Active Phase Tracker, traceability matrix, gate commands, handoff block).
5. Read ONLY the owning deep spec(s) in **`docs/`**:
   - `docs/01_HAL_AND_ASM_SPEC.md` → `sylix-hal`, `sylix-asm`
   - `docs/02_COMPUTE_VM_DBT_SPEC.md` → `sylix-vm`, `sylix-dbt`
   - `docs/03_LOADERS_AND_OS_SPEC.md` → `sylix-loader`, `sylix-os-linux`, `sylix-os-windows`, `sylix-os-android`, `sylix-os-darwin`
   - `docs/04_VHW_VNET_GPU_SPEC.md` → `sylix-vhw`, `sylix-vnet`, `sylix-gpu-vk`
   - `docs/05_CLI_TELEMETRY_AND_TESTS.md` → `sylix-cli`, `sylix-flight`
6. Check `git status` before making changes.

**Precedence on conflict:** `BLUEPRINT.md` > `docs/01`–`05` > `ROADMAP.md` > `PLANNING.md` > code. Never silently resolve a conflict — report it and fix the spec first.

---

## 3. Language, Clean-Room & Licensing Rules

- **Core Implementation:** **Pure Rust** + Rust inline/global assembly (**`core::arch::asm!`**, **`core::arch::global_asm!`**).
- **License:** `PolyForm Noncommercial License 1.0.0` (source-available; personal/noncommercial free, commercial use requires separate written license per `COMMERCIAL.md`). Never add `MIT OR Apache-2.0` as an `OR` alternative, or it defeats the noncommercial restriction.
- **Clean-Room Rule:** Public specifications/documentation may be read to understand OS ABIs; **zero lines** of GPL/LGPL/proprietary/foreign C/C++ code may be copied, translated line-by-line, or linked.
- **No Bloat:** Zero GUI, zero web dashboard, zero ORM/heavy DB, zero `TODO` stubs, zero fake outputs, zero placeholder numbers.

---

## 4. `unsafe` Quarantine & Strict 14-Crate DAG

- **`#![forbid(unsafe_code)]` MANDATORY on (`9` crates):** `sylix-cli`, `sylix-flight` (uses `#[repr(C, align(64))] struct FlightSlot([AtomicU64; 8]);`), `sylix-vnet`, `sylix-vhw` (any host syscall routes through `sylix-hal`), `sylix-loader`, `sylix-os-linux`, `sylix-os-windows`, `sylix-os-android`, and `sylix-os-darwin` (guest memory uses checked `GuestMem` APIs; zero raw pointer deref or inline asm).
- **`unsafe` PERMITTED ONLY inside (`5` crates):** `sylix-hal`, `sylix-asm`, `sylix-vm`, `sylix-dbt`, and `sylix-gpu-vk` FFI/ASM/`ash` ICD boundaries — all `5` MUST enable `#![deny(unsafe_op_in_unsafe_fn)]`.
- Every single `unsafe` block MUST carry an explicit `// SAFETY: ...` proof comment.
- **Zero `.unwrap()` / `.expect()`** in runtime paths (unit/integration tests excepted).
- **Zero `static mut`** anywhere across all `14` crates.
- Obey the **exact 14-crate DAG** in `BLUEPRINT.md §5`:
  - `sylix-hal`, `sylix-flight` → zero internal `sylix-*` deps.
  - `sylix-os-linux`, `sylix-os-windows`, `sylix-os-android`, `sylix-os-darwin` → NEVER depend on each other.
  - `sylix-cli` → sole binary crate.

---

## 5. Sixteen Zero-Tolerance Bans

Any diff violating ANY item below MUST be rejected immediately:

1. **NO** external binary outside Section 1's allowlist.
2. **NO** `RWX` memory mapping anywhere (always dual-mapped `RW` + `RX` per `S13`; macOS uses `MAP_JIT` + `pthread_jit_write_protect_np`).
3. **NO** direct host `libc` / Win32 / Darwin calls outside `sylix-hal` (`S01`).
4. **NO** naive Linux `futex` approximation of Windows `WaitForMultipleObjects(waitAll=true)` (`S22`).
5. **NO** reliance on Linux `MAP_32BIT` for 32-bit guest addressing (`S15`).
6. **NO** hard dependency on `userfaultfd` as the sole trap path (`S27`).
7. **NO** `malloc`, heap allocation, mutex lock, or file I/O inside signal/trap handlers (`S30`).
8. **NO** guest thread created without a dedicated `sigaltstack` (`>= 64 KiB`) + guard page (`S30`).
9. **NO** silently swallowed missing symbols or unimplemented syscalls — always emit JSON diagnostics with exit code `20` (`S06`).
10. **NO** fake bypass attempts against `FairPlay` encryption (`cryptid != 0` MUST exit `40`) or server-verified hardware attestation (`APNs`, `Apple Pay`, `iCloud`, `App Attest`, `DeviceCheck`, `Play Integrity`, `Widevine L1`).
11. **NO** skipping `temp-write → blake3 verify → fsync → atomic rename` (`MoveFileExW` on Windows) on snapshots (`S32`).
12. **NO** marking any phase, spec (`S01`–`S32`), or test `VERIFIED` without running the real command and observing exit code `0`.
13. **NO** `panic = "abort"` in workspace `[profile.release]` (must be `panic = "unwind"` so `catch_unwind` at `extern "C"` / `global_asm!` boundaries emits clean exit-`50` dumps; unwinding must never cross FFI/asm boundaries).
14. **NO** disabling `overflow-checks = true` in `[profile.release]` (use explicit `wrapping_*` for intentional wraparound math).
15. **NO** suspending a thread holding a host engine mutex in Windows `SuspendThread` (safepoint-only synchronization).
16. **NO** hardcoding `arm64e` non-pointer `isa` masks (must remain SDK-configurable).

---

## 6. Fixed Exit Codes (Immutable)
- `0` — Clean guest exit (`status == 0`)
- `10` — Guest exited non-zero (`guest_exit` preserved in JSON)
- `20` — Missing symbol / unimplemented syscall (AI-ready JSON emitted)
- `30` — Fuel/timeout watchdog terminated run
- `40` — Hard cryptographic wall (`FairPlay` encrypted / attestation required)
- `50` — Internal engine invariant failure (flight dump written)

---

## 7. Spec Change & Verification Gate Protocol

- **Sequential Phases:** Complete Phase `N` gates (`ROADMAP.md`) 100% before starting Phase `N+1`.
- **Mandatory Gates (every change):**
  ```bash
  cargo fmt --all -- --check
  cargo clippy --workspace --all-targets -- -D warnings
  cargo test --workspace --locked
  cargo tree --workspace --duplicates
  cargo tree --workspace --edges build
  ```
  *(Verify zero `cc`/`cmake`/`bindgen`/`nasm-rs` build-dependencies and zero `*-sys` crates except `ash`.)*
- **Spec-Change Rule:** Modifying any `S01`–`S32` invariant, struct byte offset (`GuestCpuState`, `FlightEvent`, `ShadowFrame`), or crate dependency requires:
  1. Updating `BLUEPRINT.md` + owning `docs/0X_*.md` FIRST.
  2. Recording owner approval.
  3. Re-running `Decision_MCP` audit on the changed surface if architectural.
- **No Self-Overwrite / Rule Weakening:** No agent may edit, weaken, delete, or bypass any rule in `AGENTS.md` without direct, explicit owner approval naming the exact section in the current turn. Keep any local `Audit/` directory untracked and intact.
- **Mandatory Per-Phase/Batch Commit, Push & Green CI Rule (Owner-Authorized):** After completing EVERY phase or batch, the agent MUST (1) pass all local verification gates above, (2) commit and push to `main` (never commit `/Audit/`), and (3) wait for and verify GitHub Actions CI is **100% GREEN (`success`)** across all matrix OSes (`ubuntu-latest`, `windows-latest`, `macos-latest`) **before** reporting the phase/batch complete to the owner.
- **No Unapproved Side Effects:** Never force-push, delete user data, create release tags, or expose secrets.

---

## 8. `Decision_MCP` (`d1.3-ultra`) Audit Rules
- Invoke `Decision_MCP` in chunks of `<= 100` questions across all 5 audit layers (zero artificial total cap).
- **NEVER** read `Decision_MCP`'s `config.json`.
- Record exact question counts, `ledger_seq_no`, `chain_ok`, model coverage, and any unaudited layers honestly in `PLANNING.md`.
- **Verified Pre-Code Baseline (`2026-12-26`, owner-approved `AGENTS.md §4` & license sync):** `28` batches | `2,710` questions | `YES=2,470` `NO=51` `UNCERTAIN=189` | `model=d1.3-ultra` | `ledger_seq=40..71` | `chain_ok=true`.
