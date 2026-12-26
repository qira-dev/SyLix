# SyLix — Planning, Anti-Drift Protocol & S01–S32 Traceability Matrix

- **Workspace:** `/home/km-abdullah/Work_Project/SyLix/`
- **Current Phase:** `PHASE 0 — READY TO START` (Documentation locked; **NO production code written yet**)
- **Purpose:** Guarantees **zero drift and zero contradiction** across context compression, long sessions, or handoffs to any other AI agent.

---

## 1. Cold-Start Agent Resume Protocol (Mandatory)
Before editing or creating ANY file inside `/home/km-abdullah/Work_Project/SyLix/`:
1. Read `AGENTS.md` (Zero-External-Binary Law, 12 hard bans, `unsafe` quarantine, `Decision_MCP` rules).
2. Read `BLUEPRINT.md` (authoritative architecture, DAG, traits, exit codes, `S01`–`S32`).
2. Read `ROADMAP.md` (check which single phase is active — never jump ahead).
3. Read this file (`PLANNING.md`) — inspect Section 2 (Active Tracker) and Section 5 (Ban List).
4. Read ONLY the deep spec file(s) under `docs/` owned by the crate you are editing:
   - `docs/01_HAL_AND_ASM_SPEC.md` (`sylix-hal`, `sylix-asm` — W^X, `sigaltstack`, reactor, ABI registers, `va_list`, `objc_msgSend`)
   - `docs/02_COMPUTE_VM_DBT_SPEC.md` (`sylix-vm`, `sylix-dbt` — `GuestCpuState` offsets, Cold/Hot IR, `x87`/`FIP`, `DR0–DR7`, `SMC`, `Deopt`)
   - `docs/03_LOADERS_AND_OS_SPEC.md` (`sylix-loader`, `sylix-os-*` — magic dispatch, FairPlay gate, `TLSDESC`, `PAC`, `Compat32`, `NTSYNC`, `errno`)
   - `docs/04_VHW_VNET_GPU_SPEC.md` (`sylix-vhw`, `sylix-vnet`, `sylix-gpu-vk` — `blake3` CoW, `NFC↔NFD`, 4-mode locks, `SPIR-V→Vulkan`, `llvmpipe`)
   - `docs/05_CLI_TELEMETRY_AND_TESTS.md` (`sylix-cli`, `sylix-flight` — binary ring layout, CLI flags, JSON schemas, `S01`–`S32` test vectors)
5. Run `git status` and the Phase Gate commands below before claiming any item `VERIFIED`.

---

## 2. Active Phase Tracker

| Phase | Title | Status | Gate Verified? |
| :--- | :--- | :--- | :--- |
| `0` | Workspace Bootstrap & Contract Lock | `READY TO START` | `NO` |
| `1` | Silicon Core (`hal`, `asm`, `flight`) | `LOCKED` | `NO` |
| `2` | Loader, CoW VFS & First Real Guest | `LOCKED` | `NO` |
| `3` | Tiered Compute & Cross-ISA DBT | `LOCKED` | `NO` |
| `4` | Darwin Personality (`macOS` + unsigned `iOS`) | `LOCKED` | `NO` |
| `5` | Windows & Android Personalities | `LOCKED` | `NO` |
| `6` | Headless GPU, Network, HID & Audio | `LOCKED` | `NO` |
| `7` | 3-Host × 5-Target Parallel Stress Audit | `LOCKED` | `NO` |

---

## 3. Standard Verification Gate Commands
Every phase PR/commit MUST pass all of the following with real captured output:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo tree --workspace --duplicates
```
*(After Phase 0 adds `cargo-audit` / CI, also run `cargo audit`.)*

---

## 4. Complete `S01`–`S32` Traceability Matrix

| ID | Short Name | Primary Crate(s) | Phase | Mandatory Verification Test | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `S01` | `PlatformHAL` Isolation Boundary | `sylix-hal` | `1` | `dag_no_direct_host_libc_in_core` | `PENDING` |
| `S02` | Tiered Compute (`VM` + `DBT`) | `sylix-vm`, `sylix-dbt` | `3` | `vm_same_isa_and_dbt_cross_isa` | `PENDING` |
| `S03` | `TSO ↔ Weak` Memory Ordering | `sylix-dbt`, `sylix-asm` | `3` | `atomic_stress_zero_lost_updates` | `PENDING` |
| `S04` | `SPIR-V → Vulkan` Headless Ring | `sylix-gpu-vk` | `6` | `vk_headless_nonblank_frame` | `PENDING` |
| `S05` | Rootless User-Space Net Stack | `sylix-vnet` | `6` | `vnet_offline_loopback_pcap` | `PENDING` |
| `S06` | Lock-Free Flight Recorder + JSON | `sylix-flight`, `sylix-cli` | `1` | `flight_100k_events_json_dump` | `PENDING` |
| `S07` | `SMC` Write-Protect & `icache` Flush | `sylix-dbt`, `sylix-hal` | `3` | `smc_live_block_invalidation` | `PENDING` |
| `S08` | Dual `4 KB`/`16 KB` Page Granularity | `sylix-vhw`, `sylix-loader` | `2/5` | `page_shadow_bitmask_4k_on_16k` | `PENDING` |
| `S09` | Shadow Stack & Unwind Bridge | `sylix-asm`, `sylix-dbt` | `1/3` | `unwind_exception_across_dbt` | `PENDING` |
| `S10` | `arm64e` `PAC` & `objc_msgSend` Stub | `sylix-loader`, `sylix-asm` | `4` | `pac_tagged_ptr_call_return` | `PENDING` |
| `S11` | Virtual HID & Accessibility Tree | `sylix-vhw`, `sylix-cli` | `6` | `hid_click_and_a11y_tree_dump` | `PENDING` |
| `S12` | Virtual Clock, Audio Sink & Codec | `sylix-vhw` | `2/6` | `clock_determinism_and_null_audio` | `PENDING` |
| `S13` | Dual-Mapped `W^X` (Zero `RWX`) | `sylix-hal`, `sylix-asm` | `1` | `wx_dual_map_no_rwx_in_proc_maps` | `PENDING` |
| `S14` | Virtual Keychain & Fuel Watchdog | `sylix-vhw`, `sylix-cli` | `2` | `watchdog_exit_30_infinite_loop` | `PENDING` |
| `S15` | `< 4 GiB` Allocator & `Compat32` | `sylix-hal`, `sylix-vhw`, `sylix-os-windows` | `2/5` | `alloc_32bit_outside_1g_2g_window` | `PENDING` |
| `S16` | `x87` 80-bit Float & `FIP` Metadata | `sylix-dbt` | `3` | `x87_80bit_and_fip_conformance` | `PENDING` |
| `S17` | Virtual Debug Registers (`DR0–DR7`) | `sylix-dbt` | `3` | `dr0_dr7_bp_watchpoint_hook` | `PENDING` |
| `S18` | `128-bit` Div, `EFlags`, `SHA256` | `sylix-dbt` | `3` | `div128_eflags_sha256_vectors` | `PENDING` |
| `S19` | Strict Symbol Interposition Chain | `sylix-loader` | `2` | `preload_overrides_host_thunk` | `PENDING` |
| `S20` | Unaligned Memory Trap Recovery | `sylix-dbt` | `3` | `unaligned_load_store_no_sigbus` | `PENDING` |
| `S21` | Cold/Hot JIT & Deopt Checkpoints | `sylix-dbt` | `3` | `deopt_exact_ip_on_midblock_fault` | `PENDING` |
| `S22` | Windows `WaitForAll` / `NTSYNC` | `sylix-os-windows` | `5` | `wait_for_all_ntsync_and_fallback` | `PENDING` |
| `S23` | `va_list` Thunks & `.app` Bundle | `sylix-asm`, `sylix-os-darwin` | `4` | `va_list_cross_abi_and_bundle_id` | `PENDING` |
| `S24` | `NFC↔NFD` & Reserved Names VFS | `sylix-vhw` | `2` | `vfs_bengali_nfd_nfc_and_con_nul` | `PENDING` |
| `S25` | Static + Dynamic `TLSDESC` Relocs | `sylix-loader`, `sylix-asm` | `2/4` | `tlsdesc_dynamic_reloc_resolution` | `PENDING` |
| `S26` | Process Tree & `llvmpipe` Fallback | `sylix-cli`, `sylix-gpu-vk` | `2/6` | `child_inherits_sandbox_and_llvmpipe` | `PENDING` |
| `S27` | `mprotect` Primary over `userfaultfd` | `sylix-hal` | `1` | `trap_works_without_userfaultfd` | `PENDING` |
| `S28` | Per-Personality File Lock Table | `sylix-vhw` | `2/5` | `locks_fcntl_ofd_flock_win_matrix` | `PENDING` |
| `S29` | Completion-Driven Async Reactor | `sylix-hal` | `1` | `reactor_completion_contract_test` | `PENDING` |
| `S30` | `sigaltstack` & Async-Signal-Safety | `sylix-asm`, `sylix-hal` | `1` | `nested_fault_on_sigaltstack` | `PENDING` |
| `S31` | `errno`/`NTSTATUS` + `UTC`/`C.UTF-8` | `sylix-os-linux`, `sylix-os-windows`, `sylix-os-android`, `sylix-os-darwin`, `sylix-vhw` | `2/4/5` | `errno_linux_11_darwin_35_and_tz` | `PENDING` |
| `S32` | Atomic `blake3` CoW Snapshot Commit | `sylix-vhw` | `2` | `snapshot_midwrite_crash_recovery` | `PENDING` |

---

## 5. Anti-Pattern Ban List (Zero Tolerance)
Any AI agent or developer MUST reject code that violates any rule below:
1. **NEVER** map any memory page as `RWX` (always dual-map `RW` + `RX` per `S13`).
2. **NEVER** call host `libc`/Win32/Darwin APIs directly outside `sylix-hal` (`S01`).
3. **NEVER** emulate Windows `WaitForMultipleObjects(waitAll=true)` with naive Linux `futex` (`S22`).
4. **NEVER** rely on Linux `MAP_32BIT` for 32-bit guest addressing (`S15`).
5. **NEVER** make `userfaultfd` the sole fault-handling backend (`S27`).
6. **NEVER** call `malloc`, take a mutex, or perform file I/O inside signal/trap handlers (`S30`).
7. **NEVER** drop `sigaltstack` on any guest thread (`S30`).
8. **NEVER** swallow a missing symbol or unimplemented syscall silently — always emit JSON diagnostics with exit code `20` (`S06`).
9. **NEVER** add a GUI, Electron, Tauri, web dashboard, ORM, or copied GPL/C++ legacy code (`BLUEPRINT.md §1`).
10. **NEVER** mark a task or spec `VERIFIED` without actually executing its test and observing the exit status.

---

## 6. Session Handoff Snapshot (Update at End of Every Phase)
```text
PROJECT: SyLix (/home/km-abdullah/Work_Project/SyLix/)
ACTIVE_PHASE: 0 (LOCKED — AWAITING OWNER GO-AHEAD AFTER AUDIT RECONCILIATION)
COMPLETED_PHASES: none
VERIFIED_SPECS: 0/32 (implementation pending; 32/32 audited in specs)
DECISION_MCP_AUDIT: 27 batches | 2,700 questions | YES=2,460 NO=51 UNCERTAIN=189 | model=d1.3-ultra | ledger_seq=40..66 | chain_ok=true (66 rows, 0 issues) | ALL DOCS + AGENTS.md SYNCED (panic=unwind, overflow-checks=true, pure-Rust S12 codec, 9+5=14 unsafe table, shaderc/glslang ban, FlightSlot align(64), SVE/SME/DEX/dyld closures)
AUDIT_DIR: Audit/ (kept untracked locally)
NEXT_EXACT_ACTION: Specs complete & frozen (coding explicitly held by owner). On owner command, start Phase 0 (root Cargo.toml + 14-crate DAG skeletons + real `sylix doctor` host probe).
BLOCKERS: none
```
