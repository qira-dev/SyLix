# Changelog

All notable changes to **SyLix** are documented in this file.

## [1.1.0] - Unreleased (Ready for Tag Review)

Target version set to **`v1.1.0`**. All `14` workspace crates remain pure Rust + inline/global Assembly with zero external dependencies and `overflow-checks = true` in both `dev` and `release` profiles.

### Live Hardware Execution
- **Step C (`f674cc4`):** Added pure-Rust, zero-dependency `/dev/kvm` `ioctl` backend in `crates/sylix-hal/src/kvm.rs` (`#[cfg(all(target_os = "linux", target_arch = "x86_64"))]`). Verified live hardware execution of `x86_64` real-mode bytes `66 B8 2A 00 00 00 F4` (`mov eax, 42; hlt`) yielding `LIVE_KVM_EXECUTED: exit_reason=5 rax=42` (`KVM_EXIT_HLT`). Gracefully skips on runners without `/dev/kvm`. CI Run `#51966902781`: `4/4` `success` (`Spec & Invariant Guard`, `ubuntu-latest`, `windows-latest`, `macos-latest`).

### Hardening & Security Fixes
- **Step B (`5e6a95c`):** Added `crates/sylix-cli/tests/step_b_fuzz_hardening.rs` covering `0..=128` truncations, malformed/negative gates (Zip, PAC, `W^X`, `NtSyncArbiter`, Windows reserved names, DBT SMC), and `10,000` mutated buffers per parser. Fixed real integer-overflow panics found under `overflow-checks = true` in `sylix-loader/src/lib.rs` and `sylix-os-windows/src/pe.rs` using `checked_add`, and added empty-path / `\0` null-byte rejection in `sylix-os-android/src/alignment.rs`. CI Run `#51966433699`: `4/4` `success`.

### Conformance & E2E Wiring
- **Step A (`9b0821b`):** Wired all 4 OS personalities (`sylix-os-linux`, `sylix-os-android`, `sylix-os-windows`, `sylix-os-darwin`) into `sylix-cli/src/main.rs` (clearing remaining unused-dependency warnings) and added `crates/sylix-cli/tests/step_a_e2e.rs` validating subprocess CLI flows, deterministic replay, FairPlay exit `40`, pure-Rust PNG `CRC32`/`zlib` headers, and `libpcap` v2.4 headers.

### Audit & Honesty Notes
- Post-Phase-7 conformance audit via `Decision_MCP` (`d1.3-ultra`): `50/50 YES`, `quorum: FULL`, `verdict: CONSENSUS`, `ledger_seq_no: 75`.
- Per `q15` (`75.8%` confidence), `sylix-os-darwin` `.app` bundle metadata is explicitly documented as **`contract_preflight_synthetic_bundle`** — **not** live macOS/iOS execution. `sylix-os-windows` and `sylix-os-android` are similarly labeled as contract/preflight layers.

### Foundation (Phases 0–7)
- **Phase 7 (`5c3c920`):** 5-instance parallel isolation stress test (`exit 30` watchdog + 4 clean exits) and deterministic `blake3` replay audit.
- **Phase 6 (`9c80e99`):** Headless GPU backend selector + pure-Rust PNG encoder (`sylix-gpu-vk`), user-space net stack + `libpcap` v2.4 writer (`sylix-vnet`), HID/A11y/null audio sinks (`sylix-vhw`).
- **Phase 5 (`160356c`):** Windows `NtSyncArbiter` `WaitForAll`, `Compat32`, `PE32`/`PE32+` parser (`sylix-os-windows`), and Android `16 KB` alignment, `ZipArchiveGuard`, `BinderRegistry`, `BionicNamespace` (`sylix-os-android`).
- **Phase 4 (`943fe87`):** Darwin personality (`sylix-os-darwin` — contract/preflight layer, including `contract_preflight_synthetic_bundle`).
- **Phase 3 (`d9def76`):** Tiered compute dispatch (`sylix-vm`), Cold→Hot DBT block cache, SMC invalidation, x87/DR0–DR7, `div128`/`EFLAGS`/`CRC32C`, unaligned ops (`sylix-dbt`).
- **Phase 2 (`ec5f0bf`):** Pure-Rust `blake3` CoW snapshots, `<4 GiB` allocator, NFC↔NFD VFS, 4-mode file locks (`sylix-vhw`), ELF64/Mach-O FairPlay gate (`sylix-loader`), Linux personality (`sylix-os-linux`), and CLI (`sylix-cli`).
- **Phase 1 (`c3a8e03`):** Dual-mapped `W^X`, `sigaltstack`, `mprotect` traps (`sylix-hal`), `global_asm!` trampoline (`sylix-asm`), lock-free flight recorder (`sylix-flight`).
- **Phase 0 (`8bfe28d`, `6098651`):** 14-crate workspace DAG bootstrap, `sylix doctor --json`, and `PolyForm Noncommercial License 1.0.0`.
