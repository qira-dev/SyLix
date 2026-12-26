# SyLix

[![SyLix CI](https://github.com/qira-dev/SyLix/actions/workflows/ci.yml/badge.svg)](https://github.com/qira-dev/SyLix/actions/workflows/ci.yml)
[![License: PolyForm Noncommercial 1.0.0](https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-orange.svg)](LICENSE)
[![Commercial License](https://img.shields.io/badge/commercial-permission%20required-red.svg)](COMMERCIAL.md)

**SyLix** is a pure headless, CLI-first **Multi-OS Micro-Execution Engine** written in **Pure Rust + inline/global Assembly (`core::arch::asm!`, `core::arch::global_asm!`)** — zero legacy C/C++ code, zero GUI, zero bundled external emulators, and zero external crate dependencies (`Cargo.lock` contains only the `14` workspace crates).

> **Current Status:** Preparing **`v1.1.0`** — Roadmap `Phase 0`–`Phase 7` and Post-Phase-7 Conformance Steps **A, B, C** are implemented and verified (`62/62` workspace tests passing with `0` warnings; `overflow-checks = true` in both `dev` and `release`). Post-Phase-7 conformance was audited with `Decision_MCP` (`d1.3-ultra`): `50/50 YES`, `quorum: FULL`, `verdict: CONSENSUS`, `ledger_seq_no: 75`.

## Verification Boundary: Live Hardware vs. Contract / Preflight Layers

To avoid overclaiming, every subsystem is labeled by what it actually executes today:

| Layer / Crate | Status | What Is Actually Verified |
| --- | --- | --- |
| `sylix-hal::kvm` (`linux/x86_64`) | **Live hardware execution** | Pure-Rust zero-dependency `/dev/kvm` `ioctl` backend executes real `x86_64` real-mode code (`66 B8 2A 00 00 00 F4` — `mov eax, 42; hlt`) and verifies `KVM_EXIT_HLT` (`exit_reason=5`, `rax=42`). Gracefully skips on CI hosts without `/dev/kvm`. |
| `sylix-cli`, `sylix-hal`, `sylix-asm`, `sylix-flight`, `sylix-vm`, `sylix-dbt` | **E2E & micro-engine verified** | Subprocess CLI conformance (`doctor`, `inspect`, `install`, `run --clock fixed`, `snap create`, `verify`, `trace`, FairPlay exit `40`), dual-mapped `W^X`, `global_asm!` trampoline, lock-free flight recorder, Cold→Hot DBT cache + SMC invalidation, and 5-instance isolation stress test. |
| `sylix-loader`, `sylix-os-windows::pe`, `sylix-os-android::alignment` | **Fuzz-hardened parsers** | Tested across `0..=128` byte truncations, negative/malformed gates, and `10,000` mutated buffers per parser with `overflow-checks = true` in `--release` (`checked_add` bounds; empty and `\0` path rejection). |
| `sylix-os-darwin` | **`contract_preflight_synthetic_bundle`** | Synthetic `.app` bundle metadata, Mach IPC / `16 KB` `vm_allocate` / `W^X` reject contract, SDK-configurable `arm64e` PAC, APFS path lookup, TLV bootstrap, and FairPlay preflight (`exit 40`). **Does not execute live macOS or iOS apps.** |
| `sylix-os-windows` | **Contract / preflight layer** | PE32/PE32+ parser, atomic `NtSyncArbiter` `WaitForAll`, `Compat32` (`Iovec32→64`, TLS bank, reentrant loader lock, WTF-16/WTF-8). **Does not execute live Win32 GUI/kernel workloads.** |
| `sylix-os-android` | **Contract / preflight layer** | `16 KB` `.so` alignment checker, `ZipArchiveGuard`, `BinderRegistry`, and `BionicNamespace` contract. **Does not execute live Android ART/framework workloads.** |
| `sylix-gpu-vk`, `sylix-vnet`, `sylix-vhw` | **Headless / deterministic I/O** | GPU backend selector (`llvmpipe` fallback), frame ring + pure-Rust PNG encoder (`CRC32` + `zlib` validated), user-space net stack + `libpcap` v2.4 writer, `blake3` CoW snapshots, NFC↔NFD VFS, HID/A11y/null audio sinks. |

## Scope
- **3 Host OSes (`x86_64` & `aarch64`):** Linux, Windows, macOS
- **5 Target Personalities (isolated shared-nothing sandboxes):** Linux, Windows, Android (`16 KB` page ready), macOS, iOS (unsigned/dev builds; FairPlay-encrypted App Store `.ipa` & server-verified attestation explicitly exit `40`)
- **Architecture:** `14`-crate acyclic DAG (`9` `#![forbid(unsafe_code)]`, `5` `unsafe` permitted with `#![deny(unsafe_op_in_unsafe_fn)]`)

## Quick Start
```bash
cargo test --workspace --locked
cargo build --release --locked
./target/release/sylix doctor --json
```

## Authoritative Docs (Read Order)
1. [`AGENTS.md`](AGENTS.md) — Hard operating rules, Zero-External-Binary Law, `16` zero-tolerance bans
2. [`BLUEPRINT.md`](BLUEPRINT.md) — Master architecture, `S01`–`S32`, `14`-crate DAG, exit codes
3. [`ROADMAP.md`](ROADMAP.md) — Sequential gated `Phase 0`–`Phase 7`
4. [`PLANNING.md`](PLANNING.md) — Active tracker, traceability matrix, CI gates
5. [`CHANGELOG.md`](CHANGELOG.md) — Release history and conformance notes
6. [`docs/`](docs/) — Deep subsystem specs:
   - [`docs/01_HAL_AND_ASM_SPEC.md`](docs/01_HAL_AND_ASM_SPEC.md)
   - [`docs/02_COMPUTE_VM_DBT_SPEC.md`](docs/02_COMPUTE_VM_DBT_SPEC.md)
   - [`docs/03_LOADERS_AND_OS_SPEC.md`](docs/03_LOADERS_AND_OS_SPEC.md)
   - [`docs/04_VHW_VNET_GPU_SPEC.md`](docs/04_VHW_VNET_GPU_SPEC.md)
   - [`docs/05_CLI_TELEMETRY_AND_TESTS.md`](docs/05_CLI_TELEMETRY_AND_TESTS.md)

## Licensing
- **Noncommercial / Personal Use (Free):** Licensed under the **[PolyForm Noncommercial License 1.0.0](LICENSE)** (`https://polyformproject.org/licenses/noncommercial/1.0.0`). You are free to download, use personally, study, fork, branch, modify, and collaborate via PRs for noncommercial purposes.
- **Commercial / Business Use:** **NOT permitted** under the noncommercial license. Requires a separate written commercial license — see **[`COMMERCIAL.md`](COMMERCIAL.md)**.

## Contributing & Security
- Contributions: read [`CONTRIBUTING.md`](CONTRIBUTING.md) (includes the contributor license grant for PRs).
- Security reports: see [`SECURITY.md`](SECURITY.md).
- Community expectations: see [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).
