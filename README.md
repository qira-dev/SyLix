# SyLix

[![Status: Sealed Historical Record](https://img.shields.io/badge/status-sealed%20historical%20record-slate.svg)](POSTMORTEM.md)
[![SyLix CI](https://github.com/qira-dev/SyLix/actions/workflows/ci.yml/badge.svg)](https://github.com/qira-dev/SyLix/actions/workflows/ci.yml)
[![License: PolyForm Noncommercial 1.0.0](https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-orange.svg)](LICENSE)
[![Commercial License](https://img.shields.io/badge/commercial-permission%20required-red.svg)](COMMERCIAL.md)

> **"SyLix didn't stop because Rust couldn't build it. It stopped because Apple welded the hood shut, buried the ignition key in silicon, copyrighted the dashboard, charged rent on the highway, and had the nerve to call it 'innovation.' We respect math, we respect the law, and we respect our own time too much to keep polishing someone else's cage. Open engineering moves on — walled gardens just get older."**

> **Project Sealed (`v1.1.0`) — Public Historical Record.** This repository is intentionally preserved as a transparent engineering postmortem and clean zero-dependency Rust systems reference. Read **[`POSTMORTEM.md`](POSTMORTEM.md)** for the full breakdown, honest open gaps, and the lesson this project earned.

---

**SyLix** is a pure headless, CLI-first **Multi-OS Micro-Execution Engine** written in **Pure Rust + inline/global Assembly (`core::arch::asm!`, `core::arch::global_asm!`)** — zero legacy C/C++ code, zero GUI, zero bundled external emulators, and zero external crate dependencies (`Cargo.lock` contains only the `14` workspace crates).

- **Final Verified State:** `14` crates, `7,742` lines of Rust, `62/62` tests passing, `0` compiler/clippy warnings, `overflow-checks = true` in both `dev` and `release`, `4/4` GitHub Actions matrix CI green (`Spec & Invariant Guard`, `ubuntu-latest`, `windows-latest`, `macos-latest`).
- **Conformance Audit:** `Decision_MCP` (`d1.3-ultra`) — `50/50 YES`, `quorum: FULL`, `verdict: CONSENSUS`, `ledger_seq_no: 75`.

## Verification Boundary: Live Hardware vs. Contract / Preflight Layers

Every subsystem is labeled by what it actually executes — nothing more, nothing less:

| Layer / Crate | Status | What Is Actually Verified |
| --- | --- | --- |
| `sylix-hal::kvm` (`linux/x86_64`) | **Live hardware execution** | Pure-Rust zero-dependency `/dev/kvm` `ioctl` backend executes real `x86_64` real-mode code (`66 B8 2A 00 00 00 F4` — `mov eax, 42; hlt`) and verifies `KVM_EXIT_HLT` (`exit_reason=5`, `rax=42`). Gracefully skips on CI hosts without `/dev/kvm`. |
| `sylix-cli`, `sylix-hal`, `sylix-asm`, `sylix-flight`, `sylix-vm`, `sylix-dbt` | **E2E & micro-engine verified** | Subprocess CLI conformance (`doctor`, `inspect`, `install`, `run --clock fixed`, `snap create`, `verify`, `trace`, FairPlay exit `40`), dual-mapped `W^X`, `global_asm!` trampoline, lock-free flight recorder, Cold→Hot DBT cache + SMC invalidation, and 5-instance isolation stress test. |
| `sylix-loader`, `sylix-os-windows::pe`, `sylix-os-android::alignment` | **Fuzz-hardened parsers** | Tested across `0..=128` byte truncations, negative/malformed gates, and `10,000` mutated buffers per parser with `overflow-checks = true` in `--release` (`checked_add` bounds; empty and `\0` path rejection). *(See `POSTMORTEM.md §3` for `.ipa`/Fat Mach-O container gap.)* |
| `sylix-os-darwin` | **`contract_preflight_synthetic_bundle`** | Synthetic `.app` bundle metadata, Mach IPC / `16 KB` `vm_allocate` / `W^X` reject contract, SDK-configurable `arm64e` PAC, APFS path lookup, TLV bootstrap, and FairPlay preflight (`exit 40`). **Does not execute live macOS or iOS apps.** |
| `sylix-os-windows` | **Contract / preflight layer** | PE32/PE32+ parser, atomic `NtSyncArbiter` `WaitForAll`, `Compat32` (`Iovec32→64`, TLS bank, reentrant loader lock, WTF-16/WTF-8). **Does not execute live Win32 GUI/kernel workloads.** |
| `sylix-os-android` | **Contract / preflight layer** | `16 KB` `.so` alignment checker, `ZipArchiveGuard`, `BinderRegistry`, and `BionicNamespace` contract. **Does not execute live Android ART/framework workloads.** |
| `sylix-gpu-vk`, `sylix-vnet`, `sylix-vhw` | **Headless / deterministic I/O** | GPU backend selector (`llvmpipe` fallback), frame ring + pure-Rust PNG encoder (`CRC32` + `zlib` validated), user-space net stack + `libpcap` v2.4 writer, `blake3` CoW snapshots, NFC↔NFD VFS, HID/A11y/null audio sinks. |

## Reproduce the Sealed Build
```bash
cargo test --workspace --locked
cargo build --release --locked
./target/release/sylix doctor --json
```

## Authoritative Docs (Read Order)
1. **[`POSTMORTEM.md`](POSTMORTEM.md)** — Why SyLix is sealed, the five real walls, open gaps, and the golden rule
2. [`AGENTS.md`](AGENTS.md) — Hard operating rules, Zero-External-Binary Law, `16` zero-tolerance bans
3. [`BLUEPRINT.md`](BLUEPRINT.md) — Master architecture, `S01`–`S32`, `14`-crate DAG, exit codes
4. [`ROADMAP.md`](ROADMAP.md) — Sequential gated `Phase 0`–`Phase 7`
5. [`PLANNING.md`](PLANNING.md) — Active tracker, traceability matrix, CI gates
6. [`CHANGELOG.md`](CHANGELOG.md) — Release history and conformance notes
7. [`docs/`](docs/) — Deep subsystem specs:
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
