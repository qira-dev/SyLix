# SyLix

[![SyLix CI](https://github.com/qira-dev/SyLix/actions/workflows/ci.yml/badge.svg)](https://github.com/qira-dev/SyLix/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](BLUEPRINT.md)

**SyLix** is a pure headless, CLI-first **Multi-OS Micro-Execution Engine** written in **Pure Rust + inline/global Assembly (`core::arch::asm!`, `core::arch::global_asm!`)** — zero legacy C/C++ code, zero GUI, zero bundled external emulators.

> **Current Status:** `Phase 0` — **Specification Complete & Frozen** (no Rust source code committed yet). Audited with `Decision_MCP` (`d1.3-ultra`): `27` batches, `2,700` questions, tamper-evident ledger verified (`chain_ok: true`, `head_seq: 66`).

## Scope
- **3 Host OSes (`x86_64` & `aarch64`):** Linux, Windows, macOS
- **5 Target Personalities (isolated shared-nothing sandboxes):** Linux, Windows, Android (`16 KB` page ready), macOS, iOS (unsigned/dev builds; FairPlay-encrypted App Store `.ipa` & server-verified attestation explicitly exit `40`)
- **Architecture:** `14`-crate acyclic DAG (`9` `#![forbid(unsafe_code)]`, `5` `unsafe` permitted with `#![deny(unsafe_op_in_unsafe_fn)]`)

## Authoritative Docs (Read Order)
1. [`AGENTS.md`](AGENTS.md) — Hard operating rules, Zero-External-Binary Law, `16` zero-tolerance bans
2. [`BLUEPRINT.md`](BLUEPRINT.md) — Master architecture, `S01`–`S32`, `14`-crate DAG, exit codes
3. [`ROADMAP.md`](ROADMAP.md) — Sequential gated `Phase 0`–`Phase 7`
4. [`PLANNING.md`](PLANNING.md) — Active tracker, traceability matrix, CI gates
5. [`docs/`](docs/) — Deep subsystem specs:
   - [`docs/01_HAL_AND_ASM_SPEC.md`](docs/01_HAL_AND_ASM_SPEC.md)
   - [`docs/02_COMPUTE_VM_DBT_SPEC.md`](docs/02_COMPUTE_VM_DBT_SPEC.md)
   - [`docs/03_LOADERS_AND_OS_SPEC.md`](docs/03_LOADERS_AND_OS_SPEC.md)
   - [`docs/04_VHW_VNET_GPU_SPEC.md`](docs/04_VHW_VNET_GPU_SPEC.md)
   - [`docs/05_CLI_TELEMETRY_AND_TESTS.md`](docs/05_CLI_TELEMETRY_AND_TESTS.md)

## License
Dual-licensed under `MIT OR Apache-2.0`.
