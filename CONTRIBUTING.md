# Contributing to SyLix

Thanks for wanting to collaborate on **SyLix**! Fork, branch, and Pull Request workflows are welcome for anyone.

## Before Writing Code (Mandatory)
Read these files in order:
1. [`AGENTS.md`](AGENTS.md) — Hard operating contract, **Zero-External-Binary Law**, `14`-crate `unsafe` quarantine, `16` zero-tolerance bans
2. [`BLUEPRINT.md`](BLUEPRINT.md) — Canonical architecture, `S01`–`S32`, `14`-crate DAG, exit codes
3. [`ROADMAP.md`](ROADMAP.md) — Active sequential phase (do not skip ahead)
4. [`PLANNING.md`](PLANNING.md) — Active tracker, gate commands, traceability matrix
5. Only the owning spec(s) inside [`docs/`](docs/)

## Hard Rules for All Pull Requests
- **Pure Rust + inline/global asm (`core::arch::asm!`, `core::arch::global_asm!`) only** — zero C/C++ legacy files, zero external binaries (`qemu`, `wine`, `darling`, `fex`, `box64`, `docker`, `waydroid`, `adb`, `ffmpeg`, etc.), zero `*-sys` crates (except `ash`), zero C/ASM compilers or downloads in `build.rs`.
- **Clean-room only** — never copy or translate GPL/LGPL/proprietary code.
- **No `Audit/` or secrets** — never commit personal emails, credentials, or local audit logs.
- **CI Gates must pass green** on `ubuntu-latest`, `windows-latest`, and `macos-latest`:
  - `Spec & Invariant Guard` (always active)
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test --workspace --locked`
  - `cargo tree --workspace --duplicates`
  - `cargo tree --workspace --edges build` (zero `cc`/`cmake`/`pkg-config`/`bindgen`/`nasm-rs`)

## Contributor License Grant
By submitting a Pull Request or other contribution to SyLix, you represent that you have the legal right to submit it and grant the copyright holder (KM Abdullah) a **perpetual, worldwide, non-exclusive, royalty-free, irrevocable license** to use, reproduce, modify, sublicense, and distribute your contribution under both:
- the **[PolyForm Noncommercial License 1.0.0](LICENSE)**, and
- separate **[commercial licenses](COMMERCIAL.md)** issued by the maintainer.

You retain copyright to your own original contribution. If you do not wish to grant these rights, please do not submit a Pull Request.
