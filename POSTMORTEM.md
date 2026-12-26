# SyLix — Sealed Engineering Postmortem (`v1.1.0`)

> **"SyLix didn't stop because Rust couldn't build it. It stopped because Apple welded the hood shut, buried the ignition key in silicon, copyrighted the dashboard, charged rent on the highway, and had the nerve to call it 'innovation.' We respect math, we respect the law, and we respect our own time too much to keep polishing someone else's cage. Open engineering moves on — walled gardens just get older."**

**Status:** Sealed as a public, read-only historical engineering record. No apologies — this is a deliberate decision grounded in physics, law, and engineering clarity.

---

## 1. What We Actually Built & Verified

All `14` workspace crates remain pure Rust + inline/global Assembly (`7,742` lines of Rust), with **zero external crate dependencies**, zero legacy C/C++, and `overflow-checks = true` in both `dev` and `release`:

- **Live hardware execution (`sylix-hal::kvm`):** Pure-Rust, zero-dependency `/dev/kvm` `ioctl` backend executing real `x86_64` real-mode code (`66 B8 2A 00 00 00 F4` — `mov eax, 42; hlt`) and verifying `KVM_EXIT_HLT` (`exit_reason=5`, `rax=42`).
- **Silicon core & observability:** Dual-mapped `W^X`, `sigaltstack` + `mprotect` traps (`sylix-hal`), `global_asm!` trampoline + shadow stack (`sylix-asm`), lock-free 64-byte flight recorder (`sylix-flight`).
- **Hardened binary parsers (`Step B`):** `0..=128` truncation suite, malformed/negative gates, and `10,000` mutated buffers per parser — caught and fixed real integer-overflow panics in `sylix-loader` and `sylix-os-windows/src/pe.rs` with `checked_add`.
- **Headless I/O utilities:** Pure-Rust `blake3` CoW snapshots, NFC↔NFD VFS, 4-mode file locks, `HidQueue`/`NullAudioSink` (`sylix-vhw`), `HeadlessFrameRing` + pure-Rust PNG encoder (`sylix-gpu-vk`), user-space net stack + `libpcap` v2.4 writer (`sylix-vnet`).
- **Verification:** `62/62` workspace tests passing with `0` warnings; `4/4` GitHub Actions CI matrix green (`Spec & Invariant Guard`, `ubuntu-latest`, `windows-latest`, `macos-latest`) at [`68afbe4`](https://github.com/qira-dev/SyLix/actions/runs/51968010703).
- **Conformance audit (`Decision_MCP v0.3.0`, `d1.3-ultra`):** `50/50 YES`, `quorum: FULL`, `verdict: CONSENSUS`, `ledger_seq_no: 75` (with `q15` flagging `sylix-os-darwin` explicitly as `contract_preflight_synthetic_bundle`).

---

## 2. Why We Stopped (The Five Real Walls)

The original goal was one lightweight, zero-external-binary engine running real software across **Linux, Windows, Android, macOS, and iOS**. When we checked the full physics end to end:

1. **`FairPlay` (`cryptid != 0`) — mathematical wall:** App Store `.ipa` machine code is encrypted; decryption keys live inside Apple's Secure Enclave (`SEP`). No key means no execution.
2. **OS boot chain (`BootROM` → `iBoot` → `SEP` / `AppleSMC OSK`) — mathematical & legal wall (VM-boot path):** Applies if attempting to boot full iOS/macOS in a VM (SyLix itself is an app-level sandbox and does not boot full OS images).
3. **`dyld_shared_cache` — copyright & engineering wall:** Proprietary system libraries (`libSystem`, `objc4`, Swift runtime, `Foundation`) cannot be redistributed and must be re-implemented clean-room from scratch.
4. **UI & graphics stack (`UIKit` / `AppKit` / `SwiftUI` → `CoreText` / `CoreGraphics` → `CoreAnimation` / `Render Server` → `Metal`) — multi-year team wall:** Closed-source private ABIs that shift every OS release.
5. **`App Attest` / `DeviceCheck` — server-verified hardware wall:** Cannot be satisfied without factory-signed Apple silicon certificates.

Once Apple platforms are excluded from local non-Apple execution, the remaining three platforms already have mature open tooling (**Linux** natively, **Windows** via Wine/Proton, **Android** via Android SDK/AOSP). Rebuilding all three from scratch in pure Rust purely to avoid existing tools does not justify multi-year maintenance.

---

## 3. Known Open Gaps (Honest Final Record)

Keeping the record exact at seal time:

- **`.ipa` / `Fat Mach-O` container scanning:** `parse_macho64` enforces `cryptid != 0` → `exit 40` for raw `Mach-O 64` binaries, but `.ipa` (`ZipArchive`) and `FatMachO` containers are not yet unpacked to scan inner slices.
- **`App Attest` / `DeviceCheck` thunks:** Documented as canonical `exit 40` walls in `docs/03` and commented on `EXIT_CRYPTO_WALL`, but `DCAppAttestService` / `DCDevice` thunks are not wired yet (calls would currently hit `missing_symbol` `exit 20`).
- **`SPIR-V` cache hash mismatch:** `docs/04` specifies `blake3`, while `sylix-gpu-vk/src/lib.rs::hash_spirv_key` uses 64-bit `FNV-1a`.

---

## 4. The Medal (Golden Rule for Every Future Project)

> **Test the hardest wall first — before writing a single crate.**
> Before designing a 14-crate DAG, running multi-batch spec audits, or writing thousands of lines of code, build a one-file spike against the single biggest physics, DRM, legal, or ecosystem constraint. If the wall cannot be crossed honestly, stop on day one and put that energy into something that actually ships.

That lesson alone is worth every hour put into `SyLix`.
