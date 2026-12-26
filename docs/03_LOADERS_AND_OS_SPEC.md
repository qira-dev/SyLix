# 03 — `sylix-loader` & `sylix-os-*` Deep Technical Specification

- **Parent Authority:** `../BLUEPRINT.md` (`v1.0.0-blueprint`)
- **Specs Owned:** `S08` (page validation), `S10`, `S15` (`Compat32` marshaling), `S19`, `S22`, `S23` (`.app` bundle), `S25`, `S26` (process tree), `S31` (`errno` / `NTSTATUS`)

---

## 1. `sylix-loader` — Binary Format Detection & FairPlay Gate

### 1.1 Magic Byte Dispatch
| Magic Bytes | Format | Target Personality | Notes |
| :--- | :--- | :--- | :--- |
| `\x7FELF` | `ELF32` / `ELF64` | `Linux` or `Android` (`.so` / `PT_INTERP` = `/system/bin/linker64`) | Enforce `16 KB` `PT_LOAD` alignment warning/check for Android 15+ (`S08`). |
| `MZ` (`0x4D 0x5A`) + `PE\0\0` | `PE32` / `PE32+` | `Windows` | `PE32` routes memory through `< 4 GiB` bitmap allocator (`S15`). |
| `0xFEEDFACE` / `0xFEEDFACF` | `Mach-O` 32/64 | `macOS` or `iOS` (check `LC_BUILD_VERSION`) | Check `LC_ENCRYPTION_INFO_64.cryptid != 0`. |
| `0xCAFEBABE` / `0xBEBAFECA` | `Fat Mach-O` | `macOS` or `iOS` | Prefer native host arch slice if `VM` eligible; else `arm64`/`arm64e`. |
| `PK\x03\x04` (`.apk`/`.aab`) | Android Archive | `Android` | Extract `AndroidManifest.xml`, `classes*.dex`, `lib/<abi>/*.so`. |
| `PK\x03\x04` (`.ipa`) | iOS App Archive | `iOS` | Extract `Payload/*.app/Info.plist` + main `Mach-O`. |

### 1.2 Hard Cryptographic Gate (`FairPlay` — Exit Code `40`)
During `Mach-O` load command parsing:
- If `LC_ENCRYPTION_INFO` or `LC_ENCRYPTION_INFO_64` has **`cryptid != 0`**:
  - Immediately abort load (no guessing, no bogus decryption attempts).
  - Emit structured JSON diagnostic: `{"status": "blocked_crypto_wall", "reason": "fairplay_encrypted", "cryptid": <n>}`.
  - Exit with process code **`40`**.

### 1.3 Strict Symbol Interposition Chain (`S19`)
**NEVER** resolve a host thunk directly from the library defining it. Resolution order is strictly:
1. **Explicit preload / override list** (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, or CLI `--override`).
2. **Guest binary & loaded guest shared libraries** (breadth-first load order).
3. **SyLix clean-room OS personality thunks** (`sylix-os-*`).
4. **If still unresolved:** Emit structured missing-symbol JSON event (`sylix-flight`) and halt with exit code **`20`** (unless symbol is explicitly marked `weak` / `RTLD_LAZY` undefined).

### 1.4 Static + Dynamic `TLSDESC` Relocations (`S25`)
Each guest thread owns a `TlsSlotBank`:
- **Linux `x86_64`:** `%fs` base → Variant II TCB (`[tcb] == self_ptr`). Support `R_X86_64_TPOFF64`, `R_X86_64_DTPMOD64`, `R_X86_64_DTPOFF64`, **`R_X86_64_TLSDESC`**.
- **Linux/Android `aarch64`:** `TPIDR_EL0` → Variant I TCB. Support `R_AARCH64_TLS_TPREL64`, `R_AARCH64_TLS_DTPMOD`, `R_AARCH64_TLS_DTPREL`, **`R_AARCH64_TLSDESC`** (including weak-undef `TLSDESC` returning `0` safely!).
- **macOS/iOS `Darwin`:** `%gs` base (`x86_64`) or `TPIDRRO_EL0` (`arm64`), handling `_tlv_bootstrap` / `S_THREAD_LOCAL_VARIABLES` descriptors.
- **Windows:** `%gs:0x30` (`x64`) / `%fs:0x18` (`x86`) pointing to synthetic `TEB` (with `TlsSlots[64]` and `TlsExpansionSlots` pointer + `PEB` pointer).

### 1.5 `arm64e` Pointer Authentication (`PAC`) (`S10`)
- Virtual address width on Apple `arm64e` uses low `47–48` bits (user VA); top bits `[63:48]` carry PAC signatures.
- In clean-room mode without hardware PAC keys:
  - `PAC*` sign instructions deterministically write a reversible tag derived from `(guest_secret_seed, context_salt)` into `[55:48]` (or strip mask `0x0000_7FFF_FFFF_FFFF` when validating).
  - `AUT*` authenticate checks tag integrity and cleanly strips back to canonical VA before branch/return.
  - `XPAC*` / `strip` returns pure canonical VA.
  - Ensures signed function pointers and `vtable` entries execute and return with **zero** false `SIGSEGV`.

---

## 2. `sylix-os-linux` — Linux Personality (Distribution-Independent)
- Supports `.deb`, `.rpm`, `.pkg.tar.zst`, `AppImage`, and raw `OCI` rootfs tarballs unpacked into the `blake3` CoW VFS (`sylix-vhw`) — **host distro is completely irrelevant**.
- Syscall dispatch table covers core POSIX/Linux ABI (`read`, `write`, `openat`, `close`, `fstat`, `mmap`, `munmap`, `mprotect`, `brk`, `rt_sigaction`, `rt_sigprocmask`, `rt_sigreturn`, `clone`, `clone3`, `futex`, `set_robust_list`, `epoll_*`, `socket*`, `execve`, `wait4`, `getdents64`, `clock_gettime`, `getrandom`, `exit_group`).
- Child processes (`fork`/`vfork`/`clone`/`execve` + `#!` shebang resolution) stay strictly inside the parent's `InstanceId` sandbox (`S26`).

---

## 3. `sylix-os-windows` — Windows NT Personality (`S15`, `S22`, `S28`, `S31`)

### 3.1 `PE` Loader & Synthetic Structures
- Parses DOS header, NT headers, Optional Header (`ImageBase`, `SectionAlignment`, `DataDirectory`: Import, Export, BaseReloc, TLS, Exception/`.pdata`, DelayImport).
- Builds synthetic `PEB`, `TEB`, `LDR_DATA_TABLE_ENTRY`, and `KUSER_SHARED_DATA` (`0x7FFE0000`) locked to the **deterministic virtual clock** (`S12`).

### 3.2 `Compat32` Syscall Struct Marshaling (`S15`)
For 32-bit guests (`PE32`, `armeabi-v7a`, `ELF32`), every pointer-bearing struct passing through a syscall is explicitly copied into a typed 64-bit host buffer and copied back in 32-bit layout:
- `iovec`, `msghdr`/`mmsghdr`, `stat`/`stat64`, `dirent`/`getdents64`, `robust_list_head`, `sigaction`, `epoll_event`, `ioctl` payloads.
- Any allocation returned to a 32-bit guest (`mmap`/`VirtualAlloc`/`mremap`/`shmat`) MUST come from the `< 4 GiB` bitmap allocator.

### 3.3 Native `WaitForAll` Sync Engine (`S22`)
Windows synchronization primitives (`Mutex`, `Semaphore`, `Event` auto/manual-reset) support atomic **`WaitForMultipleObjects(count, handles, bWaitAll = TRUE, timeout)`** — which naive Linux `futex` cannot do atomically without deadlocks or missed wakeups.
- **Linux `6.14+` host with `/dev/ntsync`:** Route directly to `/dev/ntsync` ioctls (`NTSYNC_IOC_CREATE_*`, `NTSYNC_IOC_WAIT_ALL`).
- **Older Linux / Windows / macOS hosts:** Use SyLix's exact in-process `NtSyncArbiter` (single ordered lock acquisition across sorted handle IDs with per-waiter condvar — guarantees atomic all-or-nothing acquisition with zero deadlock).
- `sylix doctor` reports active sync backend: `"ntsync_kernel"` or `"inproc_arbiter"`.

---

## 4. `sylix-os-android` — Android Personality (`S08`, `S25`)
- Unpacks `.apk` / `.aab` into sandbox CoW root with Android standard layout (`/data/data/<pkg>`, `/system/lib64`, `/apex`).
- Enforces **`16 KB` page alignment verification** (`check_elf_alignment` logic built directly into `sylix inspect`) for all native `.so` libraries (`S08`).
- Clean-room **`Bionic` libc** + **`Binder` IPC** minimal service registry (`ActivityManager`, `PackageManager`, `WindowManager`, `SurfaceFlinger` headless bridge to `sylix-gpu-vk`).

---

## 5. `sylix-os-darwin` — Shared macOS & Unsigned iOS Core (`S10`, `S23`, `S31`)
- Shared `XNU`/`Darwin` BSD syscall layer + `Mach` port IPC server (`mach_msg`, `mach_vm_allocate`, `mach_vm_protect`, `semaphore_*`, `task_info`, `thread_create`).
- **Synthetic `.app` Bundle Injector (`S23`):** Whenever an executable runs as macOS/iOS, `sylix-os-darwin` guarantees a valid `Info.plist` context (`CFBundleIdentifier`, `CFBundleExecutable`, `CFBundleVersion`, usage description keys) so `UNUserNotificationCenter`, location, and camera queries never trigger unbundled `abort()`.
- Clean-room `CoreFoundation` / `Foundation` / `AppKit` / `UIKit` symbol table — every unimplemented class/selector emits exact JSON telemetry (`exit 20`) with `selector`, `class`, `dylib`, and caller `guest_ip` so AI-driven development loops can implement missing APIs cleanly one-by-one.

---

## 6. Canonical `errno` ↔ OS Mapping Table (`S31`)

*(Core subset; full table lives in `sylix-os-*/src/errno.rs`.)*

| Canonical Error | Linux `errno` | Darwin (macOS/iOS) | Windows `NTSTATUS` / Win32 |
| :--- | :--- | :--- | :--- |
| `EPERM` | `1` | `1` | `ERROR_ACCESS_DENIED (5)` |
| `ENOENT` | `2` | `2` | `ERROR_FILE_NOT_FOUND (2)` |
| `EINTR` | `4` | `4` | `STATUS_ALERTED` |
| `EIO` | `5` | `5` | `STATUS_IO_DEVICE_ERROR` |
| `EAGAIN` / `EWOULDBLOCK` | **`11`** | **`35`** | `STATUS_PENDING` / `WSAEWOULDBLOCK` |
| `ENOMEM` | `12` | `12` | `STATUS_NO_MEMORY` |
| `EACCES` | `13` | `13` | `STATUS_ACCESS_DENIED` |
| `EFAULT` | `14` | `14` | `STATUS_ACCESS_VIOLATION` |
| `EEXIST` | `17` | `17` | `ERROR_ALREADY_EXISTS (183)` |
| `EINVAL` | `22` | `22` | `STATUS_INVALID_PARAMETER` |
| `ENOSYS` | `38` | `78` | `STATUS_NOT_IMPLEMENTED` |
| `ETIMEDOUT` | `110` | `60` | `STATUS_TIMEOUT` |

## 6. Audit Reconciliation Addendum (`Decision_MCP` Batches 1–23)
- **Canonical Cryptographic Walls (Exit Code `40`):**
  - `FairPlay`-encrypted App Store `.ipa` (`LC_ENCRYPTION_INFO_64.cryptid != 0`).
  - Apple `APNs`, `Apple Pay`, `iCloud`/`CloudKit`, `App Attest`, and `DeviceCheck`.
  - Android `Play Integrity`, hardware-backed `Keystore` attestation, and `Widevine L1` DRM.
- **Archive & Loader Hardening:**
  - `.apk`/`.aab`/`.ipa` ZIP parsers enforce **Zip Slip**, **duplicate-entry shadow-spoofing rejection**, **uncompressed-size**, **compression-ratio**, and **max entry-count** caps against Zip Bombs.
  - **ELF:** Validates `PT_LOAD` segment overlap detection before mapping; `execve()` closes all `O_CLOEXEC` fds, resets caught handlers to `SIG_DFL` (preserving `SIG_IGN` and signal mask).
  - **Linux Core Syscalls:** Explicitly includes `futex_waitv`, `prctl`, `getpid`, `statx`, plus clean `ENOSYS` fallback when host `io_uring` is blocked by seccomp.
  - **Android:** Validates APK Signing Block (`v2`/`v3`/`v3.1`) header bounds and isolates `libc++_shared.so` vs static `libc++` via Bionic linker namespaces.
- **Windows Personality Precision:**
  - `NtSyncArbiter` detects **`WAIT_ABANDONED_0 + index`** on abnormal mutex-owner death and acquires `WaitForMultipleObjects(waitAll=true)` atomically (zero partial lock leak).
  - `ExitProcess` stops worker threads cleanly **before** invoking `DLL_PROCESS_DETACH`.
  - **`SuspendThread` Safety:** Synchronizes strictly at DBT safepoints and **never** suspends a thread holding a host engine mutex (eliminates Wine/DBT deadlock hazard).
  - `TlsAlloc` enforces `>= 1088` slots; `AddVectoredContinueHandler` executes after unhandled SEH search; x64 SEH dispatcher unwinds safely when `RSP` targets unmapped/corrupted stack memory.
  - `WTF-16 ↔ UTF-8` preserves lone surrogates across Win32 `*W` APIs; `X_OK` permission emulation handles Windows hosts lacking POSIX mode bits.
- **Darwin Personality Precision:**
  - `arm64e` non-pointer `isa` mask is **SDK-configurable** (never hardcoded to `0x0000_000F_FFFF_FFF8`).
  - `Swift` ABI preserves error register (`x21` ARM64 / `r12` x86_64) and context register (`x20` / `r13`) across thunks.
  - Default `APFS` case-insensitive lookup is emulated consistently on case-sensitive Linux hosts.
  - Guest `sandbox_init()` succeeds harmlessly while outer SyLix confinement stays strictly enforced.
  - **Final Edge Closures (Batch 27):** `DEX 038/039` validates `call_site_ids`/`method_handles` bounds (unsupported `invokedynamic` bootstrap emits exit-`20` JSON); missing Apple `dyld_shared_cache` on non-Apple hosts emits exit-`20` diagnostic (never downloads proprietary Apple caches); Windows `ntdll` loader lock enforces reentrant per-process ordering without deadlocking TLS callbacks.
