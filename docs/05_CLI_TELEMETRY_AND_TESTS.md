# 05 — `sylix-cli`, `sylix-flight`, JSON Schemas & Acceptance Tests

- **Parent Authority:** `../BLUEPRINT.md` (`v1.0.0-blueprint`)
- **Specs Owned:** `S06`, `S11` (CLI input/tree), `S14` (watchdog exit `30`), `S26` (scheduler)

---

## 1. `sylix-flight` — Lock-Free Crash Recorder Binary Layout (`S06`)

Fixed-size per-instance power-of-2 ring buffer allocated once at instance boot (`65,536` events × `64 bytes` = **`4 MiB`** flat memory — zero heap allocation at runtime):

```rust
#[repr(C, align(64))]
pub struct FlightEvent {
    pub seq: u64,            // Monotonic atomic counter (Ordering::Relaxed)
    pub vtime_ns: u64,       // Virtual clock timestamp (S12)
    pub thread_id: u32,      // Guest thread ID
    pub kind: u16,           // EventKind enum tag
    pub personality: u8,     // Linux=1, Win=2, Android=3, macOS=4, iOS=5
    pub flags: u8,           // bit0=error, bit1=trap, bit2=smc
    pub guest_ip: u64,       // Exact RIP/PC at event
    pub arg0: u64,           // Syscall num / fault addr / symbol hash
    pub arg1: u64,           // Return code / size / metadata
    pub arg2: u64,           // Extra payload
    pub _reserved: u64,      // Explicit zeroed pad so struct is exactly 64 bytes (zero uninit bytes)
}
```
- **EventKind Tags:**
  - `1 = SyscallEnter`, `2 = SyscallExit`, `3 = MissingSymbol`, `4 = UnimplementedSyscall`
  - `5 = PageFault`, `6 = SmcInvalidate`, `7 = UnalignedRecover`, `8 = WatchpointHit`
  - `9 = BlockCompileCold`, `10 = BlockCompileHot`, `11 = DeoptCheckpoint`
  - `12 = GpuSubmit`, `13 = NetPacketDrop`, `14 = FuelExhausted`, `15 = GuestCrash`
- **Crash Guarantee:** On signal/panic/watchdog kill, writer dumps the ring in chronological order (`oldest..newest`) to `<instance>/flight_dump.json` **without acquiring any mutex or calling `malloc`**.

---

## 2. Exact CLI Command Surface & Flags (`sylix-cli`)

| Command | Required Args | Optional Flags | Exit Codes |
| :--- | :--- | :--- | :--- |
| `sylix doctor` | — | `--json` | `0` |
| `sylix inspect` | `<artifact>` | `--json` | `0`, `40` (FairPlay) |
| `sylix install` | `<artifact> --instance <id>` | `--page-size 4k\|16k`, `--personality <os>`, `--seed <u64>` | `0`, `40`, `50` |
| `sylix run` | `<instance>` | `--snap <name>`, `--fuel <u64>`, `--clock fixed\|host`, `--net offline\|loopback\|loss:<N>\|latency:<ms>`, `--pcap <path>`, `--tz <iana>`, `--locale <id>`, `--json`, `--override <lib>` | `0`, `10`, `20`, `30`, `40`, `50` |
| `sylix run-batch` | `<id1,id2,...>` | `--max-parallel <1..16>`, `--json` | `0` (all pass) or highest non-zero |
| `sylix snap create` | `<instance> <name>` | `--json` | `0`, `50` |
| `sylix snap restore` | `<instance> <name>` | `--json` | `0`, `50` |
| `sylix snap verify` | `<instance> <name>` | `--json` | `0`, `50` |
| `sylix input` | `<instance> <json-event>` | — | `0`, `50` |
| `sylix inspect-ui` | `<instance>` | `--json` | `0`, `50` |
| `sylix trace` | `<instance>` | `--json`, `--tail <n>`, `--missing-only` | `0`, `50` |
| `sylix verify` | `<instance>` | `--json` | `0`, `50` |

### Fixed Exit Codes
- `0` — Clean success (`guest_exit == 0`)
- `10` — Guest ran cleanly and exited non-zero (`guest_exit` preserved in JSON)
- `20` — Halted on missing symbol or unimplemented syscall (emits AI-ready JSON diagnostic)
- `30` — Fuel/timeout watchdog terminated run
- `40` — Hard cryptographic wall (`FairPlay` encrypted binary / server attestation required)
- `50` — Internal engine invariant failure (flight dump written)

---

## 3. Canonical JSON Telemetry Schemas

### 3.1 `sylix doctor --json`
```json
{
  "schema_version": 1,
  "host_os": "linux",
  "host_arch": "x86_64",
  "host_page_size": 4096,
  "hypervisor": "kvm",
  "userfaultfd": "unavailable",
  "ntsync": "available",
  "vulkan_backend": "hardware_icd",
  "cpu_cores": 8,
  "ram_total_bytes": 17179869184
}
```
*(Every field MUST be probed live from the host — zero hardcoded placeholders.)*

### 3.2 Missing Symbol / Unimplemented Syscall (`exit 20`)
```json
{
  "schema_version": 1,
  "exit_code": 20,
  "status": "missing_api",
  "instance_id": "ios_demo_1",
  "personality": "ios",
  "kind": "missing_symbol",
  "dylib": "UIKit",
  "class": "UIApplication",
  "symbol": "objc_msgSend$sharedApplication",
  "guest_ip": "0x10004a2c0",
  "flight_dump": "/.../flight_dump.json"
}
```

### 3.3 Hard Cryptographic Wall (`exit 40`)
```json
{
  "schema_version": 1,
  "exit_code": 40,
  "status": "blocked_crypto_wall",
  "reason": "fairplay_encrypted",
  "artifact": "App.ipa",
  "cryptid": 1,
  "note": "FairPlay-encrypted binaries require hardware keys held only in Apple Secure Enclave."
}
```

---

## 4. Acceptance Test Vectors (`S01`–`S32` Exact Pass Conditions)

| Test Group | Specs | Concrete Pass Assertion |
| :--- | :--- | :--- |
| **HAL & Memory** | `S01`, `S13`, `S27`, `S29`, `S30` | `/proc/self/maps` contains `0` `rwxp` entries; `sigaltstack` catches intentional stack overflow; `mprotect` trap works with `userfaultfd` disabled; reactor completes `read`/`write`/`timer` tokens deterministically. |
| **Flight Recorder** | `S06` | `100,000` events written lock-free across `4` threads with zero panics; JSON dump parses cleanly with monotonic `seq` numbers. |
| **Loader & ABI** | `S10`, `S19`, `S23`, `S25` | `LD_PRELOAD` overrides host thunk; weak-undef `TLSDESC` returns `0`; `PAC`-tagged fn ptr executes & returns; `va_list` 8-arg int+float test passes; unbundled Darwin test receives synthetic `CFBundleIdentifier`; `cryptid=1` fixture exits `40`. |
| **VFS, CoW & Locks** | `S08`, `S12`, `S14`, `S15`, `S24`, `S28`, `S31`, `S32` | Mid-write snapshot abort leaves previous snapshot `blake3` intact; `4 KB` sub-page bitmask isolates neighbor page; Bengali `NFC` & `NFD` open same file; Windows `CON`/`NUL` virtualized; `fcntl` close-any-fd drops all locks while `OFD`/`flock` retain theirs; `< 4 GiB` alloc succeeds outside `[1 GiB..2 GiB]`; `EAGAIN` maps to `11` (Linux) vs `35` (Darwin); watchdog exits `30` on `jmp $`. |
| **Compute & DBT** | `S02`, `S03`, `S07`, `S09`, `S16`, `S17`, `S18`, `S20`, `S21` | `4`-thread atomic counter test yields exact sum under `TSO↔Weak`; live `SMC` rewrite executes new bytes (not cached block); `x87 80-bit` + `FIP` match reference; `DR0` watchpoint delivers guest trap; `UDiv128`/`SDiv128`, `EFlags (AF/PF/OF)`, and `SHA256` match reference vectors; unaligned atomic causes zero fatal `SIGBUS`; mid-block fault recovers exact `guest_ip`. |
| **Windows / Android / Process Tree** | `S22`, `S26` | `WaitForMultipleObjects(waitAll=true)` passes under both `/dev/ntsync` and `NtSyncArbiter`; child spawned via `execve`/`#!` inherits parent `InstanceId`; Android `16 KB` `.so` check catches misaligned `4 KB` fixture. |
| **GPU, Net & HID** | `S04`, `S05`, `S11`, `S26` | Headless `llvmpipe` render writes non-blank PNG; offline `sylix-vnet` loopback passes HTTP/DNS & writes valid `.pcap` with zero root; synthetic HID click updates accessibility tree JSON. |
| **Parallel Isolation** | All (`Phase 7`) | Run `5` concurrent instances via `sylix run-batch`; kill/crash instance `#3` intentionally — instances `#1, #2, #4, #5` complete with exit `0` and matching deterministic snapshot hashes. |

## 5. Audit Reconciliation Addendum (`Decision_MCP` Batches 1–23)
- **Additional Mandatory Test Vectors:**
  - **Memory Ordering Litmus (`S03`):** `Dekker`, `SB` (Store Buffering), `LB` (Load Buffering), and `IRIW` pass under strict `TSO↔Weak` lowering; nested signal delivery + `SA_RESTART` + `sigaltstack` overflow recovery pass.
  - **SQLite Lock Verification (`S24`):** Rollback-journal (`PENDING`/`RESERVED`/`SHARED`/`EXCLUSIVE`) and `WAL` (`-shm`) suites pass across all 4 lock modes (`PosixFcntl`, `PosixOfd`, `BsdFlock`, `WindowsRange`).
  - **Windows & Darwin Exception Chains:** `VEH → SEH → finally → VCH` (including unmapped `RSP` guard) and Darwin `EXC_BAD_ACCESS` + `arm_thread_state64_t` restore pass end-to-end.
  - **Concurrency Stress:** `futex_waitv`, `NtSyncArbiter` (`waitAll=true` + `WAIT_ABANDONED`), `epoll`, and `kqueue` pass zero-deadlock and zero-wakeup-loss stress runs.
  - **GPU Headless Determinism (`S25`/`S26`):** `SPIR-V` malformed-input rejection, `VK_ERROR_DEVICE_LOST` cleanup, and `llvmpipe` golden-image RMSE/PSNR diff check pass cleanly.
- **CLI & Schema Clarification:** `--gpu=auto|hardware|software|none`, `--net`, `--seed`, `--timeout`, `--mem-limit`, `--vcpu`, and `--json` flags emit versioned `schema_version` JSON with host path/secret redaction and ANSI escape sanitization.
- **Safe Lock-Free `FlightSlot` & Panic-Hook Exit `50`:**
  - `sylix-flight` stays `#![forbid(unsafe_code)]` by storing ring slots as **`#[repr(C, align(64))] struct FlightSlot([AtomicU64; 8]);`** (explicit `align(64)` prevents 8-byte-only alignment & false sharing; `Release` write on `seq` / `Acquire` read on consumer detects torn reads).
  - Workspace `[profile.release]` uses `panic = "unwind"` + `overflow-checks = true`; `sylix-cli` installs a panic hook guarded by an `AtomicBool` re-entry flag that redacts host paths/secrets, flushes `FlightRecorder`, and exits `50`.
