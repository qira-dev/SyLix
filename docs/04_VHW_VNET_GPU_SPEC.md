# 04 — `sylix-vhw`, `sylix-vnet` & `sylix-gpu-vk` Deep Technical Specification

- **Parent Authority:** `../BLUEPRINT.md` (`v1.0.0-blueprint`)
- **Specs Owned:** `S04`, `S05`, `S08` (shadow bitmask), `S11`, `S12`, `S14` (keychain), `S24`, `S26` (`llvmpipe`), `S28`, `S31` (`UTC`/`C.UTF-8`), `S32`

---

## 1. `sylix-vhw` — Virtual Hardware, VFS, CoW Snapshots & Locks

### 1.1 Dual Page-Size Shadow Bitmask (`S08`)
When running a `4 KB` guest on a `16 KB` host (e.g., `x86_64` guest on Apple Silicon):
- Each physical `16 KB` host page has a **4-bit permission array** (`[PagePerm; 4]`) inside `SubPageTable`.
- Effective host `mprotect` permission = **union** of the 4 sub-page permissions (`read`/`write`/`exec` allowed if ANY sub-page allows it).
- Faults inside a sub-page that denies the attempted access are trapped via write-protect/guard emulation and verified against the exact `4 KB` sub-page entry before delivering `SIGSEGV` or executing `SMC` invalidation (`S07`).

### 1.2 Atomic `blake3` CoW Snapshot Format (`S32`)
On-disk layout per instance:
```text
<sylix_home>/instances/<instance_id>/
├── instance.toml           # personality, arch, page_size, seed, quotas
├── objects/<aa>/<blake3>   # immutable content-addressed 64 KiB chunks
├── snapshots/<name>.snap   # atomic JSON/binary manifest referencing root tree hash
└── overlay/                # copy-on-write dirty chunk delta
```
**Strict Atomic Commit Protocol (Power-Loss Safe):**
1. Write all dirty `64 KiB` chunks into `objects/<aa>/<hash>.tmp.<pid>`.
2. Compute `blake3` over each chunk; verify hash matches filename.
3. `fsync()` each chunk file, then atomic `rename()` to final path (if already exists, skip duplicate — zero disk bloat across 5 parallel instances!).
4. Serialize snapshot manifest to `snapshots/<name>.snap.tmp.<pid>`.
5. `fsync()` manifest temp file → atomic `rename()` to `snapshots/<name>.snap` → `fsync()` parent `snapshots/` directory.
6. A crash at ANY step leaves the previous snapshot **100% byte-identical and verifiable**.

### 1.3 Unicode-Normalized & Case-Aware VFS (`S24`)
Every VFS path lookup passes through a canonical normalizer:
1. Convert separators (`\` → `/` for Windows guests).
2. Check Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, case-insensitive, with or without extension) inside `Windows` personality and route to virtual null/console devices.
3. Normalize lookup key according to personality policy:
   - **`Linux` / `Android`:** byte-exact, **case-sensitive**, NFC preferred on creation.
   - **`macOS` / `iOS`:** **normalization-insensitive (`NFC ↔ NFD` canonical lookup)**, case-insensitive by default (case-sensitive toggle supported).
   - **`Windows`:** **case-insensitive (`Unicode` case-fold)**, **case-preserving**, NFC stored.
4. Eliminates silent `FileNotFoundError` bugs for Bengali, Hangul, German umlauts, and mixed HFS+/APFS/SMB paths.

### 1.4 Internal Per-Personality File Lock Table (`S28`)
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockKind {
    PosixFcntl,     // Bound to (Pid, Inode) — closing ANY fd on inode drops ALL locks!
    PosixOfd,       // Bound to OpenFileDescription — survives dup/fork, ignores unrelated close
    BsdFlock,       // Whole-file, bound to OpenFileDescription
    WindowsRange,   // Mandatory byte-range + share-access (read/write/delete)
}
```
- **SQLite / Chrome / Git safety:**
  - `PosixFcntl` deliberately tracks locks keyed by `(pid, inode_id)` so closing a second `fd` faithfully reproduces POSIX record-lock release.
  - `PosixOfd` and `BsdFlock` key by `open_file_desc_id` (ref-counted across `dup`/`fork`).
  - `WindowsRange` enforces **mandatory** range checks on every `read`/`write` AND blocks write/delete opens on any currently mapped executable image.

### 1.5 Deterministic Clock, RNG, Locale & `TZDB` (`S12`, `S31`)
- **Virtual Clock:** Monotonic nanosecond counter (`vnow_ns`), advanced deterministically by executed instruction fuel or controlled tick steps when `--clock fixed` is passed. Feeds `clock_gettime`, `gettimeofday`, `TSC`/`CNTVCT`, `mach_absolute_time`, and Windows `KUSER_SHARED_DATA`.
- **Deterministic RNG:** `ChaCha20` PRNG seeded from `instance.toml`'s `rng_seed` (feeds `getrandom`, `/dev/urandom`, `SecRandomCopyBytes`, `BCryptGenRandom`).
- **Locale & Timezone:** Default **`TZ=UTC`** (bundled minimal `TZDB` blob) and **`LC_ALL=C.UTF-8`** inside every instance (`.` decimal separator guaranteed). CLI `--tz` / `--locale` explicitly overrides.

### 1.6 Virtual HID, Accessibility Tree, Audio Sink & Keychain (`S11`, `S12`, `S14`)
- **Virtual HID Queue:** Lock-free ring carrying `TouchDown/Move/Up(id, x, y)`, `MouseMove/Button/Wheel`, `KeyDown/Up(scancode)`, `TextInput(utf8)`.
- **Accessibility Tree Export (`sylix inspect-ui`):** Normalized JSON node tree (`role`, `label`, `bounds: [x,y,w,h]`, `enabled`, `focused`, `children`) bridged from Linux `AT-SPI`, Windows `UIA`, Android `AccessibilityNodeInfo`, and Apple `AXUIElement`.
- **Headless Audio Sink:** Pull-based PCM ring buffer (`48 kHz`, stereo `f32`) drained on virtual clock ticks — zero host sound card required, zero app freeze.
- **Virtual Keychain:** Per-instance encrypted-at-rest flat vault (`blake3` keyed / `XChaCha20-Poly1305`) backing `Keychain Services`, Windows `DPAPI`/`Credential Manager`, Android `KeyStore` (software fallback — never claims hardware `StrongBox`), and Linux `Secret Service`.

---

## 2. `sylix-vnet` — Pure-Rust Rootless User-Space Network (`S05`)
- **Zero `root`/`sudo`/`CAP_NET_ADMIN`** on all 3 host OSes.
- Implemented over a shared-memory virtual Ethernet/IP ring buffer using a pure-Rust TCP/UDP/ICMP/DNS state machine.
- **Built-in Testing Controls (per instance):**
  - `--net offline` — instant link-down / `ENETUNREACH`.
  - `--net loopback` — isolated loopback only (no external host traffic).
  - `--net loss:<0..100>` — deterministic packet drop using instance RNG seed.
  - `--net latency:<ms>` — virtual-clock delayed packet queue.
  - `--pcap <path>` — writes standard `.pcap` packet capture without host sniffers.

---

## 3. `sylix-gpu-vk` — Unified `SPIR-V → Vulkan` Headless Pipeline (`S04`, `S26`)
- **Single Low-Level Target:** `Vulkan 1.2+` via pure-Rust `ash` bindings.
- **Guest API Frontends (lowering to `SPIR-V`):**
  - `Vulkan` (Linux/Android) → direct command-buffer passthrough.
  - `OpenGL ES 3.x` (Android/Linux) → GLSL → `SPIR-V` → `Vulkan`.
  - `DirectX 12` (Windows) → `DXIL` → `SPIR-V` → `Vulkan`.
  - `Metal` (macOS/iOS) → `MSL`/AIR → `SPIR-V` → `Vulkan`.
- **Persistent On-Disk Shader Cache:** Keyed by `blake3(shader_bytecode + pipeline_state)` inside `<sylix_home>/shader_cache/` to eliminate compilation stutter across test runs.
- **Zero-Copy Headless Frame Ring:** Swapchain targets linear host-visible / `DMA-BUF` ring buffer (3 frames deep). Zero X11/Wayland/DWM dependency required. Frames export directly as PNG/raw RGBA for automated visual diffs.
- **Automatic `llvmpipe` Fallback (`S26`):** If no hardware Vulkan ICD is detected at `sylix doctor` / startup, `sylix-gpu-vk` selects Mesa `llvmpipe` CPU Vulkan ICD automatically and logs `gpu_backend: "llvmpipe_software"`.

## 4. Audit Reconciliation Addendum (`Decision_MCP` Batches 1–23)
- **Memory-Safety Mandate:** Both `sylix-vhw` **and** `sylix-vnet` enforce `#![forbid(unsafe_code)]` across their entire crates with zero exceptions.
- **Atomic Snapshot Rename & VFS Error Codes:**
  - POSIX commits use `renameat2`/`rename`; Windows commits explicitly use **`MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`**.
  - Explicit structured error codes defined for VFS quota exceeded (`ENOSPC` / `STATUS_DISK_FULL`), snapshot integrity failure (`blake3` digest/length mismatch), and blocking file-lock deadlock (`EDEADLK`).
  - Timestamp granularity accounts for `1 ns` (Linux/APFS) vs `100 ns` (Windows `FILETIME`).
  - Lock hierarchy enforced: `inode_table → inode_lock → wait_queue` (never hold global mutex across blocking sleeps).
- **Host Fingerprint Isolation (Zero Leakage):**
  - Darwin `IOKit` serial/UUID, Android `Build.*`/`ro.serialno`/`ANDROID_ID`, Windows `MachineGuid`/`VolumeSerialNumber`, host NIC MAC, and GPU vendor strings return deterministic virtualized per-instance values.
- **`sylix-vnet` Containment:**
  - Offline/air-gapped by default; UDP multicast/broadcast remains strictly contained inside per-instance virtual loopback (zero physical host LAN leak).
- **`sylix-gpu-vk` Boundaries:**
  - Metal `AIR` bitcode and `DX12` `DXIL`/`DXBC` features unsupported by pure-Rust `SPIR-V` lowering return explicit structured errors (zero runtime `dxc`/`spirv-cross`/`MoltenVK` binaries).
  - **Zero C Shader Compilers:** `shaderc-sys` and `glslang-sys` are explicitly forbidden; `GLSL`/`WGSL`/`SPIR-V` parsing uses pure-Rust crates only.
  - **Missing `llvmpipe` Behavior Matrix:** `--gpu=auto` degrades cleanly to `--gpu=none` with warning JSON for CLI apps (structured error if guest explicitly demands GPU); `--gpu=software` fails fast if system `libvulkan_lvp.so` is absent; `--gpu=hardware` fails fast if no hardware Vulkan `1.2+` ICD exists.
  - **Pure-Rust Codec Boundary (`S12`):** Zero `ffmpeg`/`libavcodec`/media `*-sys` wrappers; headless PCM ring-buffer null sink locked to virtual clock + explicit `UNSUPPORTED_CODEC` JSON for compressed video/audio codecs.
  - Pipeline caches stay strictly per-instance with `blake3` checksum headers; `NaN`/`Inf` clamp deterministically prior to `8-bit UNORM` PNG write.
  - Sub-page guard granularity honors `PageSize::P4K`, `P16K`, and `P64K` cleanly.
