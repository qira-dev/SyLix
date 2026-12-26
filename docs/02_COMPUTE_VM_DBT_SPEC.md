# 02 — `sylix-vm` & `sylix-dbt` Deep Technical Specification

- **Parent Authority:** `../BLUEPRINT.md` (`v1.0.0-blueprint`)
- **Specs Owned:** `S02`, `S03`, `S07`, `S09` (DBT unwind), `S16`, `S17`, `S18`, `S20`, `S21`

---

## 1. Tiered Execution Dispatch Rule (`S02`)

```text
if guest_arch == host_arch && host_has_hypervisor():
    use sylix-vm (EPT / NPT / Stage-2 native hardware virtualization)
else:
    use sylix-dbt (Two-phase Cold Template -> Hot IR dynamic binary translator)
```

| Backend | Host API | Page Tables | Expected Overhead |
| :--- | :--- | :--- | :--- |
| **Linux VM** | `/dev/kvm` (`KVM_CREATE_VM`, `KVM_RUN`) | Intel `EPT` / AMD `NPT` / ARM `Stage-2` | `~1.02–1.08×` |
| **Windows VM** | `WinHvPlatform.dll` (`WHvCreatePartition`, `WHvRunVirtualProcessor`) | `EPT` / `NPT` | `~1.03–1.10×` |
| **macOS VM** | `Hypervisor.framework` (`hv_vm_create`, `hv_vcpu_run`) | `Stage-2` / `EPT` | `~1.02–1.08×` |
| **Cross-ISA DBT** | `sylix-dbt` over `sylix-hal` dual-mapped `W^X` | Software TLB (direct-mapped `4096` entries) | `~1.3–2.5×` best-case |

- **Guard Pages:** Every guest stack, heap arena, and VM RAM boundary is bracketed by `PROT_NONE` guard pages.
- **Fuel Budget (`S14`):** `run(fuel_budget: u64)` decrements an atomic/register block counter at every loop backedge and indirect branch; hitting `0` returns `ExitReason::FuelExhausted` (CLI exit code `30`).

---

## 2. `sylix-dbt` Guest Thread State (`#[repr(C, align(64))]`)

Exact unified state structure shared between Rust and `global_asm!` stubs (offset-locked, zero padding drift):

```rust
#[repr(C, align(64))]
pub struct GuestCpuState {
    // General-purpose registers (unified 32 slots; x86_64 uses 0..15, ARM64 uses 0..31)
    pub gpr: [u64; 32],        // offset 0x000
    pub ip: u64,               // offset 0x100 (RIP / PC)
    pub sp: u64,               // offset 0x108 (RSP / SP)
    pub flags: u64,            // offset 0x110 (RFLAGS / NZCV)
    pub _pad_pre_vec: u64,     // offset 0x118 (keeps `vec` 32-byte / 16-byte aligned at 0x120)
    // Vector / SIMD registers (pinned directly to host XMM/YMM or V0..V31)
    pub vec: [[u64; 4]; 32],   // offset 0x120 (up to 256-bit per reg; ZMM tail spilled only if used)
    // x87 80-bit FPU state (S16)
    pub x87_stack: [[u8; 10]; 8], // offset 0x520 (8x 80-bit extended floats)
    pub x87_tag: u16,             // offset 0x570
    pub x87_sw: u16,              // offset 0x572 (TOP bits 11..13)
    pub x87_cw: u16,              // offset 0x574 (rounding/precision control)
    pub _pad0: u16,
    pub x87_fip: u64,             // offset 0x578 (last FPU instruction RIP — S16 anti-tamper)
    pub x87_fdp: u64,             // offset 0x580 (last FPU data pointer)
    // Hardware debug registers (S17)
    pub dr: [u64; 8],             // offset 0x588 (DR0..DR7 virtualized)
    // TLS & exception state (S25, S30)
    pub guest_tls: u64,           // offset 0x5C8 (FS/GS base or TPIDR_EL0)
    pub host_tls: u64,            // offset 0x5D0
    pub fuel_remaining: u64,      // offset 0x5D8
    pub fpcr: u32,                // offset 0x5E0 (ARM64 FPCR / x86 MXCSR)
    pub fpsr: u32,                // offset 0x5E4
}
```

---

## 3. Two-Phase Cold / Hot Compilation Pipeline (`S21`)

1. **Cold Phase (Instant Startup):**
   - Decodes a single basic block starting at `guest_ip` (max `64` instructions or until branch/syscall/faulting op).
   - Emits straight-line machine code directly into the `RW` view of `WxPair` using pre-verified emitter templates.
   - Inserts a `hot_counter += 1` increment at block entry.
   - **Cache Lookup:** Direct-mapped `L1` table (`guest_ip >> 2 & 0xFFFF`) → `rx_ptr` inside `global_asm!` dispatcher; never returns to Rust on cache hit.
2. **Hot Phase (Threshold = `100` executions, or `2` hits on a tight loop backedge):**
   - Re-decodes block into typed **SSA `SylixIr`**.
   - Runs 4 deterministic passes:
     1. **`EFlags` / `NZCV` Dead-Flag Elimination** (`S18`) — strips redundant flag calculations whose bits are overwritten before being read.
     2. **Static `x87` Stack Promotion** (`S16`) — resolves relative `ST(i)` pushes/pops inside a block into fixed host FP registers.
     3. **Direct Block Chaining** (`S02`) — patches static direct branches (`JMP`/`B`/`CALL`/`BL`) to jump directly from one translated block's `rx_ptr` to the next without hitting the lookup table.
     4. **Register Allocation & SIMD Pinning** — pins `ARM64 v0–v15` ↔ `x86_64 xmm0–xmm15` directly with zero spill on hot paths.

---

## 4. Mandatory `SylixIr` Precision Opcodes (`S16`, `S18`, `S20`)

| Spec | Mandatory IR Requirement | Exact Lowering Rule |
| :--- | :--- | :--- |
| **`S16` (`x87` + `FIP`)** | `F80Add`, `F80Mul`, `F80Div`, `F80SinCos`, `F80Prem`, `SetFip(guest_ip)` | 80-bit IEEE-754 extended soft-float (or proven-exact 64-bit fast-path only when precision control == 53-bit). Updates `x87_fip = guest_ip` before every FPU op when `FIP` tracking is active. |
| **`S18` (`EFlags`)** | Explicit bitmask flags: `CF`, `PF`, `AF`, `ZF`, `SF`, `OF` | Liveness bitmask tracked per basic block exit. `PF` (even parity of low byte) and `AF` (nibble carry) MUST be preserved whenever live across a block boundary. |
| **`S18` (`128-bit div`)** | `UDiv128`, `SDiv128` | Inline shift-subtract / Knuth-style lowering sequence on `ARM64` (never assumes a native 128-bit divide instruction). |
| **`S18` (`SHA256`)** | `Sha256Msg1`, `Sha256Msg2`, `Sha256Rnd` | Explicitly reconciles `x86 SHA-NI` (**2 rounds**) vs `ARM64 Crypto` (**4 rounds**) via peephole pairing to avoid throwing away half the work. |
| **`S20` (Unaligned)** | `LoadUnaligned`, `StoreUnaligned`, `AtomicUnaligned` | On `ARM64`, emits split/byte-safe loads for known unaligned hot accesses; rare unaligned atomics trap cleanly into a locked software emulation handler (zero fatal `SIGBUS`). |

---

## 5. Self-Modifying Code (`SMC`) Protocol (`S07`)

1. Whenever a block covering `[guest_start, guest_end)` is installed into the translation cache, its owning **virtual guest page(s)** are registered in `CodePageTable` and marked **read-only (`PROT_READ` / `PAGE_READONLY`)** via `sylix-hal` (respecting `S08` sub-page shadow bitmask when running `4 KB` guests on `16 KB` hosts).
2. If the guest writes to any write-protected code page:
   - Trap enters `sylix-asm` async-signal-safe handler on `sigaltstack` (`S30`).
   - Marks page `DIRTY_CODE` in atomic bitmap, unprotects page so the write completes, records event in `sylix-flight`.
   - Before the next execution of any block overlapping that page, invalidates ONLY the overlapping blocks, unchains incoming Direct Block Chaining edges, and flushes instruction cache (`dc cvau`/`ic ivau` on `ARM64`).
3. Explicit guest `icache` maintenance instructions (`dc cvau`, `ic ivau`, `isb`) hook directly into the same invalidation routine.

---

## 6. Virtual Debug Registers (`DR0–DR7`) (`S17`)
- Guest reads/writes to `DR0`–`DR3` (breakpoint addresses), `DR6` (status), and `DR7` (enable/type/length) never touch host hardware debug registers directly.
- When `DR7` enables any address slot:
  - **Execution breakpoint:** marks target block with a `DebugTrapCheck(ip)` prefix.
  - **Read/Write watchpoint:** marks target page write-protected / read-trapped and compares exact fault byte offset against `[DRi, DRi + len)`.
  - On match: updates `DR6`, restores exact checkpoint, delivers guest debug exception (`#DB` / `EXCEPTION_SINGLE_STEP` / `SIGTRAP`).

---

## 7. Precise Fault / Deopt Checkpoint Map (`S21`)
- Every translated block stores a compact **`CheckpointEntry` table** keyed by `host_pc_offset`:
  ```rust
  #[repr(C)]
  pub struct CheckpointEntry {
      pub host_offset: u32,
      pub guest_ip: u64,
      pub live_reg_map: u64, // maps guest gpr slots -> host regs or GuestCpuState offsets
      pub flags_valid: u8,
      pub _pad: [u8; 7],
  }
  ```
- Guaranteed checkpoint emitted **immediately before every memory store, branch, division, and syscall**.
- On `SIGSEGV`, `SIGFPE`, `SIGILL`, or `VEH` mid-block:
  1. Binary-search `host_pc - block_rx_base` in `CheckpointEntry`.
  2. Materialize exact `guest_ip`, `guest_sp`, `flags`, and live registers back into `GuestCpuState`.
  3. Deliver exact guest signal/exception using the `OSPersonality` unwind bridge (`S09`).

## 5. Audit Reconciliation Addendum (`Decision_MCP` Batches 1–23)
- **Rounding, Denormals & SIMD Precision:**
  - **`MXCSR.RC` vs `ARM64 FPCR.RMode`:** Bit order differs (`RN=00, RD=01, RU=10, RZ=11` on x86 vs `RN=00, RP=01, RM=10, RZ=11` on ARM64) — translator swaps `01 ↔ 10` explicitly.
  - **`FTZ ≠ DAZ` Guard:** `ARM64 FPCR.FZ` combines output-flush and input-denormal-zero; mixed x86 `FTZ != DAZ` modes invoke an explicit software guard.
  - **`PSHUFB` vs `ARM64 TBL`:** Bit-7 mask clears byte to `0x00` on x86; translator masks/tests bit 7 explicitly so indices `>= 128` never wrap modulo table length.
  - **`BMI1` / `BMI2`:** `BEXTR`/`BLSI`/`BLSR`/`BLSMSK` follow Intel SDM `CF/ZF/SF/OF` flags verbatim; `PDEP`/`PEXT` use SWAR/lookup fast fallback (no slow bit-by-bit loop) on hosts lacking native `BMI2`.
  - **`SSE4.2 CRC32`:** Maps to `ARM64` **`CRC32C`** polynomial (`0x1EDC6F41`), never IEEE `CRC32`.
  - **`FJCVTZS` / `FRECPE` / `FRSQRTE`:** `FJCVTZS` wraps modulo `2^32` and sets `NZCV.Z` per ARMv8.3-A; reciprocal estimates enforce documented reference accuracy bounds.
- **Memory Ordering, Atomics & SMC:**
  - Strict `TSO`-on-`ARM64` lowers `lock`-prefixed ALU ops (`add`/`sub`/`and`/`or`/`xor`/`btc`/`bts`/`btr`/`xadd`) with full `seq_cst` barriers (`dmb ish` / LSE `casal`/`ldaddal`).
  - `rep movsb`/`stosb` emits explicit per-element barrier ordering when crossing memory barriers.
  - **Split-Lock Atomics:** Cross-64B-cache-line atomics acquire a hashed mutex table ordered by ascending bucket index on `ARM64`.
  - `CLFLUSH`/`CLFLUSHOPT`/`CLWB` trigger SMC/icache invalidation hooks when targeting translated code pages; guest `mprotect(PROT_NONE)` on an active JIT page immediately drops L1/L2 cache entries and traps via checkpoint.
  - `fork()` resets/invalidates translated blocks cleanly so child processes never execute stale parent dirty SMC pages.
- **Block Cache, Fuel, Determinism & Checkpoints:**
  - **L1 Cache Lookup:** Uses byte-granularity hash + **mandatory 64-bit tag check** (replaces `guest_ip >> 2 & 0xFFFF`).
  - **Fuel Placement:** Decremented per block with hard cap `max_block_insns = 64` so unrolled straight-line blocks cannot hang.
  - **Deterministic Multi-Thread Replay:** Requires explicit cooperative single-core virtual scheduling with deterministic wakeup tie-breaking (default multi-core mode is non-deterministic).
  - **`CheckpointEntry` Safety:** Binary search guards `0`-length and `1`-entry slices without underflow; hot-loop unrolling retains pre-store checkpoints before every memory store.
- **Breakpoints:** `x86_64` `INT3` (`0xCC`) delivers guest `#BP` (`SIGTRAP`) with `RIP` pointing immediately after `0xCC`.
  - **Litmus Verification:** `S03` test suite explicitly includes `Dekker`, `SB` (Store Buffering), `LB` (Load Buffering), and `IRIW` (Independent Reads of Independent Writes).
  - **Vector Extensions (`SVE`/`SME`):** Baseline guest profile advertises fixed `128-bit` `NEON`; `SVE`/`SVE2`/`SME` are masked out of `AT_HWCAP`/`AT_HWCAP2` and raise clean `SIGILL` unless explicitly enabled by an implemented feature bit.
