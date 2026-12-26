#![forbid(unsafe_code)]
//! Layer 3 Linux guest OS personality, syscall dispatcher, `errno` table, and process tree (`S26`, `S31`, `docs/03 §2`).

pub use sylix_dbt::MAX_BLOCK_INSNS;
pub use sylix_gpu_vk::GpuMode;
pub use sylix_hal::{CanonicalErr, PageSize};
pub use sylix_loader::PersonalityId;
pub use sylix_vhw::{ChaCha20Rng, FuelWatchdog, VirtualClock};
pub use sylix_vm::ExitReason;
pub use sylix_vnet::NetMode;

/// Linux personality identifier.
pub const PERSONALITY: PersonalityId = PersonalityId::Linux;

/// Core Linux `x86_64` syscall numbers (`docs/03 §2`, `§6`).
pub mod sys {
    pub const READ: u64 = 0;
    pub const WRITE: u64 = 1;
    pub const CLOSE: u64 = 3;
    pub const GETPID: u64 = 39;
    pub const PRCTL: u64 = 157;
    pub const CLOCK_GETTIME: u64 = 228;
    pub const EXIT_GROUP: u64 = 231;
    pub const GETRANDOM: u64 = 318;
    pub const STATX: u64 = 332;
    pub const FUTEX_WAITV: u64 = 449;
}

/// Maps canonical errors to Linux `errno` values (`docs/03 §6`).
#[must_use]
pub const fn map_errno(err: CanonicalErr) -> i32 {
    match err {
        CanonicalErr::Perm => 1,
        CanonicalErr::NoEnt => 2,
        CanonicalErr::Intr => 4,
        CanonicalErr::Io => 5,
        CanonicalErr::Again => 11,
        CanonicalErr::NoMem => 12,
        CanonicalErr::Acces => 13,
        CanonicalErr::Fault => 14,
        CanonicalErr::Exist => 17,
        CanonicalErr::Inval => 22,
        CanonicalErr::NoSys => 38,
        CanonicalErr::TimedOut => 110,
    }
}

/// Result of dispatching a single Linux guest syscall.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyscallOutcome {
    Continue(i64),
    Exit(i32),
    MissingSyscall(u64),
    FuelExhausted,
}

/// Minimal sandboxed Linux syscall runtime backing deterministic Phase 2 execution.
pub struct LinuxSandbox {
    pub instance_id: String,
    pub pid: u32,
    pub clock: VirtualClock,
    pub rng: ChaCha20Rng,
    pub watchdog: FuelWatchdog,
    pub stdout: Vec<u8>,
}

impl LinuxSandbox {
    #[must_use]
    pub fn new(instance_id: impl Into<String>, seed: u64, fuel: u64, fixed_clock: bool) -> Self {
        Self {
            instance_id: instance_id.into(),
            pid: 1000,
            clock: VirtualClock::new(1_700_000_000_000_000_000, fixed_clock),
            rng: ChaCha20Rng::from_seed(seed),
            watchdog: FuelWatchdog::new(fuel),
            stdout: Vec::new(),
        }
    }

    /// Dispatches a single syscall inside this sandbox instance (`S12`, `S14`, `S31`).
    pub fn dispatch(&mut self, num: u64, arg0: u64, payload: &[u8]) -> SyscallOutcome {
        if !self.watchdog.consume(1) {
            return SyscallOutcome::FuelExhausted;
        }
        self.clock.advance(100);
        match num {
            sys::WRITE if arg0 == 1 || arg0 == 2 => {
                self.stdout.extend_from_slice(payload);
                SyscallOutcome::Continue(payload.len() as i64)
            }
            sys::GETPID => SyscallOutcome::Continue(i64::from(self.pid)),
            sys::CLOCK_GETTIME => SyscallOutcome::Continue(self.clock.now_ns() as i64),
            sys::GETRANDOM => SyscallOutcome::Continue(self.rng.next_u64() as i64),
            sys::CLOSE => SyscallOutcome::Continue(0),
            sys::EXIT_GROUP => SyscallOutcome::Exit(arg0 as i32),
            other => SyscallOutcome::MissingSyscall(other),
        }
    }
}

/// Parses a POSIX `#!` shebang header for same-instance child execution (`S26`).
#[must_use]
pub fn parse_shebang(content: &[u8]) -> Option<(String, Option<String>)> {
    let line_end = content
        .iter()
        .position(|&b| b == b'\n')
        .unwrap_or(content.len());
    let first = core::str::from_utf8(&content[..line_end]).ok()?;
    let rest = first.strip_prefix("#!")?.trim();
    if rest.is_empty() {
        return None;
    }
    let mut parts = rest.split_whitespace();
    let interp = parts.next()?.to_string();
    let arg = parts.next().map(ToString::to_string);
    Some((interp, arg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_eagain_is_11() {
        assert_eq!(map_errno(CanonicalErr::Again), 11);
        assert_eq!(map_errno(CanonicalErr::NoSys), 38);
    }

    #[test]
    fn sandbox_executes_syscalls_and_flags_missing() {
        let mut sb = LinuxSandbox::new("demo_linux", 42, 10, true);
        assert_eq!(
            sb.dispatch(sys::GETPID, 0, &[]),
            SyscallOutcome::Continue(1000)
        );
        assert_eq!(
            sb.dispatch(sys::WRITE, 1, b"hello sylix\n"),
            SyscallOutcome::Continue(12)
        );
        assert_eq!(sb.stdout, b"hello sylix\n");
        assert_eq!(
            sb.dispatch(9999, 0, &[]),
            SyscallOutcome::MissingSyscall(9999)
        );
        assert_eq!(
            sb.dispatch(sys::EXIT_GROUP, 0, &[]),
            SyscallOutcome::Exit(0)
        );
    }

    #[test]
    fn shebang_parsing_preserves_interpreter_and_arg() {
        assert_eq!(
            parse_shebang(b"#!/usr/bin/env python3\nprint('hi')"),
            Some(("/usr/bin/env".to_string(), Some("python3".to_string())))
        );
        assert_eq!(parse_shebang(b"\x7FELF"), None);
    }
}
