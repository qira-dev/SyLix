#![forbid(unsafe_code)]
//! SyLix headless CLI binary (`Phase 0`: live `sylix doctor` + fixed exit codes + panic hook).

use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};

use sylix_hal::probe_host;

/// Fixed immutable process exit codes (`AGENTS.md §6`, `BLUEPRINT.md §6`).
pub const EXIT_OK: u8 = 0;
pub const EXIT_GUEST_NONZERO: u8 = 10;
pub const EXIT_MISSING_API: u8 = 20;
pub const EXIT_FUEL_EXHAUSTED: u8 = 30;
pub const EXIT_CRYPTO_WALL: u8 = 40;
pub const EXIT_INTERNAL_ERROR: u8 = 50;

static PANIC_IN_PROGRESS: AtomicBool = AtomicBool::new(false);

fn install_panic_hook() {
    std::panic::set_hook(Box::new(|_info| {
        if PANIC_IN_PROGRESS
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            std::process::exit(EXIT_INTERNAL_ERROR as i32);
        }
        eprintln!(
            "{{\"schema_version\":1,\"exit_code\":50,\"status\":\"internal_error\",\"note\":\"engine invariant failure\"}}"
        );
        std::process::exit(EXIT_INTERNAL_ERROR as i32);
    }));
}

fn print_usage() {
    println!("SyLix 0.1.0 — Headless Multi-OS Micro-Execution Engine (Phase 0)");
    println!();
    println!("Usage:");
    println!("  sylix doctor [--json]    Probe real host capabilities");
    println!("  sylix --version          Print version");
    println!("  sylix --help             Show this help message");
}

fn run_doctor(json: bool) -> u8 {
    let caps = probe_host();
    if json {
        println!("{}", caps.to_json());
    } else {
        println!("SyLix Host Probe (schema v{})", caps.schema_version);
        println!("  host_os:         {}", caps.host_os);
        println!("  host_arch:       {}", caps.host_arch);
        println!("  host_page_size:  {} bytes", caps.host_page_size);
        println!("  cpu_cores:       {}", caps.cpu_cores);
        println!("  ram_total_bytes: {}", caps.ram_total_bytes);
        println!("  hypervisor:      {}", caps.hypervisor.as_str());
        println!("  userfaultfd:     {}", caps.userfaultfd.as_str());
        println!("  ntsync:          {}", caps.ntsync.as_str());
        println!("  vulkan_backend:  {}", caps.vulkan_backend.as_str());
    }
    EXIT_OK
}

fn main() -> ExitCode {
    install_panic_hook();

    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(String::as_str) {
        Some("doctor") => {
            let json = args.iter().skip(1).any(|a| a == "--json");
            let unknown = args.iter().skip(1).find(|a| a.as_str() != "--json");
            if let Some(flag) = unknown {
                eprintln!("Unknown option for `sylix doctor`: {flag}");
                EXIT_INTERNAL_ERROR
            } else {
                run_doctor(json)
            }
        }
        Some("--version" | "-V" | "version") => {
            println!("sylix 0.1.0");
            EXIT_OK
        }
        Some("--help" | "-h" | "help") | None => {
            print_usage();
            EXIT_OK
        }
        Some(cmd) => {
            eprintln!(
                "Command `{cmd}` is not yet implemented in Phase 0 (only `doctor`, `--version`, `--help`)."
            );
            EXIT_MISSING_API
        }
    };

    ExitCode::from(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_are_locked() {
        assert_eq!(EXIT_OK, 0);
        assert_eq!(EXIT_GUEST_NONZERO, 10);
        assert_eq!(EXIT_MISSING_API, 20);
        assert_eq!(EXIT_FUEL_EXHAUSTED, 30);
        assert_eq!(EXIT_CRYPTO_WALL, 40);
        assert_eq!(EXIT_INTERNAL_ERROR, 50);
    }

    #[test]
    fn workspace_crates_link_cleanly() {
        assert_eq!(
            sylix_os_linux::map_errno(sylix_hal::CanonicalErr::Again),
            11
        );
        assert_eq!(
            sylix_os_windows::map_win32_error(sylix_hal::CanonicalErr::NoEnt),
            2
        );
        assert_eq!(
            sylix_os_android::map_errno(sylix_hal::CanonicalErr::Again),
            11
        );
        assert_eq!(
            sylix_os_darwin::map_errno(sylix_hal::CanonicalErr::Again),
            35
        );
        assert_eq!(core::mem::size_of::<sylix_flight::FlightEvent>(), 64);
        assert_eq!(core::mem::size_of::<sylix_asm::ShadowFrame>(), 32);
    }
}
