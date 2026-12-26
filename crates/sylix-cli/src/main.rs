#![forbid(unsafe_code)]
//! SyLix headless CLI binary (`doctor`, `inspect`, `install`, `run`, `snap`, `trace`, `verify`).
//! Note: Routes `ELF64`/`Linux`/`Android`, `PE32`/`PE32+`/`Windows`, and `Mach-O 64`/`Darwin`
//! cleanly through Layer 3 OS personalities with structured JSON diagnostics.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};

use sylix_flight::{EventKind, FlightRecorder};
use sylix_hal::probe_host;
use sylix_loader::{BinaryFormat, FairPlayStatus, inspect_bytes};
use sylix_os_android::{SoAlignment, check_so_alignment};
use sylix_os_darwin::{AppBundleMetadata, DarwinResult, DarwinSandbox, PacConfig};
use sylix_os_linux::{LinuxSandbox, SyscallOutcome, sys};
use sylix_os_windows::{SyncBackend, parse_pe};
use sylix_vhw::SnapshotStore;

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

fn sylix_home() -> PathBuf {
    if let Ok(custom) = std::env::var("SYLIX_HOME") {
        return PathBuf::from(custom);
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".sylix");
    }
    std::env::temp_dir().join("sylix")
}

fn instance_dir(id: &str) -> PathBuf {
    sylix_home().join("instances").join(id)
}

fn print_usage() {
    println!("SyLix 0.1.0 — Headless Multi-OS Micro-Execution Engine");
    println!();
    println!("Usage:");
    println!("  sylix doctor [--json]");
    println!("  sylix inspect <artifact> [--json]");
    println!("  sylix install <artifact> --instance <id> [--json]");
    println!("  sylix run <instance> [--fuel <n>] [--clock fixed|host] [--json]");
    println!("  sylix snap create|verify|restore <instance> <name> [--json]");
    println!("  sylix trace <instance> [--json]");
    println!("  sylix verify <instance> [--json]");
    println!("  sylix --version | --help");
}

fn sync_backend_str() -> &'static str {
    match SyncBackend::from_probe(probe_host().ntsync) {
        SyncBackend::NtSyncKernel => "ntsync_kernel",
        SyncBackend::InProcArbiter => "inproc_arbiter",
    }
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

fn run_inspect(path: &str, json: bool) -> u8 {
    let Ok(bytes) = fs::read(path) else {
        eprintln!("Failed to read artifact: {path}");
        return EXIT_INTERNAL_ERROR;
    };
    let report = inspect_bytes(&bytes);
    if let FairPlayStatus::Encrypted { cryptid } = report.fairplay {
        if json {
            println!(
                "{{\"schema_version\":1,\"exit_code\":40,\"status\":\"blocked_crypto_wall\",\"reason\":\"fairplay_encrypted\",\"cryptid\":{cryptid}}}"
            );
        } else {
            eprintln!("Blocked: FairPlay-encrypted binary (cryptid={cryptid}) — exit 40");
        }
        return EXIT_CRYPTO_WALL;
    }

    match report.format {
        BinaryFormat::Pe32 | BinaryFormat::Pe32Plus => {
            let sync = sync_backend_str();
            match parse_pe(&bytes) {
                Ok(pe) => {
                    if json {
                        println!(
                            "{{\"schema_version\":1,\"format\":\"{}\",\"arch\":\"{}\",\"is_pe32\":{},\"image_base\":\"0x{:x}\",\"section_alignment\":{},\"entry_rva\":\"0x{:x}\",\"sync_backend\":\"{sync}\",\"fairplay\":\"unencrypted\"}}",
                            report.format.as_str(),
                            if pe.is_pe32 { "x86" } else { "x86_64" },
                            pe.is_pe32,
                            pe.image_base,
                            pe.section_alignment,
                            pe.entry_rva
                        );
                    } else {
                        println!("format:            {}", report.format.as_str());
                        println!("image_base:        0x{:x}", pe.image_base);
                        println!("section_alignment: {}", pe.section_alignment);
                        println!("sync_backend:      {sync}");
                    }
                    EXIT_OK
                }
                Err(_) => {
                    eprintln!("Invalid PE header: {path}");
                    EXIT_INTERNAL_ERROR
                }
            }
        }
        BinaryFormat::Elf64 => {
            let so_align = match check_so_alignment(&bytes) {
                Ok(SoAlignment::Aligned16K) => "aligned_16k",
                Ok(SoAlignment::Unaligned4KOnly) => "4k_only",
                Err(_) => "invalid",
            };
            if json {
                println!(
                    "{{\"schema_version\":1,\"format\":\"{}\",\"arch\":\"{}\",\"aligned_16k\":{},\"android_so_alignment\":\"{so_align}\",\"entry_point\":\"0x{:x}\",\"fairplay\":\"unencrypted\"}}",
                    report.format.as_str(),
                    report.arch,
                    report.aligned_16k,
                    report.entry_point
                );
            } else {
                println!("format:               {}", report.format.as_str());
                println!("arch:                 {}", report.arch);
                println!("aligned_16k:          {}", report.aligned_16k);
                println!("android_so_alignment: {so_align}");
                println!("entry_point:          0x{:x}", report.entry_point);
            }
            EXIT_OK
        }
        _ => {
            if json {
                println!(
                    "{{\"schema_version\":1,\"format\":\"{}\",\"arch\":\"{}\",\"aligned_16k\":{},\"entry_point\":\"0x{:x}\",\"fairplay\":\"unencrypted\"}}",
                    report.format.as_str(),
                    report.arch,
                    report.aligned_16k,
                    report.entry_point
                );
            } else {
                println!("format:      {}", report.format.as_str());
                println!("arch:        {}", report.arch);
                println!("aligned_16k: {}", report.aligned_16k);
                println!("entry_point: 0x{:x}", report.entry_point);
                println!("fairplay:    unencrypted");
            }
            EXIT_OK
        }
    }
}

fn run_install(artifact: &str, instance_id: &str, json: bool) -> u8 {
    let Ok(bytes) = fs::read(artifact) else {
        eprintln!("Failed to read artifact: {artifact}");
        return EXIT_INTERNAL_ERROR;
    };
    let report = inspect_bytes(&bytes);
    if let FairPlayStatus::Encrypted { cryptid } = report.fairplay {
        eprintln!("Blocked: FairPlay-encrypted binary (cryptid={cryptid}) — exit 40");
        return EXIT_CRYPTO_WALL;
    }

    let store = SnapshotStore::new(instance_dir(instance_id));
    let mut files = BTreeMap::new();
    files.insert("guest.bin".to_string(), bytes);
    let Ok(manifest) = store.commit_snapshot("initial", &files) else {
        eprintln!("Failed to commit initial CoW snapshot for instance `{instance_id}`");
        return EXIT_INTERNAL_ERROR;
    };

    if json {
        println!(
            "{{\"schema_version\":1,\"status\":\"installed\",\"instance_id\":\"{instance_id}\",\"snapshot\":\"initial\",\"root_hash\":\"{}\"}}",
            manifest.root_hash
        );
    } else {
        println!(
            "Installed `{instance_id}` (snapshot=initial, blake3={})",
            manifest.root_hash
        );
    }
    EXIT_OK
}

fn run_instance(instance_id: &str, fuel: u64, fixed_clock: bool, json: bool) -> u8 {
    let dir = instance_dir(instance_id);
    let store = SnapshotStore::new(&dir);
    let Ok(manifest) = store.verify_snapshot("initial") else {
        eprintln!("Instance `{instance_id}` not found or failed blake3 verification");
        return EXIT_INTERNAL_ERROR;
    };

    let overlay = dir.join("overlay");
    if store.restore_snapshot("initial", &overlay).is_err() {
        eprintln!("Failed to materialize initial overlay for `{instance_id}`");
        return EXIT_INTERNAL_ERROR;
    }
    let Ok(guest_bytes) = fs::read(overlay.join("guest.bin")) else {
        eprintln!("Missing guest.bin in instance `{instance_id}`");
        return EXIT_INTERNAL_ERROR;
    };

    let report = inspect_bytes(&guest_bytes);
    let recorder = FlightRecorder::with_capacity(256);

    let (code, personality, layer, vtime_ns) = match report.format {
        BinaryFormat::MachO64 => {
            let bundle = AppBundleMetadata::synthetic("dev.qira.sylix.guest", instance_id);
            let cfg = PacConfig::new(0x51A1_C0DE_CAFE_BABE, 0x0000_000F_FFFF_FFF8);
            let mut sb = DarwinSandbox::new(bundle, cfg);
            let pf = sb.preflight_macho(&guest_bytes);
            if pf == 40 {
                (EXIT_CRYPTO_WALL, "darwin", "crypto_wall", 0)
            } else {
                recorder.record(0, 1000, EventKind::SyscallEnter, 1, 0, 0, 20, 0, 0);
                let _ = sb.dispatch_syscall(20, 0, 0, 0, &[]);
                let out = sb.dispatch_syscall(1, 0, 0, 0, &[]);
                let c = match out {
                    DarwinResult::Exit(0) => EXIT_OK,
                    DarwinResult::Exit(_) => EXIT_GUEST_NONZERO,
                    DarwinResult::MissingSymbol { .. } => EXIT_MISSING_API,
                    _ => EXIT_OK,
                };
                (c, "darwin", "contract_preflight_synthetic_bundle", 0)
            }
        }
        BinaryFormat::Pe32 | BinaryFormat::Pe32Plus => match parse_pe(&guest_bytes) {
            Ok(_) => (EXIT_OK, "windows", sync_backend_str(), 0),
            Err(_) => (EXIT_INTERNAL_ERROR, "windows", "invalid_pe", 0),
        },
        _ => {
            let mut sb = LinuxSandbox::new(instance_id, 42, fuel, fixed_clock);
            recorder.record(
                sb.clock.now_ns(),
                sb.pid,
                EventKind::SyscallEnter,
                1,
                0,
                report.entry_point,
                sys::GETPID,
                0,
                0,
            );
            let _ = sb.dispatch(sys::GETPID, 0, &[]);
            let out = sb.dispatch(sys::EXIT_GROUP, 0, &[]);
            let c = match out {
                SyscallOutcome::Exit(0) => EXIT_OK,
                SyscallOutcome::Exit(_) => EXIT_GUEST_NONZERO,
                SyscallOutcome::MissingSyscall(_) => EXIT_MISSING_API,
                SyscallOutcome::FuelExhausted => EXIT_FUEL_EXHAUSTED,
                SyscallOutcome::Continue(_) => EXIT_OK,
            };
            let p = if report.format == BinaryFormat::Elf64
                && matches!(
                    check_so_alignment(&guest_bytes),
                    Ok(SoAlignment::Aligned16K)
                ) {
                "linux_or_android_16k"
            } else {
                "linux"
            };
            (c, p, "contract_dispatch", sb.clock.now_ns())
        }
    };

    let _ = fs::write(dir.join("flight_dump.json"), recorder.dump_json());

    if json {
        println!(
            "{{\"schema_version\":1,\"instance_id\":\"{instance_id}\",\"personality\":\"{personality}\",\"execution_layer\":\"{layer}\",\"exit_code\":{code},\"vtime_ns\":{vtime_ns},\"root_hash\":\"{}\"}}",
            manifest.root_hash
        );
    } else {
        println!("Instance `{instance_id}` ({personality}) exited with code {code}");
    }
    code
}

fn run_snap(action: &str, instance_id: &str, name: &str, json: bool) -> u8 {
    let dir = instance_dir(instance_id);
    let store = SnapshotStore::new(&dir);
    match action {
        "verify" => match store.verify_snapshot(name) {
            Ok(m) => {
                if json {
                    println!(
                        "{{\"schema_version\":1,\"status\":\"verified\",\"snapshot\":\"{}\",\"root_hash\":\"{}\"}}",
                        m.name, m.root_hash
                    );
                } else {
                    println!("Verified snapshot `{}` (blake3={})", m.name, m.root_hash);
                }
                EXIT_OK
            }
            Err(_) => {
                eprintln!("Snapshot verification failed for `{instance_id}/{name}`");
                EXIT_INTERNAL_ERROR
            }
        },
        "create" => {
            let Ok(guest_bytes) = store
                .restore_snapshot("initial", &dir.join("overlay"))
                .and_then(|_| {
                    fs::read(dir.join("overlay").join("guest.bin"))
                        .map_err(|_| sylix_vhw::VhwError::IoError)
                })
            else {
                eprintln!("Cannot create snapshot: base instance `{instance_id}` missing");
                return EXIT_INTERNAL_ERROR;
            };
            let mut files = BTreeMap::new();
            files.insert("guest.bin".to_string(), guest_bytes);
            match store.commit_snapshot(name, &files) {
                Ok(m) => {
                    if json {
                        println!(
                            "{{\"schema_version\":1,\"status\":\"created\",\"snapshot\":\"{}\",\"root_hash\":\"{}\"}}",
                            m.name, m.root_hash
                        );
                    } else {
                        println!("Created snapshot `{}` (blake3={})", m.name, m.root_hash);
                    }
                    EXIT_OK
                }
                Err(_) => EXIT_INTERNAL_ERROR,
            }
        }
        "restore" => match store.restore_snapshot(name, &dir.join("overlay")) {
            Ok(m) => {
                if json {
                    println!(
                        "{{\"schema_version\":1,\"status\":\"restored\",\"snapshot\":\"{}\",\"root_hash\":\"{}\"}}",
                        m.name, m.root_hash
                    );
                } else {
                    println!("Restored snapshot `{}`", m.name);
                }
                EXIT_OK
            }
            Err(_) => EXIT_INTERNAL_ERROR,
        },
        _ => {
            eprintln!("Unknown snap action `{action}` (use create|verify|restore)");
            EXIT_INTERNAL_ERROR
        }
    }
}

fn run_trace(instance_id: &str) -> u8 {
    let dump = instance_dir(instance_id).join("flight_dump.json");
    match fs::read_to_string(dump) {
        Ok(content) => {
            println!("{content}");
            EXIT_OK
        }
        Err(_) => {
            eprintln!("No flight dump found for instance `{instance_id}`");
            EXIT_INTERNAL_ERROR
        }
    }
}

fn flag_value<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == name)
        .map(|w| w[1].as_str())
}

fn main() -> ExitCode {
    install_panic_hook();

    let args: Vec<String> = std::env::args().skip(1).collect();
    let json = args.iter().any(|a| a == "--json");

    let code = match args.first().map(String::as_str) {
        Some("doctor") => run_doctor(json),
        Some("inspect") => {
            let Some(path) = args.get(1) else {
                eprintln!("Usage: sylix inspect <artifact> [--json]");
                return ExitCode::from(EXIT_INTERNAL_ERROR);
            };
            run_inspect(path, json)
        }
        Some("install") => {
            let (Some(artifact), Some(id)) = (args.get(1), flag_value(&args, "--instance")) else {
                eprintln!("Usage: sylix install <artifact> --instance <id> [--json]");
                return ExitCode::from(EXIT_INTERNAL_ERROR);
            };
            run_install(artifact, id, json)
        }
        Some("run") => {
            let Some(id) = args.get(1) else {
                eprintln!("Usage: sylix run <instance> [--fuel <n>] [--clock fixed|host] [--json]");
                return ExitCode::from(EXIT_INTERNAL_ERROR);
            };
            let fuel = flag_value(&args, "--fuel")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(1_000_000);
            let fixed_clock = flag_value(&args, "--clock").is_none_or(|v| v == "fixed");
            run_instance(id, fuel, fixed_clock, json)
        }
        Some("snap") => {
            let (Some(action), Some(id), Some(name)) = (args.get(1), args.get(2), args.get(3))
            else {
                eprintln!("Usage: sylix snap create|verify|restore <instance> <name> [--json]");
                return ExitCode::from(EXIT_INTERNAL_ERROR);
            };
            run_snap(action, id, name, json)
        }
        Some("trace") => {
            let Some(id) = args.get(1) else {
                eprintln!("Usage: sylix trace <instance> [--json]");
                return ExitCode::from(EXIT_INTERNAL_ERROR);
            };
            run_trace(id)
        }
        Some("verify") => {
            let Some(id) = args.get(1) else {
                eprintln!("Usage: sylix verify <instance> [--json]");
                return ExitCode::from(EXIT_INTERNAL_ERROR);
            };
            run_snap("verify", id, "initial", json)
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
            eprintln!("Unknown command `{cmd}` (try `sylix --help`).");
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
