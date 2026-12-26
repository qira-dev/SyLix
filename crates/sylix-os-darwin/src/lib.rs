#![forbid(unsafe_code)]
//! Layer 3 shared Darwin (`macOS` & unsigned `iOS`) personality (`S10`, `S23`, `S25`, `S31`, `docs/03 §5`).

pub mod bundle;
pub mod mach;
pub mod pac;
pub mod runtime;

pub use bundle::{AppBundleMetadata, CrossAbiVaList, VaArg, apfs_find_path};
pub use mach::{
    MACH_PORT_NULL, MachMsg, MachPort, MachPortRight, MachServer, MachVmRegion, TaskInfo,
};
pub use pac::{DEFAULT_VA_MASK, ObjCMessage, PacConfig, PacEngine, PacError, SwiftThunkRegs};
pub use runtime::{DarwinResult, DarwinSandbox, EXIT_CRYPTO_WALL, EXIT_MISSING_API, TlvDescriptor};
pub use sylix_dbt::MAX_BLOCK_INSNS;
pub use sylix_gpu_vk::GpuMode;
pub use sylix_hal::{CanonicalErr, PageSize};
pub use sylix_loader::PersonalityId;
pub use sylix_vm::ExitReason;
pub use sylix_vnet::NetMode;

/// Shared Darwin personality identifiers.
pub const MACOS_PERSONALITY: PersonalityId = PersonalityId::MacOs;
pub const IOS_PERSONALITY: PersonalityId = PersonalityId::Ios;

/// Maps canonical errors to Darwin `errno` values (`EAGAIN = 35`, `ENOSYS = 78`, `docs/03 §6`).
#[must_use]
pub const fn map_errno(err: CanonicalErr) -> i32 {
    match err {
        CanonicalErr::Perm => 1,
        CanonicalErr::NoEnt => 2,
        CanonicalErr::Intr => 4,
        CanonicalErr::Io => 5,
        CanonicalErr::Again => 35,
        CanonicalErr::NoMem => 12,
        CanonicalErr::Acces => 13,
        CanonicalErr::Fault => 14,
        CanonicalErr::Exist => 17,
        CanonicalErr::Inval => 22,
        CanonicalErr::NoSys => 78,
        CanonicalErr::TimedOut => 60,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn darwin_eagain_is_35() {
        assert_eq!(map_errno(CanonicalErr::Again), 35);
        assert_eq!(map_errno(CanonicalErr::NoSys), 78);
        assert_eq!(map_errno(CanonicalErr::TimedOut), 60);
    }

    #[test]
    fn pac_tagged_ptr_call_return() {
        let cfg = PacConfig::new(0x51A1_C0DE_CAFE_BABE, 0x0000_000F_FFFF_FFF8);
        let pac = PacEngine::new(cfg);
        let target_fn: u64 = 0x0000_0001_0000_4080;
        let salt: u64 = 0xDEAD_BEEF;

        let signed = pac.sign_ptr(target_fn, salt);
        assert_ne!(signed, target_fn);
        assert_eq!(pac.strip_ptr(signed), target_fn);
        assert_eq!(pac.auth_ptr(signed, salt), Ok(target_fn));
        // Wrong context salt must fail authentication deterministically.
        assert_eq!(pac.auth_ptr(signed, salt ^ 1), Err(PacError::TagMismatch));

        // SDK-configurable non-pointer isa decode.
        let isa_word = 0x0000_0001_0040_2001u64;
        assert_eq!(pac.decode_objc_isa(isa_word), 0x0000_0001_0040_2000u64);
    }

    #[test]
    fn va_list_cross_abi_and_bundle_id() {
        let bundle = AppBundleMetadata::synthetic("dev.qira.sylix.demo", "DemoApp");
        assert!(bundle.is_valid());
        assert_eq!(
            bundle.info_plist_value("CFBundleIdentifier"),
            Some("dev.qira.sylix.demo")
        );
        assert!(
            bundle
                .info_plist_value("NSCameraUsageDescription")
                .is_some()
        );

        let entries = vec!["Payload/Demo.app/Info.plist".to_string()];
        assert_eq!(
            apfs_find_path(&entries, "payload/demo.app/info.plist"),
            Some("Payload/Demo.app/Info.plist")
        );

        let mut va = CrossAbiVaList::new(vec![VaArg::Int(-7), VaArg::Ptr(0x1000_2000)]);
        assert_eq!(va.remaining(), 2);
        assert_eq!(va.next_int(), Some(-7));
        assert_eq!(va.next_ptr(), Some(0x1000_2000));
        assert_eq!(va.remaining(), 0);
        assert_eq!(va.next_int(), None);
    }

    #[test]
    fn mach_ipc_vm_wx_and_semaphore() {
        let mut mach = MachServer::new();
        let recv = mach.allocate_port(MachPortRight::Receive);
        let send = mach.allocate_port(MachPortRight::Send);
        assert_ne!(recv, MACH_PORT_NULL);

        let msg = MachMsg {
            id: 42,
            local_port: send,
            remote_port: recv,
            reply_port: send,
            body: b"ping".to_vec(),
        };
        assert_eq!(mach.send_msg(msg.clone()), Ok(()));
        assert_eq!(mach.recv_msg(recv), Ok(msg));
        assert_eq!(mach.recv_msg(recv), Err(CanonicalErr::Again));

        let addr = mach.vm_allocate(4096, 0x3);
        assert!(addr.is_ok());
        if let Ok(a) = addr {
            // Simultaneous W+X (0x6) must be rejected per S13.
            assert_eq!(mach.vm_protect(a, 0x6), Err(CanonicalErr::Acces));
            // Transition to RX (0x5) succeeds.
            assert_eq!(mach.vm_protect(a, 0x5), Ok(()));
        }

        let sem = mach.semaphore_create(1);
        assert!(sem.is_ok());
        if let Ok(id) = sem {
            assert_eq!(mach.semaphore_try_wait(id), Ok(()));
            assert_eq!(mach.semaphore_try_wait(id), Err(CanonicalErr::Again));
            assert_eq!(mach.semaphore_signal(id), Ok(()));
            assert_eq!(mach.semaphore_try_wait(id), Ok(()));
        }

        assert_eq!(mach.guest_sandbox_init("strict"), 0);
        assert!(mach.task_info().sandbox_confined);
    }

    #[test]
    fn tlsdesc_dynamic_reloc_resolution_darwin_and_telemetry() {
        let bundle = AppBundleMetadata::synthetic("dev.qira.sylix.cli", "cli");
        let cfg = PacConfig::new(0x1234, 0x0000_000F_FFFF_FFF8);
        let mut sb = DarwinSandbox::new(bundle, cfg);

        // Darwin _tlv_bootstrap slot lookup.
        let desc = TlvDescriptor {
            thunk_id: 1,
            key: 7,
            offset: 0x40,
        };
        assert_eq!(sb.tlv_get_addr(desc, 0x2000_0000), 0x2000_0040);
        // Cached slot persists across calls.
        assert_eq!(sb.tlv_get_addr(desc, 0x9999_0000), 0x2000_0040);

        // BSD syscalls.
        assert_eq!(
            sb.dispatch_syscall(20, 0, 0, 0, &[]),
            DarwinResult::Ok(1000)
        );
        assert_eq!(sb.dispatch_syscall(4, 1, 0, 0, b"ok"), DarwinResult::Ok(2));
        assert_eq!(sb.captured_output(), b"ok");
        assert_eq!(sb.dispatch_syscall(900, 0, 0, 0, &[]), DarwinResult::Ok(0));
        assert_eq!(
            sb.dispatch_syscall(999, 0, 0, 0, &[]),
            DarwinResult::Err(78)
        );
        assert_eq!(sb.dispatch_syscall(1, 0, 0, 0, &[]), DarwinResult::Exit(0));

        // Missing Objective-C symbol emits exact exit 20 JSON.
        let missing = DarwinSandbox::missing_objc_symbol_json(&ObjCMessage {
            receiver: 0x100,
            class_name: "NSString".to_string(),
            selector: "stringWithUTF8String:".to_string(),
            dylib: "Foundation".to_string(),
            caller_guest_ip: 0x1000_1234,
        });
        assert!(matches!(
            missing,
            DarwinResult::MissingSymbol {
                exit_code: EXIT_MISSING_API,
                ..
            }
        ));

        // Missing dyld_shared_cache emits exit 20 JSON.
        let cache = DarwinSandbox::missing_dyld_shared_cache_json("libSystem.B.dylib");
        assert!(matches!(
            cache,
            DarwinResult::MissingSymbol {
                exit_code: EXIT_MISSING_API,
                ..
            }
        ));

        // Unsigned Mach-O 64 preflight returns 0; FairPlay-encrypted returns 40.
        let mut macho = vec![0u8; 32 + 24];
        macho[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
        macho[4..8].copy_from_slice(&0x0100_000Cu32.to_le_bytes());
        macho[16..20].copy_from_slice(&1u32.to_le_bytes());
        macho[32..36].copy_from_slice(&0x2Cu32.to_le_bytes());
        macho[36..40].copy_from_slice(&24u32.to_le_bytes());
        assert_eq!(sb.preflight_macho(&macho), 0);
        macho[48..52].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(sb.preflight_macho(&macho), EXIT_CRYPTO_WALL);
    }
}
