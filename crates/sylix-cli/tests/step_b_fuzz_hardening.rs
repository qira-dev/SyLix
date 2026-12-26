//! Step B Malformed / Negative / 10,000-Buffer Deterministic Fuzz Hardening Suite (`d1.3-ultra q26..q40`).

use sylix_dbt::{BlockCache, lookup_checkpoint};
use sylix_hal::CanonicalErr;
use sylix_loader::{LoaderError, inspect_bytes, parse_elf64, parse_macho64};
use sylix_os_android::{ZipArchiveGuard, ZipGuardConfig, ZipGuardError};
use sylix_os_darwin::{MachServer, PacConfig, PacEngine, PacError};
use sylix_os_windows::{NtSyncArbiter, PeError, WaitResult, parse_pe};
use sylix_vhw::is_windows_reserved_name;

/// Simple deterministic SplitMix64 PRNG for reproducible fuzzing without external crates.
struct FuzzRng(u64);

impl FuzzRng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            *b = (self.next_u64() & 0xFF) as u8;
        }
    }
}

#[test]
fn truncated_prefixes_0_to_128_never_panic() {
    let mut seed_elf = [0u8; 128];
    seed_elf[0..4].copy_from_slice(b"\x7FELF");
    seed_elf[4] = 2;
    seed_elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    seed_elf[56..58].copy_from_slice(&1u16.to_le_bytes());

    let mut seed_macho = [0u8; 128];
    seed_macho[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
    seed_macho[16..20].copy_from_slice(&1u32.to_le_bytes());
    seed_macho[32..36].copy_from_slice(&0x2Cu32.to_le_bytes());
    seed_macho[36..40].copy_from_slice(&24u32.to_le_bytes());

    let mut seed_pe = [0u8; 128];
    seed_pe[0..2].copy_from_slice(b"MZ");
    seed_pe[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    seed_pe[0x40..0x44].copy_from_slice(b"PE\0\0");

    for len in 0..=128 {
        let _ = parse_elf64(&seed_elf[..len]);
        let _ = parse_macho64(&seed_macho[..len]);
        let _ = parse_pe(&seed_pe[..len]);
        let _ = inspect_bytes(&seed_elf[..len]);
        let _ = inspect_bytes(&seed_macho[..len]);
        let _ = inspect_bytes(&seed_pe[..len]);
    }
}

#[test]
fn explicit_overflow_and_malformed_header_rejections() {
    // ELF64 phoff overflow
    let mut elf = vec![0u8; 64];
    elf[0..4].copy_from_slice(b"\x7FELF");
    elf[4] = 2;
    elf[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&2u16.to_le_bytes());
    assert_eq!(parse_elf64(&elf), Err(LoaderError::Truncated));

    // Mach-O 64 cmdsize < 8
    let mut macho = vec![0u8; 64];
    macho[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
    macho[16..20].copy_from_slice(&1u32.to_le_bytes());
    macho[36..40].copy_from_slice(&4u32.to_le_bytes());
    assert!(matches!(
        parse_macho64(&macho),
        Err(LoaderError::InvalidHeader(_))
    ));

    // Mach-O 64 excessive ncmds
    macho[16..20].copy_from_slice(&100_000u32.to_le_bytes());
    macho[36..40].copy_from_slice(&24u32.to_le_bytes());
    assert!(parse_macho64(&macho).is_err());

    // PE e_lfanew out of bounds
    let mut pe = vec![0u8; 0x80];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3C..0x40].copy_from_slice(&0xFFFF_0000u32.to_le_bytes());
    assert_eq!(parse_pe(&pe), Err(PeError::Truncated));

    // PE missing PE\0\0 signature
    pe[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    pe[0x40..0x44].copy_from_slice(b"BAD!");
    assert_eq!(parse_pe(&pe), Err(PeError::InvalidMagic));
}

#[test]
fn zip_pac_wx_ntsync_vfs_and_dbt_negative_gates() {
    // ZipArchiveGuard: empty, null byte, absolute, backslash traversal, duplicate, bomb
    let mut zg = ZipArchiveGuard::new(ZipGuardConfig::default());
    assert_eq!(zg.validate_entry("", 1, 1), Err(ZipGuardError::ZipSlipPath));
    assert_eq!(
        zg.validate_entry("lib/a\0b.so", 1, 1),
        Err(ZipGuardError::ZipSlipPath)
    );
    assert_eq!(
        zg.validate_entry("/etc/passwd", 1, 1),
        Err(ZipGuardError::ZipSlipPath)
    );
    assert_eq!(
        zg.validate_entry("..\\evil.dll", 1, 1),
        Err(ZipGuardError::ZipSlipPath)
    );
    assert_eq!(zg.validate_entry("classes.dex", 10, 100), Ok(()));
    assert_eq!(
        zg.validate_entry("classes.dex", 10, 100),
        Err(ZipGuardError::DuplicateEntry)
    );
    assert_eq!(
        zg.validate_entry("bomb.dat", 1, 1000),
        Err(ZipGuardError::CompressionRatioExceeded)
    );

    // PAC forged tag & flipped canonical bit
    let pac = PacEngine::new(PacConfig::new(0x1337, 0x0000_000F_FFFF_FFF8));
    let ptr = 0x0000_0001_0000_8000u64;
    let signed = pac.sign_ptr(ptr, 7);
    assert_eq!(pac.auth_ptr(signed, 7), Ok(ptr));
    assert_eq!(
        pac.auth_ptr(signed ^ (1 << 50), 7),
        Err(PacError::TagMismatch)
    );
    assert_eq!(pac.auth_ptr(signed ^ 0x10, 7), Err(PacError::TagMismatch));

    // MachServer rejects W+X
    let mut mach = MachServer::new();
    let vm = mach.vm_allocate(4096, 0x3);
    assert!(vm.is_ok());
    if let Ok(addr) = vm {
        assert_eq!(mach.vm_protect(addr, 0x6), Err(CanonicalErr::Acces));
    }

    // NtSyncArbiter duplicate handle rejection & no leak on Timeout
    let mut arb = NtSyncArbiter::new();
    let m = arb.create_mutex(None);
    let e = arb.create_event(false, false);
    assert_eq!(
        arb.wait_multiple(&[m, m], true, 1),
        WaitResult::InvalidHandle
    );
    assert_eq!(arb.wait_multiple(&[m, e], true, 1), WaitResult::Timeout);
    assert_eq!(arb.wait_multiple(&[m], true, 2), WaitResult::Signaled(0));

    // Windows reserved device names including extensions
    for bad in ["CON", "PRN", "AUX", "NUL", "NUL.txt", "COM1.log", "LPT9"] {
        assert!(is_windows_reserved_name(bad), "expected reserved: {bad}");
    }
    assert!(!is_windows_reserved_name("console.txt"));

    // DBT checkpoint empty/out-of-bounds & SMC invalidation
    assert_eq!(lookup_checkpoint(&[], 0x1000), None);
    let mut cache = BlockCache::new();
    cache.insert(0x4000, 0x4010, 4);
    assert!(cache.lookup_and_hit(0x4000).is_some());
    assert_eq!(cache.invalidate_write(0x4008, 4), 1);
    assert!(cache.lookup_and_hit(0x4000).is_none());
}

#[test]
fn deterministic_10k_fuzz_loop_per_parser_never_panics() {
    let mut rng = FuzzRng(0x51A1_F022_CAFE_BABE);
    let mut buf = [0u8; 160];

    for i in 0..10_000usize {
        let len = (rng.next_u64() as usize) % (buf.len() + 1);
        rng.fill(&mut buf[..len]);
        // Periodically inject valid magic prefixes so deeper parser branches execute.
        if len >= 4 {
            match i % 4 {
                0 => buf[0..4].copy_from_slice(b"\x7FELF"),
                1 => buf[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes()),
                2 => buf[0..2].copy_from_slice(b"MZ"),
                _ => {}
            }
        }
        let slice = &buf[..len];
        let _ = parse_elf64(slice);
        let _ = parse_macho64(slice);
        let _ = parse_pe(slice);
        let _ = inspect_bytes(slice);
    }
}
