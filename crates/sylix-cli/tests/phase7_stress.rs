//! Phase 7 end-to-end integration tests:
//! 1. Parallel `5-instance` isolation stress audit (1 instance faults/times out; 4 finish unaffected).
//! 2. Deterministic replay audit (same seed + fixed virtual clock = byte-identical `blake3` hash).

use std::thread;

use sylix_gpu_vk::HeadlessFrameRing;
use sylix_loader::PersonalityId;
use sylix_vhw::blake3;
use sylix_vhw::clock_rng::{ChaCha20Rng, FuelWatchdog, VirtualClock};
use sylix_vhw::hid_audio::NullAudioSink;
use sylix_vnet::{NetMode, VirtualNetStack};

const EXIT_OK: i32 = 0;
const EXIT_WATCHDOG: i32 = 30;

fn run_isolated_instance(
    id: usize,
    personality: PersonalityId,
    force_loop: bool,
) -> (PersonalityId, i32, [u8; 32]) {
    let mut watchdog = FuelWatchdog::new(if force_loop { 10 } else { 1000 });
    let mut clock = VirtualClock::new(1_700_000_000_000_000_000, false);
    let mut rng = ChaCha20Rng::from_seed(id as u64);
    let mut audio = NullAudioSink::new(48_000, clock.now_ns());
    let mut net = VirtualNetStack::new(NetMode::Loopback);
    let mut ring = HeadlessFrameRing::new(8, 8);

    // Simulate bounded work vs intentional infinite loop.
    let steps = if force_loop { 50 } else { 20 };
    for _ in 0..steps {
        if !watchdog.consume(1) {
            return (personality, EXIT_WATCHDOG, [0u8; 32]);
        }
        clock.advance(1_000_000);
    }
    audio.sync_to_clock(clock.now_ns());
    let _ = net.send_loopback(b"ok", 1);

    let r = (rng.next_u64() & 0xFF) as u8;
    ring.clear([r, 20, 40, 255]);
    ring.fill_rect(2, 2, 4, 4, [0, 220, 130, 255]);
    assert!(ring.is_non_blank());

    let mut payload = Vec::new();
    payload.extend_from_slice(&(id as u64).to_le_bytes());
    payload.extend_from_slice(&clock.now_ns().to_le_bytes());
    payload.extend_from_slice(&audio.frames_consumed.to_le_bytes());
    payload.extend_from_slice(&ring.encode_png());
    (personality, EXIT_OK, blake3::hash(&payload))
}

#[test]
fn parallel_five_instance_isolation_stress() {
    let targets = [
        (0, PersonalityId::Linux, true), // intentionally hits watchdog exit 30
        (1, PersonalityId::Windows, false),
        (2, PersonalityId::Android, false),
        (3, PersonalityId::MacOs, false),
        (4, PersonalityId::Ios, false),
    ];

    let handles: Vec<_> = targets
        .into_iter()
        .map(|(id, p, fail)| thread::spawn(move || run_isolated_instance(id, p, fail)))
        .collect();

    let mut ok_count = 0usize;
    let mut watchdog_count = 0usize;
    for h in handles {
        let joined = h.join();
        assert!(joined.is_ok());
        if let Ok((_p, code, hash)) = joined {
            if code == EXIT_WATCHDOG {
                watchdog_count += 1;
            } else {
                assert_eq!(code, EXIT_OK);
                assert_ne!(hash, [0u8; 32]);
                ok_count += 1;
            }
        }
    }
    assert_eq!(watchdog_count, 1);
    assert_eq!(ok_count, 4);
}

#[test]
fn deterministic_replay_produces_identical_blake3_snapshot_hash() {
    let run_a = run_isolated_instance(7, PersonalityId::Linux, false);
    let run_b = run_isolated_instance(7, PersonalityId::Linux, false);
    assert_eq!(run_a.1, EXIT_OK);
    assert_eq!(run_b.1, EXIT_OK);
    assert_eq!(run_a.2, run_b.2);
}
