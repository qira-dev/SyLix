#![forbid(unsafe_code)]
//! Layer 4 rootless pure-Rust user-space network stack (`DNS`, loopback, fault injection, `pcap`) (`S05`, `docs/04`).

use std::collections::BTreeMap;

pub use sylix_flight::EventKind;
pub use sylix_hal::HalError;

/// Per-instance virtual network mode (`S05`, `docs/04 §2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetMode {
    Offline,
    Loopback,
    LossPercent(u8),
    LatencyMs(u32),
}

/// Pure-Rust `libpcap` v2.4 packet capture writer (`linktype = 101` Raw IPv4).
pub struct PcapWriter {
    buf: Vec<u8>,
    packet_count: usize,
}

impl PcapWriter {
    #[must_use]
    pub fn new() -> Self {
        let mut buf = Vec::with_capacity(24);
        buf.extend_from_slice(&0xA1B2_C3D4u32.to_le_bytes()); // magic (microseconds)
        buf.extend_from_slice(&2u16.to_le_bytes()); // major
        buf.extend_from_slice(&4u16.to_le_bytes()); // minor
        buf.extend_from_slice(&0i32.to_le_bytes()); // thiszone
        buf.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
        buf.extend_from_slice(&65_535u32.to_le_bytes()); // snaplen
        buf.extend_from_slice(&101u32.to_le_bytes()); // network: LINKTYPE_RAW
        Self {
            buf,
            packet_count: 0,
        }
    }

    pub fn record(&mut self, ts_sec: u32, ts_usec: u32, packet: &[u8]) {
        let len = packet.len() as u32;
        self.buf.extend_from_slice(&ts_sec.to_le_bytes());
        self.buf.extend_from_slice(&ts_usec.to_le_bytes());
        self.buf.extend_from_slice(&len.to_le_bytes());
        self.buf.extend_from_slice(&len.to_le_bytes());
        self.buf.extend_from_slice(packet);
        self.packet_count += 1;
    }

    #[must_use]
    pub fn packet_count(&self) -> usize {
        self.packet_count
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }
}

impl Default for PcapWriter {
    fn default() -> Self {
        Self::new()
    }
}

/// Rootless user-space loopback/offline virtual network stack with deterministic `DNS` and `pcap`.
pub struct VirtualNetStack {
    pub mode: NetMode,
    dns_records: BTreeMap<String, [u8; 4]>,
    pub pcap: PcapWriter,
    seq: u64,
}

impl VirtualNetStack {
    #[must_use]
    pub fn new(mode: NetMode) -> Self {
        let mut dns_records = BTreeMap::new();
        dns_records.insert("localhost".to_string(), [127, 0, 0, 1]);
        Self {
            mode,
            dns_records,
            pcap: PcapWriter::new(),
            seq: 0,
        }
    }

    pub fn add_dns_record(&mut self, host: impl Into<String>, ip: [u8; 4]) {
        self.dns_records
            .insert(host.into().to_ascii_lowercase(), ip);
    }

    /// Resolves a hostname inside the sandbox without touching host DNS or sockets.
    #[must_use]
    pub fn resolve_dns(&self, host: &str) -> Option<[u8; 4]> {
        if matches!(self.mode, NetMode::Offline) && host != "localhost" {
            return None;
        }
        self.dns_records.get(&host.to_ascii_lowercase()).copied()
    }

    /// Sends a loopback packet through fault injection and records it in `pcap`.
    /// Returns `Some(latency_ms)` when delivered, `None` when dropped by offline/loss policy.
    pub fn send_loopback(&mut self, payload: &[u8], ts_sec: u32) -> Option<u32> {
        self.seq = self.seq.wrapping_add(1);
        match self.mode {
            NetMode::Offline => None,
            NetMode::Loopback => {
                self.pcap.record(ts_sec, 0, payload);
                Some(0)
            }
            NetMode::LatencyMs(ms) => {
                self.pcap
                    .record(ts_sec, ms.saturating_mul(1000) % 1_000_000, payload);
                Some(ms)
            }
            NetMode::LossPercent(pct) => {
                let drop = (self.seq % 100) < u64::from(pct.min(100));
                if drop {
                    None
                } else {
                    self.pcap.record(ts_sec, 0, payload);
                    Some(0)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vnet_offline_loopback_pcap() {
        let mut net = VirtualNetStack::new(NetMode::Loopback);
        assert_eq!(net.resolve_dns("localhost"), Some([127, 0, 0, 1]));
        net.add_dns_record("api.local", [127, 0, 0, 2]);
        assert_eq!(net.resolve_dns("api.local"), Some([127, 0, 0, 2]));
        assert_eq!(net.send_loopback(b"GET / HTTP/1.1\r\n\r\n", 10), Some(0));
        assert_eq!(net.pcap.packet_count(), 1);
        assert_eq!(&net.pcap.as_bytes()[0..4], &0xA1B2_C3D4u32.to_le_bytes());

        let mut offline = VirtualNetStack::new(NetMode::Offline);
        assert_eq!(offline.resolve_dns("example.com"), None);
        assert_eq!(offline.send_loopback(b"hi", 1), None);
        assert_eq!(offline.pcap.packet_count(), 0);

        let mut lossy = VirtualNetStack::new(NetMode::LossPercent(100));
        assert_eq!(lossy.send_loopback(b"drop", 2), None);
    }
}
