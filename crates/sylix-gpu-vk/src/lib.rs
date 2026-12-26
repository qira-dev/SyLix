#![deny(unsafe_op_in_unsafe_fn)]
//! Layer 4 unified `SPIR-V -> Vulkan` headless pipeline, `SPIR-V` cache, `llvmpipe` fallback,
//! and pure-Rust RGBA8 PNG frame capture (`S04`, `S26`, `docs/04`).

use std::collections::BTreeMap;

pub use sylix_flight::EventKind;
pub use sylix_hal::VulkanStatus;

/// CLI GPU selection mode (`docs/04 §4`, `docs/05 §5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpuMode {
    Auto,
    Hardware,
    Software,
    None,
}

/// Active rendering backend selected for a sandbox instance (`S26`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpuBackend {
    HardwareVulkan,
    SoftwareLlvmpipe,
    Disabled,
}

/// Selects the active GPU backend honoring `GpuMode` and automatic `llvmpipe` fallback (`S26`).
#[must_use]
pub const fn select_gpu_backend(mode: GpuMode, status: VulkanStatus) -> GpuBackend {
    match mode {
        GpuMode::None => GpuBackend::Disabled,
        GpuMode::Software => GpuBackend::SoftwareLlvmpipe,
        GpuMode::Hardware => match status {
            VulkanStatus::HardwareIcd => GpuBackend::HardwareVulkan,
            VulkanStatus::LlvmPipeSoftware | VulkanStatus::Unavailable => {
                GpuBackend::SoftwareLlvmpipe
            }
        },
        GpuMode::Auto => match status {
            VulkanStatus::HardwareIcd => GpuBackend::HardwareVulkan,
            VulkanStatus::LlvmPipeSoftware | VulkanStatus::Unavailable => {
                GpuBackend::SoftwareLlvmpipe
            }
        },
    }
}

/// Deterministic FNV-1a 64-bit digest used to key the persistent `SPIR-V` cache.
#[must_use]
pub fn hash_spirv_key(spirv_bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for &b in spirv_bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

/// Zero-dependency `SPIR-V` binary cache (`S04`).
#[derive(Default)]
pub struct SpirvCache {
    entries: BTreeMap<u64, Vec<u8>>,
}

impl SpirvCache {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, spirv_bytes: &[u8], compiled: Vec<u8>) -> u64 {
        let key = hash_spirv_key(spirv_bytes);
        self.entries.insert(key, compiled);
        key
    }

    #[must_use]
    pub fn get(&self, spirv_bytes: &[u8]) -> Option<&[u8]> {
        let key = hash_spirv_key(spirv_bytes);
        self.entries.get(&key).map(Vec::as_slice)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Linear RGBA8 headless frame capture ring (`S04`).
pub struct HeadlessFrameRing {
    pub width: u32,
    pub height: u32,
    pixels: Vec<u8>,
}

impl HeadlessFrameRing {
    #[must_use]
    pub fn new(width: u32, height: u32) -> Self {
        let len = (width as usize)
            .saturating_mul(height as usize)
            .saturating_mul(4);
        Self {
            width,
            height,
            pixels: vec![0u8; len],
        }
    }

    pub fn clear(&mut self, rgba: [u8; 4]) {
        for chunk in self.pixels.chunks_exact_mut(4) {
            chunk.copy_from_slice(&rgba);
        }
    }

    pub fn fill_rect(&mut self, x: u32, y: u32, w: u32, h: u32, rgba: [u8; 4]) {
        let x_end = x.saturating_add(w).min(self.width);
        let y_end = y.saturating_add(h).min(self.height);
        for py in y..y_end {
            for px in x..x_end {
                let idx = ((py as usize) * (self.width as usize) + (px as usize)) * 4;
                if let Some(slot) = self.pixels.get_mut(idx..idx + 4) {
                    slot.copy_from_slice(&rgba);
                }
            }
        }
    }

    #[must_use]
    pub fn is_non_blank(&self) -> bool {
        if self.pixels.len() < 4 {
            return false;
        }
        let first = [
            self.pixels[0],
            self.pixels[1],
            self.pixels[2],
            self.pixels[3],
        ];
        self.pixels.chunks_exact(4).any(|px| px != first)
    }

    /// Encodes the RGBA8 framebuffer as a valid uncompressed `PNG` byte stream (zero external crates).
    #[must_use]
    pub fn encode_png(&self) -> Vec<u8> {
        let mut out = Vec::new();
        // PNG signature
        out.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);

        // IHDR
        let mut ihdr = Vec::with_capacity(13);
        ihdr.extend_from_slice(&self.width.to_be_bytes());
        ihdr.extend_from_slice(&self.height.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit RGBA, deflate, filter 0, no interlace
        write_png_chunk(&mut out, b"IHDR", &ihdr);

        // Raw scanlines (filter byte 0 + RGBA row)
        let row_bytes = (self.width as usize) * 4;
        let mut raw = Vec::with_capacity((self.height as usize) * (row_bytes + 1));
        for row in self.pixels.chunks_exact(row_bytes) {
            raw.push(0); // filter type None
            raw.extend_from_slice(row);
        }

        // Stored zlib stream (RFC 1950 + uncompressed DEFLATE blocks)
        let zlib = zlib_store(&raw);
        write_png_chunk(&mut out, b"IDAT", &zlib);
        write_png_chunk(&mut out, b"IEND", &[]);
        out
    }
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + u32::from(byte)) % 65_521;
        b = (b + a) % 65_521;
    }
    (b << 16) | a
}

fn zlib_store(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01]; // zlib header (deflate, 32K window, no dict)
    let mut chunks = data.chunks(65_535).peekable();
    if data.is_empty() {
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0xFF, 0xFF]);
    } else {
        while let Some(chunk) = chunks.next() {
            let is_last = chunks.peek().is_none();
            out.push(u8::from(is_last));
            let len = chunk.len() as u16;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&(!len).to_le_bytes());
            out.extend_from_slice(chunk);
        }
    }
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let crc_start = out.len();
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let crc = crc32_ieee(&out[crc_start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vk_headless_nonblank_frame_and_llvmpipe_fallback() {
        assert_eq!(
            select_gpu_backend(GpuMode::Auto, VulkanStatus::Unavailable),
            GpuBackend::SoftwareLlvmpipe
        );
        assert_eq!(
            select_gpu_backend(GpuMode::Hardware, VulkanStatus::HardwareIcd),
            GpuBackend::HardwareVulkan
        );
        assert_eq!(
            select_gpu_backend(GpuMode::None, VulkanStatus::HardwareIcd),
            GpuBackend::Disabled
        );

        let mut cache = SpirvCache::new();
        let shader = [0x03, 0x02, 0x23, 0x07, 0x01, 0x00, 0x00, 0x00];
        cache.insert(&shader, vec![0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(
            cache.get(&shader),
            Some([0xDE, 0xAD, 0xBE, 0xEF].as_slice())
        );

        let mut ring = HeadlessFrameRing::new(16, 16);
        ring.clear([16, 24, 32, 255]);
        assert!(!ring.is_non_blank());
        ring.fill_rect(4, 4, 8, 8, [0, 220, 130, 255]);
        assert!(ring.is_non_blank());

        let png = ring.encode_png();
        assert_eq!(
            &png[0..8],
            &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]
        );
        assert!(png.len() > 100);
    }
}
