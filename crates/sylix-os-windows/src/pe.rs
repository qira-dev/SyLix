//! Clean-room `PE32` / `PE32+` header parser (`docs/03 §3.1`).

/// Errors emitted while parsing a Windows `PE` image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeError {
    Truncated,
    InvalidMagic,
    UnsupportedOptionalHeader,
}

/// Parsed Windows `PE` metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeInfo {
    pub is_pe32: bool,
    pub machine: u16,
    pub entry_rva: u32,
    pub image_base: u64,
    pub section_alignment: u32,
}

fn read_u16(bytes: &[u8], off: usize) -> Result<u16, PeError> {
    let end = off.checked_add(2).ok_or(PeError::Truncated)?;
    let s = bytes.get(off..end).ok_or(PeError::Truncated)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32(bytes: &[u8], off: usize) -> Result<u32, PeError> {
    let end = off.checked_add(4).ok_or(PeError::Truncated)?;
    let s = bytes.get(off..end).ok_or(PeError::Truncated)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64(bytes: &[u8], off: usize) -> Result<u64, PeError> {
    let end = off.checked_add(8).ok_or(PeError::Truncated)?;
    let s = bytes.get(off..end).ok_or(PeError::Truncated)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

/// Parses DOS + NT + Optional Header of a `PE32` or `PE32+` executable.
pub fn parse_pe(bytes: &[u8]) -> Result<PeInfo, PeError> {
    if bytes.len() < 0x40 || bytes[0] != b'M' || bytes[1] != b'Z' {
        return Err(PeError::InvalidMagic);
    }
    let pe_off = read_u32(bytes, 0x3C)? as usize;
    let sig_end = pe_off.checked_add(4).ok_or(PeError::Truncated)?;
    let sig = bytes.get(pe_off..sig_end).ok_or(PeError::Truncated)?;
    if sig != b"PE\0\0" {
        return Err(PeError::InvalidMagic);
    }
    let machine = read_u16(bytes, pe_off + 4)?;
    let opt_off = pe_off + 24;
    let opt_magic = read_u16(bytes, opt_off)?;
    let entry_rva = read_u32(bytes, opt_off + 16)?;
    match opt_magic {
        0x010B => {
            // PE32
            let image_base = u64::from(read_u32(bytes, opt_off + 28)?);
            let section_alignment = read_u32(bytes, opt_off + 32)?;
            Ok(PeInfo {
                is_pe32: true,
                machine,
                entry_rva,
                image_base,
                section_alignment,
            })
        }
        0x020B => {
            // PE32+
            let image_base = read_u64(bytes, opt_off + 24)?;
            let section_alignment = read_u32(bytes, opt_off + 32)?;
            Ok(PeInfo {
                is_pe32: false,
                machine,
                entry_rva,
                image_base,
                section_alignment,
            })
        }
        _ => Err(PeError::UnsupportedOptionalHeader),
    }
}
