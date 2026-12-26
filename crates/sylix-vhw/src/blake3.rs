//! Pure-Rust clean-room `BLAKE3` 256-bit cryptographic hash (`S32`, zero external deps, zero `unsafe`).

const OUT_LEN: usize = 32;
const BLOCK_LEN: usize = 64;
const CHUNK_LEN: usize = 1024;

const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;

const IV: [u32; 8] = [
    0x6A09_E667,
    0xBB67_AE85,
    0x3C6E_F372,
    0xA54F_F53A,
    0x510E_527F,
    0x9B05_688C,
    0x1F83_D9AB,
    0x5BE0_CD19,
];

const MSG_PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

#[inline]
fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

fn round(state: &mut [u32; 16], m: &[u32; 16]) {
    g(state, 0, 4, 8, 12, m[0], m[1]);
    g(state, 1, 5, 9, 13, m[2], m[3]);
    g(state, 2, 6, 10, 14, m[4], m[5]);
    g(state, 3, 7, 11, 15, m[6], m[7]);
    g(state, 0, 5, 10, 15, m[8], m[9]);
    g(state, 1, 6, 11, 12, m[10], m[11]);
    g(state, 2, 7, 8, 13, m[12], m[13]);
    g(state, 3, 4, 9, 14, m[14], m[15]);
}

fn permute(m: &mut [u32; 16]) {
    let mut next = [0u32; 16];
    for i in 0..16 {
        next[i] = m[MSG_PERM[i]];
    }
    *m = next;
}

fn compress(
    cv: &[u32; 8],
    block: &[u8; BLOCK_LEN],
    block_len: u32,
    counter: u64,
    flags: u32,
) -> [u32; 16] {
    let mut m = [0u32; 16];
    for (i, word) in m.iter_mut().enumerate() {
        let off = i * 4;
        *word = u32::from_le_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
    }

    let mut state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];

    for r in 0..7 {
        round(&mut state, &m);
        if r < 6 {
            permute(&mut m);
        }
    }

    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= cv[i];
    }
    state
}

fn first_8_words(out: [u32; 16]) -> [u32; 8] {
    [
        out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7],
    ]
}

fn words_to_bytes(words: &[u32; 8]) -> [u8; OUT_LEN] {
    let mut out = [0u8; OUT_LEN];
    for (i, w) in words.iter().enumerate() {
        let b = w.to_le_bytes();
        let off = i * 4;
        out[off..off + 4].copy_from_slice(&b);
    }
    out
}

fn hash_chunk(chunk: &[u8], chunk_index: u64, is_root: bool) -> [u32; 8] {
    let mut cv = IV;
    let total_blocks = if chunk.is_empty() {
        1
    } else {
        chunk.len().div_ceil(BLOCK_LEN)
    };
    for bi in 0..total_blocks {
        let start = bi * BLOCK_LEN;
        let end = (start + BLOCK_LEN).min(chunk.len());
        let mut block = [0u8; BLOCK_LEN];
        let blen = end - start;
        if blen > 0 {
            block[..blen].copy_from_slice(&chunk[start..end]);
        }
        let mut flags = 0u32;
        if bi == 0 {
            flags |= CHUNK_START;
        }
        if bi + 1 == total_blocks {
            flags |= CHUNK_END;
            if is_root {
                flags |= ROOT;
            }
        }
        cv = first_8_words(compress(&cv, &block, blen as u32, chunk_index, flags));
    }
    cv
}

fn parent_cv(left: [u32; 8], right: [u32; 8], is_root: bool) -> [u32; 8] {
    let mut block = [0u8; BLOCK_LEN];
    block[..32].copy_from_slice(&words_to_bytes(&left));
    block[32..].copy_from_slice(&words_to_bytes(&right));
    let flags = PARENT | if is_root { ROOT } else { 0 };
    first_8_words(compress(&IV, &block, BLOCK_LEN as u32, 0, flags))
}

/// Computes the 32-byte `BLAKE3` digest of `input`.
#[must_use]
pub fn hash(input: &[u8]) -> [u8; OUT_LEN] {
    if input.len() <= CHUNK_LEN {
        return words_to_bytes(&hash_chunk(input, 0, true));
    }

    let mut stack: Vec<[u32; 8]> = Vec::new();
    let chunks: Vec<&[u8]> = input.chunks(CHUNK_LEN).collect();
    for (idx, chunk) in chunks.iter().enumerate() {
        let chunk_index = idx as u64;
        let is_last = idx + 1 == chunks.len();
        let mut cv = hash_chunk(chunk, chunk_index, false);

        if !is_last {
            let mut total = chunk_index + 1;
            while total & 1 == 0 {
                let Some(left) = stack.pop() else {
                    break;
                };
                cv = parent_cv(left, cv, false);
                total >>= 1;
            }
            stack.push(cv);
        } else {
            let mut acc = cv;
            while let Some(left) = stack.pop() {
                let root = stack.is_empty();
                acc = parent_cv(left, acc, root);
            }
            return words_to_bytes(&acc);
        }
    }

    words_to_bytes(&IV)
}

/// Encodes a 32-byte digest as lowercase hex.
#[must_use]
pub fn to_hex(digest: &[u8; OUT_LEN]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake3_matches_official_empty_vector() {
        let hex = to_hex(&hash(b""));
        assert_eq!(
            hex,
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
    }

    #[test]
    fn blake3_is_deterministic_across_multiple_chunks() {
        let data: Vec<u8> = (0u32..5000).map(|i| (i % 251) as u8).collect();
        let h1 = to_hex(&hash(&data));
        let h2 = to_hex(&hash(&data));
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 64);

        let mut tampered = data.clone();
        tampered[2500] ^= 0x01;
        assert_ne!(h1, to_hex(&hash(&tampered)));
    }
}
