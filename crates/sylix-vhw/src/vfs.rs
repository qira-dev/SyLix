//! Unicode `NFC <-> NFD` path normalization & Windows reserved-name virtualization (`S24`, `docs/04 §1.3`).

/// VFS personality policy controlling case-sensitivity and normalization (`S24`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VfsPolicy {
    /// Linux / Android: case-sensitive, byte-exact.
    PosixCaseSensitive,
    /// macOS / iOS (APFS): normalization-insensitive (`NFC <-> NFD`), case-insensitive by default.
    DarwinApfs,
    /// Windows: case-insensitive, reserved device names (`CON`, `NUL`, `AUX`, `PRN`, `COM1-9`, `LPT1-9`).
    WindowsNtfs,
}

/// Checks if a filename stem matches a Windows reserved device name (`S24`).
#[must_use]
pub fn is_windows_reserved_name(component: &str) -> bool {
    let stem = component.split('.').next().unwrap_or(component);
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Decomposes common Bengali and Latin precomposed characters to canonical `NFD` form.
#[must_use]
pub fn normalize_nfd(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            // Bengali canonical decompositions (split vowels & nukta forms)
            '\u{09CB}' => {
                out.push('\u{09C7}');
                out.push('\u{09BE}');
            }
            '\u{09CC}' => {
                out.push('\u{09C7}');
                out.push('\u{09D7}');
            }
            '\u{09DC}' => {
                out.push('\u{09A1}');
                out.push('\u{09BC}');
            }
            '\u{09DD}' => {
                out.push('\u{09A2}');
                out.push('\u{09BC}');
            }
            '\u{09DF}' => {
                out.push('\u{09AF}');
                out.push('\u{09BC}');
            }
            // Common Latin precomposed characters
            '\u{00E9}' => {
                out.push('e');
                out.push('\u{0301}');
            }
            '\u{00C9}' => {
                out.push('E');
                out.push('\u{0301}');
            }
            '\u{00F6}' => {
                out.push('o');
                out.push('\u{0308}');
            }
            '\u{00D6}' => {
                out.push('O');
                out.push('\u{0308}');
            }
            '\u{00FC}' => {
                out.push('u');
                out.push('\u{0308}');
            }
            '\u{00E4}' => {
                out.push('a');
                out.push('\u{0308}');
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Composes common Bengali and Latin decomposed sequences back into canonical `NFC` form.
#[must_use]
pub fn normalize_nfc(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < chars.len() {
        if i + 1 < chars.len() {
            let pair = (chars[i], chars[i + 1]);
            let composed = match pair {
                ('\u{09C7}', '\u{09BE}') => Some('\u{09CB}'),
                ('\u{09C7}', '\u{09D7}') => Some('\u{09CC}'),
                ('\u{09A1}', '\u{09BC}') => Some('\u{09DC}'),
                ('\u{09A2}', '\u{09BC}') => Some('\u{09DD}'),
                ('\u{09AF}', '\u{09BC}') => Some('\u{09DF}'),
                ('e', '\u{0301}') => Some('\u{00E9}'),
                ('E', '\u{0301}') => Some('\u{00C9}'),
                ('o', '\u{0308}') => Some('\u{00F6}'),
                ('O', '\u{0308}') => Some('\u{00D6}'),
                ('u', '\u{0308}') => Some('\u{00FC}'),
                ('a', '\u{0308}') => Some('\u{00E4}'),
                _ => None,
            };
            if let Some(c) = composed {
                out.push(c);
                i += 2;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// Produces the canonical VFS lookup key according to guest personality policy (`S24`).
#[must_use]
pub fn canonical_lookup_key(path: &str, policy: VfsPolicy) -> String {
    let slashed = path.replace('\\', "/");
    match policy {
        VfsPolicy::PosixCaseSensitive => slashed,
        VfsPolicy::DarwinApfs => normalize_nfc(&slashed).to_lowercase(),
        VfsPolicy::WindowsNtfs => normalize_nfc(&slashed).to_lowercase(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bengali_nfd_and_nfc_paths_match() {
        let nfc = "বাংলা/কোকিল/পাড়া/বয়ান.txt";
        let nfd = normalize_nfd(nfc);
        assert_eq!(
            canonical_lookup_key(nfc, VfsPolicy::DarwinApfs),
            canonical_lookup_key(&nfd, VfsPolicy::DarwinApfs)
        );
        assert_eq!(normalize_nfc(&nfd), normalize_nfc(nfc));
    }

    #[test]
    fn windows_reserved_names_detected() {
        assert!(is_windows_reserved_name("CON"));
        assert!(is_windows_reserved_name("nul.txt"));
        assert!(is_windows_reserved_name("com1.log"));
        assert!(is_windows_reserved_name("LPT9"));
        assert!(!is_windows_reserved_name("config.toml"));
        assert!(!is_windows_reserved_name("nullbyte"));
    }
}
