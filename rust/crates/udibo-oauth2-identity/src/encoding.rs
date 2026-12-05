use std::fmt::Write as _;

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// A random version 4 UUID, as `crypto.randomUUID()` returns.
pub(crate) fn random_uuid() -> String {
    let mut bytes = [0u8; 16];
    udibo_oauth2::crypto::fill_random(&mut bytes);
    if let Some(byte) = bytes.get_mut(6) {
        *byte = (*byte & 0x0f) | 0x40;
    }
    if let Some(byte) = bytes.get_mut(8) {
        *byte = (*byte & 0x3f) | 0x80;
    }
    let hex = hex(&bytes);
    let mut out = String::with_capacity(36);
    for (index, c) in hex.chars().enumerate() {
        if matches!(index, 8 | 12 | 16 | 20) {
            out.push('-');
        }
        out.push(c);
    }
    out
}

/// About a century: the stand-in for "forever" when `now + span` would
/// overflow `SystemTime`, as TypeScript's `Infinity` durations do.
const FOREVER: std::time::Duration = std::time::Duration::from_secs(100 * 365 * 24 * 60 * 60);

/// `now + span`, clamped so a huge span (`Duration::MAX` for "never") cannot
/// panic on overflow.
pub(crate) fn add_span(
    now: std::time::SystemTime,
    span: std::time::Duration,
) -> std::time::SystemTime {
    now.checked_add(span)
        .or_else(|| now.checked_add(FOREVER))
        .unwrap_or(now)
}

/// `Number(value)` as JavaScript converts a string: trimmed, empty is zero,
/// `Infinity` and the `0x`/`0o`/`0b` prefixes are read, anything else that is
/// not a decimal literal is `NaN`.
pub(crate) fn js_number(value: &str) -> f64 {
    let value = js_trim(value);
    if value.is_empty() {
        return 0.0;
    }
    match value {
        "Infinity" | "+Infinity" => return f64::INFINITY,
        "-Infinity" => return f64::NEG_INFINITY,
        _ => {}
    }
    let radix = match value.get(..2) {
        Some("0x" | "0X") => Some(16),
        Some("0o" | "0O") => Some(8),
        Some("0b" | "0B") => Some(2),
        _ => None,
    };
    if let Some(radix) = radix {
        let digits = value.get(2..).unwrap_or_default();
        if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
            return f64::NAN;
        }
        return digits.chars().fold(0.0, |total, c| {
            total * f64::from(radix) + f64::from(c.to_digit(radix).unwrap_or(0))
        });
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '+' | '-' | '.' | 'e' | 'E'))
    {
        return f64::NAN;
    }
    value.parse::<f64>().unwrap_or(f64::NAN)
}

/// Standard base64 (`+` and `/`), padding optional, as the TypeScript
/// decoder reads it; `None` for anything else.
pub(crate) fn decode_base64(value: &str) -> Option<Vec<u8>> {
    if value.contains(['-', '_']) {
        return None;
    }
    udibo_oauth2::crypto::base64url_decode(&value.replace('+', "-").replace('/', "_")).ok()
}

/// Whether `c` is whitespace to JavaScript's `String.prototype.trim` and the
/// regular expression `\s`: Unicode `White_Space` without U+0085, plus U+FEFF.
pub(crate) fn is_js_whitespace(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{0B}' | '\u{0C}' | '\r' | ' ' | '\u{A0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200A}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202F}'
                | '\u{205F}'
                | '\u{3000}'
                | '\u{FEFF}'
    )
}

/// `value.trim()` as JavaScript trims.
pub(crate) fn js_trim(value: &str) -> &str {
    value.trim_matches(is_js_whitespace)
}

/// The length of `value` as JavaScript counts it, in UTF-16 code units.
pub(crate) fn js_length(value: &str) -> usize {
    value.encode_utf16().count()
}

/// Percent-encodes UTF-8 bytes as JavaScript's `encodeURIComponent` does.
pub(crate) fn encode_uri_component(value: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&byte) {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn base32_char(value: u32) -> char {
    char::from(
        BASE32_ALPHABET
            .get((value & 31) as usize)
            .copied()
            .unwrap_or(b'A'),
    )
}

/// RFC 4648 base32 without padding.
pub(crate) fn encode_base32_unpadded(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(base32_char(buffer >> bits));
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(base32_char(buffer << (5 - bits)));
    }
    out
}

/// Decodes unpadded RFC 4648 base32 (upper-case alphabet only), as the
/// TypeScript decoder reads it once padding is stripped: a length leaving a
/// remainder of 1, 3 or 6 when divided by 8 is refused, and leftover bits are
/// dropped. `None` for anything else.
pub(crate) fn decode_base32_unpadded(value: &str) -> Option<Vec<u8>> {
    if matches!(value.len() % 8, 1 | 3 | 6) {
        return None;
    }
    let mut out = Vec::with_capacity(value.len() * 5 / 8);
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for byte in value.bytes() {
        let index = BASE32_ALPHABET.iter().position(|&c| c == byte)?;
        buffer = (buffer << 5) | index as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_numbers_as_javascript_number_does() {
        for (input, expected) in [
            ("600000", 600_000.0),
            (" 42\n", 42.0),
            ("", 0.0),
            ("1e3", 1000.0),
            ("0x10", 16.0),
            ("0b11", 3.0),
            ("+5", 5.0),
            (".5", 0.5),
            ("Infinity", f64::INFINITY),
        ] {
            assert_eq!(js_number(input), expected, "{input:?}");
        }
        for input in ["abc", "1e", "inf", "NaN", "0x", "12px", "1_000"] {
            assert!(js_number(input).is_nan(), "{input:?}");
        }
    }

    #[test]
    fn decodes_standard_base64_with_optional_padding() {
        assert_eq!(decode_base64("aGFzaA").as_deref(), Some(&b"hash"[..]));
        assert_eq!(decode_base64("aGFzaA==").as_deref(), Some(&b"hash"[..]));
        assert_eq!(decode_base64("+/8").as_deref(), Some(&[0xfb, 0xff][..]));
        assert_eq!(decode_base64("-_8"), None);
        assert_eq!(decode_base64("a"), None);
        assert_eq!(decode_base64("!!!"), None);
    }

    #[test]
    fn trims_what_javascript_trims_and_keeps_what_it_keeps() {
        assert_eq!(js_trim("\u{FEFF}\u{3000} a \u{2029}"), "a");
        assert_eq!(js_trim("\u{85}a\u{85}"), "\u{85}a\u{85}");
        assert_eq!(js_trim("\u{200B}a"), "\u{200B}a");
    }

    #[test]
    fn makes_version_4_uuids() {
        let uuid = random_uuid();
        assert_eq!(uuid.len(), 36);
        assert_eq!(uuid.as_bytes()[14], b'4');
        assert!(matches!(uuid.as_bytes()[19], b'8' | b'9' | b'a' | b'b'));
        assert_ne!(uuid, random_uuid());
    }

    #[test]
    fn counts_utf16_code_units() {
        assert_eq!(js_length("abc"), 3);
        assert_eq!(js_length("é"), 1);
        assert_eq!(js_length("🔑"), 2);
    }
}
