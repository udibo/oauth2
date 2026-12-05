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

#[cfg(test)]
mod tests {
    use super::*;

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
