use std::error::Error as StdError;
use std::fmt;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Encodes `bytes` as base64url without padding (RFC 4648 section 5).
///
/// ```
/// use udibo_oauth2::crypto::base64url_encode;
///
/// assert_eq!(base64url_encode(b"\xfb\xff"), "-_8");
/// ```
pub fn base64url_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 6 {
            bits -= 6;
            out.push(symbol(buffer >> bits));
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(symbol(buffer << (6 - bits)));
    }
    out
}

fn symbol(index: u32) -> char {
    let index = usize::try_from(index & 0x3f).unwrap_or(0);
    ALPHABET.get(index).map_or('A', |&byte| char::from(byte))
}

fn sextet(byte: u8) -> Option<u32> {
    let value = match byte {
        b'A'..=b'Z' => byte - b'A',
        b'a'..=b'z' => byte - b'a' + 26,
        b'0'..=b'9' => byte - b'0' + 52,
        b'-' => 62,
        b'_' => 63,
        _ => return None,
    };
    Some(u32::from(value))
}

/// The error [`base64url_decode`] returns for input that is not base64url.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Base64UrlError;

impl fmt::Display for Base64UrlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("cannot decode input as base64url")
    }
}

impl StdError for Base64UrlError {}

/// Decodes base64url, with or without `=` padding.
///
/// Up to two trailing `=` are dropped, whatever the length, and the bits left
/// over after the last whole byte are ignored, as the TypeScript decoder does.
///
/// # Errors
///
/// [`Base64UrlError`] for a character outside the base64url alphabet
/// (including `+`, `/` and whitespace), `=` anywhere but the end, or an
/// unpadded length that leaves a remainder of 1 when divided by 4.
pub fn base64url_decode(value: &str) -> Result<Vec<u8>, Base64UrlError> {
    let bytes = value.as_bytes();
    let window_start = bytes.len().saturating_sub(2);
    let tail = bytes.get(window_start..).unwrap_or_default();
    let unpadded = match tail.iter().position(|&byte| byte == b'=') {
        Some(offset) => {
            let cut = window_start + offset;
            if bytes
                .get(cut..)
                .unwrap_or_default()
                .iter()
                .any(|&b| b != b'=')
            {
                return Err(Base64UrlError);
            }
            bytes.get(..cut).unwrap_or_default()
        }
        None => bytes,
    };
    if unpadded.len() % 4 == 1 {
        return Err(Base64UrlError);
    }
    let mut out = Vec::with_capacity(unpadded.len() * 3 / 4);
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for &byte in unpadded {
        buffer = (buffer << 6) | sextet(byte).ok_or(Base64UrlError)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buffer >> bits) & 0xff).unwrap_or(0));
            buffer &= (1 << bits) - 1;
        }
    }
    Ok(out)
}

/// Decodes a JWS segment, refusing every spelling but the canonical one.
///
/// RFC 7515 section 2 defines base64url without padding. Accepting only the
/// one unpadded spelling with zero trailing bits keeps a signed token from
/// having several strings that verify.
///
/// # Errors
///
/// [`Base64UrlError`] for padding, a character outside the base64url
/// alphabet, a length that leaves a remainder of 1 when divided by 4, or
/// non-zero bits after the last whole byte.
///
/// # Examples
///
/// ```
/// use udibo_oauth2::crypto::base64url_decode_canonical;
///
/// assert_eq!(base64url_decode_canonical("AQ").unwrap(), [1]);
/// assert!(base64url_decode_canonical("AR").is_err());
/// assert!(base64url_decode_canonical("AQ==").is_err());
/// ```
pub fn base64url_decode_canonical(value: &str) -> Result<Vec<u8>, Base64UrlError> {
    let unused_bits = match value.len() % 4 {
        0 => 0,
        2 => 4,
        3 => 2,
        _ => return Err(Base64UrlError),
    };
    let last = value
        .bytes()
        .last()
        .map_or(Some(0), sextet)
        .ok_or(Base64UrlError)?;
    if last & ((1 << unused_bits) - 1) != 0 || value.contains('=') {
        return Err(Base64UrlError);
    }
    base64url_decode(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_decoding_refuses_every_other_spelling() {
        let data: Vec<u8> = (0..=255).collect();
        for len in 0..16 {
            let encoded = base64url_encode(&data[..len]);
            assert_eq!(base64url_decode_canonical(&encoded).unwrap(), &data[..len]);
        }
        for bad in ["AR", "AQJ", "AQ==", "AQ=", "A", "+/8", "AQ I", "AQ\n"] {
            assert_eq!(
                base64url_decode_canonical(bad),
                Err(Base64UrlError),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn round_trips_every_length() {
        let data: Vec<u8> = (0..=255).collect();
        for len in 0..data.len() {
            let slice = &data[..len];
            assert_eq!(base64url_decode(&base64url_encode(slice)).unwrap(), slice);
        }
    }

    #[test]
    fn encodes_rfc_4648_test_vectors_without_padding() {
        for (input, expected) in [
            ("", ""),
            ("f", "Zg"),
            ("fo", "Zm8"),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg"),
            ("fooba", "Zm9vYmE"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64url_encode(input.as_bytes()), expected);
        }
    }

    #[test]
    fn decodes_like_the_typescript_decoder() {
        let ok = |input: &str| base64url_decode(input).unwrap();
        assert_eq!(ok("Zg"), b"f");
        assert_eq!(ok("Zg=="), b"f");
        assert_eq!(ok("Zg="), b"f");
        assert_eq!(ok("Zm8="), b"fo");
        assert_eq!(ok("Zm9v=="), b"foo");
        assert_eq!(ok("Zh"), b"f", "leftover bits are ignored");
        assert_eq!(ok(""), b"");
        assert_eq!(ok("=="), b"");
        for bad in [
            "Z", "Zm9vY", "Zg+/", "Zg/=", "Z g", "Zg===", "Z=g", "Zg=a", "é", "\n",
        ] {
            assert_eq!(base64url_decode(bad), Err(Base64UrlError), "{bad:?}");
        }
    }
}
