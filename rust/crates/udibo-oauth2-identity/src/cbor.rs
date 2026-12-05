//! A small, strict CBOR (RFC 8949) reader for WebAuthn: attestation
//! objects, COSE keys and authenticator extensions. Definite lengths only;
//! tags, duplicate map keys, invalid UTF-8 and map keys other than integers
//! and text are refused. Every length is bounded by the input left, nesting
//! by [`MAX_DEPTH`] and container sizes by [`MAX_ELEMENTS`], so hostile input
//! can neither panic nor allocate much.
//!
//! [`Encoding::Minimal`] also refuses any head longer than needed, any
//! float, any argument above 2^53 - 1 and non-ASCII text, so the bytes
//! read are exactly what re-encoding the value gives:
//! SimpleWebAuthn re-encodes the credential public key and the extensions
//! map and advances by the re-encoded length.

use std::fmt;

/// The deepest nesting accepted.
pub(crate) const MAX_DEPTH: usize = 16;
/// The most items in one array or entries in one map.
pub(crate) const MAX_ELEMENTS: u64 = 64;

/// A decoded CBOR item, borrowing strings from the input.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Cbor<'a> {
    /// An unsigned integer (major type 0).
    Unsigned(u64),
    /// A negative integer `-1 - n` (major type 1), holding `n`.
    Negative(u64),
    /// A byte string.
    Bytes(&'a [u8]),
    /// A text string.
    Text(&'a str),
    /// An array.
    Array(Vec<Cbor<'a>>),
    /// A map, in encoded order.
    Map(Vec<(Cbor<'a>, Cbor<'a>)>),
    /// `false` or `true`.
    Bool(bool),
    /// `null`.
    Null,
    /// `undefined`.
    Undefined,
    /// A half, single or double float, as its raw bits.
    Float(u64),
}

impl<'a> Cbor<'a> {
    /// The integer value, when this is an integer that fits `i64`.
    pub(crate) fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Unsigned(n) => i64::try_from(*n).ok(),
            Self::Negative(n) => i64::try_from(*n).ok().map(|n| -1 - n),
            _ => None,
        }
    }

    /// The value under `key` in a map.
    pub(crate) fn get(&self, key: &Cbor<'_>) -> Option<&Cbor<'a>> {
        match self {
            Self::Map(entries) => entries
                .iter()
                .find(|(candidate, _)| candidate == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    /// The value under the text key `key` in a map.
    pub(crate) fn get_text(&self, key: &str) -> Option<&Cbor<'a>> {
        self.get(&Cbor::Text(key))
    }

    /// The value under the integer key `key` in a map.
    pub(crate) fn get_int(&self, key: i64) -> Option<&Cbor<'a>> {
        let key = if key >= 0 {
            Cbor::Unsigned(key.unsigned_abs())
        } else {
            Cbor::Negative(key.unsigned_abs() - 1)
        };
        self.get(&key)
    }
}

const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// Whether non-minimal encodings are accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Encoding {
    /// Any definite-length head.
    Lenient,
    /// Shortest-form heads only, no floats, no argument above 2^53 - 1 and
    /// ASCII text only: what `@levischuck/tiny-cbor` (behind SimpleWebAuthn)
    /// re-encodes to the same bytes.
    Minimal,
}

/// Why CBOR could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CborError(&'static str);

impl fmt::Display for CborError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "malformed CBOR: {}", self.0)
    }
}

impl std::error::Error for CborError {}

/// Reads the first item of `input` and answers it with the bytes after it.
pub(crate) fn decode_first(
    input: &[u8],
    encoding: Encoding,
) -> Result<(Cbor<'_>, &[u8]), CborError> {
    let mut reader = Reader {
        input,
        position: 0,
        encoding,
    };
    let item = reader.item(0)?;
    let rest = input.get(reader.position..).ok_or(CborError("position"))?;
    Ok((item, rest))
}

/// Reads `input` as exactly one item.
pub(crate) fn decode(input: &[u8], encoding: Encoding) -> Result<Cbor<'_>, CborError> {
    let (item, rest) = decode_first(input, encoding)?;
    if !rest.is_empty() {
        return Err(CborError("trailing bytes"));
    }
    Ok(item)
}

struct Reader<'a> {
    input: &'a [u8],
    position: usize,
    encoding: Encoding,
}

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8, CborError> {
        let byte = *self
            .input
            .get(self.position)
            .ok_or(CborError("truncated"))?;
        self.position = self.position.checked_add(1).ok_or(CborError("position"))?;
        Ok(byte)
    }

    fn take(&mut self, len: u64) -> Result<&'a [u8], CborError> {
        let len = usize::try_from(len).map_err(|_| CborError("length"))?;
        let end = self.position.checked_add(len).ok_or(CborError("length"))?;
        let bytes = self
            .input
            .get(self.position..end)
            .ok_or(CborError("truncated"))?;
        self.position = end;
        Ok(bytes)
    }

    fn remaining(&self) -> u64 {
        self.input.len().saturating_sub(self.position) as u64
    }

    fn argument(&mut self, info: u8) -> Result<u64, CborError> {
        let (value, minimum) = match info {
            0..=23 => return Ok(u64::from(info)),
            24 => (u64::from(self.byte()?), 24),
            25 => (u64::from(u16::from_be_bytes(self.array()?)), 0x100),
            26 => (u64::from(u32::from_be_bytes(self.array()?)), 0x1_0000),
            27 => (u64::from_be_bytes(self.array()?), 0x1_0000_0000),
            31 => return Err(CborError("indefinite length")),
            _ => return Err(CborError("reserved additional information")),
        };
        if self.encoding == Encoding::Minimal && value < minimum {
            return Err(CborError("non-minimal head"));
        }
        if self.encoding == Encoding::Minimal && value > MAX_SAFE_INTEGER {
            return Err(CborError("argument above 2^53 - 1"));
        }
        Ok(value)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], CborError> {
        let bytes = self.take(N as u64)?;
        bytes.try_into().map_err(|_| CborError("truncated"))
    }

    fn count(&self, count: u64, per_element: u64) -> Result<usize, CborError> {
        if count > MAX_ELEMENTS || count.saturating_mul(per_element) > self.remaining() {
            return Err(CborError("too many elements"));
        }
        usize::try_from(count).map_err(|_| CborError("length"))
    }

    fn item(&mut self, depth: usize) -> Result<Cbor<'a>, CborError> {
        if depth > MAX_DEPTH {
            return Err(CborError("nested too deeply"));
        }
        let initial = self.byte()?;
        let major = initial >> 5;
        let info = initial & 0x1f;
        match major {
            0 => Ok(Cbor::Unsigned(self.argument(info)?)),
            1 => Ok(Cbor::Negative(self.argument(info)?)),
            2 => {
                let len = self.argument(info)?;
                Ok(Cbor::Bytes(self.take(len)?))
            }
            3 => {
                let len = self.argument(info)?;
                let bytes = self.take(len)?;
                if self.encoding == Encoding::Minimal && !bytes.is_ascii() {
                    return Err(CborError("non-ASCII text"));
                }
                std::str::from_utf8(bytes)
                    .map(Cbor::Text)
                    .map_err(|_| CborError("invalid UTF-8"))
            }
            4 => {
                let count = self.argument(info)?;
                let count = self.count(count, 1)?;
                let mut items = Vec::with_capacity(count);
                for _ in 0..count {
                    items.push(self.item(depth + 1)?);
                }
                Ok(Cbor::Array(items))
            }
            5 => {
                let count = self.argument(info)?;
                let count = self.count(count, 2)?;
                let mut entries: Vec<(Cbor<'a>, Cbor<'a>)> = Vec::with_capacity(count);
                for _ in 0..count {
                    let key = self.item(depth + 1)?;
                    if !matches!(key, Cbor::Unsigned(_) | Cbor::Negative(_) | Cbor::Text(_)) {
                        return Err(CborError("map key is not an integer or text"));
                    }
                    if entries.iter().any(|(existing, _)| *existing == key) {
                        return Err(CborError("duplicate map key"));
                    }
                    let value = self.item(depth + 1)?;
                    entries.push((key, value));
                }
                Ok(Cbor::Map(entries))
            }
            6 => Err(CborError("tags are not accepted")),
            _ => self.simple(info),
        }
    }

    fn simple(&mut self, info: u8) -> Result<Cbor<'a>, CborError> {
        match info {
            20 => Ok(Cbor::Bool(false)),
            21 => Ok(Cbor::Bool(true)),
            22 => Ok(Cbor::Null),
            23 => Ok(Cbor::Undefined),
            25..=27 if self.encoding == Encoding::Minimal => Err(CborError("float")),
            25 => Ok(Cbor::Float(u64::from(u16::from_be_bytes(self.array()?)))),
            26 => Ok(Cbor::Float(u64::from(u32::from_be_bytes(self.array()?)))),
            27 => Ok(Cbor::Float(u64::from_be_bytes(self.array()?))),
            31 => Err(CborError("unexpected break")),
            _ => Err(CborError("unassigned simple value")),
        }
    }
}

#[cfg(test)]
mod tests;
