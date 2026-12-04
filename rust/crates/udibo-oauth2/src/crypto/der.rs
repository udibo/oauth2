//! The few DER structures the aws-lc-rs backend reads to export private keys:
//! PKCS#8 `PrivateKeyInfo` and PKCS#1 `RSAPrivateKey`.

/// One DER element: its tag and contents.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Element<'a> {
    pub(crate) tag: u8,
    pub(crate) contents: &'a [u8],
}

/// Reads one element from the front of `input`, returning it and the rest.
pub(crate) fn read(input: &[u8]) -> Option<(Element<'_>, &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let (bytes, rest) = rest.split_at_checked(count)?;
        let len = bytes
            .iter()
            .fold(0usize, |len, byte| (len << 8) | usize::from(*byte));
        (len, rest)
    };
    let (contents, rest) = rest.split_at_checked(len)?;
    Some((Element { tag, contents }, rest))
}

/// The elements of a SEQUENCE's contents, in order.
pub(crate) fn elements(mut contents: &[u8]) -> Option<Vec<Element<'_>>> {
    let mut out = Vec::new();
    while !contents.is_empty() {
        let (element, rest) = read(contents)?;
        out.push(element);
        contents = rest;
    }
    Some(out)
}

pub(crate) const INTEGER: u8 = 0x02;
pub(crate) const OCTET_STRING: u8 = 0x04;
pub(crate) const SEQUENCE: u8 = 0x30;
pub(crate) const CONTEXT_0: u8 = 0x80;

/// The `privateKey` OCTET STRING contents of a PKCS#8 `PrivateKeyInfo`.
pub(crate) fn pkcs8_private_key(document: &[u8]) -> Option<&[u8]> {
    let (outer, _) = read(document)?;
    if outer.tag != SEQUENCE {
        return None;
    }
    let fields = elements(outer.contents)?;
    let key = fields.get(2)?;
    (key.tag == OCTET_STRING).then_some(key.contents)
}

/// An INTEGER's big-endian magnitude without leading zero bytes.
pub(crate) fn unsigned(element: &Element<'_>) -> Option<Vec<u8>> {
    if element.tag != INTEGER {
        return None;
    }
    let start = element
        .contents
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(element.contents.len());
    let magnitude = element.contents.get(start..)?;
    Some(if magnitude.is_empty() {
        vec![0]
    } else {
        magnitude.to_vec()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_short_and_long_lengths() {
        assert_eq!(
            read(&[0x04, 0x02, 0xaa, 0xbb, 0xcc]),
            Some((
                Element {
                    tag: 0x04,
                    contents: &[0xaa, 0xbb]
                },
                &[0xcc][..]
            ))
        );
        let mut long = vec![0x04, 0x81, 0x80];
        long.extend([7; 0x80]);
        assert_eq!(read(&long).map(|(e, _)| e.contents.len()), Some(0x80));
    }

    #[test]
    fn refuses_truncated_and_indefinite_lengths() {
        assert_eq!(read(&[0x04, 0x03, 0xaa]), None);
        assert_eq!(read(&[0x04, 0x80]), None);
        assert_eq!(read(&[0x04]), None);
    }

    #[test]
    fn strips_integer_sign_padding() {
        let element = Element {
            tag: INTEGER,
            contents: &[0x00, 0x80, 0x01],
        };
        assert_eq!(unsigned(&element), Some(vec![0x80, 0x01]));
        assert_eq!(
            unsigned(&Element {
                tag: INTEGER,
                contents: &[0x00]
            }),
            Some(vec![0])
        );
        assert_eq!(
            unsigned(&Element {
                tag: OCTET_STRING,
                contents: &[1]
            }),
            None
        );
    }
}
