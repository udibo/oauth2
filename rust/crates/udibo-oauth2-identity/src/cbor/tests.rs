use super::*;

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn lenient(text: &str) -> Result<Cbor<'static>, CborError> {
    let bytes: &'static [u8] = Box::leak(hex(text).into_boxed_slice());
    decode(bytes, Encoding::Lenient)
}

fn minimal(text: &str) -> Result<Cbor<'static>, CborError> {
    let bytes: &'static [u8] = Box::leak(hex(text).into_boxed_slice());
    decode(bytes, Encoding::Minimal)
}

#[test]
fn reads_the_rfc_8949_appendix_a_examples_it_accepts() {
    assert_eq!(minimal("00").unwrap(), Cbor::Unsigned(0));
    assert_eq!(minimal("17").unwrap(), Cbor::Unsigned(23));
    assert_eq!(minimal("1818").unwrap(), Cbor::Unsigned(24));
    assert_eq!(minimal("1903e8").unwrap(), Cbor::Unsigned(1000));
    assert_eq!(minimal("1a000f4240").unwrap(), Cbor::Unsigned(1_000_000));
    assert_eq!(
        minimal("1b000000e8d4a51000").unwrap(),
        Cbor::Unsigned(1_000_000_000_000)
    );
    assert_eq!(
        lenient("1bffffffffffffffff").unwrap(),
        Cbor::Unsigned(u64::MAX)
    );
    assert_eq!(minimal("20").unwrap().as_i64(), Some(-1));
    assert_eq!(minimal("3863").unwrap().as_i64(), Some(-100));
    assert_eq!(lenient("3bffffffffffffffff").unwrap().as_i64(), None);
    assert_eq!(minimal("40").unwrap(), Cbor::Bytes(&[]));
    assert_eq!(minimal("4401020304").unwrap(), Cbor::Bytes(&[1, 2, 3, 4]));
    assert_eq!(minimal("6449455446").unwrap(), Cbor::Text("IETF"));
    assert_eq!(lenient("62c3bc").unwrap(), Cbor::Text("\u{fc}"));
    assert_eq!(minimal("f4").unwrap(), Cbor::Bool(false));
    assert_eq!(minimal("f5").unwrap(), Cbor::Bool(true));
    assert_eq!(minimal("f6").unwrap(), Cbor::Null);
    assert_eq!(minimal("f7").unwrap(), Cbor::Undefined);
    assert_eq!(
        minimal("83010203").unwrap(),
        Cbor::Array(vec![
            Cbor::Unsigned(1),
            Cbor::Unsigned(2),
            Cbor::Unsigned(3)
        ])
    );
    let map = minimal("a201020304").unwrap();
    assert_eq!(map.get_int(1), Some(&Cbor::Unsigned(2)));
    assert_eq!(map.get_int(3), Some(&Cbor::Unsigned(4)));
    let nested = minimal("a26161016162820203").unwrap();
    assert_eq!(nested.get_text("a"), Some(&Cbor::Unsigned(1)));
    assert_eq!(lenient("f93c00").unwrap(), Cbor::Float(0x3c00));
    assert_eq!(
        lenient("fb3ff199999999999a").unwrap(),
        Cbor::Float(0x3ff1_9999_9999_999a)
    );
}

#[test]
fn refuses_what_it_never_accepts() {
    for (input, why) in [
        ("5f42010243030405ff", "indefinite byte string"),
        ("9fff", "indefinite array"),
        ("bf61610161629f0203ffff", "indefinite map"),
        ("c11a514b67b0", "tag"),
        ("d84043010203", "tag 64"),
        ("a201020103", "duplicate key"),
        ("a2616101616102", "duplicate text key"),
        ("a1f401", "boolean key"),
        ("a1410101", "bytes key"),
        ("62c328", "invalid UTF-8"),
        ("ff", "lone break"),
        ("f0", "unassigned simple value"),
        ("f820", "two-byte simple value"),
        ("1c", "reserved additional information"),
        ("18", "truncated head"),
        ("4401", "truncated bytes"),
        ("810102", "trailing bytes"),
        ("8201", "truncated array"),
    ] {
        assert!(lenient(input).is_err(), "{why}");
        assert!(minimal(input).is_err(), "{why}");
    }
}

#[test]
fn minimal_encoding_refuses_long_heads_and_floats_that_lenient_reads() {
    for input in [
        "1817",
        "190017",
        "1a000000ff",
        "1b00000000ffffffff",
        "3817",
        "5801ff",
        "780161",
        "980101",
        "b8010102",
        "f93c00",
        "fa47c35000",
        "fb3ff199999999999a",
    ] {
        assert!(lenient(input).is_ok(), "{input}");
        assert!(minimal(input).is_err(), "{input}");
    }
}

#[test]
fn minimal_encoding_refuses_what_simplewebauthns_cbor_cannot_round_trip() {
    assert_eq!(
        minimal("1b001fffffffffffff").unwrap(),
        Cbor::Unsigned((1 << 53) - 1)
    );
    assert!(minimal("1b0020000000000000").is_err());
    assert!(minimal("3b0020000000000000").is_err());
    assert!(lenient("1b0020000000000000").is_ok());
    assert!(minimal("62c3a9").is_err());
    assert!(minimal("a16162c3a9").is_err());
    assert!(lenient("62c3a9").is_ok());
}

#[test]
fn bounds_depth_and_element_counts() {
    let deep = format!("{}00", "81".repeat(MAX_DEPTH));
    assert!(lenient(&deep).is_ok());
    let deeper = format!("{}00", "81".repeat(MAX_DEPTH + 1));
    assert!(lenient(&deeper).is_err());

    let most = format!("9840{}", "00".repeat(64));
    assert!(lenient(&most).is_ok());
    let too_many = format!("9841{}", "00".repeat(65));
    assert!(lenient(&too_many).is_err());
    assert!(lenient("9bffffffffffffffff").is_err());
    assert!(lenient("bbffffffffffffffff").is_err());
    assert!(lenient("5bffffffffffffffff").is_err());
    assert!(lenient("7bffffffffffffffff").is_err());
}

#[test]
fn answers_the_bytes_after_the_first_item() {
    let input = hex("a10102ff00");
    let (item, rest) = decode_first(&input, Encoding::Minimal).unwrap();
    assert_eq!(item.get_int(1), Some(&Cbor::Unsigned(2)));
    assert_eq!(rest, [0xff, 0x00]);
}

/// A fixed xorshift sequence, so a failure reproduces.
fn generated(seed: u64) -> impl Iterator<Item = u64> {
    let mut state = seed;
    std::iter::repeat_with(move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    })
}

#[test]
fn never_panics_on_random_or_mutated_input() {
    let samples = [
        hex("a301634f4b500327206745643235353139"),
        hex(
            "a5010203262001215820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f225820000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        ),
        hex("a363666d74646e6f6e656761747453746d74a068617574684461746141ff"),
    ];
    let mut random = generated(0x9e37_79b9_7f4a_7c15);
    for round in 0..20_000u64 {
        let len = (random.next().unwrap() % 96) as usize;
        let mut input: Vec<u8> = if round % 2 == 0 {
            (0..len).map(|_| random.next().unwrap() as u8).collect()
        } else {
            samples[(round as usize / 2) % samples.len()].clone()
        };
        if !input.is_empty() {
            for _ in 0..(random.next().unwrap() % 4) {
                let at = (random.next().unwrap() as usize) % input.len();
                input[at] = random.next().unwrap() as u8;
            }
        }
        let _ = decode_first(&input, Encoding::Lenient);
        let _ = decode_first(&input, Encoding::Minimal);
    }
}
