//! `totp.test.ts`. "rejects unusable digits, period, or windows" and
//! "rejects non-positive-integer digits and period" check values the Rust
//! types (`NonZeroU32`, `u32`) cannot hold.

use std::num::NonZeroU32;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::encoding::encode_base32_unpadded;
use crate::mfa::*;

const SHA1_SEED: &[u8] = b"12345678901234567890";
const SHA256_SEED: &[u8] = b"12345678901234567890123456789012";
const SHA512_SEED: &[u8] = b"1234567890123456789012345678901234567890123456789012345678901234";

const RFC_VECTORS: [(u64, [&str; 3]); 6] = [
    (59, ["94287082", "46119246", "90693936"]),
    (1_111_111_109, ["07081804", "68084774", "25091201"]),
    (1_111_111_111, ["14050471", "67062674", "99943326"]),
    (1_234_567_890, ["89005924", "91819424", "93441116"]),
    (2_000_000_000, ["69279037", "90698825", "38618901"]),
    (20_000_000_000, ["65353130", "77737706", "47863826"]),
];

fn at_ms(ms: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_millis(ms)
}

fn digits(n: u32) -> TotpSettings {
    TotpSettings::default().with_digits(NonZeroU32::new(n).unwrap())
}

fn code(key: TotpKey<'_>, ms: u64, settings: &TotpSettings) -> String {
    generate_totp_code(key, at_ms(ms), settings).unwrap()
}

fn verify(code: &str, ms: u64, settings: &TotpSettings, windows: u32) -> TotpVerification {
    verify_totp_code(
        TotpKey::Bytes(SHA1_SEED),
        code,
        at_ms(ms),
        settings,
        windows,
    )
    .unwrap()
}

#[test]
fn matches_the_rfc_6238_appendix_b_vectors_for_every_algorithm() {
    let seeds = [
        (TotpAlgorithm::Sha1, SHA1_SEED),
        (TotpAlgorithm::Sha256, SHA256_SEED),
        (TotpAlgorithm::Sha512, SHA512_SEED),
    ];
    for (column, (algorithm, seed)) in seeds.into_iter().enumerate() {
        let settings = digits(8).with_algorithm(algorithm);
        for (seconds, codes) in RFC_VECTORS {
            assert_eq!(
                code(TotpKey::Bytes(seed), seconds * 1000, &settings),
                codes[column],
                "{algorithm:?} at {seconds}"
            );
        }
    }
}

#[test]
fn accepts_the_secret_as_base32_unpadded_padded_or_lowercase() {
    let unpadded = encode_base32_unpadded(SHA1_SEED);
    let padded = format!("{unpadded}{}", "=".repeat((8 - unpadded.len() % 8) % 8));
    for secret in [padded.clone(), unpadded.clone(), unpadded.to_lowercase()] {
        assert_eq!(
            code(TotpKey::Base32(&secret), 59_000, &digits(8)),
            "94287082"
        );
    }
}

#[test]
fn defaults_to_6_digits_zero_padded() {
    assert_eq!(
        code(TotpKey::Bytes(SHA1_SEED), 59_000, &TotpSettings::default()),
        "287082"
    );
}

#[test]
fn generates_20_random_bytes_with_an_unpadded_base32_round_trip() {
    let generated = generate_totp_secret();
    assert_eq!(generated.secret.len(), 20);
    let base32 = generated.base32.expose_secret();
    assert_eq!(base32.len(), 32);
    assert!(
        base32
            .bytes()
            .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b))
    );
    assert_eq!(decode_totp_secret(base32).unwrap(), generated.secret);
}

#[test]
fn generates_a_different_secret_each_call() {
    assert_ne!(generate_totp_secret().base32, generate_totp_secret().base32);
}

#[test]
fn decode_tolerates_lowercase_whitespace_and_missing_padding() {
    let generated = generate_totp_secret();
    let base32 = generated.base32.expose_secret();
    assert_eq!(
        decode_totp_secret(&base32.to_lowercase()).unwrap(),
        generated.secret
    );
    let spaced = format!("{} {}", &base32[..4], &base32[4..]);
    assert_eq!(decode_totp_secret(&spaced).unwrap(), generated.secret);
    let padded = format!("{base32}========");
    assert_eq!(decode_totp_secret(&padded[..40]).unwrap(), generated.secret);
}

#[test]
fn decode_rejects_values_that_are_not_base32() {
    assert!(decode_totp_secret("not base32!").is_err());
}

#[test]
fn accepts_the_exact_step_code_and_reports_the_matched_step() {
    assert_eq!(
        verify("94287082", 59_000, &digits(8), 0),
        TotpVerification::Valid { matched_step: 1 }
    );
}

#[test]
fn accepts_one_step_of_skew_either_side_by_default_and_rejects_beyond_it() {
    let at = 1_111_111_111_000;
    let settings = TotpSettings::default();
    let current = code(TotpKey::Bytes(SHA1_SEED), at, &settings);
    for skew in [-1i64, 0, 1] {
        let ms = (at as i64 + skew * 30_000) as u64;
        assert_eq!(
            verify(&current, ms, &settings, 1),
            TotpVerification::Valid {
                matched_step: at / 30_000
            },
            "skew {skew}"
        );
    }
    for skew in [-2i64, 2] {
        let ms = (at as i64 + skew * 30_000) as u64;
        assert_eq!(
            verify(&current, ms, &settings, 1),
            TotpVerification::Invalid,
            "skew {skew}"
        );
    }
}

#[test]
fn widens_acceptance_with_a_larger_windows_option() {
    let at = 1_111_111_111_000;
    let settings = TotpSettings::default();
    let current = code(TotpKey::Bytes(SHA1_SEED), at, &settings);
    assert!(matches!(
        verify(&current, at + 60_000, &settings, 2),
        TotpVerification::Valid { .. }
    ));
}

#[test]
fn rejects_a_zero_window_verify_of_a_neighboring_steps_code() {
    let at = 1_111_111_111_000;
    let settings = TotpSettings::default();
    let previous = code(TotpKey::Bytes(SHA1_SEED), at - 30_000, &settings);
    assert_eq!(
        verify(&previous, at, &settings, 0),
        TotpVerification::Invalid
    );
}

#[test]
fn rejects_malformed_codes() {
    for malformed in [
        "",
        "12345",
        "1234567",
        "94287o82",
        "castle",
        "９４２８７０８２",
    ] {
        assert_eq!(
            verify(malformed, 59_000, &digits(8), 1),
            TotpVerification::Invalid,
            "{malformed}"
        );
    }
}

#[test]
fn accepts_a_code_pasted_with_spaced_grouping() {
    assert_eq!(
        verify("9428 7082", 59_000, &digits(8), 0),
        TotpVerification::Valid { matched_step: 1 }
    );
}

#[test]
fn prefers_the_newest_step_when_adjacent_steps_produce_the_same_code() {
    let settings = digits(1);
    let mut step = 1;
    let mut current = code(TotpKey::Bytes(SHA1_SEED), 0, &settings);
    loop {
        let next = code(TotpKey::Bytes(SHA1_SEED), step * 30_000, &settings);
        if next == current {
            break;
        }
        current = next;
        step += 1;
        assert!(step < 1000, "no adjacent-step collision found");
    }
    assert_eq!(
        verify(&current, step * 30_000, &settings, 1),
        TotpVerification::Valid { matched_step: step }
    );
}

#[test]
fn skips_negative_time_steps_at_the_epoch_boundary() {
    let settings = TotpSettings::default();
    let first = code(TotpKey::Bytes(SHA1_SEED), 0, &settings);
    assert_eq!(
        verify(&first, 0, &settings, 1),
        TotpVerification::Valid { matched_step: 0 }
    );
}

#[test]
fn refuses_to_mint_a_code_for_a_step_before_1970() {
    let before = UNIX_EPOCH - Duration::from_secs(60);
    assert!(
        generate_totp_code(TotpKey::Bytes(SHA1_SEED), before, &TotpSettings::default()).is_err()
    );
}

#[test]
fn supports_the_replay_contract() {
    let at = 1_111_111_111_000;
    let settings = TotpSettings::default();
    let current = code(TotpKey::Bytes(SHA1_SEED), at, &settings);
    let TotpVerification::Valid { matched_step: last } = verify(&current, at, &settings, 1) else {
        panic!("the code must verify");
    };
    let TotpVerification::Valid {
        matched_step: replay,
    } = verify(&current, at + 30_000, &settings, 1)
    else {
        panic!("the replay is still in the window");
    };
    assert!(replay <= last);
    let next_code = code(TotpKey::Bytes(SHA1_SEED), at + 30_000, &settings);
    let TotpVerification::Valid { matched_step: next } =
        verify(&next_code, at + 30_000, &settings, 1)
    else {
        panic!("the next code must verify");
    };
    assert!(next > last);
}

#[test]
fn uri_encodes_the_issuer_into_both_the_label_and_the_query() {
    assert_eq!(
        build_otpauth_uri(
            "JBSWY3DPEHPK3PXP",
            "Udibo App",
            "user+tag@example.com",
            &TotpSettings::default()
        )
        .unwrap(),
        "otpauth://totp/Udibo%20App:user%2Btag%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Udibo%20App&algorithm=SHA1&digits=6&period=30"
    );
}

#[test]
fn renders_non_default_digits_period_and_algorithm() {
    let settings = digits(8)
        .with_period_seconds(NonZeroU32::new(60).unwrap())
        .with_algorithm(TotpAlgorithm::Sha256);
    let uri = build_otpauth_uri("JBSWY3DPEHPK3PXP", "Udibo", "a@b.co", &settings).unwrap();
    assert!(uri.contains("algorithm=SHA256"));
    assert!(uri.contains("digits=8"));
    assert!(uri.contains("period=60"));
}

#[test]
fn normalizes_the_uri_secret_to_uppercase_without_padding() {
    let uri = build_otpauth_uri(
        "jbswy3dpehpk3pxp====",
        "Udibo",
        "a@b.co",
        &TotpSettings::default(),
    )
    .unwrap();
    assert!(uri.contains("secret=JBSWY3DPEHPK3PXP&"));
}

#[test]
fn rejects_a_non_base32_uri_secret_so_it_cannot_inject_parameters() {
    for secret in ["ABC&algorithm=SHA256", "", "===="] {
        assert!(
            build_otpauth_uri(secret, "Udibo", "a@b.co", &TotpSettings::default()).is_err(),
            "{secret}"
        );
    }
}

#[test]
fn debug_redacts_the_generated_secret() {
    let generated = generate_totp_secret();
    let printed = format!("{generated:?}");
    assert!(
        !printed.contains(generated.base32.expose_secret()),
        "{printed}"
    );
}

#[test]
fn refuses_a_key_that_decodes_to_nothing() {
    let settings = TotpSettings::default();
    for key in [
        TotpKey::Base32(""),
        TotpKey::Base32("="),
        TotpKey::Base32("===="),
        TotpKey::Base32(" \u{feff}"),
        TotpKey::Bytes(b""),
    ] {
        assert!(generate_totp_code(key, at_ms(59_000), &settings).is_err());
        assert!(verify_totp_code(key, "123456", at_ms(59_000), &settings, 1).is_err());
    }
}

#[test]
fn zero_pads_a_digit_count_beyond_the_formatter_width_without_panicking() {
    let settings = digits(70_000);
    let minted = code(TotpKey::Bytes(SHA1_SEED), 59_000, &settings);
    assert_eq!(minted.len(), 70_000);
    assert!(matches!(
        verify(&minted, 59_000, &settings, 0),
        TotpVerification::Valid { .. }
    ));
}
