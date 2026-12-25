//! `recovery-codes.test.ts`.

use std::collections::HashSet;
use std::num::NonZeroUsize;

use crate::mfa::*;

const ALPHABET: &str = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

fn count(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n).unwrap()
}

fn in_format(code: &str) -> bool {
    let bytes = code.as_bytes();
    bytes.len() == 17
        && bytes[8] == b'-'
        && code
            .chars()
            .enumerate()
            .all(|(i, c)| i == 8 || ALPHABET.contains(c))
}

#[test]
fn generates_10_unique_codes_from_the_unambiguous_alphabet_by_default() {
    let generated = generate_recovery_codes(DEFAULT_RECOVERY_CODE_COUNT);
    let codes: Vec<&str> = generated.codes.iter().map(|c| c.expose_secret()).collect();
    assert_eq!(codes.len(), 10);
    assert_eq!(codes.iter().collect::<HashSet<_>>().len(), 10);
    assert!(codes.iter().all(|code| in_format(code)), "{codes:?}");
}

#[test]
fn aligns_each_hash_with_its_code() {
    let generated = generate_recovery_codes(count(3));
    for (code, hash) in generated.codes.iter().zip(&generated.hashes) {
        assert_eq!(&hash_recovery_code(code.expose_secret()), hash);
    }
}

#[test]
fn honors_a_custom_count() {
    let generated = generate_recovery_codes(count(3));
    assert_eq!(generated.codes.len(), 3);
    assert_eq!(generated.hashes.len(), 3);
}

#[test]
fn matches_a_stored_hash_and_reports_its_index() {
    let generated = generate_recovery_codes(count(3));
    assert_eq!(
        verify_recovery_code(generated.codes[1].expose_secret(), &generated.hashes),
        Some(1)
    );
}

#[test]
fn verify_accepts_any_case_with_or_without_separators() {
    let generated = generate_recovery_codes(count(2));
    let code = generated.codes[0]
        .expose_secret()
        .to_lowercase()
        .replace('-', "");
    assert_eq!(verify_recovery_code(&code, &generated.hashes), Some(0));
}

#[test]
fn verify_rejects_unknown_codes_and_an_empty_hash_set() {
    let generated = generate_recovery_codes(count(2));
    assert_eq!(
        verify_recovery_code("ZZZZZZZZ-ZZZZZZZZ", &generated.hashes),
        None
    );
    assert_eq!(
        verify_recovery_code(generated.codes[0].expose_secret(), &[]),
        None
    );
}

#[test]
fn debug_redacts_the_generated_codes() {
    let generated = generate_recovery_codes(count(1));
    let printed = format!("{generated:?}");
    assert!(
        !printed.contains(generated.codes[0].expose_secret()),
        "{printed}"
    );
}
