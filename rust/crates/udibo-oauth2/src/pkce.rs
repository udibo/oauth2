//! PKCE, Proof Key for Code Exchange (RFC 7636).

use indexmap::IndexMap;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::crypto;

/// Minimum code verifier length, RFC 7636 section 4.1.
pub const CODE_VERIFIER_MIN_LENGTH: usize = 43;

/// Maximum code verifier length, RFC 7636 section 4.1.
pub const CODE_VERIFIER_MAX_LENGTH: usize = 128;

/// A `code_challenge_method`: turns a code verifier into its code challenge.
pub trait ChallengeMethod: Send + Sync {
    /// The code challenge for `verifier`.
    fn challenge(&self, verifier: &str) -> String;
}

/// The `S256` method: `BASE64URL(SHA256(ASCII(code_verifier)))`.
#[derive(Clone, Copy, Debug, Default)]
pub struct S256;

impl ChallengeMethod for S256 {
    fn challenge(&self, verifier: &str) -> String {
        URL_SAFE_NO_PAD.encode(crypto::sha256(verifier.as_bytes()))
    }
}

/// The challenge methods a server allows, by `code_challenge_method` name.
///
/// [`ChallengeMethods::default`] holds only `S256`: OAuth 2.1 and RFC 7636
/// section 4.2 recommend it, and `plain` gives weaker guarantees. Insert
/// another method to allow it.
#[derive(Clone)]
pub struct ChallengeMethods {
    methods: IndexMap<String, Arc<dyn ChallengeMethod>>,
}

impl ChallengeMethods {
    /// A map that allows no method.
    pub fn empty() -> Self {
        Self {
            methods: IndexMap::new(),
        }
    }

    /// Allows `method` under `name`, replacing any method with that name.
    pub fn insert(&mut self, name: impl Into<String>, method: impl ChallengeMethod + 'static) {
        self.methods.insert(name.into(), Arc::new(method));
    }

    /// The method a client named, where a missing name means `S256`.
    ///
    /// An omitted method means `S256`, deliberately not RFC 7636 section 4.3's
    /// `plain`, following OAuth 2.1. Returns `None` when the server does not
    /// allow the method.
    pub fn get(&self, method: Option<&str>) -> Option<&dyn ChallengeMethod> {
        self.methods
            .get(method.unwrap_or("S256"))
            .map(|method| method.as_ref())
    }

    /// The allowed method names, in the order they were inserted.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.methods.keys().map(String::as_str)
    }
}

impl Default for ChallengeMethods {
    fn default() -> Self {
        let mut methods = Self::empty();
        methods.insert("S256", S256);
        methods
    }
}

impl std::fmt::Debug for ChallengeMethods {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut names: Vec<_> = self.methods.keys().collect();
        names.sort();
        f.debug_struct("ChallengeMethods")
            .field("methods", &names)
            .finish()
    }
}

fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

/// Whether `verifier` is a valid code verifier: 43 to 128 characters, each
/// `A-Z`, `a-z`, `0-9`, `-`, `.`, `_` or `~` (RFC 7636 section 4.1).
pub fn validate_code_verifier(verifier: &str) -> bool {
    (CODE_VERIFIER_MIN_LENGTH..=CODE_VERIFIER_MAX_LENGTH).contains(&verifier.len())
        && verifier.bytes().all(is_unreserved)
}

/// Whether `challenge` has the shape RFC 7636 section 4.2 fixes for `method`.
///
/// `S256` (the default when `method` is `None`) and `plain` produce the same
/// 43 to 128 unreserved characters as a code verifier. Any other method may
/// produce any shape, so this returns `true` for it; check that the server
/// allows the method with [`ChallengeMethods::get`] first.
pub fn validate_code_challenge(challenge: &str, method: Option<&str>) -> bool {
    match method.unwrap_or("S256") {
        "S256" | "plain" => validate_code_verifier(challenge),
        _ => true,
    }
}

/// The method `methods` allows under the client-supplied name, where `None`
/// means `S256`. Same as [`ChallengeMethods::get`].
pub fn get_challenge_method<'a>(
    methods: &'a ChallengeMethods,
    method: Option<&str>,
) -> Option<&'a dyn ChallengeMethod> {
    methods.get(method)
}

/// A random code verifier with 256 bits of entropy: 32 random bytes,
/// base64url-encoded to 43 characters (RFC 7636 sections 4.1 and 7.1).
pub fn generate_code_verifier() -> String {
    URL_SAFE_NO_PAD.encode(crypto::random_bytes::<32>())
}

/// The `S256` code challenge for `verifier`.
pub fn generate_code_challenge(verifier: &str) -> String {
    S256.challenge(verifier)
}

/// Whether `verifier` produces `challenge` under `method` (`S256` when
/// `None`), using the default [`ChallengeMethods`] only.
///
/// A method the default map does not hold, `plain` included, returns `false`,
/// the same answer as a wrong verifier.
pub fn verify_code_challenge(verifier: &str, challenge: &str, method: Option<&str>) -> bool {
    ChallengeMethods::default()
        .get(method)
        .is_some_and(|method| method.challenge(verifier) == challenge)
}

/// A random `state` value for CSRF protection: a version 4 UUID in its
/// lowercase hyphenated form (RFC 6749 section 10.12).
pub fn generate_state() -> String {
    let mut bytes = crypto::random_bytes::<16>();
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const RFC_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const RFC_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    #[test]
    fn s256_matches_rfc_7636_appendix_b() {
        assert_eq!(generate_code_challenge(RFC_VERIFIER), RFC_CHALLENGE);
    }

    #[test]
    fn verifies_a_matching_verifier_and_rejects_others() {
        assert!(verify_code_challenge(RFC_VERIFIER, RFC_CHALLENGE, None));
        assert!(verify_code_challenge(
            RFC_VERIFIER,
            RFC_CHALLENGE,
            Some("S256")
        ));
        assert!(!verify_code_challenge("wrong", RFC_CHALLENGE, None));
    }

    #[test]
    fn verify_refuses_plain_and_unknown_methods() {
        assert!(!verify_code_challenge(
            RFC_VERIFIER,
            RFC_VERIFIER,
            Some("plain")
        ));
        assert!(!verify_code_challenge(
            RFC_VERIFIER,
            RFC_CHALLENGE,
            Some("toString")
        ));
    }

    #[test]
    fn validates_verifier_length_bounds() {
        assert!(!validate_code_verifier(&"a".repeat(42)));
        assert!(validate_code_verifier(&"a".repeat(43)));
        assert!(validate_code_verifier(&"a".repeat(128)));
        assert!(!validate_code_verifier(&"a".repeat(129)));
    }

    #[test]
    fn validates_verifier_characters() {
        assert!(validate_code_verifier(&format!("{}-._~", "A".repeat(40))));
        for bad in ['+', '/', '=', ' ', 'é'] {
            assert!(
                !validate_code_verifier(&format!("{}{bad}", "a".repeat(42))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn validates_challenge_shape_only_for_registered_methods() {
        assert!(validate_code_challenge(&"a".repeat(43), None));
        assert!(!validate_code_challenge("short", None));
        assert!(!validate_code_challenge("short", Some("plain")));
        assert!(validate_code_challenge("short", Some("custom-method")));
    }

    #[test]
    fn default_methods_allow_only_s256() {
        let methods = ChallengeMethods::default();
        assert!(get_challenge_method(&methods, None).is_some());
        assert!(methods.get(Some("S256")).is_some());
        for name in ["plain", "toString", "__proto__", "s256"] {
            assert!(methods.get(Some(name)).is_none(), "{name}");
        }
        assert_eq!(
            format!("{methods:?}"),
            r#"ChallengeMethods { methods: ["S256"] }"#
        );
    }

    #[test]
    fn inserted_methods_resolve_by_name() {
        struct Plain;
        impl ChallengeMethod for Plain {
            fn challenge(&self, verifier: &str) -> String {
                verifier.to_owned()
            }
        }
        let mut methods = ChallengeMethods::empty();
        assert!(methods.get(None).is_none());
        methods.insert("plain", Plain);
        assert_eq!(methods.get(Some("plain")).unwrap().challenge("abc"), "abc");
    }

    #[test]
    fn generated_verifiers_are_valid_and_distinct() {
        let a = generate_code_verifier();
        assert_eq!(a.len(), 43);
        assert!(validate_code_verifier(&a));
        assert_ne!(a, generate_code_verifier());
    }

    #[test]
    fn generated_state_is_a_version_4_uuid() {
        let state = generate_state();
        let parts: Vec<_> = state.split('-').collect();
        assert_eq!(
            parts.iter().map(|p| p.len()).collect::<Vec<_>>(),
            [8, 4, 4, 4, 12]
        );
        assert!(
            state
                .bytes()
                .all(|b| b == b'-' || matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        );
        assert!(parts[2].starts_with('4'));
        assert!(matches!(parts[3].as_bytes()[0], b'8' | b'9' | b'a' | b'b'));
        assert_ne!(state, generate_state());
    }
}
