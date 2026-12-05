//! Binds an emailed sign-in link to the browser that asked for it.
//!
//! When a browser asks for a sign-in email, [`create_sign_in_link_binding`]
//! returns a random `nonce` for your app to keep in that browser (an
//! `HttpOnly`, `__Host-` prefixed cookie) and its `binding`, the nonce's
//! SHA-256. The identity service stores the binding with the token and puts
//! it on the link; when the link is opened, it redeems the link only for the
//! browser whose nonce hashes to the stored binding. The binding is not a
//! secret.

use udibo_oauth2::crypto::{self, HashAlgorithm, base64url_encode, random_token};
use udibo_oauth2::secret::SecretString;

/// The query parameter a link's binding travels in, beside its `token`.
pub const SIGN_IN_LINK_BINDING_PARAM: &str = "binding";

/// A browser's sign-in link nonce and the binding its links carry.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SignInLinkBinding {
    /// The secret the requesting browser keeps, 43 base64url characters.
    /// Never put it in the link or the email.
    pub nonce: SecretString,
    /// The nonce's SHA-256, base64url-encoded: what the emailed link carries.
    pub binding: String,
}

fn is_sign_in_link_nonce(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn binding_of(nonce: &str) -> String {
    base64url_encode(&crypto::digest(HashAlgorithm::Sha256, nonce.as_bytes()))
}

/// The nonce and binding for a sign-in email a browser asks for. A
/// well-formed nonce the browser already holds is kept, so every link it was
/// sent still works there; anything else gets a fresh random nonce.
///
/// ```
/// use udibo_oauth2_identity::sign_in_link_binding::create_sign_in_link_binding;
///
/// let fresh = create_sign_in_link_binding(None);
/// let again = create_sign_in_link_binding(Some(fresh.nonce.expose_secret()));
/// assert_eq!(again.binding, fresh.binding);
/// ```
pub fn create_sign_in_link_binding(nonce: Option<&str>) -> SignInLinkBinding {
    let kept = match nonce {
        Some(nonce) if is_sign_in_link_nonce(nonce) => nonce.to_owned(),
        _ => random_token(32),
    };
    SignInLinkBinding {
        binding: binding_of(&kept),
        nonce: SecretString::new(kept),
    }
}

/// Whether a link carrying `binding` was asked for by the browser holding
/// `nonce`, compared in constant time. `false` when either is missing or the
/// nonce is malformed.
pub fn verify_sign_in_link_binding(nonce: Option<&str>, binding: Option<&str>) -> bool {
    match (nonce, binding) {
        (Some(nonce), Some(binding)) if is_sign_in_link_nonce(nonce) => {
            crypto::timing_safe_equal_string(binding, &binding_of(nonce))
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha256_b64(value: &str) -> String {
        binding_of(value)
    }

    #[test]
    fn mints_a_43_character_nonce_and_binds_links_to_its_sha256() {
        let SignInLinkBinding { nonce, binding } = create_sign_in_link_binding(None);
        assert!(is_sign_in_link_nonce(nonce.expose_secret()));
        assert_eq!(binding.len(), 43);
        assert_eq!(binding, sha256_b64(nonce.expose_secret()));
    }

    #[test]
    fn binds_known_input_to_the_typescript_value() {
        let nonce = "a".repeat(43);
        let binding = create_sign_in_link_binding(Some(&nonce)).binding;
        assert_eq!(binding, "ZtNPunH49FD35FWYhT5Tv8I7vRKQJ8uxMaL0_9eHjNA");
        assert!(verify_sign_in_link_binding(Some(&nonce), Some(&binding)));
    }

    #[test]
    fn gives_each_browser_without_a_nonce_its_own_binding() {
        let first = create_sign_in_link_binding(None);
        let second = create_sign_in_link_binding(None);
        assert_ne!(first.nonce, second.nonce);
        assert_ne!(first.binding, second.binding);
    }

    #[test]
    fn keeps_the_nonce_a_browser_already_holds() {
        let first = create_sign_in_link_binding(None);
        assert_eq!(
            create_sign_in_link_binding(Some(first.nonce.expose_secret())),
            first
        );
    }

    #[test]
    fn replaces_a_malformed_held_nonce() {
        let too_long = "a".repeat(44);
        let padded = format!("{}=", "a".repeat(42));
        let multibyte = format!("{}é", "a".repeat(41));
        for held in [
            "short",
            too_long.as_str(),
            padded.as_str(),
            "",
            multibyte.as_str(),
        ] {
            let SignInLinkBinding { nonce, .. } = create_sign_in_link_binding(Some(held));
            assert_ne!(nonce.expose_secret(), held);
            assert!(is_sign_in_link_nonce(nonce.expose_secret()));
        }
    }

    #[test]
    fn never_puts_the_nonce_in_the_binding() {
        let SignInLinkBinding { nonce, binding } = create_sign_in_link_binding(None);
        assert!(!binding.contains(nonce.expose_secret()));
    }

    #[test]
    fn accepts_the_browser_that_asked_for_the_link() {
        let SignInLinkBinding { nonce, binding } = create_sign_in_link_binding(None);
        assert!(verify_sign_in_link_binding(
            Some(nonce.expose_secret()),
            Some(&binding)
        ));
    }

    #[test]
    fn refuses_a_browser_that_holds_no_nonce() {
        let SignInLinkBinding { binding, .. } = create_sign_in_link_binding(None);
        assert!(!verify_sign_in_link_binding(None, Some(&binding)));
        assert!(!verify_sign_in_link_binding(Some(""), Some(&binding)));
    }

    #[test]
    fn refuses_a_browser_that_asked_for_a_different_link() {
        let SignInLinkBinding { binding, .. } = create_sign_in_link_binding(None);
        let other = create_sign_in_link_binding(None);
        assert!(!verify_sign_in_link_binding(
            Some(other.nonce.expose_secret()),
            Some(&binding)
        ));
    }

    #[test]
    fn refuses_a_missing_empty_or_truncated_binding() {
        let SignInLinkBinding { nonce, .. } = create_sign_in_link_binding(None);
        for binding in [None, Some(""), Some("abc")] {
            assert!(!verify_sign_in_link_binding(
                Some(nonce.expose_secret()),
                binding
            ));
        }
    }

    #[test]
    fn refuses_a_binding_that_is_the_nonce_itself() {
        let SignInLinkBinding { nonce, .. } = create_sign_in_link_binding(None);
        assert!(!verify_sign_in_link_binding(
            Some(nonce.expose_secret()),
            Some(nonce.expose_secret())
        ));
    }

    #[test]
    fn refuses_a_malformed_nonce_even_with_its_hash() {
        let binding = sha256_b64("short");
        assert!(!verify_sign_in_link_binding(Some("short"), Some(&binding)));
    }
}
