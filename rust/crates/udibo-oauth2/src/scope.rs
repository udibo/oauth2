//! OAuth 2.0 scopes (RFC 6749 section 3.3).

use std::fmt;
use std::str::FromStr;

use indexmap::IndexSet;

use crate::error::{ErrorCode, OAuth2Error};

/// A scope: an immutable, ordered set of RFC 6749 scope tokens.
///
/// Parse it once from the space-delimited string with [`FromStr`], check it
/// as a set, and print it back with [`Display`](fmt::Display) only for JSON
/// or a form field. Tokens compare exactly; parsing drops duplicates and
/// keeps first-seen order; equality ignores order. Every operation returns a
/// new scope (root `PORTING.md` rule 10).
///
/// A fixed vocabulary belongs in the
/// [`TokenPolicy`](crate::services::TokenPolicy)'s accepted-scope decision,
/// and a hierarchy (`repo` implies `repo:read`) is expanded there at
/// issuance, or honored by an API with the resource server's
/// `with_scope_predicate`.
///
/// ```
/// use udibo_oauth2::scope::Scope;
///
/// let granted: Scope = "read write".parse()?;
/// let requested: Scope = "read".parse()?;
/// assert!(granted.contains_all(&requested));
/// assert!(granted.contains("write"));
/// assert_eq!(granted.union(&"admin".parse()?).to_string(), "read write admin");
/// assert_eq!(granted.difference(&requested).to_string(), "write");
/// # Ok::<(), udibo_oauth2::error::OAuth2Error>(())
/// ```
#[derive(Clone, Debug, Default)]
pub struct Scope {
    tokens: IndexSet<String>,
}

fn is_nqchar(byte: u8) -> bool {
    matches!(byte, 0x21 | 0x23..=0x5b | 0x5d..=0x7e)
}

impl Scope {
    /// The empty scope, which is a value distinct from an absent scope.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Whether the scope holds `token`, compared exactly.
    pub fn contains(&self, token: &str) -> bool {
        self.tokens.contains(token)
    }

    /// Whether the scope holds every token in `other` (set containment).
    /// Refresh and token-exchange narrowing and the reuse of stored consent
    /// use this and nothing else.
    pub fn contains_all(&self, other: &Self) -> bool {
        other.tokens.iter().all(|token| self.tokens.contains(token))
    }

    /// Every token of this scope, then every token of `other` it lacks.
    #[must_use]
    pub fn union(&self, other: &Self) -> Self {
        let mut tokens = self.tokens.clone();
        tokens.extend(other.tokens.iter().cloned());
        Self { tokens }
    }

    /// The tokens of this scope that `other` also holds, in this scope's
    /// order.
    #[must_use]
    pub fn intersection(&self, other: &Self) -> Self {
        self.filtered(|token| other.tokens.contains(token))
    }

    /// The tokens of this scope that `other` lacks, in this scope's order.
    #[must_use]
    pub fn difference(&self, other: &Self) -> Self {
        self.filtered(|token| !other.tokens.contains(token))
    }

    /// The number of tokens.
    pub fn len(&self) -> usize {
        self.tokens.len()
    }

    /// Whether the scope has no tokens.
    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }

    /// The tokens in first-seen order.
    pub fn tokens(&self) -> impl Iterator<Item = &str> {
        self.tokens.iter().map(String::as_str)
    }

    fn filtered(&self, keep: impl Fn(&String) -> bool) -> Self {
        Self {
            tokens: self
                .tokens
                .iter()
                .filter(|token| keep(token))
                .cloned()
                .collect(),
        }
    }
}

impl FromStr for Scope {
    type Err = OAuth2Error;

    /// Parses a space-delimited scope string. The empty string is the empty
    /// scope.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::InvalidScope`] when a token is empty (a leading, trailing
    /// or doubled space) or holds a character outside RFC 6749's NQCHAR set.
    fn from_str(scope: &str) -> Result<Self, Self::Err> {
        if scope.is_empty() {
            return Ok(Self::default());
        }
        let mut tokens = IndexSet::new();
        for token in scope.split(' ') {
            if token.is_empty() || !token.bytes().all(is_nqchar) {
                return Err(OAuth2Error::new(ErrorCode::InvalidScope, "invalid scope"));
            }
            tokens.insert(token.to_owned());
        }
        Ok(Self { tokens })
    }
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut tokens = self.tokens.iter();
        if let Some(first) = tokens.next() {
            f.write_str(first)?;
            for token in tokens {
                write!(f, " {token}")?;
            }
        }
        Ok(())
    }
}

impl PartialEq for Scope {
    fn eq(&self, other: &Self) -> bool {
        self.tokens.len() == other.tokens.len() && self.contains_all(other)
    }
}

impl Eq for Scope {}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(text: &str) -> Scope {
        text.parse().unwrap()
    }

    #[test]
    fn parses_tokens_in_insertion_order_without_duplicates() {
        let parsed = scope("b a b c");
        assert_eq!(parsed.tokens().collect::<Vec<_>>(), ["b", "a", "c"]);
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed.to_string(), "b a c");
    }

    #[test]
    fn parses_the_empty_string_as_the_empty_scope() {
        let parsed = scope("");
        assert!(parsed.is_empty());
        assert_eq!(parsed.to_string(), "");
    }

    #[test]
    fn rejects_empty_tokens_and_characters_outside_nqchar() {
        for invalid in [
            " a", "a ", "a  b", " ", "a\"b", "a\\b", "a\tb", "a\nb", "café", "a\u{7f}",
        ] {
            let error = invalid.parse::<Scope>().unwrap_err();
            assert_eq!(error.code(), ErrorCode::InvalidScope, "{invalid:?}");
            assert_eq!(error.exposed_description(), "invalid scope");
        }
    }

    #[test]
    fn accepts_every_nqchar() {
        let all: String = (0x21u8..=0x7e)
            .filter(|b| *b != b'"' && *b != b'\\')
            .map(char::from)
            .collect();
        assert_eq!(scope(&all).to_string(), all);
    }

    #[test]
    fn operations_return_new_scopes_and_leave_the_original_alone() {
        let s = scope("a b");
        assert_eq!(s.union(&scope("b c")).to_string(), "a b c");
        assert_eq!(s.difference(&scope("a")).to_string(), "b");
        assert_eq!(s.to_string(), "a b");
        assert!(s.contains("a"));
        assert!(!s.contains("A"));
        assert!(Scope::empty().is_empty());
    }

    #[test]
    fn contains_all_is_set_containment() {
        assert!(scope("a b c").contains_all(&scope("c a")));
        assert!(scope("a").contains_all(&scope("")));
        assert!(!scope("a b").contains_all(&scope("a d")));
    }

    #[test]
    fn equality_ignores_order_but_not_size() {
        assert_eq!(scope("a b"), scope("b a"));
        assert_ne!(scope("a b"), scope("a"));
        assert_ne!(scope("a"), scope("a b"));
    }

    #[test]
    fn union_and_intersection_keep_the_first_scopes_order() {
        assert_eq!(scope("b a").union(&scope("c a")).to_string(), "b a c");
        assert_eq!(
            scope("c b a").intersection(&scope("a c")).to_string(),
            "c a"
        );
    }
}
