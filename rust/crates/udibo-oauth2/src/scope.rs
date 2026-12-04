//! OAuth 2.0 scopes (RFC 6749 section 3.3).

use std::fmt;
use std::str::FromStr;

use indexmap::IndexSet;

use crate::error::{ErrorCode, OAuth2Error};

/// The contract the authorization server, grants and adapters rely on for a
/// scope type.
///
/// [`BasicScope`] is the default. Implement this for a custom scope type, for
/// example one that enforces a fixed vocabulary or encodes hierarchical
/// scopes. A scope parses from its space-delimited string form with
/// [`FromStr`] and prints back to it with [`Display`](fmt::Display); equality
/// ignores token order.
pub trait Scope: FromStr<Err = OAuth2Error> + fmt::Display + Clone + Default + PartialEq {
    /// Removes every token.
    fn clear(&mut self);

    /// Adds every token in `other` that this scope lacks.
    fn add(&mut self, other: &Self);

    /// Removes every token in `other`.
    fn remove(&mut self, other: &Self);

    /// Whether this scope holds every token in `other`.
    fn has(&self, other: &Self) -> bool;

    /// The number of tokens.
    fn len(&self) -> usize;

    /// Whether the scope has no tokens.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The tokens in insertion order.
    fn tokens(&self) -> impl Iterator<Item = &str>;
}

/// The default [`Scope`]: a set of RFC 6749 scope tokens that keeps insertion
/// order.
///
/// ```
/// use udibo_oauth2::scope::{BasicScope, Scope};
///
/// let granted: BasicScope = "read write".parse()?;
/// let requested: BasicScope = "read".parse()?;
/// assert!(granted.has(&requested));
/// assert_eq!(BasicScope::union(&granted, &"admin".parse()?).to_string(), "read write admin");
/// # Ok::<(), udibo_oauth2::error::OAuth2Error>(())
/// ```
#[derive(Clone, Debug, Default)]
pub struct BasicScope {
    tokens: IndexSet<String>,
}

fn is_nqchar(byte: u8) -> bool {
    matches!(byte, 0x21 | 0x23..=0x5b | 0x5d..=0x7e)
}

impl BasicScope {
    /// A scope with every token from `a`, then every token from `b` that `a` lacks.
    pub fn union(a: &Self, b: &Self) -> Self {
        let mut result = a.clone();
        result.add(b);
        result
    }

    /// A scope with the tokens of `a` that `b` also holds, in `a`'s order.
    pub fn intersection(a: &Self, b: &Self) -> Self {
        Self {
            tokens: a
                .tokens
                .iter()
                .filter(|token| b.tokens.contains(*token))
                .cloned()
                .collect(),
        }
    }
}

impl FromStr for BasicScope {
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

impl fmt::Display for BasicScope {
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

impl PartialEq for BasicScope {
    fn eq(&self, other: &Self) -> bool {
        self.tokens.len() == other.tokens.len() && self.has(other)
    }
}

impl Eq for BasicScope {}

impl Scope for BasicScope {
    fn clear(&mut self) {
        self.tokens.clear();
    }

    fn add(&mut self, other: &Self) {
        self.tokens.extend(other.tokens.iter().cloned());
    }

    fn remove(&mut self, other: &Self) {
        for token in &other.tokens {
            self.tokens.shift_remove(token);
        }
    }

    fn has(&self, other: &Self) -> bool {
        other.tokens.iter().all(|token| self.tokens.contains(token))
    }

    fn len(&self) -> usize {
        self.tokens.len()
    }

    fn tokens(&self) -> impl Iterator<Item = &str> {
        self.tokens.iter().map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope(text: &str) -> BasicScope {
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
            let error = invalid.parse::<BasicScope>().unwrap_err();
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
    fn adds_removes_and_clears_tokens() {
        let mut s = scope("a b");
        s.add(&scope("b c"));
        assert_eq!(s.to_string(), "a b c");
        s.remove(&scope("a"));
        assert_eq!(s.to_string(), "b c");
        s.clear();
        assert!(s.is_empty());
    }

    #[test]
    fn has_every_token_of_the_other_scope() {
        assert!(scope("a b c").has(&scope("c a")));
        assert!(scope("a").has(&scope("")));
        assert!(!scope("a b").has(&scope("a d")));
    }

    #[test]
    fn equality_ignores_order_but_not_size() {
        assert_eq!(scope("a b"), scope("b a"));
        assert_ne!(scope("a b"), scope("a"));
        assert_ne!(scope("a"), scope("a b"));
    }

    #[test]
    fn union_and_intersection_keep_the_first_scopes_order() {
        assert_eq!(
            BasicScope::union(&scope("b a"), &scope("c a")).to_string(),
            "b a c"
        );
        assert_eq!(
            BasicScope::intersection(&scope("c b a"), &scope("a c")).to_string(),
            "c a"
        );
    }
}
