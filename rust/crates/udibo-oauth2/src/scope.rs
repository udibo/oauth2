//! OAuth 2.0 scopes (RFC 6749 section 3.3).

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use indexmap::IndexSet;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{ErrorCode, OAuth2Error};

/// A scope: an immutable, ordered set of RFC 6749 scope tokens.
///
/// Parse it once from the space-delimited string with [`FromStr`] (or
/// [`Scope::try_from_tokens`]), check it as a set, and print it back with
/// [`Display`](fmt::Display) only for JSON or a form field. Tokens compare
/// exactly; parsing drops duplicates and keeps first-seen order; equality
/// ignores order. Every operation returns a new scope, and a clone shares
/// the tokens (root `PORTING.md` rule 10).
///
/// Narrowing (refresh, token exchange), consent reuse and device approval
/// are literal set containment ([`contains_all`](Self::contains_all)) and
/// nothing else. A fixed vocabulary belongs in the
/// [`TokenPolicy`](crate::services::TokenPolicy)'s accepted-scope decision,
/// and a hierarchy (`repo` implies `repo:read`) is expanded there at
/// issuance, so the stored scope already holds `repo repo:read` and a later
/// refresh narrowing to `repo:read` is plain containment. An API can also
/// honor a hierarchy with the resource server's `with_scope_predicate`.
///
/// `Scope` serializes as its space-delimited string and deserializes
/// through [`FromStr`], so stores in every language share one format. It
/// does not implement `Hash`: equality ignores order, and an ordered hash
/// would disagree with it. Parsing sets no limit on the number or length of
/// tokens; the bound is the request or response size the transport
/// accepts.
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
/// # Ok::<(), udibo_oauth2::scope::InvalidScope>(())
/// ```
#[derive(Clone, Debug, Default)]
pub struct Scope {
    tokens: Arc<IndexSet<String>>,
}

/// A scope string or token that RFC 6749 section 3.3 does not allow: an
/// empty token (a leading, trailing or doubled space) or a character outside
/// NQCHAR.
///
/// At a request edge it converts to an `invalid_scope` [`OAuth2Error`]. A
/// store that reads a scope back with `?` gets a plain error instead, which
/// the server answers as `server_error`, since a stored scope that does not
/// parse is corrupt data, not the caller's mistake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidScope;

impl fmt::Display for InvalidScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid scope")
    }
}

impl std::error::Error for InvalidScope {}

impl From<InvalidScope> for OAuth2Error {
    fn from(_: InvalidScope) -> Self {
        OAuth2Error::new(ErrorCode::InvalidScope, "invalid scope")
    }
}

fn is_nqchar(byte: u8) -> bool {
    matches!(byte, 0x21 | 0x23..=0x5b | 0x5d..=0x7e)
}

fn is_token(token: &str) -> bool {
    !token.is_empty() && token.bytes().all(is_nqchar)
}

impl Scope {
    /// The empty scope, which is a value distinct from an absent scope.
    pub fn empty() -> Self {
        Self::default()
    }

    /// A scope of `tokens`, each checked on its own, duplicates dropped and
    /// first-seen order kept.
    ///
    /// # Errors
    ///
    /// [`InvalidScope`] when a token is empty or holds a character outside
    /// NQCHAR.
    ///
    /// ```
    /// use udibo_oauth2::scope::Scope;
    ///
    /// let required = Scope::try_from_tokens(["repo:read", "user"])?;
    /// assert_eq!(required.to_string(), "repo:read user");
    /// assert!(Scope::try_from_tokens(["two words"]).is_err());
    /// # Ok::<(), udibo_oauth2::scope::InvalidScope>(())
    /// ```
    pub fn try_from_tokens<I>(tokens: I) -> Result<Self, InvalidScope>
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        let mut set = IndexSet::new();
        for token in tokens {
            let token = token.as_ref();
            if !is_token(token) {
                return Err(InvalidScope);
            }
            set.insert(token.to_owned());
        }
        Ok(Self::from_set(set))
    }

    fn from_set(tokens: IndexSet<String>) -> Self {
        Self {
            tokens: Arc::new(tokens),
        }
    }

    /// Whether the scope holds `token`, compared exactly.
    #[must_use]
    pub fn contains(&self, token: &str) -> bool {
        self.tokens.contains(token)
    }

    /// Whether the scope holds every token in `other` (set containment).
    /// Refresh and token-exchange narrowing and the reuse of stored consent
    /// use this and nothing else. Every scope contains the empty scope.
    #[must_use]
    pub fn contains_all(&self, other: &Self) -> bool {
        other.tokens.iter().all(|token| self.tokens.contains(token))
    }

    /// Every token of this scope, then every token of `other` it lacks.
    #[must_use]
    pub fn union(&self, other: &Self) -> Self {
        let mut tokens = (*self.tokens).clone();
        tokens.extend(other.tokens.iter().cloned());
        Self::from_set(tokens)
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
    pub fn tokens(&self) -> impl ExactSizeIterator<Item = &str> + DoubleEndedIterator {
        self.tokens.iter().map(String::as_str)
    }

    fn filtered(&self, keep: impl Fn(&String) -> bool) -> Self {
        Self::from_set(
            self.tokens
                .iter()
                .filter(|token| keep(token))
                .cloned()
                .collect(),
        )
    }
}

impl FromStr for Scope {
    type Err = InvalidScope;

    /// Parses a space-delimited scope string. The empty string is the empty
    /// scope.
    ///
    /// # Errors
    ///
    /// [`InvalidScope`] when a token is empty (a leading, trailing or
    /// doubled space) or holds a character outside RFC 6749's NQCHAR set.
    fn from_str(scope: &str) -> Result<Self, Self::Err> {
        if scope.is_empty() {
            return Ok(Self::default());
        }
        Self::try_from_tokens(scope.split(' '))
    }
}

impl TryFrom<&str> for Scope {
    type Error = InvalidScope;

    fn try_from(scope: &str) -> Result<Self, Self::Error> {
        scope.parse()
    }
}

impl<'a> IntoIterator for &'a Scope {
    type Item = &'a str;
    type IntoIter = std::iter::Map<indexmap::set::Iter<'a, String>, fn(&String) -> &str>;

    fn into_iter(self) -> Self::IntoIter {
        self.tokens.iter().map(String::as_str)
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

impl Serialize for Scope {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Scope {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = <std::borrow::Cow<'de, str>>::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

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
            assert_eq!(invalid.parse::<Scope>(), Err(InvalidScope), "{invalid:?}");
            let error = OAuth2Error::from(InvalidScope);
            assert_eq!(error.code(), ErrorCode::InvalidScope);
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

    #[test]
    fn builds_from_checked_tokens() {
        assert_eq!(
            Scope::try_from_tokens(["b", "a", "b"]).unwrap().to_string(),
            "b a"
        );
        for invalid in ["", "a b", "a\"b"] {
            assert_eq!(Scope::try_from_tokens([invalid]), Err(InvalidScope));
        }
        assert_eq!(Scope::try_from("a b"), Ok(scope("b a")));
        assert_eq!((&scope("x y")).into_iter().collect::<Vec<_>>(), ["x", "y"]);
    }

    #[test]
    fn serializes_as_the_space_delimited_string_and_refuses_bad_input() {
        let s = scope("read write");
        assert_eq!(serde_json::to_string(&s).unwrap(), "\"read write\"");
        assert_eq!(serde_json::from_str::<Scope>("\"write read\"").unwrap(), s);
        assert_eq!(
            serde_json::from_str::<Scope>("\"\"").unwrap(),
            Scope::empty()
        );
        assert!(serde_json::from_str::<Scope>("\"a  b\"").is_err());
        assert!(serde_json::from_str::<Scope>("[\"a\"]").is_err());
    }

    #[test]
    fn clones_share_the_tokens() {
        let s = scope("a b");
        assert!(Arc::ptr_eq(&s.tokens, &s.clone().tokens));
    }
}
