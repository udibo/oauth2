//! [`Form`], the parameters of an `application/x-www-form-urlencoded` body
//! or query string.

use url::form_urlencoded;

/// The parameters of an `application/x-www-form-urlencoded` body or query
/// string, in the order they were sent.
///
/// Parsing follows the WHATWG URL standard, as `URLSearchParams` and
/// `Request.formData()` do: `+` is a space, a malformed `%` sequence is kept
/// as written and bytes that are not UTF-8 become U+FFFD. It never fails.
///
/// # Example
///
/// ```
/// use udibo_oauth2::authorization::Form;
///
/// let form = Form::parse(b"grant_type=client_credentials&scope=a+b&scope=c");
/// assert_eq!(form.get("grant_type"), Some("client_credentials"));
/// assert_eq!(form.get("scope"), Some("a b"));
/// assert_eq!(form.get_all("scope").collect::<Vec<_>>(), ["a b", "c"]);
/// assert!(!form.has("client_id"));
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Form {
    pairs: Vec<(String, String)>,
}

impl Form {
    /// Parses `input`, a form body or a query string without its `?`.
    pub fn parse(input: &[u8]) -> Self {
        Self {
            pairs: form_urlencoded::parse(input).into_owned().collect(),
        }
    }

    /// The first value of `name`, as `URLSearchParams.get` answers. A
    /// parameter sent with no value is `Some("")`.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.pairs
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    /// Every value of `name`, in order.
    pub fn get_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.pairs
            .iter()
            .filter(move |(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    /// Whether `name` was sent at all.
    pub fn has(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    /// How many times `name` was sent.
    pub fn count(&self, name: &str) -> usize {
        self.pairs.iter().filter(|(key, _)| key == name).count()
    }

    /// Every parameter, in order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.pairs
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_plus_percent_and_invalid_sequences_like_url_search_params() {
        let form = Form::parse(b"a=1+2&b=%41%zz&c&=empty&d=%FF");
        assert_eq!(form.get("a"), Some("1 2"));
        assert_eq!(form.get("b"), Some("A%zz"));
        assert_eq!(form.get("c"), Some(""));
        assert_eq!(form.get(""), Some("empty"));
        assert_eq!(form.get("d"), Some("\u{fffd}"));
    }

    #[test]
    fn keeps_repeated_parameters_in_order() {
        let form = Form::parse(b"x=1&y=2&x=3");
        assert_eq!(form.get("x"), Some("1"));
        assert_eq!(form.count("x"), 2);
        assert_eq!(
            form.iter().collect::<Vec<_>>(),
            [("x", "1"), ("y", "2"), ("x", "3")]
        );
    }

    #[test]
    fn parses_an_empty_body_as_no_parameters() {
        assert_eq!(Form::parse(b"").iter().count(), 0);
        assert_eq!(Form::parse(b"&&").iter().count(), 0);
    }
}
