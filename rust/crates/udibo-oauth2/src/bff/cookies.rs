use std::fmt;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use http::HeaderMap;
use http::header::{COOKIE, HeaderValue};

use crate::url::encode_uri_component;

/// The longest `Max-Age` browsers honor (RFC 6265bis): 400 days.
pub const MAX_COOKIE_AGE: Duration = Duration::from_secs(400 * 24 * 60 * 60);

/// A cookie's `SameSite` policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SameSite {
    /// Sent only on same-site requests.
    Strict,
    /// Also sent on top-level navigations from other sites.
    Lax,
    /// Sent on every request; requires `Secure`.
    None,
}

impl SameSite {
    fn as_str(self) -> &'static str {
        match self {
            Self::Strict => "Strict",
            Self::Lax => "Lax",
            Self::None => "None",
        }
    }
}

/// Attribute overrides for a cookie the BFF sets.
///
/// The default name is prefix-aware: it carries `__Host-` only when
/// `secure` is on, `path` is `/` and there is no `domain`, and falls back
/// to the bare name otherwise. An explicit `name` whose `__Host-` or
/// `__Secure-` prefix the other attributes contradict is refused when the
/// store is built, instead of emitting a cookie every browser drops.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CookieOptions {
    /// The cookie name; a prefix-aware default when `None`.
    pub name: Option<String>,
    /// The cookie path; `/` when `None`.
    pub path: Option<String>,
    /// Whether the cookie is `Secure`; on when `None`. Turn it off only for
    /// local plain-HTTP development.
    pub secure: Option<bool>,
    /// The `SameSite` policy; each cookie has its own default.
    pub same_site: Option<SameSite>,
    /// The cookie domain; host-bound when `None` or empty.
    pub domain: Option<String>,
}

impl CookieOptions {
    /// Set [`name`](Self::name), preserving the other options.
    #[must_use]
    pub fn with_name(mut self, value: Option<String>) -> Self {
        self.name = value;
        self
    }

    /// Set [`path`](Self::path), preserving the other options.
    #[must_use]
    pub fn with_path(mut self, value: Option<String>) -> Self {
        self.path = value;
        self
    }

    /// Set [`secure`](Self::secure), preserving the other options.
    #[must_use]
    pub fn with_secure(mut self, value: Option<bool>) -> Self {
        self.secure = value;
        self
    }

    /// Set [`same_site`](Self::same_site), preserving the other options.
    #[must_use]
    pub fn with_same_site(mut self, value: Option<SameSite>) -> Self {
        self.same_site = value;
        self
    }

    /// Set [`domain`](Self::domain), preserving the other options.
    #[must_use]
    pub fn with_domain(mut self, value: Option<String>) -> Self {
        self.domain = value;
        self
    }
}

/// A cookie configuration no browser would accept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CookieConfigError {
    /// `SameSite=None` without `Secure`.
    SameSiteNoneInsecure {
        /// What breaks if the cookie is dropped.
        consequence: &'static str,
    },
    /// A `__Host-` name with `Secure` off, a domain, or a path other
    /// than `/`.
    HostPrefix {
        /// The name given.
        name: String,
        /// The attributes that contradict the prefix.
        conflicts: Vec<String>,
        /// What breaks if the cookie is dropped.
        consequence: &'static str,
    },
    /// A `__Secure-` name with `Secure` off.
    SecurePrefix {
        /// The name given.
        name: String,
        /// What breaks if the cookie is dropped.
        consequence: &'static str,
    },
    /// A name with characters a cookie name cannot hold.
    InvalidName {
        /// The name given.
        name: String,
    },
    /// A path or domain holding `;`, CR or LF.
    InvalidAttribute {
        /// `path` or `domain`.
        attribute: &'static str,
    },
}

impl fmt::Display for CookieConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SameSiteNoneInsecure { consequence } => write!(
                f,
                "cookie same_site is None, which requires Secure, but cookie secure is \
                 false. Every browser rejects such a cookie, so {consequence}. Leave \
                 cookie secure on, or use Lax for local http development."
            ),
            Self::HostPrefix {
                name,
                conflicts,
                consequence,
            } => write!(
                f,
                "cookie name {name:?} uses the \"__Host-\" prefix, which requires \
                 Secure, Path=/, and no Domain, but {}. Every browser rejects such a \
                 cookie, so {consequence}. Remove the conflicting attribute or drop \
                 the prefix from the cookie name.",
                conflicts.join(" and ")
            ),
            Self::SecurePrefix { name, consequence } => write!(
                f,
                "cookie name {name:?} uses the \"__Secure-\" prefix, which requires \
                 Secure, but cookie secure is false. Every browser rejects such a \
                 cookie, so {consequence}. Leave cookie secure on or drop the prefix \
                 from the cookie name."
            ),
            Self::InvalidName { name } => write!(f, "cookie name {name:?} is not a valid token"),
            Self::InvalidAttribute { attribute } => {
                write!(f, "cookie {attribute} must not contain \";\", CR or LF")
            }
        }
    }
}

impl std::error::Error for CookieConfigError {}

/// The attributes a cookie's prefix constrains, with their defaults.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CookieAttributes {
    pub(crate) secure: bool,
    pub(crate) path: String,
    pub(crate) domain: Option<String>,
    pub(crate) same_site: SameSite,
    pub(crate) http_only: bool,
}

impl CookieAttributes {
    pub(crate) fn resolve(options: &CookieOptions, default_same_site: SameSite) -> Self {
        Self {
            secure: options.secure.unwrap_or(true),
            path: options.path.clone().unwrap_or_else(|| "/".to_owned()),
            domain: options.domain.clone().filter(|domain| !domain.is_empty()),
            same_site: options.same_site.unwrap_or(default_same_site),
            http_only: true,
        }
    }

    fn host_prefix_ok(&self) -> bool {
        self.secure && self.path == "/" && self.domain.is_none()
    }
}

/// Validates `options` and answers the cookie's name: the explicit one, or
/// `__Host-{base}` when the attributes allow that prefix, else `base`.
pub(crate) fn resolve_cookie_name(
    options: &CookieOptions,
    attributes: &CookieAttributes,
    base: &str,
    consequence: &'static str,
) -> Result<String, CookieConfigError> {
    if attributes.same_site == SameSite::None && !attributes.secure {
        return Err(CookieConfigError::SameSiteNoneInsecure { consequence });
    }
    for (attribute, value) in [
        ("path", Some(attributes.path.as_str())),
        ("domain", attributes.domain.as_deref()),
    ] {
        if value.is_some_and(|value| value.contains([';', '\r', '\n'])) {
            return Err(CookieConfigError::InvalidAttribute { attribute });
        }
    }
    let Some(name) = options.name.clone() else {
        return Ok(if attributes.host_prefix_ok() {
            format!("__Host-{base}")
        } else {
            base.to_owned()
        });
    };
    if name.is_empty() || !name.bytes().all(is_name_byte) {
        return Err(CookieConfigError::InvalidName { name });
    }
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("__host-") {
        let mut conflicts = Vec::new();
        if !attributes.secure {
            conflicts.push("cookie secure is false".to_owned());
        }
        if let Some(domain) = &attributes.domain {
            conflicts.push(format!("cookie domain is {domain:?}"));
        }
        if attributes.path != "/" {
            conflicts.push(format!("cookie path is {:?}", attributes.path));
        }
        if !conflicts.is_empty() {
            return Err(CookieConfigError::HostPrefix {
                name,
                conflicts,
                consequence,
            });
        }
    } else if lower.starts_with("__secure-") && !attributes.secure {
        return Err(CookieConfigError::SecurePrefix { name, consequence });
    }
    Ok(name)
}

fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"_!#$%&'*.^`|~+-".contains(&byte)
}

fn is_relaxed_name_byte(byte: u8) -> bool {
    matches!(byte, b'!' | b'#'..=b':' | b'<' | b'>'..=b'[' | b']'..=b'~')
}

fn is_value_byte(byte: u8) -> bool {
    matches!(byte, b' ' | b'!' | b'#'..=b':' | b'<'..=b'[' | b']'..=b'~')
}

fn trim_cookie_whitespace(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| !matches!(byte, b' ' | b'\t'))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|byte| !matches!(byte, b' ' | b'\t'))
        .map_or(start, |end| end + 1);
    bytes.get(start..end).unwrap_or_default()
}

/// The request's cookies and the `Set-Cookie` headers written while the
/// request is handled. A store bound to one request reads and writes
/// through it; the BFF copies [`CookieJar::set_cookie_headers`] onto the
/// response.
///
/// Reads see the request's cookies only, never ones set during the request.
/// Several `Cookie` headers are joined with `; `, as HTTP/2 allows a client
/// to split them.
#[derive(Debug, Default)]
pub struct CookieJar {
    header: Vec<u8>,
    set: Mutex<Vec<HeaderValue>>,
}

impl CookieJar {
    /// A jar over the `Cookie` headers in `headers`.
    pub fn from_headers(headers: &HeaderMap) -> Self {
        let mut header = Vec::new();
        for value in headers.get_all(COOKIE) {
            if !header.is_empty() {
                header.extend_from_slice(b"; ");
            }
            header.extend_from_slice(value.as_bytes());
        }
        Self {
            header,
            set: Mutex::default(),
        }
    }

    /// The value of the first `name` cookie that is well formed, percent
    /// decoded where it decodes, or `None`. Surrounding double quotes are
    /// dropped; a value with characters a cookie value cannot hold is
    /// skipped in favor of a later cookie of the same name.
    pub fn get(&self, name: &str) -> Option<String> {
        for pair in self.header.split(|byte| *byte == b';') {
            let Some(equals) = pair.iter().position(|byte| *byte == b'=') else {
                continue;
            };
            let (raw_name, raw_value) = pair.split_at(equals);
            let cookie_name = trim_cookie_whitespace(raw_name);
            if cookie_name != name.as_bytes()
                || cookie_name.is_empty()
                || !cookie_name.iter().copied().all(is_relaxed_name_byte)
            {
                continue;
            }
            let mut value = trim_cookie_whitespace(raw_value.get(1..).unwrap_or_default());
            if let [b'"', inner @ .., b'"'] = value {
                value = inner;
            }
            if value.iter().copied().all(is_value_byte) {
                return Some(percent_decode_lossless(value));
            }
        }
        None
    }

    /// Appends a `Set-Cookie` for `name=value` with `attributes` and
    /// `max_age` (rounded up to whole seconds, capped at
    /// [`MAX_COOKIE_AGE`]); the
    /// value is percent-encoded as JavaScript's `encodeURIComponent` does.
    pub(crate) fn set(
        &self,
        name: &str,
        value: &str,
        attributes: &CookieAttributes,
        max_age: Option<Duration>,
    ) {
        let mut cookie = format!("{name}={}", encode_uri_component(value));
        if let Some(max_age) = max_age {
            let max_age = max_age.min(MAX_COOKIE_AGE);
            let seconds = max_age.as_secs() + u64::from(max_age.subsec_nanos() > 0);
            cookie.push_str(&format!("; Max-Age={seconds}"));
        }
        if let Some(domain) = &attributes.domain {
            cookie.push_str(&format!("; Domain={domain}"));
        }
        cookie.push_str(&format!("; Path={}", attributes.path));
        if attributes.http_only {
            cookie.push_str("; HttpOnly");
        }
        if attributes.secure {
            cookie.push_str("; Secure");
        }
        cookie.push_str(&format!("; SameSite={}", attributes.same_site.as_str()));
        if let Ok(header) = HeaderValue::from_str(&cookie) {
            self.set
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(header);
        }
    }

    /// Appends a `Set-Cookie` that deletes `name`: an empty value with
    /// `Max-Age=0`.
    pub(crate) fn delete(&self, name: &str, attributes: &CookieAttributes) {
        self.set(name, "", attributes, Some(Duration::ZERO));
    }

    /// The `Set-Cookie` headers written so far, in order.
    pub fn set_cookie_headers(&self) -> Vec<HeaderValue> {
        self.set
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

pub(crate) fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Decodes `%XX` escapes. When the whole value does not decode to UTF-8,
/// each run of escapes is decoded on its own and a run that still does not
/// decode is kept as written, as Hono's `tryDecodeURIComponent` does.
fn percent_decode_lossless(value: &[u8]) -> String {
    let text = String::from_utf8_lossy(value);
    if !value.contains(&b'%') {
        return text.into_owned();
    }
    if let Some(decoded) = decode_escapes(value) {
        return decoded;
    }
    let mut out = String::with_capacity(value.len());
    let mut index = 0;
    while index < value.len() {
        let run_end = escape_run_end(value, index);
        if run_end > index {
            let run = value.get(index..run_end).unwrap_or_default();
            match decode_escapes(run) {
                Some(decoded) => out.push_str(&decoded),
                None => out.push_str(&String::from_utf8_lossy(run)),
            }
            index = run_end;
        } else {
            let next = value
                .get(index + 1..)
                .and_then(|rest| rest.iter().position(|byte| *byte == b'%'))
                .map_or(value.len(), |offset| index + 1 + offset);
            out.push_str(&String::from_utf8_lossy(
                value.get(index..next).unwrap_or_default(),
            ));
            index = next;
        }
    }
    out
}

fn escape_run_end(value: &[u8], mut index: usize) -> usize {
    while let [b'%', high, low, ..] = value.get(index..).unwrap_or_default() {
        if hex(*high).is_none() || hex(*low).is_none() {
            break;
        }
        index += 3;
    }
    index
}

fn decode_escapes(value: &[u8]) -> Option<String> {
    let mut bytes = Vec::with_capacity(value.len());
    let mut rest = value;
    while let Some((&first, tail)) = rest.split_first() {
        if first == b'%' {
            let [high, low, after @ ..] = tail else {
                return None;
            };
            bytes.push(hex(*high)? << 4 | hex(*low)?);
            rest = after;
        } else {
            bytes.push(first);
            rest = tail;
        }
    }
    String::from_utf8(bytes).ok()
}

#[cfg(test)]
mod tests;
