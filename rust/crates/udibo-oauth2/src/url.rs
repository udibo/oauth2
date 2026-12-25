//! Open-redirect guards for `return_to` values and the sign-in continuation
//! URL built from them.

use url::Url;

const RESOLUTION_ORIGIN: &str = "http://safe-return-to.invalid";
const CONTINUATION_ORIGIN: &str = "http://login.continuation.local";

/// [`SafeReturnToOptions::max_length`]'s default, in UTF-16 code units.
pub const DEFAULT_MAX_RETURN_TO_LENGTH: usize = 2048;

/// Options for [`safe_return_to`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SafeReturnToOptions {
    /// The longest value accepted, in UTF-16 code units (JavaScript's
    /// `String.length`), not bytes; a longer one collapses to the fallback.
    /// `usize::MAX` accepts any length.
    pub max_length: usize,
}

impl Default for SafeReturnToOptions {
    fn default() -> Self {
        Self {
            max_length: DEFAULT_MAX_RETURN_TO_LENGTH,
        }
    }
}

fn has_control_character(value: &str) -> bool {
    value.chars().any(|c| c <= '\u{1f}' || c == '\u{7f}')
}

/// Returns `value` only when it is a safe in-app destination: a path that
/// begins with a single `/` and still resolves to the current origin.
/// Anything else, including a missing value, collapses to `fallback`, which is
/// returned verbatim and must be trusted configuration.
///
/// It refuses absolute URLs, protocol-relative `//evil.com`, `/\evil.com`
/// (which browsers resolve as a host), any C0 control character or `DEL`
/// (browsers strip tab, CR and LF before parsing, so `/\t/evil.com` would
/// reach `evil.com`), and values longer than
/// [`max_length`](SafeReturnToOptions::max_length). Percent-encoded control
/// characters stay on the origin and pass.
///
/// # Example
///
/// ```
/// use udibo_oauth2::url::{safe_return_to, SafeReturnToOptions};
///
/// let options = SafeReturnToOptions::default();
/// assert_eq!(safe_return_to(Some("/dashboard"), "/", &options), "/dashboard");
/// assert_eq!(safe_return_to(Some("https://evil.com"), "/", &options), "/");
/// assert_eq!(safe_return_to(Some("//evil.com"), "/", &options), "/");
/// assert_eq!(safe_return_to(Some("/\\evil.com"), "/", &options), "/");
/// assert_eq!(safe_return_to(None, "/home", &options), "/home");
/// ```
pub fn safe_return_to<'a>(
    value: Option<&'a str>,
    fallback: &'a str,
    options: &SafeReturnToOptions,
) -> &'a str {
    let Some(value) = value.filter(|value| {
        value.starts_with('/') && !value.starts_with("//") && !value.starts_with("/\\")
    }) else {
        return fallback;
    };
    if value.encode_utf16().count() > options.max_length || has_control_character(value) {
        return fallback;
    }
    let Ok(base) = Url::parse(RESOLUTION_ORIGIN) else {
        return fallback;
    };
    match base.join(value) {
        Ok(resolved)
            if resolved.origin() == base.origin() && !resolved.path().starts_with("//") =>
        {
            value
        }
        _ => fallback,
    }
}

/// Trusted application configuration for [`login_continuation`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct LoginContinuationOptions {
    /// The authorization endpoint, an absolute URL or a path. When `return_to`
    /// points at it, the in-flight authorization request is resumed. `None`,
    /// or a value the WHATWG URL parser refuses, starts a fresh login for every
    /// `return_to`.
    pub authorize_endpoint: Option<String>,
    /// The login path for a fresh login. Defaults to `/auth/login`.
    pub login_path: String,
    /// The fallback for a missing or unsafe `return_to`. Defaults to `/`.
    pub default_return_to: String,
    /// The longest `return_to` accepted, in UTF-16 code units. Defaults to
    /// [`DEFAULT_MAX_RETURN_TO_LENGTH`].
    pub max_return_to_length: usize,
}

impl Default for LoginContinuationOptions {
    fn default() -> Self {
        Self {
            authorize_endpoint: None,
            login_path: "/auth/login".to_owned(),
            default_return_to: "/".to_owned(),
            max_return_to_length: DEFAULT_MAX_RETURN_TO_LENGTH,
        }
    }
}

fn pathname(value: &str) -> Option<String> {
    let base = Url::parse(CONTINUATION_ORIGIN).ok()?;
    base.join(value).ok().map(|url| url.path().to_owned())
}

/// The URL that starts or resumes sign-in toward `return_to`, for an
/// application that owns its login page.
///
/// When the safe `return_to` (see [`safe_return_to`]) is an in-flight
/// authorization URL, its path equal to the authorization endpoint's, it is
/// returned unchanged so the flow resumes. Otherwise the result is
/// `{login_path}?return_to={return_to}`, percent-encoded as JavaScript's
/// `encodeURIComponent` does.
///
/// # Example
///
/// ```
/// use udibo_oauth2::url::{login_continuation, LoginContinuationOptions};
///
/// let mut options = LoginContinuationOptions::default();
/// assert_eq!(login_continuation(Some("/a b"), &options), "/auth/login?return_to=%2Fa%20b");
/// options.authorize_endpoint = Some("https://auth.example/authorize".to_owned());
/// assert_eq!(
///     login_continuation(Some("/authorize?state=x"), &options),
///     "/authorize?state=x"
/// );
/// ```
pub fn login_continuation(return_to: Option<&str>, options: &LoginContinuationOptions) -> String {
    let safe = safe_return_to(
        return_to,
        &options.default_return_to,
        &SafeReturnToOptions {
            max_length: options.max_return_to_length,
        },
    );
    let resumes = options
        .authorize_endpoint
        .as_deref()
        .filter(|endpoint| !endpoint.is_empty())
        .and_then(pathname)
        .is_some_and(|authorize| pathname(safe).is_some_and(|target| target == authorize));
    if resumes {
        return safe.to_owned();
    }
    format!(
        "{}?return_to={}",
        options.login_path,
        encode_uri_component(safe)
    )
}

/// Percent-encodes UTF-8 bytes as `encodeURIComponent` does.
pub(crate) fn encode_uri_component(value: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&byte) {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests;
