//! Redirect URI matching for the authorization server.
//!
//! RFC 6749 section 3.1.2.3 and the OAuth 2.0 Security BCP require
//! `redirect_uri` to be compared against a pre-registered value by exact
//! string match, and that is what [`match_redirect_uri`] does for every
//! ordinary registration. A registration may instead be a **pattern**: a
//! single `*` in the leftmost host label, which lets one registration cover the
//! per-deploy hostnames a preview environment produces.
//!
//! Patterns are deliberately narrow, because a wildcard that reaches beyond
//! the registrant's own namespace hands authorization codes to whoever can
//! obtain a neighbouring host. [`check_redirect_uri_pattern`] enforces the
//! rules, and [`match_redirect_uri`] refuses to match a pattern that breaks
//! any of them, so an invalid pattern in storage is inert rather than
//! dangerous.
//!
//! The narrowest rule, that the domain under the wildcard is one
//! registrant's, is decided by the Public Suffix List, injected as
//! [`IsPublicSuffix`] so this module carries no data. Pass
//! `udibo_oauth2::public_suffix::is_public_suffix` (the `public-suffix`
//! feature); a server that never accepts patterns passes `None` and refuses
//! them all.
//!
//! A registration whose host is a **loopback IP literal** (`127.0.0.1` or
//! `[::1]`) is the one other departure from exact matching: RFC 8252 section
//! 7.3 requires any port to be allowed at request time, because a native app
//! binds a port the operating system assigns. Only the port is relaxed, to a
//! canonical decimal port from 1 to 65535, and only for the IP literals as
//! written (another spelling such as `127.1` never matches): `localhost` is a name resolved by a host file
//! this server does not control (RFC 8252 section 8.3), so it keeps exact
//! matching.
//!
//! Which clients may register a pattern at all is the application's call,
//! usually development registrations only, enforced when the client is
//! registered.

use std::fmt;

use url::Url;

/// Decides whether a domain is a public suffix: something names are
/// registered *under* rather than a registrable domain someone owns.
///
/// It receives a hostname already lowercased and punycode encoded, must not
/// perform I/O (it is called on the authorize path) and answers `true` when
/// the whole domain is a public suffix.
/// `udibo_oauth2::public_suffix::is_public_suffix` is the bundled
/// implementation.
pub type IsPublicSuffix = dyn Fn(&str) -> bool + Send + Sync;

/// The registration rule a redirect URI pattern broke.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RedirectUriPatternRule {
    /// The pattern is not a parseable absolute URL, or has an empty host
    /// label.
    Syntax,
    /// Patterns are `https` only.
    Scheme,
    /// A pattern holds exactly one `*`.
    WildcardCount,
    /// The `*` must sit in the leftmost host label, never in the scheme,
    /// userinfo, port, path, query or fragment.
    WildcardPlacement,
    /// The domain the wildcard sits under is too broad to be provably the
    /// registrant's own namespace.
    ParentDomain,
}

impl RedirectUriPatternRule {
    /// The rule's name as the TypeScript package spells it (`syntax`,
    /// `scheme`, `wildcard-count`, `wildcard-placement`, `parent-domain`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Syntax => "syntax",
            Self::Scheme => "scheme",
            Self::WildcardCount => "wildcard-count",
            Self::WildcardPlacement => "wildcard-placement",
            Self::ParentDomain => "parent-domain",
        }
    }
}

impl fmt::Display for RedirectUriPatternRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A redirect URI pattern rule a registration broke, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RedirectUriPatternViolation {
    /// The rule that was broken.
    pub rule: RedirectUriPatternRule,
    /// A message naming the rule and the reason it exists, written for
    /// whoever is registering the URI.
    pub message: String,
}

impl fmt::Display for RedirectUriPatternViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for RedirectUriPatternViolation {}

const CHILD_PROBE_LABEL: &str = "udibo-public-suffix-probe";

fn host_labels(hostname: &str) -> Option<Vec<&str>> {
    let normalized = hostname.strip_suffix('.').unwrap_or(hostname);
    if normalized.is_empty() {
        return None;
    }
    let labels: Vec<&str> = normalized.split('.').collect();
    if labels.iter().any(|label| label.is_empty()) {
        return None;
    }
    Some(labels)
}

fn hostname(url: &Url) -> &str {
    url.host_str().unwrap_or("")
}

fn search(url: &Url) -> Option<&str> {
    url.query().filter(|query| !query.is_empty())
}

fn hash(url: &Url) -> Option<&str> {
    url.fragment().filter(|fragment| !fragment.is_empty())
}

fn password(url: &Url) -> &str {
    url.password().unwrap_or("")
}

/// Whether a registered redirect URI is a wildcard pattern rather than a
/// literal URI. Says nothing about whether the pattern is valid; use
/// [`check_redirect_uri_pattern`] for that.
///
/// # Example
///
/// ```
/// use udibo_oauth2::authorization::redirect_uri::is_redirect_uri_pattern;
///
/// assert!(is_redirect_uri_pattern("https://myapp-*.myorg.deno.net/cb"));
/// assert!(!is_redirect_uri_pattern("https://myapp.example.com/cb"));
/// ```
pub fn is_redirect_uri_pattern(redirect_uri: &str) -> bool {
    redirect_uri.contains('*')
}

fn violation(rule: RedirectUriPatternRule, message: String) -> Option<RedirectUriPatternViolation> {
    Some(RedirectUriPatternViolation { rule, message })
}

/// Checks a registered redirect URI pattern against the pattern rules.
///
/// Answers `None` when the value is safe to register, which includes any
/// value with no `*` in it, since a literal redirect URI is matched exactly.
/// Otherwise answers the first [`RedirectUriPatternViolation`], whose
/// `message` is written to be shown to whoever is registering the URI.
///
/// Use it at registration time to refuse a bad pattern where the person
/// responsible can fix it. [`match_redirect_uri`] applies the same check at
/// request time, so a pattern that slipped into storage never matches.
///
/// **Patterns need `is_public_suffix`.** Without it there is no way to tell
/// `myorg.deno.net` (yours) from `deno.net` (everyone's), so every pattern is
/// refused.
///
/// # Example
///
/// ```
/// use udibo_oauth2::authorization::redirect_uri::{
///     check_redirect_uri_pattern, RedirectUriPatternRule,
/// };
///
/// let is_public_suffix = |domain: &str| domain == "deno.net";
/// assert_eq!(
///     check_redirect_uri_pattern("https://myapp-*.myorg.deno.net/cb", Some(&is_public_suffix)),
///     None,
/// );
/// assert_eq!(
///     check_redirect_uri_pattern("https://*.deno.net/cb", Some(&is_public_suffix))
///         .map(|violation| violation.rule),
///     Some(RedirectUriPatternRule::ParentDomain),
/// );
/// assert_eq!(
///     check_redirect_uri_pattern("http://*.a.example.com/cb", Some(&is_public_suffix))
///         .map(|violation| violation.rule),
///     Some(RedirectUriPatternRule::Scheme),
/// );
/// ```
pub fn check_redirect_uri_pattern(
    pattern: &str,
    is_public_suffix: Option<&IsPublicSuffix>,
) -> Option<RedirectUriPatternViolation> {
    use RedirectUriPatternRule as Rule;

    if !is_redirect_uri_pattern(pattern) {
        return None;
    }

    let Ok(url) = Url::parse(pattern) else {
        return violation(
            Rule::Syntax,
            format!(
                "\"{pattern}\" is not a valid absolute URL, so it cannot be matched \
                 against a redirect_uri. Register the full callback URL, for example \
                 https://myapp-*.myorg.example.com/auth/callback."
            ),
        );
    };

    if url.scheme() != "https" {
        return violation(
            Rule::Scheme,
            format!(
                "\"{pattern}\" must use https. A wildcard registration covers hosts that \
                 do not exist yet, so the authorization code it receives has to be \
                 protected in transit."
            ),
        );
    }

    if pattern.matches('*').count() != 1 {
        return violation(
            Rule::WildcardCount,
            format!(
                "\"{pattern}\" must contain exactly one \"*\". More than one wildcard \
                 widens the set of matching hosts past what can be reasoned about."
            ),
        );
    }

    let host = hostname(&url);
    let Some(labels) = host_labels(host) else {
        return violation(
            Rule::Syntax,
            format!(
                "\"{pattern}\" has an empty host label. Remove the repeated or leading \
                 \".\" — a host like \"a..example.com\" cannot resolve, and an empty \
                 label beside the wildcard would match anything."
            ),
        );
    };

    if !host.contains('*') || !labels.first().is_some_and(|label| label.contains('*')) {
        return violation(
            Rule::WildcardPlacement,
            format!(
                "\"{pattern}\" may only use \"*\" in the leftmost part of the host — never \
                 in the scheme, port, path, query, or fragment. A wildcard elsewhere \
                 would let an attacker choose where the authorization code is sent."
            ),
        );
    }

    let parent_domain = labels.get(1..).unwrap_or_default().join(".");

    let Some(is_public_suffix) = is_public_suffix else {
        return violation(
            Rule::ParentDomain,
            format!(
                "\"{pattern}\" cannot be registered: this server has no Public Suffix \
                 List, so it cannot tell whether \"{parent_domain}\" is a namespace \
                 your organization controls or one anyone can obtain a host under. \
                 Register the callback URLs in full, or ask the operator to configure \
                 isPublicSuffix."
            ),
        );
    };

    if is_public_suffix(&parent_domain) {
        return violation(
            Rule::ParentDomain,
            format!(
                "\"{pattern}\" wildcards \"{parent_domain}\", which is a public suffix — \
                 anyone can register a name directly under it, obtain a neighbouring \
                 host, and receive your authorization codes. Put the wildcard under a \
                 domain your organization registered, for example \
                 https://myapp-*.myorg.{parent_domain}/callback."
            ),
        );
    }

    if is_public_suffix(&format!("{CHILD_PROBE_LABEL}.{parent_domain}")) {
        return violation(
            Rule::ParentDomain,
            format!(
                "\"{pattern}\" wildcards \"{parent_domain}\", whose subdomains are each a \
                 public suffix belonging to a different registrant, so a neighbouring \
                 host is available to anyone. Put the wildcard under a domain your \
                 organization registered."
            ),
        );
    }

    None
}

// RFC 8252 section 7.3 IP literals only; `localhost` is excluded per section 8.3.
const LOOPBACK_HOSTNAMES: [&str; 2] = ["127.0.0.1", "[::1]"];

// RFC 8252 section 7.3 compares the text as sent: only the port may differ,
// and it must be a canonical decimal port from 1 to 65535.
fn matches_loopback(registration: &str, redirect_uri: &str) -> bool {
    if is_redirect_uri_pattern(registration) {
        return false;
    }
    let (Some(registered), Some(requested)) =
        (split_redirect(registration), split_redirect(redirect_uri))
    else {
        return false;
    };
    if registered.0 != requested.0 || registered.2 != requested.2 {
        return false;
    }
    let (Some((registered_host, _)), Some((requested_host, port))) =
        (split_authority(registered.1), split_authority(requested.1))
    else {
        return false;
    };
    LOOPBACK_HOSTNAMES.contains(&registered_host)
        && requested_host == registered_host
        && (port.is_empty() || port.strip_prefix(':').is_some_and(canonical_port))
}

fn split_redirect(raw: &str) -> Option<(&str, &str, &str)> {
    let (scheme, after) = raw.split_once("://")?;
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let end = after.find(['/', '?', '#']).unwrap_or(after.len());
    let (authority, rest) = after.split_at(end);
    Some((scheme, authority, rest))
}

fn split_authority(authority: &str) -> Option<(&str, &str)> {
    let (host, port) = if authority.starts_with('[') {
        let end = authority.find(']')?;
        authority.split_at(end + 1)
    } else {
        authority
            .find(':')
            .map_or((authority, ""), |colon| authority.split_at(colon))
    };
    (port.is_empty() || port.starts_with(':')).then_some((host, port))
}

fn canonical_port(port: &str) -> bool {
    !port.starts_with('0')
        && port
            .parse::<u16>()
            .is_ok_and(|n| n > 0 && n.to_string() == port)
}

fn matches_pattern(
    pattern: &str,
    redirect_uri: &str,
    is_public_suffix: Option<&IsPublicSuffix>,
) -> bool {
    if check_redirect_uri_pattern(pattern, is_public_suffix).is_some() {
        return false;
    }
    let (Ok(pattern_url), Ok(url)) = (Url::parse(pattern), Url::parse(redirect_uri)) else {
        return false;
    };

    if url.scheme() != "https"
        || url.port() != pattern_url.port()
        || url.username() != pattern_url.username()
        || password(&url) != password(&pattern_url)
        || url.path() != pattern_url.path()
        || search(&url) != search(&pattern_url)
        || hash(&url) != hash(&pattern_url)
    {
        return false;
    }

    let host = hostname(&url);
    if host.contains('*') || host.ends_with('.') {
        return false;
    }

    let (Some(pattern_labels), Some(labels)) =
        (host_labels(hostname(&pattern_url)), host_labels(host))
    else {
        return false;
    };
    if pattern_labels.len() != labels.len() || pattern_labels.get(1..) != labels.get(1..) {
        return false;
    }

    let (Some(wildcard_label), Some(label)) = (pattern_labels.first(), labels.first()) else {
        return false;
    };
    let Some((prefix, suffix)) = wildcard_label.split_once('*') else {
        return false;
    };
    label.len() > prefix.len() + suffix.len()
        && label.starts_with(prefix)
        && label.ends_with(suffix)
}

/// Finds the registered redirect URI that authorizes a requested
/// `redirect_uri`, or `None` when none does.
///
/// Literal registrations are compared by exact string match (RFC 6749
/// section 3.1.2.3), and an exact match always wins.
///
/// A registration whose host is a **loopback IP literal**, `127.0.0.1` or
/// `[::1]` as written, is tried next and matches the request text on every
/// part except the port (RFC 8252 section 7.3), which must be a canonical
/// decimal port from 1 to 65535. Another spelling of the address (`127.1`,
/// `[0:0::1]`, a trailing dot), user information or an upper-case scheme
/// never matches, and `localhost` is not covered.
///
/// Only if neither matches are the pattern registrations tried, under the
/// rules of [`check_redirect_uri_pattern`] plus these:
///
/// - The requested URI must be `https`.
/// - `*` matches within one host label and never across a `.`, and stands for
///   at least one character.
/// - Port, userinfo, path, query and fragment must match the pattern exactly.
/// - A host label may never be empty, and a requested host ending in `.`
///   never matches a pattern.
/// - A requested URI containing a literal `*` never matches any registration,
///   and a requested host that percent-decodes to one containing `*` never
///   matches a pattern.
///
/// # Example
///
/// ```
/// use udibo_oauth2::authorization::redirect_uri::match_redirect_uri;
///
/// let is_public_suffix = |domain: &str| domain == "deno.net";
/// let registered = ["https://myapp-*.myorg.deno.net/auth/callback".to_owned()];
/// assert_eq!(
///     match_redirect_uri(
///         &registered,
///         "https://myapp-a1b2.myorg.deno.net/auth/callback",
///         Some(&is_public_suffix),
///     ),
///     Some("https://myapp-*.myorg.deno.net/auth/callback"),
/// );
/// assert_eq!(
///     match_redirect_uri(
///         &registered,
///         "https://myapp-a1b2.evil.myorg.deno.net/auth/callback",
///         Some(&is_public_suffix),
///     ),
///     None,
/// );
///
/// let loopback = ["http://127.0.0.1/callback".to_owned()];
/// assert_eq!(
///     match_redirect_uri(&loopback, "http://127.0.0.1:53211/callback", None),
///     Some("http://127.0.0.1/callback"),
/// );
/// ```
pub fn match_redirect_uri<'a>(
    registered: &'a [String],
    redirect_uri: &str,
    is_public_suffix: Option<&IsPublicSuffix>,
) -> Option<&'a str> {
    if is_redirect_uri_pattern(redirect_uri) {
        return None;
    }
    registered
        .iter()
        .find(|entry| *entry == redirect_uri)
        .or_else(|| {
            registered
                .iter()
                .find(|entry| matches_loopback(entry, redirect_uri))
        })
        .or_else(|| {
            registered.iter().find(|entry| {
                is_redirect_uri_pattern(entry)
                    && matches_pattern(entry, redirect_uri, is_public_suffix)
            })
        })
        .map(String::as_str)
}

#[cfg(all(test, feature = "public-suffix"))]
mod tests;
