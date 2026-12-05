//! The bundled Public Suffix List, as an [`is_public_suffix`] implementation.
//!
//! A *public suffix* is a domain names are registered **under**, never
//! **at**: `com`, `co.uk`, `deno.net`, `s3.amazonaws.com`. The authorization
//! server needs the distinction to bound a wildcard redirect URI: everything a
//! wildcard covers must belong to one registrant, which is only true when the
//! domain beneath it is a registrable name rather than a shared suffix.
//!
//! The list is about 150 kB, so it sits behind the `public-suffix` feature,
//! and turning the feature on changes nothing by itself: pass
//! [`is_public_suffix`] to the redirect URI checks where you build the
//! authorization server. The snapshot covers the ICANN and the private
//! sections; the private section lists the shared hosting platforms a wildcard
//! must not straddle (`github.io`, `vercel.app`, `blob.core.windows.net`).
//!
//! The snapshot is the TypeScript package's, regenerated for both languages by
//! `pnpm psl:update` in `typescript/`.

use std::collections::HashSet;
use std::sync::LazyLock;

use url::Url;

mod rules;

/// Where the bundled snapshot came from, when, and what it hashed to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PublicSuffixListInfo {
    /// The upstream file this snapshot was generated from.
    pub source: &'static str,
    /// The date the snapshot was taken, as `YYYY-MM-DD`.
    pub retrieved: &'static str,
    /// SHA-256 of the upstream file, hex encoded.
    pub sha256: &'static str,
    /// How many rules the snapshot holds.
    pub rule_count: usize,
}

/// Where the bundled snapshot came from, when, and what it hashed to.
///
/// # Example
///
/// ```
/// use udibo_oauth2::public_suffix::public_suffix_list_info;
///
/// assert_eq!(
///     public_suffix_list_info().source,
///     "https://publicsuffix.org/list/public_suffix_list.dat",
/// );
/// ```
pub fn public_suffix_list_info() -> &'static PublicSuffixListInfo {
    &rules::INFO
}

static RULE_SET: LazyLock<HashSet<&'static str>> =
    LazyLock::new(|| rules::RULES.split('\n').collect());

fn ascii_labels(domain: &str) -> Option<Vec<String>> {
    let trimmed = domain.strip_suffix('.').unwrap_or(domain);
    if trimmed.is_empty() {
        return None;
    }
    let ascii = if trimmed.bytes().all(|byte| (b'!'..=b'~').contains(&byte)) {
        trimmed.to_ascii_lowercase()
    } else {
        Url::parse(&format!("https://{trimmed}"))
            .ok()?
            .host_str()?
            .to_owned()
    };
    if ascii.is_empty() {
        return None;
    }
    let labels: Vec<String> = ascii.split('.').map(str::to_owned).collect();
    if labels.iter().any(String::is_empty) {
        return None;
    }
    Some(labels)
}

fn public_suffix_label_count(labels: &[String]) -> usize {
    let rules = &*RULE_SET;
    let mut matched = 0;
    for i in (0..labels.len()).rev() {
        let candidate = labels.get(i..).unwrap_or_default().join(".");
        if rules.contains(format!("!{candidate}").as_str()) {
            return labels.len() - i - 1;
        }
        if rules.contains(candidate.as_str()) {
            matched = labels.len() - i;
        } else if i + 1 < labels.len() {
            let parent = labels.get(i + 1..).unwrap_or_default().join(".");
            if rules.contains(format!("*.{parent}").as_str()) {
                matched = labels.len() - i;
            }
        }
    }
    if matched == 0 { 1 } else { matched }
}

/// Whether `domain` is a public suffix: a name others register *under*
/// rather than a registrable domain someone owns.
///
/// Implements the publicsuffix.org algorithm against the bundled snapshot,
/// including wildcard rules (`*.ck`), exception rules (`!www.ck`) and the
/// implicit `*` rule that makes any unlisted top-level domain a public
/// suffix. `domain` may be Unicode or punycode, upper or lower case, with or
/// without a trailing dot. A host that cannot be normalized (empty, or with an
/// empty label) counts as a public suffix, so a caller bounding a wildcard
/// fails closed.
///
/// # Example
///
/// ```
/// use udibo_oauth2::public_suffix::is_public_suffix;
///
/// assert!(is_public_suffix("co.uk"));
/// assert!(is_public_suffix("deno.net")); // anyone can take a subdomain
/// assert!(!is_public_suffix("myorg.deno.net")); // one organization's namespace
/// assert!(!is_public_suffix("example.com"));
/// ```
pub fn is_public_suffix(domain: &str) -> bool {
    match ascii_labels(domain) {
        Some(labels) => public_suffix_label_count(&labels) == labels.len(),
        None => true,
    }
}

#[cfg(test)]
mod tests;
