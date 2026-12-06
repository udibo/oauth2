use super::grant::IssuedToken;
use crate::OAuth2Types;
use crate::authorization::Form;
use crate::error::{ErrorCode, OAuth2Error};
use crate::services::{TokenStore, TokenTypeHint};

const SUB_DELIMS: &[u8] = b"!$&'()*+,;=";

fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-._~".contains(&byte)
}

/// Whether `text` is made of percent escapes and bytes `allowed` accepts.
fn is_encoded(text: &str, allowed: impl Fn(u8) -> bool) -> bool {
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let escape = (bytes.next(), bytes.next());
            if !matches!(escape, (Some(high), Some(low)) if high.is_ascii_hexdigit() && low.is_ascii_hexdigit())
            {
                return false;
            }
        } else if !allowed(byte) {
            return false;
        }
    }
    true
}

fn is_reg_name(text: &str) -> bool {
    is_encoded(text, |byte| {
        is_unreserved(byte) || SUB_DELIMS.contains(&byte)
    })
}

fn is_user_info(text: &str) -> bool {
    is_encoded(text, |byte| {
        is_unreserved(byte) || SUB_DELIMS.contains(&byte) || byte == b':'
    })
}

fn is_path(text: &str) -> bool {
    is_encoded(text, |byte| {
        is_unreserved(byte) || SUB_DELIMS.contains(&byte) || b":@/".contains(&byte)
    })
}

fn is_query(text: &str) -> bool {
    is_encoded(text, |byte| {
        is_unreserved(byte) || SUB_DELIMS.contains(&byte) || b":@/?".contains(&byte)
    })
}

fn is_port(text: &str) -> bool {
    text.bytes().all(|byte| byte.is_ascii_digit())
}

/// RFC 3986's `IPvFuture`: `v`, hex digits, `.`, then unreserved, sub-delims
/// or `:`.
fn is_ip_future(literal: &str) -> bool {
    let Some(rest) = literal
        .strip_prefix('v')
        .or_else(|| literal.strip_prefix('V'))
    else {
        return false;
    };
    let Some((version, address)) = rest.split_once('.') else {
        return false;
    };
    !version.is_empty()
        && version.bytes().all(|byte| byte.is_ascii_hexdigit())
        && !address.is_empty()
        && address
            .bytes()
            .all(|byte| is_unreserved(byte) || SUB_DELIMS.contains(&byte) || byte == b':')
}

fn is_authority(authority: &str) -> bool {
    let host_port = match authority.split_once('@') {
        Some((user_info, host_port)) => {
            if host_port.contains('@') || !is_user_info(user_info) {
                return false;
            }
            host_port
        }
        None => authority,
    };
    if let Some(bracketed) = host_port.strip_prefix('[') {
        let Some((literal, after)) = bracketed.split_once(']') else {
            return false;
        };
        if !after.is_empty() && !after.strip_prefix(':').is_some_and(is_port) {
            return false;
        }
        // The URL Standard's IPv6 parser, as the TypeScript package uses,
        // without the URL parser's removal of tab and newline characters.
        return is_ip_future(literal)
            || !literal.contains(['\t', '\n', '\r'])
                && matches!(
                    url::Host::parse(&format!("[{literal}]")),
                    Ok(url::Host::Ipv6(_))
                );
    }
    match host_port.rsplit_once(':') {
        Some((host, port)) => is_reg_name(host) && is_port(port),
        None => is_reg_name(host_port),
    }
}

/// Whether `value` is an RFC 3986 absolute URI without a fragment.
fn is_absolute_uri(value: &str) -> bool {
    let Some((scheme, rest)) = value.split_once(':') else {
        return false;
    };
    let mut scheme_bytes = scheme.bytes();
    if !scheme_bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_alphabetic())
        || !scheme_bytes.all(|byte| byte.is_ascii_alphanumeric() || b"+.-".contains(&byte))
    {
        return false;
    }
    if rest.contains('#') {
        return false;
    }
    let (mut path, query) = match rest.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (rest, None),
    };
    if query.is_some_and(|query| !is_query(query)) {
        return false;
    }
    if let Some(after) = path.strip_prefix("//") {
        let (authority, remainder) = after
            .find('/')
            .map_or((after, ""), |slash| after.split_at(slash));
        if !is_authority(authority) {
            return false;
        }
        path = remainder;
    }
    is_path(path)
}

/// Reads zero or one `resource` parameter (RFC 8707) as an absolute URI
/// without a fragment, keeping its exact spelling. Call it only for a grant
/// built with a resource policy.
///
/// # Errors
///
/// `invalid_target` for an empty, repeated or malformed value.
pub(crate) fn resource_indicator_of(form: &Form) -> Result<Option<String>, OAuth2Error> {
    single_resource(form.get_all("resource"))
}

/// Reads zero or one resource URI from `values` by the rules of
/// [`resource_indicator_of`].
pub(crate) fn single_resource<'a>(
    mut values: impl Iterator<Item = &'a str>,
) -> Result<Option<String>, OAuth2Error> {
    let Some(resource) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() || !is_absolute_uri(resource) {
        return Err(OAuth2Error::new(
            ErrorCode::InvalidTarget,
            "invalid resource",
        ));
    }
    Ok(Some(resource.to_owned()))
}

enum StoredResource {
    Kept,
    Changed,
    Gone,
}

async fn stored_resource<T: OAuth2Types, S: TokenStore<T> + ?Sized>(
    store: &S,
    saved: &IssuedToken<T>,
    resource: Option<&str>,
) -> Result<StoredResource, OAuth2Error> {
    let token = saved.token();
    if token.resource.as_deref() != resource {
        return Ok(StoredResource::Changed);
    }
    if resource.is_none() {
        return Ok(StoredResource::Kept);
    }
    let Some(access) = store.get_token(token.access_token.expose_secret()).await? else {
        return Ok(StoredResource::Gone);
    };
    if access.resource.as_deref() != resource {
        return Ok(StoredResource::Changed);
    }
    let Some(refresh) = saved.refresh_token() else {
        return Ok(StoredResource::Kept);
    };
    Ok(
        match store
            .get_refresh_token(refresh.refresh_token.expose_secret())
            .await?
        {
            None => StoredResource::Gone,
            Some(stored) if stored.token.resource.as_deref() == resource => StoredResource::Kept,
            Some(_) => StoredResource::Changed,
        },
    )
}

/// Refuses a token whose store lost, changed or invented its resource
/// binding: the saved token must carry `resource`, and a bound token must
/// read back bound, refresh token included. A refused token is revoked on a
/// best-effort basis first.
///
/// # Errors
///
/// `server_error` when storage does not round-trip the binding;
/// `invalid_grant` when a bound token is no longer found, as after a
/// concurrent revocation; any error the store returns while reading.
pub(crate) async fn assert_stored_resource<T: OAuth2Types, S: TokenStore<T> + ?Sized>(
    store: &S,
    saved: &IssuedToken<T>,
    resource: Option<&str>,
) -> Result<(), OAuth2Error> {
    let stored = stored_resource(store, saved, resource).await?;
    if matches!(stored, StoredResource::Kept) {
        return Ok(());
    }
    if let Err(error) = store
        .revoke(
            saved.token().access_token.expose_secret(),
            TokenTypeHint::AccessToken,
        )
        .await
    {
        tracing::error!(%error, "could not revoke a token refused at its resource read-back");
    }
    Err(match stored {
        StoredResource::Gone => OAuth2Error::new(ErrorCode::InvalidGrant, "grant was revoked"),
        _ => OAuth2Error::new(ErrorCode::Server, "token storage did not preserve resource"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const RESOURCE: &str = "https://api.example.com/workspaces/one";

    fn read(values: &[&str]) -> Result<Option<String>, OAuth2Error> {
        let body = values
            .iter()
            .map(|value| {
                url::form_urlencoded::Serializer::new(String::new())
                    .append_pair("resource", value)
                    .finish()
            })
            .collect::<Vec<_>>()
            .join("&");
        resource_indicator_of(&Form::parse(body.as_bytes()))
    }

    #[derive(serde::Deserialize)]
    struct Vectors {
        cases: Vec<Case>,
    }

    #[derive(serde::Deserialize)]
    struct Case {
        name: String,
        value: String,
        valid: bool,
    }

    #[test]
    fn matches_the_shared_resource_indicator_vectors() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../conformance/vectors/resource-indicator.json"
        );
        let vectors: Vectors =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert!(!vectors.cases.is_empty());
        for case in vectors.cases {
            match read(&[&case.value]) {
                Ok(resource) => {
                    assert!(case.valid, "{} was accepted", case.name);
                    assert_eq!(
                        resource.as_deref(),
                        Some(case.value.as_str()),
                        "{}",
                        case.name
                    );
                }
                Err(error) => {
                    assert!(!case.valid, "{} was refused", case.name);
                    assert_eq!(error.code(), ErrorCode::InvalidTarget, "{}", case.name);
                }
            }
        }
    }

    #[test]
    fn reads_no_resource_as_none() {
        assert_eq!(read(&[]).unwrap(), None);
    }

    #[test]
    fn keeps_valid_absolute_uris_exactly() {
        for target in [
            RESOURCE,
            "https://api.example.com/a%2Fb?version=1&filter=a/b?c",
            "https://[2001:db8::1]:8443/inventory",
            "https://[v1.fe80:inventory]:8443/inventory",
            "https://api.example.com",
            "https://api.example.com?version=1",
            "https://api.example.com:8443/inventory",
            "https://api.example.com:/inventory",
            "https://user:pass@api.example.com/inventory",
            "https://user%40example.com@api.example.com/inventory",
            "https://api.example.com/%C3%A9",
            "urn:example:inventory",
            "urn:example:inventory?version=1",
        ] {
            assert_eq!(
                read(&[target]).unwrap().as_deref(),
                Some(target),
                "{target}"
            );
        }
    }

    #[test]
    fn refuses_malformed_or_repeated_resources() {
        let fragment = format!("{RESOURCE}#private");
        let empty_fragment = format!("{RESOURCE}#");
        let leading_space = format!(" {RESOURCE}");
        let newline = format!("{RESOURCE}\nother");
        let trailing_newline = format!("{RESOURCE}\n");
        let separator = format!("{RESOURCE}\u{2028}");
        let bad_escape = format!("{RESOURCE}/%ZZ");
        let iri = format!("{RESOURCE}/é");
        let brackets = format!("{RESOURCE}/[private]");
        let bad_query = format!("{RESOURCE}?filter=%ZZ");
        let cases: Vec<Vec<&str>> = vec![
            vec![""],
            vec!["/workspaces/one"],
            vec![&fragment],
            vec![&empty_fragment],
            vec![&leading_space],
            vec![&newline],
            vec![&trailing_newline],
            vec![&separator],
            vec![&bad_escape],
            vec![&iri],
            vec![&brackets],
            vec!["https://[invalid]/inventory"],
            vec!["https://[2001:db8::1/inventory"],
            vec!["https://[::\t1]/inventory"],
            vec!["https://[::1\n]/inventory"],
            vec!["https://[:\r:1]/inventory"],
            vec!["https://[2001:db8::1]:https/inventory"],
            vec!["https://[2001:db8::1]suffix/inventory"],
            vec!["https://user%ZZ@api.example.com/inventory"],
            vec!["https://user[one]@api.example.com/inventory"],
            vec!["https://api%ZZ.example.com:8443/inventory"],
            vec!["https://api.example.com:https/inventory"],
            vec![&bad_query],
            vec!["https://one@two@api.example.com/inventory"],
            vec!["1https://api.example.com"],
            vec![RESOURCE, RESOURCE],
            vec![RESOURCE, "https://api.example.com/workspaces/two"],
        ];
        for values in cases {
            let error = read(&values).unwrap_err();
            assert_eq!(error.code(), ErrorCode::InvalidTarget, "{values:?}");
            assert_eq!(error.description(), Some("invalid resource"));
        }
    }
}
