//! Reads the `error` auth-param of one scheme's `WWW-Authenticate` challenge
//! (RFC 9110 section 11.2), the rule every language's client shares.

use http::HeaderMap;
use http::header::WWW_AUTHENTICATE;

/// Whether the challenge for `scheme` in any `WWW-Authenticate` field carries
/// `error=code` (token or quoted-string form). Challenges split only outside
/// quoted strings, so a description that mentions a code, or another scheme's
/// `error`, never matches.
pub(crate) fn reports_challenge_error(headers: &HeaderMap, scheme: &str, code: &str) -> bool {
    headers
        .get_all(WWW_AUTHENTICATE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .any(|line| line_reports(line, scheme, code))
}

fn line_reports(mut line: &str, scheme: &str, code: &str) -> bool {
    let mut active = false;
    while !line.is_empty() {
        let (mut cut, mut quoted, mut escaped) = (None, false, false);
        for (n, byte) in line.bytes().enumerate() {
            if escaped {
                escaped = false;
            } else if quoted && byte == b'\\' {
                escaped = true;
            } else {
                if byte == b'"' {
                    quoted = !quoted;
                }
                if byte == b',' && !quoted {
                    cut = Some(n);
                    break;
                }
            }
        }
        if quoted {
            return false;
        }
        let (head, tail) = match cut {
            Some(n) => line.split_at(n),
            None => (line, ""),
        };
        let mut field = head.trim();
        line = tail.strip_prefix(',').unwrap_or(tail);
        let Some(i) = field.find([' ', '\t', '=']) else {
            active = false;
            continue;
        };
        let name = &field[..i];
        let rest = field[i..].trim();
        if !rest.starts_with('=') {
            active = name.eq_ignore_ascii_case(scheme);
            field = rest;
        }
        let Some((key, value)) = field.split_once('=') else {
            continue;
        };
        if active && key.trim().eq_ignore_ascii_case("error") {
            let value = value.trim();
            if value == code
                || value.strip_prefix('"').and_then(|v| v.strip_suffix('"')) == Some(code)
            {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::reports_challenge_error;
    use http::HeaderMap;
    use http::header::{HeaderValue, WWW_AUTHENTICATE};

    fn reports(header: &str, scheme: &str, code: &str) -> bool {
        let mut headers = HeaderMap::new();
        headers.insert(WWW_AUTHENTICATE, HeaderValue::from_str(header).unwrap());
        reports_challenge_error(&headers, scheme, code)
    }

    #[test]
    fn reads_the_error_only_from_the_tokens_own_challenge() {
        for (header, scheme, expected) in [
            (r#"Bearer error="invalid_token""#, "Bearer", true),
            ("Bearer error=invalid_token", "Bearer", true),
            (
                r#"bearer realm="api", ERROR = "invalid_token""#,
                "Bearer",
                true,
            ),
            (
                r#"Basic realm="api", Bearer realm="api", error=invalid_token"#,
                "Bearer",
                true,
            ),
            ("Basic, Bearer error=invalid_token", "Bearer", true),
            (
                r#"Basic error="invalid_token", Bearer realm="api""#,
                "Bearer",
                false,
            ),
            (
                r#"Bearer error_description="say \"hi\", error=invalid_token", error="insufficient_scope""#,
                "Bearer",
                false,
            ),
            (
                r#"Bearer error_description="open, error=invalid_token"#,
                "Bearer",
                false,
            ),
            (r#"Bearer error="invalid_token""#, "DPoP", false),
            (r#"Bearer error="invalid_tokens""#, "Bearer", false),
            ("", "Bearer", false),
        ] {
            assert_eq!(
                reports(header, scheme, "invalid_token"),
                expected,
                "{header} for {scheme}"
            );
        }
        assert!(reports(
            r#"Bearer realm="api", DPoP algs="ES256", error="use_dpop_nonce""#,
            "DPoP",
            "use_dpop_nonce"
        ));
    }

    #[test]
    fn reads_every_header_field() {
        let mut headers = HeaderMap::new();
        headers.append(
            WWW_AUTHENTICATE,
            HeaderValue::from_static(r#"Basic realm="api""#),
        );
        headers.append(
            WWW_AUTHENTICATE,
            HeaderValue::from_static(r#"Bearer error="invalid_token""#),
        );
        assert!(reports_challenge_error(&headers, "Bearer", "invalid_token"));
        assert!(!reports_challenge_error(
            &HeaderMap::new(),
            "Bearer",
            "invalid_token"
        ));
    }
}
