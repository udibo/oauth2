//! HTTP Basic authentication of OAuth 2.0 clients (RFC 6749 section 2.3.1).

use std::fmt::Write as _;

use base64::Engine as _;
use base64::alphabet;
use base64::engine::general_purpose::STANDARD;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};

use crate::error::{ErrorCode, OAuth2Error};

/// Credentials parsed from a `Basic` `Authorization` header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BasicAuth {
    /// The username, the client id: everything before the first colon.
    pub name: String,
    /// The password, the client secret: everything after the first colon.
    pub pass: String,
}

/// Decodes base64 the way the web platform's `atob` does: trailing `=`
/// padding is optional and leftover bits are ignored.
const FORGIVING: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true),
);

fn is_credential_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'~' | b'+' | b'/')
}

fn credentials(authorization: &str) -> Option<&str> {
    let rest = authorization.trim_start_matches(' ');
    let scheme = rest.get(..5)?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let rest = rest.get(5..)?;
    let token = rest.trim_start_matches(' ');
    if token.len() == rest.len() {
        return None;
    }
    let token = token.trim_end_matches(' ');
    let unpadded = token.trim_end_matches('=');
    (!unpadded.is_empty() && unpadded.bytes().all(is_credential_char)).then_some(token)
}

fn forgiving_base64_decode(token: &str) -> Option<Vec<u8>> {
    let token = if token.len().is_multiple_of(4) {
        token
            .strip_suffix("==")
            .or_else(|| token.strip_suffix('='))
            .unwrap_or(token)
    } else {
        token
    };
    if token.contains('=') {
        return None;
    }
    FORGIVING.decode(token).ok()
}

fn latin1(bytes: &[u8]) -> String {
    bytes.iter().copied().map(char::from).collect()
}

fn percent_decode_utf8(value: &str) -> Option<String> {
    let mut out = String::with_capacity(value.len());
    let mut pending = Vec::new();
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c == '%' {
            let high = chars.next()?.to_digit(16)?;
            let low = chars.next()?.to_digit(16)?;
            pending.push(u8::try_from(high * 16 + low).ok()?);
            continue;
        }
        if !pending.is_empty() {
            out.push_str(std::str::from_utf8(&pending).ok()?);
            pending.clear();
        }
        out.push(c);
    }
    out.push_str(std::str::from_utf8(&pending).ok()?);
    Some(out)
}

fn form_url_decode(value: &str) -> String {
    percent_decode_utf8(&value.replace('+', " ")).unwrap_or_else(|| value.to_owned())
}

fn form_url_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'*' => {
                out.push(char::from(byte));
            }
            b' ' => out.push('+'),
            _ => {
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    out
}

fn split_name_pass(value: &str) -> Option<(&str, &str)> {
    let (name, pass) = value.split_once(':')?;
    (!name.is_empty() && !pass.contains(['\n', '\r'])).then_some((name, pass))
}

fn invalid_client(description: &'static str) -> OAuth2Error {
    OAuth2Error::new(ErrorCode::InvalidClient, description)
}

/// Parses client credentials from an `Authorization` header value.
///
/// Both segments are decoded from `application/x-www-form-urlencoded` form,
/// as RFC 6749 section 2.3.1 requires, so a client id or secret holding `+`, a
/// space, `%`, `:` or non-ASCII survives the round trip. A segment that is not
/// valid percent-encoding is taken verbatim, so a client that sends such
/// characters unencoded still authenticates. Decoded bytes map one to one onto
/// the characters U+0000 to U+00FF before that, as the web platform's `atob`
/// does, so a raw UTF-8 secret reads the same as in the TypeScript package.
///
/// # Errors
///
/// [`ErrorCode::InvalidClient`] when the header is missing or empty, not `Basic`, not
/// valid base64, or does not decode to `name:pass` with a non-empty name.
pub fn parse_basic_auth(authorization: Option<&str>) -> Result<BasicAuth, OAuth2Error> {
    let authorization = authorization
        .filter(|value| !value.is_empty())
        .ok_or_else(|| invalid_client("authorization header required"))?;
    let token = credentials(authorization)
        .ok_or_else(|| invalid_client("unsupported authorization header"))?;
    let value = forgiving_base64_decode(token)
        .ok_or_else(|| invalid_client("authorization header is not correctly encoded"))?;
    let value = latin1(&value);
    let (name, pass) = split_name_pass(&value)
        .ok_or_else(|| invalid_client("authorization header is malformed"))?;
    Ok(BasicAuth {
        name: form_url_decode(name),
        pass: form_url_decode(pass),
    })
}

/// [`parse_basic_auth`] that returns `None` wherever it would return an error.
pub fn try_parse_basic_auth(authorization: Option<&str>) -> Option<BasicAuth> {
    parse_basic_auth(authorization).ok()
}

/// The `Basic …` `Authorization` header value for client credentials.
///
/// Both values are `application/x-www-form-urlencoded` before base64, as RFC
/// 6749 section 2.3.1 requires. Credentials made only of `A-Z`, `a-z`, `0-9`,
/// `-`, `_`, `.` and `*` encode byte for byte; every other character, `~`
/// included, is percent-encoded, and a space becomes `+`.
pub fn encode_basic_auth(client_id: &str, client_secret: &str) -> String {
    let credentials = format!(
        "{}:{}",
        form_url_encode(client_id),
        form_url_encode(client_secret)
    );
    format!("Basic {}", STANDARD.encode(credentials))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(raw: &[u8]) -> String {
        format!("Basic {}", STANDARD.encode(raw))
    }

    fn parse(header: &str) -> Result<BasicAuth, String> {
        parse_basic_auth(Some(header)).map_err(|e| e.exposed_description().to_owned())
    }

    fn auth(name: &str, pass: &str) -> BasicAuth {
        BasicAuth {
            name: name.into(),
            pass: pass.into(),
        }
    }

    #[test]
    fn round_trips_credentials_with_reserved_and_non_ascii_characters() {
        for (id, secret) in [
            ("client", "secret"),
            ("a b+c", "p%ss:w=rd"),
            ("~id", "!'()*"),
            ("clïent", "sécret 🔑"),
            ("id", ""),
        ] {
            let encoded = encode_basic_auth(id, secret);
            assert_eq!(parse(&encoded), Ok(auth(id, secret)), "{encoded}");
        }
    }

    #[test]
    fn encodes_like_the_typescript_package() {
        assert_eq!(
            encode_basic_auth("client", "secret"),
            "Basic Y2xpZW50OnNlY3JldA=="
        );
        assert_eq!(
            encode_basic_auth("a b", "~!'()*-_."),
            header(b"a+b:%7E%21%27%28%29*-_.")
        );
        assert_eq!(encode_basic_auth("é", ":"), header(b"%C3%A9:%3A"));
    }

    #[test]
    fn requires_a_header() {
        assert_eq!(
            parse_basic_auth(None).unwrap_err().exposed_description(),
            "authorization header required"
        );
        assert_eq!(parse(""), Err("authorization header required".into()));
    }

    #[test]
    fn accepts_any_case_scheme_and_surrounding_spaces() {
        let token = STANDARD.encode("id:pw");
        for value in [
            format!("Basic {token}"),
            format!("bAsIc {token}"),
            format!("  basic   {token}  "),
        ] {
            assert_eq!(parse(&value), Ok(auth("id", "pw")), "{value:?}");
        }
    }

    #[test]
    fn rejects_other_schemes_and_shapes() {
        let token = STANDARD.encode("id:pw");
        for value in [
            format!("Bearer {token}"),
            format!("Basic{token}"),
            format!("Basic\t{token}"),
            format!("Basic {token}\n"),
            "Basic ".to_owned(),
            "Basic ===".to_owned(),
            format!("Basic {token} extra"),
            "Basic a=b".to_owned(),
            "Basïc abcd".to_owned(),
        ] {
            assert_eq!(
                parse(&value),
                Err("unsupported authorization header".into()),
                "{value:?}"
            );
        }
    }

    #[test]
    fn decodes_base64_like_atob() {
        assert_eq!(parse("Basic aWQ6cHc"), Ok(auth("id", "pw")));
        assert_eq!(parse("Basic aWQ6cHc="), Ok(auth("id", "pw")));
        assert_eq!(parse("Basic aWQ6cHd="), Ok(auth("id", "pw")));
        for invalid in [
            "Basic aWQ6cHc==",
            "Basic a",
            "Basic aWQ6-HC",
            "Basic aWQ6_HC",
            "Basic aWQ6.HC",
        ] {
            assert_eq!(
                parse(invalid),
                Err("authorization header is not correctly encoded".into()),
                "{invalid}"
            );
        }
    }

    #[test]
    fn requires_a_colon_and_a_non_empty_name() {
        for raw in [&b"nocolon"[..], b":pw", b"id:line\nbreak", b"id:car\rriage"] {
            assert_eq!(
                parse(&header(raw)),
                Err("authorization header is malformed".into()),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn splits_at_the_first_colon_and_allows_newlines_in_the_name() {
        assert_eq!(parse(&header(b"id:pw:more")), Ok(auth("id", "pw:more")));
        assert_eq!(parse(&header(b"i\nd:pw")), Ok(auth("i\nd", "pw")));
    }

    #[test]
    fn takes_invalid_percent_encoding_verbatim() {
        assert_eq!(parse(&header(b"100%:a+b%zz")), Ok(auth("100%", "a+b%zz")));
        assert_eq!(parse(&header(b"%C3:%C3x%A9")), Ok(auth("%C3", "%C3x%A9")));
        assert_eq!(parse(&header(b"%ED%A0%80:pw")), Ok(auth("%ED%A0%80", "pw")));
    }

    #[test]
    fn reads_unencoded_bytes_as_latin1_like_atob() {
        assert_eq!(parse(&header("é:ü".as_bytes())), Ok(auth("Ã©", "Ã¼")));
        assert_eq!(parse(&header(b"\xe9:pw")), Ok(auth("é", "pw")));
    }

    #[test]
    fn try_parse_returns_none_on_every_error() {
        assert_eq!(try_parse_basic_auth(None), None);
        assert_eq!(try_parse_basic_auth(Some("Bearer x")), None);
        assert_eq!(try_parse_basic_auth(Some("Basic a")), None);
        assert_eq!(try_parse_basic_auth(Some(&header(b"nocolon"))), None);
        assert_eq!(
            try_parse_basic_auth(Some(&encode_basic_auth("id", "pw"))),
            Some(auth("id", "pw"))
        );
    }
}
