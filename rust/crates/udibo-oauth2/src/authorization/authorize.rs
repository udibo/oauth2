//! Parsing of authorization requests (RFC 6749 section 4.1.1).

use super::Form;
use crate::error::{ErrorCode, OAuth2Error};
use crate::models::AuthorizeParameters;

const SINGLE_VALUED_AUTHORIZE_PARAMETERS: [&str; 8] = [
    "response_type",
    "client_id",
    "redirect_uri",
    "state",
    "scope",
    "code_challenge",
    "code_challenge_method",
    "nonce",
];

/// Reads the parameters of an authorization request from its query string.
/// Pass a `POST` authorization request's form body the same way.
///
/// # Errors
///
/// [`ErrorCode::InvalidRequest`] when `response_type`, `client_id`,
/// `redirect_uri`, `state`, `scope`, `code_challenge`,
/// `code_challenge_method` or `nonce` appears more than once (RFC 6749
/// section 3.1), so no parser reads a different value than the one the code
/// is issued for.
///
/// # Example
///
/// ```
/// use udibo_oauth2::authorization::{parse_authorize_parameters, Form};
///
/// let params = parse_authorize_parameters(&Form::parse(
///     b"response_type=code&client_id=app&state=xyz&scope=openid+profile",
/// ))
/// .unwrap();
/// assert_eq!(params.client_id.as_deref(), Some("app"));
/// assert_eq!(params.scope.as_deref(), Some("openid profile"));
/// ```
pub fn parse_authorize_parameters(params: &Form) -> Result<AuthorizeParameters, OAuth2Error> {
    for parameter in SINGLE_VALUED_AUTHORIZE_PARAMETERS {
        if params.count(parameter) > 1 {
            return Err(OAuth2Error::new(
                ErrorCode::InvalidRequest,
                format!("{parameter} parameter must not be repeated"),
            ));
        }
    }
    let get = |name: &str| params.get(name).map(str::to_owned);
    Ok(AuthorizeParameters {
        response_type: get("response_type"),
        client_id: get("client_id"),
        redirect_uri: get("redirect_uri"),
        state: get("state"),
        scope: get("scope"),
        challenge: get("code_challenge"),
        challenge_method: get("code_challenge_method"),
        nonce: get("nonce"),
        acr_values: get("acr_values"),
        max_age: get("max_age"),
        prompt: get("prompt"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_every_single_valued_parameter_sent_twice() {
        for parameter in [
            "response_type",
            "client_id",
            "redirect_uri",
            "state",
            "scope",
            "code_challenge",
            "code_challenge_method",
            "nonce",
        ] {
            let query = format!("{parameter}=a&{parameter}=b");
            let error = parse_authorize_parameters(&Form::parse(query.as_bytes())).unwrap_err();
            assert_eq!(error.code(), ErrorCode::InvalidRequest);
            assert_eq!(
                error.exposed_description(),
                format!("{parameter} parameter must not be repeated")
            );
        }
    }

    #[test]
    fn reads_every_parameter_and_keeps_empty_values() {
        let params = parse_authorize_parameters(&Form::parse(
            b"response_type=code&client_id=c&redirect_uri=https%3A%2F%2Fa.example%2Fcb&state=&scope=a+b\
              &code_challenge=x&code_challenge_method=S256&nonce=n&acr_values=urn%3Aa&max_age=60&prompt=login",
        ))
        .unwrap();
        assert_eq!(params.response_type.as_deref(), Some("code"));
        assert_eq!(params.client_id.as_deref(), Some("c"));
        assert_eq!(params.redirect_uri.as_deref(), Some("https://a.example/cb"));
        assert_eq!(params.state.as_deref(), Some(""));
        assert_eq!(params.scope.as_deref(), Some("a b"));
        assert_eq!(params.challenge.as_deref(), Some("x"));
        assert_eq!(params.challenge_method.as_deref(), Some("S256"));
        assert_eq!(params.nonce.as_deref(), Some("n"));
        assert_eq!(params.acr_values.as_deref(), Some("urn:a"));
        assert_eq!(params.max_age.as_deref(), Some("60"));
        assert_eq!(params.prompt.as_deref(), Some("login"));
    }

    #[test]
    fn leaves_absent_parameters_unset_and_allows_repeated_unlisted_ones() {
        let params =
            parse_authorize_parameters(&Form::parse(b"prompt=a&prompt=b&resource=x&resource=y"))
                .unwrap();
        assert_eq!(params.prompt.as_deref(), Some("a"));
        assert_eq!(params.client_id, None);
    }
}
