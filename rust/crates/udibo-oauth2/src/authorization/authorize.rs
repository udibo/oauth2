//! Authorization requests (RFC 6749 section 4.1.1): their parsing, and the
//! sign-in and consent hooks the authorization endpoint calls.

use std::ops::Deref;

use async_trait::async_trait;

use super::Form;
use crate::error::{ErrorCode, OAuth2Error, ServiceError};
use crate::models::{
    ActorClaim, AuthenticationContext, AuthenticationRequest, AuthorizeParameters,
};
use crate::scope::Scope;
use crate::{OAuth2Types, Request, Response};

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

/// What the authorization endpoint hands the sign-in and consent hooks: the
/// request's validated authentication controls, with the resource it named,
/// and the validated client, requested scope and redirect URI.
///
/// Render a sign-in or consent page from these fields, never from your
/// framework's own parse of the query string, which can read a crafted query
/// differently from the server. It dereferences to the
/// [`AuthenticationRequest`].
#[derive(Debug)]
#[non_exhaustive]
pub struct AuthorizeAuthentication<'a, T: OAuth2Types> {
    /// The validated `prompt`, `max_age` and `acr_values`, and the
    /// `resource` the request named.
    pub request: AuthenticationRequest,
    /// The registered client the request named, allowed the code grant.
    pub client: &'a T::Client,
    /// The scope the request asked for, parsed; `None` when it named none.
    /// The code may be issued for another scope: the token policy and the
    /// consent hook can replace it.
    pub requested_scope: Option<&'a Scope>,
    /// The redirect URI the response goes to: the requested one, or the
    /// client's single registered one.
    pub redirect_uri: &'a str,
    /// The RFC 8693 actor the sign-in hook returned: someone signed in as
    /// the user. Set only for the consent hook. A consent given then is the
    /// actor's, not the user's, so never remember it as the user's
    /// consented scope.
    pub actor: Option<&'a ActorClaim>,
}

impl<T: OAuth2Types> Deref for AuthorizeAuthentication<'_, T> {
    type Target = AuthenticationRequest;

    fn deref(&self) -> &AuthenticationRequest {
        &self.request
    }
}

/// A signed-in user, as the [`AuthenticateUser`] hook reports them.
#[derive(Debug)]
#[non_exhaustive]
pub struct Authenticated<T: OAuth2Types> {
    /// The signed-in user.
    pub user: T::User,
    /// The scope the user already consented to for this client. `None`
    /// sends every request through the consent hook, when there is one.
    pub authorized_scope: Option<Scope>,
    /// The verified authentication event; report the `acr` the sign-in
    /// achieved, never the requested one.
    pub authentication_context: Option<AuthenticationContext>,
    /// `true` only when the user actively authenticated in response to this
    /// request, which `prompt=login` and `max_age=0` need.
    pub reauthenticated: bool,
    /// The RFC 8693 actor acting for the user, such as a support person: the
    /// code records it, the access token names it in `act`, and no refresh
    /// token is issued. Its `client_id` names the client the actor signed in
    /// through.
    pub actor: Option<ActorClaim>,
}

impl<T: OAuth2Types> Authenticated<T> {
    /// `user`, with no consented scope, no authentication event and no
    /// fresh sign-in.
    pub fn new(user: T::User) -> Self {
        Self {
            user,
            authorized_scope: None,
            authentication_context: None,
            reauthenticated: false,
            actor: None,
        }
    }
}

/// The answer of the [`AuthenticateUser`] hook.
#[derive(Debug)]
#[non_exhaustive]
pub enum Authentication<T: OAuth2Types> {
    /// The user is signed in.
    Authenticated(Authenticated<T>),
    /// Send this response, such as a sign-in page. Under `prompt=none` the
    /// server drops it and answers `login_required`.
    Respond(Response),
    /// Nobody is signed in and the request may not continue: the server
    /// answers `access_denied`.
    Denied,
}

/// Signs the user in for an authorization request.
///
/// Before issuing a code the server checks the answer against the request's
/// `prompt=login` and `max_age` with
/// [`satisfies_authentication_request`](super::satisfies_authentication_request)
/// and answers `login_required` when it fails, so send the user to sign in
/// again ([`Authentication::Respond`]) whenever the session cannot meet it.
///
/// Errors convert like a store's ([`ServiceError`](crate::error::ServiceError)):
/// return an [`OAuth2Error`](crate::error::OAuth2Error) itself, as
/// `Err(error.into())`, to refuse with it. Any other error, including one that
/// wraps an `OAuth2Error`, is answered as `server_error` with nothing of it on
/// the wire.
#[async_trait]
pub trait AuthenticateUser<T: OAuth2Types, C>: Send + Sync {
    /// Authenticates the user behind `request`, the authorization request in
    /// its GET form.
    ///
    /// # Errors
    ///
    /// Any OAuth 2.0 error, which the server reports to the client's
    /// redirect URI once that is verified.
    async fn authenticate(
        &self,
        request: &Request,
        context: &C,
        authentication: &AuthorizeAuthentication<'_, T>,
    ) -> Result<Authentication<T>, ServiceError>;
}

/// The answer of the [`HandleConsent`] hook.
#[derive(Debug)]
#[non_exhaustive]
pub enum Consent {
    /// The user approved. `scope` replaces the scope the code grants, when
    /// given.
    Approved {
        /// The scope the user approved, when it differs.
        scope: Option<Scope>,
    },
    /// The user refused: the server answers `access_denied`.
    Denied,
    /// Send this response, such as a consent page. Under `prompt=none` the
    /// server drops it and answers `consent_required`.
    Respond(Response),
}

/// Asks the user to consent to an authorization request. The server calls
/// it under `prompt=consent`, when the user has no consented scope, or when
/// the scope to grant is not within it.
///
/// Errors convert like a store's ([`ServiceError`](crate::error::ServiceError)):
/// return an [`OAuth2Error`](crate::error::OAuth2Error) itself, as
/// `Err(error.into())`, to refuse with it. Any other error, including one that
/// wraps an `OAuth2Error`, is answered as `server_error` with nothing of it on
/// the wire.
#[async_trait]
pub trait HandleConsent<T: OAuth2Types, C>: Send + Sync {
    /// Asks `user` to consent to `scope` for `authentication.client`.
    ///
    /// # Errors
    ///
    /// Any OAuth 2.0 error, which the server reports to the client's
    /// redirect URI.
    async fn consent(
        &self,
        request: &Request,
        context: &C,
        scope: Option<&Scope>,
        user: &T::User,
        authentication: &AuthorizeAuthentication<'_, T>,
    ) -> Result<Consent, ServiceError>;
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
