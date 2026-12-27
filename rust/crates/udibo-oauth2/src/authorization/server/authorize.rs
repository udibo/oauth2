//! The authorization endpoint (RFC 6749 section 4.1.1).

use bytes::Bytes;
use http::header::{CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH, LOCATION, TRANSFER_ENCODING};
use http::uri::PathAndQuery;
use http::{HeaderValue, Method, StatusCode, Uri};
use url::Url;
use url::form_urlencoded;

use super::{AuthorizationServer, CONTENT_TYPE, assert_grant_authorized, invalid_request};
use crate::authorization::authentication_request::authentication_shortfall;
use crate::authorization::client_authentication::{fixed_answer, header_text};
use crate::authorization::grants::resource_indicator::resource_indicator_of;
use crate::authorization::grants::{
    AuthorizationCodeGrant, GenerateAuthorizationCode, parse_scope,
};
use crate::authorization::redirect_uri::{is_redirect_uri_pattern, match_redirect_uri};
use crate::authorization::{
    AuthenticateUser, Authentication, AuthenticationOutcome, AuthorizationCodeContext,
    AuthorizeAuthentication, Consent, Form, HandleConsent, ServerContext,
    parse_authentication_request, parse_authorize_parameters,
};
use crate::error::{ErrorCode, OAuth2Error, error_response};
use crate::models::{AuthorizeParameters, Client as _, GrantType};
use crate::pkce::validate_code_challenge;
use crate::scope::Scope;
use crate::services::{AuthorizationCodeTokenStore, Resolver, ResourcePolicyContext};
use crate::{OAuth2Types, Request, Response};

const BODY_FRAMING_HEADERS: [http::header::HeaderName; 4] = [
    CONTENT_TYPE,
    CONTENT_LENGTH,
    TRANSFER_ENCODING,
    CONTENT_ENCODING,
];

/// Where a failure is reported once the redirect URI is verified.
struct RedirectTarget {
    url: Url,
    issuer: Option<String>,
}

enum Consented<S> {
    Scope(Option<S>),
    Respond(Response),
}

impl<T: OAuth2Types, R: Resolver<T>> AuthorizationServer<T, R>
where
    R::Context: AuthorizationCodeContext<T>,
    <R::Context as ServerContext<T>>::TokenStore: AuthorizationCodeTokenStore<T>,
{
    /// Handles an authorization request (`GET` or `POST /authorize`) for the
    /// authorization code flow, answering any failure as a response.
    ///
    /// A `POST` whose URL names no `client_id` carries its parameters as an
    /// `application/x-www-form-urlencoded` body (OpenID Connect Core section
    /// 3.1.2.1) and is handled as its GET form from
    /// [`authorize_request_as_get`](Self::authorize_request_as_get), which
    /// the hooks receive as their request. Request objects are not
    /// supported: `request` answers `request_not_supported` and
    /// `request_uri` answers `request_uri_not_supported`.
    ///
    /// Once a redirect target is verified (the requested `redirect_uri`
    /// matched a registration, or the request omitted it and the client
    /// registers exactly one literal redirect URI), failures are reported
    /// to it as an RFC 6749 section 4.1.2.1 error redirect; before that they
    /// are error responses from this endpoint. Every redirect to the client
    /// carries `iss` set to the context's issuer (RFC 9207), when it has
    /// one, and `Cache-Control: no-store`.
    ///
    /// When the code grant has resource indicators, the request may carry
    /// one `resource` (RFC 8707); a malformed or repeated value, or one the
    /// grant's resource policy refuses for the user and consented scope, is
    /// `invalid_target`. The code grant never returns a code whose store
    /// dropped the accepted resource.
    ///
    /// Without an [`authorization_code`](super::AuthorizationServerBuilder::authorization_code)
    /// grant the endpoint answers `server_error`.
    pub async fn handle_authorize_request(
        &self,
        request: &Request,
        authenticate_user: &dyn AuthenticateUser<T, R::Context>,
        handle_consent: Option<&dyn HandleConsent<T, R::Context>>,
    ) -> Response {
        self.try_handle_authorize_request(request, authenticate_user, handle_consent)
            .await
            .unwrap_or_else(|error| error_response(&error))
    }

    /// [`handle_authorize_request`](Self::handle_authorize_request),
    /// returning a failure that has no verified redirect target as the
    /// error. A failure reported to the client's redirect URI is still a
    /// response.
    ///
    /// # Errors
    ///
    /// The OAuth 2.0 error the endpoint answers itself, before the redirect
    /// URI is verified.
    pub async fn try_handle_authorize_request(
        &self,
        request: &Request,
        authenticate_user: &dyn AuthenticateUser<T, R::Context>,
        handle_consent: Option<&dyn HandleConsent<T, R::Context>>,
    ) -> Result<Response, OAuth2Error> {
        let converted = self.authorize_request_as_get(request)?;
        let request = converted.as_ref().unwrap_or(request);
        let mut target = None;
        match self
            .authorize(request, &mut target, authenticate_user, handle_consent)
            .await
        {
            Ok(response) => Ok(response),
            Err(error) => match target {
                Some(target) => Ok(error_redirect(target, &error)),
                None => Err(error),
            },
        }
    }

    async fn authorize(
        &self,
        request: &Request,
        target: &mut Option<RedirectTarget>,
        authenticate_user: &dyn AuthenticateUser<T, R::Context>,
        handle_consent: Option<&dyn HandleConsent<T, R::Context>>,
    ) -> Result<Response, OAuth2Error> {
        let query = Form::parse(request.uri().query().unwrap_or_default().as_bytes());
        let params = parse_authorize_parameters(&query)?;
        let grant = self.authorization_code.as_deref().ok_or_else(|| {
            OAuth2Error::new(ErrorCode::Server, "missing authorization code grant")
        })?;
        let context = self.context(request).await?;
        let issuer = context
            .issuer()
            .filter(|issuer| !issuer.is_empty())
            .map(str::to_owned);
        let client = authorize_client::<T>(params.client_id.as_deref(), &context).await?;

        let redirect_uri = self.resolve_redirect_uri(&client, params.redirect_uri.as_deref())?;
        let mut url = Url::parse(&redirect_uri).map_err(OAuth2Error::unexpected)?;
        if let Some(state) = params.state.as_deref().filter(|state| !state.is_empty()) {
            set_query_parameter(&mut url, "state", state);
        }
        let target = target.insert(RedirectTarget {
            url,
            issuer: issuer.clone(),
        });

        refuse_request_object(&query)?;
        if params.state.as_deref().is_none_or(str::is_empty) {
            return Err(invalid_request("state required"));
        }
        validate_response_type(params.response_type.as_deref())?;
        let requested_scope = parse_scope(params.scope.as_deref())?;
        self.assert_scope_supported(requested_scope.as_ref(), &context)?;
        validate_challenge(grant, &params)?;
        if params.challenge.is_none() {
            if !self.is_oidc_enabled() {
                return Err(invalid_request(
                    "code_challenge required without OpenID Connect",
                ));
            }
            grant
                .validate_nonce_grant(
                    &client,
                    requested_scope.as_ref(),
                    params.nonce.as_deref(),
                    &context,
                )
                .await?;
        }
        let dpop_jkt = if self.dpop.is_some() {
            let mut values = query.get_all("dpop_jkt");
            let first = values.next();
            if values.next().is_some()
                || first.is_some_and(|value| {
                    value.len() != 43 || crate::crypto::base64url_decode_canonical(value).is_err()
                })
            {
                return Err(invalid_request("invalid dpop_jkt"));
            }
            first
        } else {
            None
        };
        let resource_policy = grant.resource_policy();
        let resource = match resource_policy {
            Some(_) => resource_indicator_of(&query)?,
            None => None,
        };
        let mut requested = parse_authentication_request(&query, &self.prompt_values_supported)?;
        requested.resource.clone_from(&resource);
        let authentication = AuthorizeAuthentication {
            request: requested,
            client: &client,
            requested_scope: requested_scope.as_ref(),
            redirect_uri: &redirect_uri,
            actor: None,
        };
        let silent = authentication.prompt.iter().any(|value| value == "none");

        let authenticated = match authenticate_user
            .authenticate(request, &context, &authentication)
            .await?
        {
            Authentication::Authenticated(authenticated) => authenticated,
            Authentication::Respond(response) if !silent => return Ok(response),
            Authentication::Respond(_) => {
                return Err(OAuth2Error::new(
                    ErrorCode::LoginRequired,
                    "the user must sign in",
                ));
            }
            Authentication::Denied => {
                return Err(OAuth2Error::new(
                    ErrorCode::AccessDenied,
                    "authentication required",
                ));
            }
        };
        let outcome = AuthenticationOutcome::new(
            authenticated.authentication_context.clone(),
            authenticated.reauthenticated,
        );
        if let Some(shortfall) =
            authentication_shortfall(&authentication.request, &outcome, self.clock.now())
        {
            return Err(OAuth2Error::new(ErrorCode::LoginRequired, shortfall));
        }
        let user = &authenticated.user;
        if authenticated
            .actor
            .as_ref()
            .is_some_and(|actor| !crate::authorization::grants::well_formed_actor(actor, 1))
        {
            return Err(OAuth2Error::new(
                ErrorCode::Server,
                "authorization code actor is malformed",
            ));
        }
        let authentication = AuthorizeAuthentication {
            actor: authenticated.actor.as_ref(),
            ..authentication
        };

        let scope = match resolve_scope_and_consent(
            grant,
            request,
            &context,
            user,
            requested_scope.clone(),
            authenticated.authorized_scope.as_ref(),
            handle_consent,
            &authentication,
        )
        .await?
        {
            Consented::Scope(scope) => scope,
            Consented::Respond(response) => return Ok(response),
        };
        if let Some(policy) = resource_policy {
            let accepted = policy
                .accepted_resource(
                    &client,
                    Some(user),
                    resource.as_deref(),
                    scope.as_ref(),
                    &ResourcePolicyContext::new(GrantType::AuthorizationCode),
                )
                .await?;
            if !accepted {
                return Err(OAuth2Error::new(
                    ErrorCode::InvalidTarget,
                    "invalid resource",
                ));
            }
        }

        let mut options = GenerateAuthorizationCode::new(&client, user);
        options.scope = scope;
        options.redirect_uri = params.redirect_uri.as_deref();
        options.challenge = params.challenge.as_deref();
        options.challenge_method = params.challenge_method.as_deref();
        options.nonce = params.nonce.as_deref();
        options.resource = resource.as_deref();
        options.dpop_jkt = dpop_jkt;
        options.authentication_context = authenticated.authentication_context.as_ref();
        options.actor = authenticated.actor.as_ref();
        let code = grant.generate_authorization_code(options, &context).await?;
        set_query_parameter(&mut target.url, "code", code.code.expose_secret());
        Ok(redirect_to(&mut target.url, issuer.as_deref()))
    }

    fn resolve_redirect_uri(
        &self,
        client: &T::Client,
        redirect_uri: Option<&str>,
    ) -> Result<String, OAuth2Error> {
        let registered = client.redirect_uris();
        if registered.is_empty() {
            return Err(OAuth2Error::new(
                ErrorCode::UnauthorizedClient,
                "no authorized redirect_uri",
            ));
        }
        if let Some(redirect_uri) = redirect_uri.filter(|uri| !uri.is_empty()) {
            if match_redirect_uri(registered, redirect_uri, self.is_public_suffix.as_deref())
                .is_none()
            {
                return Err(OAuth2Error::new(
                    ErrorCode::UnauthorizedClient,
                    "redirect_uri not authorized",
                ));
            }
            return Ok(redirect_uri.to_owned());
        }
        let [only] = registered else {
            return Err(invalid_request(
                "redirect_uri required when more than one redirect_uri is registered",
            ));
        };
        if is_redirect_uri_pattern(only) {
            return Err(invalid_request(
                "redirect_uri required when every registered redirect_uri is a pattern",
            ));
        }
        Ok(only.clone())
    }
}

impl<T: OAuth2Types, R: Resolver<T>> AuthorizationServer<T, R>
where
    R::Context: ServerContext<T>,
{
    /// Returns an authorization request in its GET form, or `None` when it
    /// already is one. A `POST` whose URL names no `client_id` is an
    /// authorization request sent as an `application/x-www-form-urlencoded`
    /// body (OpenID Connect Core section 3.1.2.1): it becomes a `GET` to the
    /// same URI whose query carries the body's parameters after any the URI
    /// already had, re-encoded as one form query, with the original headers
    /// less those that frame the body. Any other request is already in its GET form, including a
    /// `POST` whose URL carries `client_id`, such as a consent form
    /// submitted back to the authorization request's own URL.
    ///
    /// [`handle_authorize_request`](Self::handle_authorize_request) does
    /// this itself and passes the GET form to the hooks. Call it first when
    /// your route reads authorization parameters from the request URI
    /// itself, such as a sign-in return URL built in a consent handler. The
    /// GET form does not carry the original request's extensions.
    ///
    /// # Errors
    ///
    /// `invalid_request` when a `POST` body is not form-encoded (400) or
    /// exceeds [`max_body_bytes`](super::AuthorizationServerBuilder::max_body_bytes)
    /// (413).
    pub fn authorize_request_as_get(
        &self,
        request: &Request,
    ) -> Result<Option<Request>, OAuth2Error> {
        if request.method() != Method::POST {
            return Ok(None);
        }
        let url_query = Form::parse(request.uri().query().unwrap_or_default().as_bytes());
        if url_query.has("client_id") {
            return Ok(None);
        }
        let content_type = header_text(request.headers(), CONTENT_TYPE).unwrap_or_default();
        if !is_form_content_type(&content_type) {
            return Err(invalid_request(
                "content-type header must be application/x-www-form-urlencoded",
            ));
        }
        self.check_body_size(request)?;
        let body = Form::parse(request.body());
        let mut serializer = form_urlencoded::Serializer::new(String::new());
        serializer.extend_pairs(url_query.iter());
        serializer.extend_pairs(body.iter());
        let query = serializer.finish();
        let mut parts = request.uri().clone().into_parts();
        let path = request.uri().path();
        let path_and_query = if query.is_empty() {
            path.to_owned()
        } else {
            format!("{path}?{query}")
        };
        parts.path_and_query =
            Some(PathAndQuery::try_from(path_and_query).map_err(OAuth2Error::unexpected)?);
        let uri = Uri::from_parts(parts).map_err(OAuth2Error::unexpected)?;
        let mut get = Request::new(Bytes::new());
        *get.method_mut() = Method::GET;
        *get.uri_mut() = uri;
        *get.version_mut() = request.version();
        let headers = get.headers_mut();
        for (name, value) in request.headers() {
            if !BODY_FRAMING_HEADERS.contains(name) {
                headers.append(name, value.clone());
            }
        }
        Ok(Some(get))
    }
}

/// Whether `content_type` names a form body, as TypeScript's
/// `/^\s*application\/x-www-form-urlencoded\s*(;|$)/i` does.
fn is_form_content_type(content_type: &str) -> bool {
    const FORM: &str = "application/x-www-form-urlencoded";
    let value = content_type.trim_start();
    let Some(essence) = value.get(..FORM.len()) else {
        return false;
    };
    if !essence.eq_ignore_ascii_case(FORM) {
        return false;
    }
    let rest = value.get(FORM.len()..).unwrap_or_default().trim_start();
    rest.is_empty() || rest.starts_with(';')
}

async fn authorize_client<T: OAuth2Types>(
    client_id: Option<&str>,
    context: &impl ServerContext<T>,
) -> Result<T::Client, OAuth2Error> {
    let client_id = client_id
        .filter(|id| !id.is_empty())
        .ok_or_else(|| invalid_request("client_id parameter required"))?;
    let client = fixed_answer(context.client_service().get(client_id).await)?
        .flatten()
        .ok_or_else(|| OAuth2Error::new(ErrorCode::InvalidClient, "client not found"))?;
    assert_grant_authorized(&client, &GrantType::AuthorizationCode)?;
    Ok(client)
}

fn refuse_request_object(query: &Form) -> Result<(), OAuth2Error> {
    if query.has("request") {
        return Err(OAuth2Error::new(
            ErrorCode::RequestNotSupported,
            "request objects are not supported",
        ));
    }
    if query.has("request_uri") {
        return Err(OAuth2Error::new(
            ErrorCode::RequestUriNotSupported,
            "request_uri is not supported",
        ));
    }
    Ok(())
}

fn validate_response_type(response_type: Option<&str>) -> Result<(), OAuth2Error> {
    match response_type.filter(|value| !value.is_empty()) {
        None => Err(invalid_request("response_type required")),
        // RFC 6749 section 4.1.2.1: an unsupported response_type is unsupported_response_type.
        Some("code") => Ok(()),
        Some(_) => Err(OAuth2Error::new(
            ErrorCode::UnsupportedResponseType,
            "response_type not supported",
        )),
    }
}

fn validate_challenge<T: OAuth2Types, C>(
    grant: &AuthorizationCodeGrant<T, C>,
    params: &AuthorizeParameters,
) -> Result<(), OAuth2Error> {
    let challenge = params
        .challenge
        .as_deref()
        .filter(|value| !value.is_empty());
    let method = params
        .challenge_method
        .as_deref()
        .filter(|value| !value.is_empty());
    if grant.requires_pkce() && challenge.is_none() {
        return Err(invalid_request(
            "code_challenge required (PKCE is required for this grant)",
        ));
    }
    if method.is_some() && challenge.is_none() {
        return Err(invalid_request(
            "code_challenge required when code_challenge_method is set",
        ));
    }
    if params.challenge.is_some() && challenge.is_none() {
        return Err(invalid_request("code_challenge cannot be empty"));
    }
    if let Some(challenge) = challenge {
        if grant.challenge_methods().get(method).is_none() {
            return Err(invalid_request("unsupported code_challenge_method"));
        }
        if !validate_code_challenge(challenge, method) {
            return Err(invalid_request(
                "code_challenge must be 43-128 characters using [A-Z] / [a-z] / [0-9] / - / . / _ / ~",
            ));
        }
    }
    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    reason = "one call site passes the request's parts"
)]
async fn resolve_scope_and_consent<T: OAuth2Types, C: AuthorizationCodeContext<T>>(
    grant: &AuthorizationCodeGrant<T, C>,
    request: &Request,
    context: &C,
    user: &T::User,
    requested_scope: Option<Scope>,
    authorized_scope: Option<&Scope>,
    handle_consent: Option<&dyn HandleConsent<T, C>>,
    authentication: &AuthorizeAuthentication<'_, T>,
) -> Result<Consented<Scope>, OAuth2Error>
where
    C::TokenStore: AuthorizationCodeTokenStore<T>,
{
    let mut scope = grant
        .accept_scope(authentication.client, user, requested_scope, context)
        .await?;
    let force_consent = authentication.prompt.iter().any(|value| value == "consent");
    if force_consent && handle_consent.is_none() {
        return Err(OAuth2Error::new(
            ErrorCode::ConsentRequired,
            "prompt=consent requires a consent handler",
        ));
    }
    let needs_consent = force_consent
        || match authorized_scope {
            None => true,
            Some(authorized) => scope
                .as_ref()
                .is_some_and(|scope| !authorized.contains_all(scope)),
        };
    if let (true, Some(handle_consent)) = (needs_consent, handle_consent) {
        match handle_consent
            .consent(request, context, scope.as_ref(), user, authentication)
            .await?
        {
            Consent::Approved { scope: approved } => {
                if approved.is_some() {
                    scope = approved;
                }
            }
            Consent::Denied => {
                return Err(OAuth2Error::new(
                    ErrorCode::AccessDenied,
                    "user denied consent",
                ));
            }
            Consent::Respond(response) => {
                if !authentication.prompt.iter().any(|value| value == "none") {
                    return Ok(Consented::Respond(response));
                }
                return Err(OAuth2Error::new(
                    ErrorCode::ConsentRequired,
                    "the user must consent",
                ));
            }
        }
    }
    Ok(Consented::Scope(scope))
}

/// Sets `name` to `value` in `url`'s query, replacing its first occurrence
/// and dropping any others, as `URLSearchParams.set` does.
pub(super) fn set_query_parameter(url: &mut Url, name: &str, value: &str) {
    let mut pairs: Vec<(String, String)> = Vec::new();
    let mut replaced = false;
    for (key, current) in url.query_pairs().into_owned() {
        if key != name {
            pairs.push((key, current));
        } else if !replaced {
            pairs.push((key, value.to_owned()));
            replaced = true;
        }
    }
    if !replaced {
        pairs.push((name.to_owned(), value.to_owned()));
    }
    url.query_pairs_mut().clear().extend_pairs(pairs);
}

fn redirect_to(url: &mut Url, issuer: Option<&str>) -> Response {
    if let Some(issuer) = issuer {
        set_query_parameter(url, "iss", issuer);
    }
    let mut response = Response::new(Bytes::new());
    *response.status_mut() = StatusCode::FOUND;
    if let Ok(location) = HeaderValue::from_str(url.as_str()) {
        response.headers_mut().insert(LOCATION, location);
    }
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn error_redirect(mut target: RedirectTarget, error: &OAuth2Error) -> Response {
    let url = &mut target.url;
    set_query_parameter(url, "error", error.code().as_str());
    // The exposed description, never the internal one, so a 5xx detail stays out of the redirect.
    set_query_parameter(url, "error_description", error.exposed_description());
    if let Some(uri) = error.uri() {
        set_query_parameter(url, "error_uri", uri);
    }
    redirect_to(url, target.issuer.as_deref())
}
