//! OpenID Connect RP-Initiated Logout 1.0: the end-session endpoint.

use async_trait::async_trait;
use http::header::{CACHE_CONTROL, LOCATION};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use serde_json::{Map, Value};
use url::Url;

use super::authorize::set_query_parameter;
use super::{AuthorizationServer, invalid_request};
use crate::authorization::signing_keys::{VerifyJwtOptions, verify_jwt};
use crate::authorization::{Form, ServerContext};
use crate::crypto::base64url_decode;
use crate::error::{ErrorCode, OAuth2Error, ServiceError, error_response};
use crate::models::Client;
use crate::services::Resolver;
use crate::{OAuth2Types, Request, Response};

/// What the end-session endpoint tells the [`EndSession`] hook.
#[derive(Debug)]
#[non_exhaustive]
pub struct EndSessionRequest<'a, T: OAuth2Types> {
    /// The logout request itself.
    pub request: &'a Request,
    /// The relying party the logout names: from `client_id`, else from the
    /// first audience of a verified `id_token_hint`. When the request sends
    /// both, `client_id` must be one of the hint's audiences (RP-Initiated
    /// Logout 1.0 section 2); a mismatch is a 400 `invalid_request` and the
    /// hook never runs. `None` when the request named none, or one this
    /// server does not know.
    pub client: Option<T::Client>,
    /// The `sub` of a verified `id_token_hint`: signed by one of the
    /// server's published keys, issued by the context's issuer, and not an
    /// access token. `None` without a hint or with one that did not verify.
    /// A hint can be old or copied, so compare it with the session the
    /// request carries and never use it to choose which sessions to end.
    pub subject: Option<String>,
    /// The relying party's `logout_hint`, verbatim. Unvalidated and
    /// unauthenticated: a suggestion for an account chooser, never an
    /// identifier to end a session by.
    pub logout_hint: Option<String>,
}

/// What the [`EndSession`] hook asks the server to do afterwards.
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct EndSessionResult {
    /// The application refused this logout, for example because the
    /// verified `id_token_hint` names someone other than the session's user.
    /// The server ignores the requested redirect and `headers`, so the
    /// response neither sends the browser to the relying party nor clears
    /// the session, and answers at `fallback`, or 204 without one.
    pub refused: bool,
    /// Headers merged into the response, typically the session-clearing
    /// `Set-Cookie`. The server owns `Location` and `Cache-Control`.
    pub headers: HeaderMap,
    /// Where to send the browser when the request named no authorized
    /// `post_logout_redirect_uri`, such as a "you are signed out" page. Not
    /// validated: it comes from the application, not the request. Without
    /// it such a logout answers 204.
    pub fallback: Option<String>,
}

impl EndSessionResult {
    /// The logout went ahead, with no headers and no fallback.
    pub fn new() -> Self {
        Self::default()
    }

    /// The application refused the logout.
    pub fn refused() -> Self {
        Self {
            refused: true,
            ..Self::default()
        }
    }

    /// Merges `headers` into the response.
    #[must_use]
    pub fn with_headers(mut self, headers: HeaderMap) -> Self {
        self.headers = headers;
        self
    }

    /// Sends the browser to `fallback` when no authorized
    /// `post_logout_redirect_uri` applies.
    #[must_use]
    pub fn with_fallback(mut self, fallback: impl Into<String>) -> Self {
        self.fallback = Some(fallback.into());
        self
    }
}

/// Ends the application's session for an RP-initiated logout.
///
/// Called for every logout request that reaches the endpoint, including
/// ones whose client, hint or redirect do not check out: refusing to end a
/// session because a redirect was unauthorized would leave the person
/// signed in. The one request that never reaches it is a `client_id` that
/// is not an audience of the `id_token_hint` sent with it.
///
/// It receives no resolved context: the endpoint resolves one only to read
/// a hint or look up a client, and a logout still runs when that fails.
///
/// Errors convert like a store's ([`ServiceError`](crate::error::ServiceError)):
/// return an [`OAuth2Error`](crate::error::OAuth2Error) itself, as
/// `Err(error.into())`, to refuse with it. Any other error, including one that
/// wraps an `OAuth2Error`, is answered as `server_error` with nothing of it on
/// the wire.
#[async_trait]
pub trait EndSession<T: OAuth2Types>: Send + Sync {
    /// Ends the session `request` carries.
    ///
    /// # Errors
    ///
    /// Any OAuth 2.0 error, which the endpoint answers as its response.
    async fn end_session(
        &self,
        request: &EndSessionRequest<'_, T>,
    ) -> Result<EndSessionResult, ServiceError>;
}

struct EndSessionParameters {
    client_id: Option<String>,
    subject: Option<String>,
    post_logout_redirect_uri: Option<String>,
    state: Option<String>,
    logout_hint: Option<String>,
}

struct IdTokenHint {
    subject: Option<String>,
    audiences: Vec<String>,
}

impl<T: OAuth2Types, R: Resolver<T>> AuthorizationServer<T, R>
where
    R::Context: ServerContext<T>,
{
    /// Handles an OpenID Connect RP-Initiated Logout request (`GET` or
    /// `POST /end_session`), answering any failure as a response.
    ///
    /// The server does not know what a session is, so the
    /// [`end_session`](super::AuthorizationServerBuilder::end_session) hook
    /// does the ending and this method does the protocol around it:
    /// identifying the relying party, authorizing the return trip and
    /// shaping the response. Without the hook it answers 404.
    ///
    /// `post_logout_redirect_uri` is matched by exact string against the
    /// resolved client's
    /// [`post_logout_redirect_uris`](crate::models::Client::post_logout_redirect_uris),
    /// with no patterns: an unvalidated one would be an open redirect on the
    /// provider's domain. When no client resolves or the URI is not
    /// registered, the browser goes to the hook's `fallback`, or gets a 204.
    /// `state` is added only to an authorized URI.
    ///
    /// `id_token_hint` is verified against the published key its `kid`
    /// names (the current signing key when it names none), so a hint signed
    /// before a rotation still verifies. Its `iss` must be the context's
    /// issuer and its `typ`, when present, `JWT`, so neither another
    /// issuer's token nor an RFC 9068 access token reads as a hint. Its
    /// expiry is ignored: it is a hint, not authority.
    ///
    /// A `POST` body over the server's `max_body_bytes` is a 413
    /// `invalid_request`, refused before the hook runs. The redirect and the
    /// 204 carry `Cache-Control: no-store`.
    pub async fn handle_end_session_request(&self, request: &Request) -> Response {
        self.try_handle_end_session_request(request)
            .await
            .unwrap_or_else(|error| error_response(&error))
    }

    /// [`handle_end_session_request`](Self::handle_end_session_request),
    /// returning a failure as the error.
    ///
    /// # Errors
    ///
    /// `not_found` without an end-session hook; `invalid_request` for a
    /// `client_id` that is not an audience of the `id_token_hint`, or a body
    /// over `max_body_bytes`; any error the resolver, client service or hook
    /// returns.
    pub async fn try_handle_end_session_request(
        &self,
        request: &Request,
    ) -> Result<Response, OAuth2Error> {
        let end_session = self
            .end_session
            .as_deref()
            .ok_or_else(|| OAuth2Error::new(ErrorCode::NotFound, "logout is not enabled"))?;
        let mut context = None;
        let params = self.end_session_parameters(request, &mut context).await?;
        let client = match params.client_id.as_deref().filter(|id| !id.is_empty()) {
            Some(id) => self
                .resolved(request, &mut context)
                .await
                .as_ref()
                .map_err(Clone::clone)?
                .client_service()
                .get(id)
                .await
                .ok()
                .flatten(),
            None => None,
        };
        let hook_request = EndSessionRequest {
            request,
            client,
            subject: params.subject.clone(),
            logout_hint: params.logout_hint.clone(),
        };
        let result = end_session.end_session(&hook_request).await?;
        let authorized = if result.refused {
            None
        } else {
            post_logout_redirect(hook_request.client.as_ref(), &params)?
        };
        let mut headers = if result.refused {
            HeaderMap::new()
        } else {
            result.headers
        };
        headers.remove(LOCATION);
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        let status = match authorized.or(result.fallback) {
            Some(target) => {
                let location = HeaderValue::from_str(&target).map_err(|_| {
                    OAuth2Error::new(ErrorCode::Server, "logout redirect is not a valid header")
                })?;
                headers.insert(LOCATION, location);
                StatusCode::FOUND
            }
            None => StatusCode::NO_CONTENT,
        };
        let mut response = Response::new(bytes::Bytes::new());
        *response.status_mut() = status;
        *response.headers_mut() = headers;
        Ok(response)
    }

    async fn resolved<'a>(
        &self,
        request: &Request,
        context: &'a mut Option<Result<R::Context, OAuth2Error>>,
    ) -> &'a Result<R::Context, OAuth2Error> {
        if context.is_none() {
            *context = Some(self.context(request).await);
        }
        context
            .get_or_insert_with(|| Err(OAuth2Error::new(ErrorCode::Server, "context not resolved")))
    }

    async fn end_session_parameters(
        &self,
        request: &Request,
        context: &mut Option<Result<R::Context, OAuth2Error>>,
    ) -> Result<EndSessionParameters, OAuth2Error> {
        let params = if request.method() == Method::POST {
            if request.body().len() > self.max_body_bytes {
                return Err(invalid_request(format!(
                    "request body exceeds {} bytes",
                    self.max_body_bytes
                ))
                .with_status(StatusCode::PAYLOAD_TOO_LARGE));
            }
            Form::parse(request.body())
        } else {
            Form::parse(request.uri().query().unwrap_or_default().as_bytes())
        };
        let hint = match params.get("id_token_hint").filter(|hint| !hint.is_empty()) {
            Some(hint) => self.read_id_token_hint(hint, request, context).await,
            None => None,
        };
        let client_id = params.get("client_id").map(str::to_owned);
        if let (Some(client_id), Some(hint)) = (client_id.as_deref(), hint.as_ref())
            && !client_id.is_empty()
            && !hint.audiences.is_empty()
            && !hint.audiences.iter().any(|audience| audience == client_id)
        {
            return Err(invalid_request(
                "client_id does not match the audience of id_token_hint",
            ));
        }
        let get = |name: &str| params.get(name).map(str::to_owned);
        Ok(EndSessionParameters {
            client_id: client_id.or_else(|| {
                hint.as_ref()
                    .and_then(|hint| hint.audiences.first().cloned())
            }),
            subject: hint.and_then(|hint| hint.subject),
            post_logout_redirect_uri: get("post_logout_redirect_uri"),
            state: get("state"),
            logout_hint: get("logout_hint"),
        })
    }

    async fn read_id_token_hint(
        &self,
        id_token_hint: &str,
        request: &Request,
        context: &mut Option<Result<R::Context, OAuth2Error>>,
    ) -> Option<IdTokenHint> {
        let header = jwt_header(id_token_hint)?;
        if !is_id_token_type(header.get("typ")) {
            return None;
        }
        let signing_keys = self.signing_keys.as_deref()?;
        let public_jwk = match header.get("kid") {
            Some(Value::String(kid)) => signing_keys
                .public_jwks()
                .await
                .ok()?
                .keys
                .into_iter()
                .find(|jwk| jwk.get("kid").and_then(Value::as_str) == Some(kid))?,
            _ => signing_keys
                .signing_key(None)
                .await
                .ok()?
                .public_jwk()
                .clone(),
        };
        let payload = verify_jwt(
            id_token_hint,
            &public_jwk,
            &VerifyJwtOptions::default().ignoring_expiration(),
        )?;
        let context = self.resolved(request, context).await.as_ref().ok()?;
        let issuer = context.issuer().filter(|issuer| !issuer.is_empty())?;
        if payload.get("iss").and_then(Value::as_str) != Some(issuer) {
            return None;
        }
        let audiences = match payload.get("aud") {
            Some(Value::String(audience)) => vec![audience.clone()],
            Some(Value::Array(audiences)) => audiences
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
            _ => Vec::new(),
        };
        Some(IdTokenHint {
            subject: payload
                .get("sub")
                .and_then(Value::as_str)
                .map(str::to_owned),
            audiences,
        })
    }
}

fn post_logout_redirect<C: Client>(
    client: Option<&C>,
    params: &EndSessionParameters,
) -> Result<Option<String>, OAuth2Error> {
    let (Some(requested), Some(client)) = (
        params
            .post_logout_redirect_uri
            .as_deref()
            .filter(|uri| !uri.is_empty()),
        client,
    ) else {
        return Ok(None);
    };
    if !client
        .post_logout_redirect_uris()
        .iter()
        .any(|registered| registered == requested)
    {
        return Ok(None);
    }
    let Some(state) = params.state.as_deref().filter(|state| !state.is_empty()) else {
        return Ok(Some(requested.to_owned()));
    };
    let mut url = Url::parse(requested).map_err(|_| {
        OAuth2Error::new(
            ErrorCode::Server,
            "registered post_logout_redirect_uri is not an absolute URL",
        )
    })?;
    set_query_parameter(&mut url, "state", state);
    Ok(Some(url.into()))
}

fn jwt_header(jwt: &str) -> Option<Map<String, Value>> {
    let header = jwt.split('.').next()?;
    serde_json::from_slice(&base64url_decode(header).ok()?).ok()
}

fn is_id_token_type(typ: Option<&Value>) -> bool {
    match typ {
        None => true,
        Some(Value::String(typ)) => typ.eq_ignore_ascii_case("jwt"),
        Some(_) => false,
    }
}
