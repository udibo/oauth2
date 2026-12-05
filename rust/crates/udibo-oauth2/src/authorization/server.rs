//! [`AuthorizationServer`]: the token, revocation and metadata endpoints.

use std::fmt;
use std::marker::PhantomData;
use std::sync::Arc;
use std::time::SystemTime;

use async_trait::async_trait;
use bytes::Bytes;
use http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, PRAGMA, WWW_AUTHENTICATE};
use http::{HeaderValue, Method, StatusCode};

use super::client_authentication::header_text;
use super::context::{Endpoint, ServerContext, endpoint_url};
use super::grant::{Grant, IssuedToken, TokenBinding, TokenRequest};
use super::{Form, authenticate_client_credentials, extract_client_credentials};
use crate::clock::{Clock, SystemClock};
use crate::error::{ERROR_RESPONSE_CONTENT_TYPE, ErrorCode, OAuth2Error, error_response};
use crate::models::{AuthorizationServerMetadata, Client, Token, TokenResponse, TokenType};
use crate::resource::{DEFAULT_REALM, checked_realm, head_of, quote_realm};
use crate::services::{Resolver, TokenReader, TokenStore, TokenTypeHint};
use crate::{OAuth2Types, Request, Response};

/// The largest form body an endpoint reads before authenticating the caller,
/// unless set: 64 KiB.
pub const DEFAULT_MAX_BODY_BYTES: usize = 65_536;

/// The `Cache-Control` sent with the discovery documents unless set.
pub const DEFAULT_DISCOVERY_CACHE_CONTROL: &str = "no-store";

const DEVICE_CODE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:device_code";
const AUTHORIZATION_CODE_GRANT_TYPE: &str = "authorization_code";
const FORM_CONTENT_TYPE: &str = "application/x-www-form-urlencoded";

/// A refresh token family revoked because a client revoked a refresh token
/// that rotation had already replaced.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct RotatedOutRevocation<T: OAuth2Types> {
    /// The revoked family.
    pub family_id: String,
    /// The client the family was issued to.
    pub client: T::Client,
    /// The user the family was issued for.
    pub user: Option<T::User>,
    /// Whether the family still had a live token that was revoked.
    pub family_revoked: bool,
}

/// Told each time revocation of a rotated-out refresh token revokes its
/// family, for audit logs or session cleanup. An error it returns is logged,
/// never answered.
#[async_trait]
pub trait OnRotatedOutRevocation<T: OAuth2Types, C>: Send + Sync {
    /// Called after the family was revoked.
    async fn on_rotated_out_revocation(
        &self,
        event: &RotatedOutRevocation<T>,
        context: &C,
    ) -> Result<(), OAuth2Error>;
}

/// The authorization server: answers token, revocation and metadata
/// requests for the contexts its resolver returns. Build one with
/// [`AuthorizationServer::builder`].
pub struct AuthorizationServer<T: OAuth2Types, R: Resolver<T>>
where
    R::Context: ServerContext<T>,
{
    resolver: R,
    grants: Vec<Box<dyn Grant<T, R::Context>>>,
    realm: String,
    clock: Arc<dyn Clock>,
    max_body_bytes: usize,
    discovery_cache_control: HeaderValue,
    scopes_supported: Option<Vec<String>>,
    claims_supported: Option<Vec<String>>,
    on_rotated_out_revocation: Option<Box<dyn OnRotatedOutRevocation<T, R::Context>>>,
}

impl<T: OAuth2Types, R: Resolver<T>> fmt::Debug for AuthorizationServer<T, R>
where
    R::Context: ServerContext<T>,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizationServer")
            .field("grant_types", &self.grant_types().collect::<Vec<_>>())
            .field("realm", &self.realm)
            .field("max_body_bytes", &self.max_body_bytes)
            .finish_non_exhaustive()
    }
}

/// Configures an [`AuthorizationServer`].
pub struct AuthorizationServerBuilder<T: OAuth2Types, R: Resolver<T>>
where
    R::Context: ServerContext<T>,
{
    resolver: R,
    grants: Vec<Box<dyn Grant<T, R::Context>>>,
    realm: String,
    clock: Arc<dyn Clock>,
    max_body_bytes: usize,
    discovery_cache_control: String,
    scopes_supported: Option<Vec<String>>,
    claims_supported: Option<Vec<String>>,
    on_rotated_out_revocation: Option<Box<dyn OnRotatedOutRevocation<T, R::Context>>>,
    types: PhantomData<fn() -> T>,
}

impl<T: OAuth2Types, R: Resolver<T>> fmt::Debug for AuthorizationServerBuilder<T, R>
where
    R::Context: ServerContext<T>,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizationServerBuilder")
            .field("realm", &self.realm)
            .field("max_body_bytes", &self.max_body_bytes)
            .finish_non_exhaustive()
    }
}

impl<T: OAuth2Types, R: Resolver<T>> AuthorizationServerBuilder<T, R>
where
    R::Context: ServerContext<T>,
{
    /// Registers a grant. Its [`grant_type`](Grant::grant_type) is the
    /// `grant_type` it answers.
    #[must_use]
    pub fn grant(mut self, grant: impl Grant<T, R::Context> + 'static) -> Self {
        self.grants.push(Box::new(grant));
        self
    }

    /// Sets the protection space `WWW-Authenticate` challenges name.
    /// Defaults to [`DEFAULT_REALM`].
    #[must_use]
    pub fn realm(mut self, realm: impl Into<String>) -> Self {
        self.realm = realm.into();
        self
    }

    /// Sets the time source for token lifetimes. Defaults to the system
    /// clock.
    #[must_use]
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Sets the largest form body an endpoint reads; a larger one is refused
    /// with 413 before the context is resolved. Defaults to
    /// [`DEFAULT_MAX_BODY_BYTES`].
    #[must_use]
    pub fn max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = max_body_bytes;
        self
    }

    /// Sets the `Cache-Control` sent with the discovery documents. Defaults
    /// to [`DEFAULT_DISCOVERY_CACHE_CONTROL`].
    #[must_use]
    pub fn discovery_cache_control(mut self, value: impl Into<String>) -> Self {
        self.discovery_cache_control = value.into();
        self
    }

    /// Sets the scopes metadata advertises, unless the context sets its own.
    #[must_use]
    pub fn scopes_supported(mut self, scopes: Vec<String>) -> Self {
        self.scopes_supported = Some(scopes);
        self
    }

    /// Sets the claims metadata advertises, unless the context sets its own.
    #[must_use]
    pub fn claims_supported(mut self, claims: Vec<String>) -> Self {
        self.claims_supported = Some(claims);
        self
    }

    /// Sets the hook told when revoking a rotated-out refresh token revokes
    /// its family.
    #[must_use]
    pub fn on_rotated_out_revocation(
        mut self,
        hook: impl OnRotatedOutRevocation<T, R::Context> + 'static,
    ) -> Self {
        self.on_rotated_out_revocation = Some(Box::new(hook));
        self
    }

    /// Builds the server.
    ///
    /// # Errors
    ///
    /// `server_error` when two grants share a grant type, the realm holds
    /// anything but printable ASCII, `max_body_bytes` is 0, or the discovery
    /// `Cache-Control` is not a valid header value.
    pub fn build(self) -> Result<AuthorizationServer<T, R>, OAuth2Error> {
        for (index, grant) in self.grants.iter().enumerate() {
            let grant_type = grant.grant_type();
            if self
                .grants
                .iter()
                .skip(index + 1)
                .any(|other| other.grant_type() == grant_type)
            {
                return Err(config_error(format!(
                    "two grants are registered for the grant type \"{grant_type}\""
                )));
            }
        }
        if self.max_body_bytes == 0 {
            return Err(config_error(
                "max_body_bytes must be a positive integer, got 0".to_owned(),
            ));
        }
        let discovery_cache_control = HeaderValue::from_str(&self.discovery_cache_control)
            .map_err(|_| {
                config_error("discovery_cache_control must be a valid header value".to_owned())
            })?;
        Ok(AuthorizationServer {
            resolver: self.resolver,
            grants: self.grants,
            realm: checked_realm(self.realm)?,
            clock: self.clock,
            max_body_bytes: self.max_body_bytes,
            discovery_cache_control,
            scopes_supported: self.scopes_supported,
            claims_supported: self.claims_supported,
            on_rotated_out_revocation: self.on_rotated_out_revocation,
        })
    }
}

fn config_error(description: String) -> OAuth2Error {
    OAuth2Error::new(ErrorCode::Server, description)
}

fn invalid_request(description: impl Into<std::borrow::Cow<'static, str>>) -> OAuth2Error {
    OAuth2Error::new(ErrorCode::InvalidRequest, description)
}

impl<T: OAuth2Types, R: Resolver<T>> AuthorizationServer<T, R>
where
    R::Context: ServerContext<T>,
{
    /// A builder for a server that resolves each request's context through
    /// `resolver`.
    pub fn builder(resolver: R) -> AuthorizationServerBuilder<T, R> {
        AuthorizationServerBuilder {
            resolver,
            grants: Vec::new(),
            realm: DEFAULT_REALM.to_owned(),
            clock: Arc::new(SystemClock),
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            discovery_cache_control: DEFAULT_DISCOVERY_CACHE_CONTROL.to_owned(),
            scopes_supported: None,
            claims_supported: None,
            on_rotated_out_revocation: None,
            types: PhantomData,
        }
    }

    /// The resolver each request's context comes from.
    pub fn resolver(&self) -> &R {
        &self.resolver
    }

    /// The protection space `WWW-Authenticate` challenges name.
    pub fn realm(&self) -> &str {
        &self.realm
    }

    /// The registered grant types, in registration order.
    pub fn grant_types(&self) -> impl Iterator<Item = &str> {
        self.grants.iter().map(|grant| grant.grant_type())
    }

    fn grant(&self, grant_type: &str) -> Option<&dyn Grant<T, R::Context>> {
        self.grants
            .iter()
            .find(|grant| grant.grant_type() == grant_type)
            .map(|grant| &**grant)
    }

    /// Resolves the context for `request`.
    ///
    /// # Errors
    ///
    /// Any error the resolver returns.
    pub async fn context(&self, request: &Request) -> Result<R::Context, OAuth2Error> {
        self.resolver.resolve(&head_of(request)).await
    }

    /// The token response body for `issued`: `DPoP` for a token bound to a
    /// key, otherwise `Bearer`, with `expires_in` the time left until the
    /// stored expiry rounded to the nearest second (left out for a token
    /// with none), and the refresh token and scope when present.
    pub fn bearer_token(&self, issued: &IssuedToken<T>) -> TokenResponse {
        let token = issued.token();
        TokenResponse {
            token_type: if token.confirmation.is_some() {
                TokenType::DPoP
            } else {
                TokenType::Bearer
            },
            issued_token_type: None,
            access_token: token.access_token.clone(),
            expires_in: token
                .access_token_expires_at
                .map(|expires_at| seconds_until(self.clock.now(), expires_at)),
            refresh_token: issued
                .refresh_token()
                .map(|refresh| refresh.refresh_token.clone())
                .filter(|refresh| !refresh.expose_secret().is_empty()),
            scope: token.scope.as_ref().map(ToString::to_string),
            id_token: None,
        }
    }

    /// Handles a token request (`POST /token`), answering any failure as an
    /// error response.
    ///
    /// A malformed request (wrong method, a content type other than
    /// `application/x-www-form-urlencoded`, no `grant_type`, or a repeated
    /// single-valued parameter) is a 400 `invalid_request`. A `grant_type`
    /// with no registered grant is `unsupported_grant_type`, checked before
    /// client authentication; a client not registered for the grant is
    /// `unauthorized_client`. A body over the server's `max_body_bytes` is a
    /// 413 `invalid_request`, refused before the context is resolved.
    pub async fn handle_token_request(&self, request: &Request) -> Response {
        self.try_handle_token_request(request)
            .await
            .unwrap_or_else(|error| error_response(&error))
    }

    /// [`handle_token_request`](Self::handle_token_request), returning a
    /// failure as the error, with the headers its response needs.
    ///
    /// # Errors
    ///
    /// The OAuth 2.0 error the request is answered with.
    pub async fn try_handle_token_request(
        &self,
        request: &Request,
    ) -> Result<Response, OAuth2Error> {
        self.token_request(request)
            .await
            .map_err(|error| self.prepare_client_auth_error(request, error))
    }

    async fn token_request(&self, request: &Request) -> Result<Response, OAuth2Error> {
        let form = self.read_form(request)?;
        assert_singletons(&form, &["client_id", "client_secret", "grant_type"])?;
        let grant = form
            .get("grant_type")
            .and_then(|grant_type| self.grant(grant_type));
        if let Some(grant) = grant {
            assert_singletons(&form, grant.singleton_parameters())?;
        }
        let context = self.context(request).await?;
        if !form.has("grant_type") {
            return Err(invalid_request("grant_type parameter required"));
        }
        let grant = grant.ok_or_else(|| {
            OAuth2Error::new(ErrorCode::UnsupportedGrantType, "invalid grant_type")
        })?;
        let token_request = TokenRequest::new(request, &form);
        let client = grant.authenticate_client(&token_request, &context).await?;
        assert_grant_authorized(&client.client, grant.grant_type())?;
        let binding = token_request_binding(&client.client)?;
        let issued = grant
            .token(&token_request, &context, &client, binding.as_ref())
            .await?;
        assert_bound(&issued, &client.client, binding.as_ref(), &context).await?;
        let mut body = self.bearer_token(&issued);
        body.issued_token_type = grant
            .issued_token_type()
            .filter(|issued| !issued.is_empty())
            .map(str::to_owned);
        Ok(no_store(json_response(StatusCode::OK, &body)?))
    }

    /// Handles a revocation request (`POST /revoke`, RFC 7009), answering
    /// any failure as an error response.
    ///
    /// The client must authenticate, and **can revoke only its own tokens**
    /// (RFC 7009 section 2.1): a token issued to another client is left
    /// alone. A refresh token that rotation already replaced revokes its
    /// family, as does one a concurrent rotation claimed first, so a
    /// sign-out that races the client's own refresh still ends the session;
    /// the server then calls the
    /// [`on_rotated_out_revocation`](AuthorizationServerBuilder::on_rotated_out_revocation)
    /// hook.
    ///
    /// Answers 200 for any token, even an unknown, revoked or foreign one
    /// (RFC 7009 section 2.2). A malformed request (wrong method or content
    /// type, no `token`, or a repeated `token`, `token_type_hint`,
    /// `client_id` or `client_secret`) is a 400 `invalid_request`.
    /// `token_type_hint` orders the lookup without restricting it.
    pub async fn handle_revocation_request(&self, request: &Request) -> Response {
        self.try_handle_revocation_request(request)
            .await
            .unwrap_or_else(|error| error_response(&error))
    }

    /// [`handle_revocation_request`](Self::handle_revocation_request),
    /// returning a failure as the error, with the headers its response
    /// needs.
    ///
    /// # Errors
    ///
    /// The OAuth 2.0 error the request is answered with.
    pub async fn try_handle_revocation_request(
        &self,
        request: &Request,
    ) -> Result<Response, OAuth2Error> {
        self.revocation_request(request)
            .await
            .map_err(|error| self.prepare_client_auth_error(request, error))
    }

    async fn revocation_request(&self, request: &Request) -> Result<Response, OAuth2Error> {
        let form = self.read_form(request)?;
        assert_singletons(
            &form,
            &["client_id", "client_secret", "token", "token_type_hint"],
        )?;
        let context = self.context(request).await?;
        let presented = extract_client_credentials(request.headers(), &form)?;
        let client = authenticate_client_credentials(&presented, context.client_service())
            .await?
            .client;
        let token = form
            .get("token")
            .ok_or_else(|| invalid_request("token parameter required"))?;
        let refresh_first = form.get("token_type_hint") == Some("refresh_token");
        let store = context.token_store();
        match resolve_token(store, token, refresh_first).await? {
            None => {
                self.revoke_rotated_out_family(&context, token, &client)
                    .await?
            }
            Some((token_type, owner)) if owner.id() == client.id() => {
                let revoked = store.revoke(token, token_type).await?;
                if !revoked && token_type == TokenTypeHint::RefreshToken {
                    self.revoke_rotated_out_family(&context, token, &client)
                        .await?;
                }
            }
            Some(_) => {}
        }
        http::Response::builder()
            .status(StatusCode::OK)
            .body(Bytes::new())
            .map_err(OAuth2Error::unexpected)
    }

    async fn revoke_rotated_out_family(
        &self,
        context: &R::Context,
        value: &str,
        client: &T::Client,
    ) -> Result<(), OAuth2Error> {
        let store = context.token_store();
        let Some(rotated_out) = store.get_revoked_refresh_token(value).await? else {
            return Ok(());
        };
        let (Some(_), Some(family_id)) = (
            rotated_out.rotated_at,
            rotated_out.family_id.as_ref().filter(|id| !id.is_empty()),
        ) else {
            return Ok(());
        };
        if rotated_out.token.client.id() != client.id() {
            return Ok(());
        }
        let family_revoked = store.revoke_family(family_id).await?;
        if let Some(hook) = &self.on_rotated_out_revocation {
            let event = RotatedOutRevocation {
                family_id: family_id.clone(),
                client: rotated_out.token.client.clone(),
                user: rotated_out.token.user.clone(),
                family_revoked,
            };
            if let Err(error) = hook.on_rotated_out_revocation(&event, context).await {
                tracing::error!(%error, "on_rotated_out_revocation hook failed");
            }
        }
        Ok(())
    }

    /// The authorization server metadata (RFC 8414) for `context`: its
    /// endpoints, grant types and capabilities, as `spec/metadata.yaml`
    /// lists them.
    ///
    /// # Errors
    ///
    /// `server_error` when the context has no issuer, which RFC 8414 makes
    /// required.
    pub fn metadata(
        &self,
        context: &R::Context,
    ) -> Result<AuthorizationServerMetadata, OAuth2Error> {
        let issuer = context
            .issuer()
            .filter(|issuer| !issuer.is_empty())
            .ok_or_else(|| {
                OAuth2Error::new(
                    ErrorCode::Server,
                    "issuer must be configured to serve authorization server metadata (RFC 8414)",
                )
            })?;
        let grant_types: Vec<String> = self.grant_types().map(str::to_owned).collect();
        let has = |grant_type: &str| grant_types.iter().any(|name| name == grant_type);
        let has_code_grant = has(AUTHORIZATION_CODE_GRANT_TYPE);
        let url = |endpoint| endpoint_url::<T>(context, endpoint);
        let mut metadata = AuthorizationServerMetadata::new(issuer);
        metadata.authorization_endpoint = url(Endpoint::Authorization);
        metadata.token_endpoint = url(Endpoint::Token);
        metadata.revocation_endpoint = url(Endpoint::Revocation);
        metadata.introspection_endpoint = url(Endpoint::Introspection);
        if has(DEVICE_CODE_GRANT_TYPE)
            || context
                .endpoints()
                .device_authorization
                .as_deref()
                .is_some_and(|url| !url.is_empty())
        {
            metadata.device_authorization_endpoint = url(Endpoint::DeviceAuthorization);
        }
        metadata.token_endpoint_auth_methods_supported = Some(
            ["client_secret_basic", "client_secret_post", "none"]
                .map(str::to_owned)
                .to_vec(),
        );
        metadata.response_types_supported = Some(if has_code_grant {
            vec!["code".to_owned()]
        } else {
            Vec::new()
        });
        metadata.grant_types_supported = Some(grant_types);
        metadata.scopes_supported = context
            .scopes_supported()
            .map(<[String]>::to_vec)
            .or_else(|| self.scopes_supported.clone());
        metadata.claims_supported = context
            .claims_supported()
            .map(<[String]>::to_vec)
            .or_else(|| self.claims_supported.clone());
        Ok(metadata)
    }

    /// Handles a metadata request
    /// (`GET /.well-known/oauth-authorization-server`, RFC 8414), with the
    /// configured discovery `Cache-Control`.
    pub async fn handle_metadata_request(&self, request: &Request) -> Response {
        self.try_handle_metadata_request(request)
            .await
            .unwrap_or_else(|error| error_response(&error))
    }

    /// [`handle_metadata_request`](Self::handle_metadata_request), returning
    /// a failure as the error.
    ///
    /// # Errors
    ///
    /// `server_error` when the context has no issuer, or any error the
    /// resolver returns.
    pub async fn try_handle_metadata_request(
        &self,
        request: &Request,
    ) -> Result<Response, OAuth2Error> {
        let context = self.context(request).await?;
        let metadata = self.metadata(&context)?;
        let mut response = json_response(StatusCode::OK, &metadata)?;
        response
            .headers_mut()
            .insert(CACHE_CONTROL, self.discovery_cache_control.clone());
        Ok(response)
    }

    fn read_form(&self, request: &Request) -> Result<Form, OAuth2Error> {
        if !request
            .method()
            .as_str()
            .eq_ignore_ascii_case(Method::POST.as_str())
        {
            return Err(invalid_request("method must be POST"));
        }
        let content_type = header_text(request.headers(), CONTENT_TYPE).unwrap_or_default();
        if !content_type.contains(FORM_CONTENT_TYPE) {
            return Err(invalid_request(
                "content-type header must be application/x-www-form-urlencoded",
            ));
        }
        if request.body().len() > self.max_body_bytes {
            return Err(invalid_request(format!(
                "request body exceeds {} bytes",
                self.max_body_bytes
            ))
            .with_status(StatusCode::PAYLOAD_TOO_LARGE));
        }
        if extract_essence(&content_type).as_deref() != Some(FORM_CONTENT_TYPE) {
            return Err(invalid_request(
                "body must be application/x-www-form-urlencoded",
            ));
        }
        Ok(Form::parse(request.body()))
    }

    fn prepare_client_auth_error(&self, request: &Request, error: OAuth2Error) -> OAuth2Error {
        let error = error
            .with_header(CACHE_CONTROL, HeaderValue::from_static("no-store"))
            .with_header(PRAGMA, HeaderValue::from_static("no-cache"));
        let sent_authorization =
            header_text(request.headers(), AUTHORIZATION).is_some_and(|value| !value.is_empty());
        if error.status() != StatusCode::UNAUTHORIZED || !sent_authorization {
            return error;
        }
        match HeaderValue::from_str(&format!("Basic realm={}", quote_realm(&self.realm))) {
            Ok(challenge) => error.with_header(WWW_AUTHENTICATE, challenge),
            Err(_) => error,
        }
    }
}

const HTTP_WHITESPACE: [char; 4] = [' ', '\t', '\n', '\r'];

/// The essence of the MIME type a `Content-Type` value names, by the Fetch
/// standard's "extract a MIME type": the last entry of the comma-separated
/// list that parses and is not `*/*`, lowercased.
fn extract_essence(value: &str) -> Option<String> {
    let mut essence = None;
    for entry in split_outside_quotes(value) {
        if let Some(parsed) = mime_essence(entry)
            && parsed != "*/*"
        {
            essence = Some(parsed);
        }
    }
    essence
}

fn split_outside_quotes(value: &str) -> Vec<&str> {
    let mut entries = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    let mut escaped = false;
    for (index, c) in value.char_indices() {
        if escaped {
            escaped = false;
        } else if quoted && c == '\\' {
            escaped = true;
        } else if c == '"' {
            quoted = !quoted;
        } else if c == ',' && !quoted {
            entries.push(value.get(start..index).unwrap_or_default());
            start = index + 1;
        }
    }
    entries.push(value.get(start..).unwrap_or_default());
    entries
}

fn mime_essence(entry: &str) -> Option<String> {
    let entry = entry.trim_matches(HTTP_WHITESPACE);
    let (kind, rest) = entry.split_once('/')?;
    let subtype = rest.split(';').next()?.trim_end_matches(HTTP_WHITESPACE);
    let is_token = |text: &str| {
        !text.is_empty()
            && text
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c))
    };
    (is_token(kind) && is_token(subtype)).then(|| format!("{kind}/{subtype}").to_ascii_lowercase())
}

fn assert_singletons(form: &Form, parameters: &[&str]) -> Result<(), OAuth2Error> {
    match parameters.iter().find(|name| form.count(name) > 1) {
        Some(name) => Err(invalid_request(format!(
            "{name} parameter must not be repeated"
        ))),
        None => Ok(()),
    }
}

fn assert_grant_authorized(client: &impl Client, grant_type: &str) -> Result<(), OAuth2Error> {
    if client.grants().iter().any(|grant| grant == grant_type) {
        Ok(())
    } else {
        Err(OAuth2Error::new(
            ErrorCode::UnauthorizedClient,
            format!("client is not authorized to use the {grant_type} grant type"),
        ))
    }
}

fn token_request_binding(client: &impl Client) -> Result<Option<TokenBinding>, OAuth2Error> {
    if client.dpop_bound_access_tokens() {
        return Err(OAuth2Error::new(
            ErrorCode::Server,
            "client requires DPoP but the server has no dpop option",
        ));
    }
    Ok(None)
}

async fn assert_bound<T: OAuth2Types, C: ServerContext<T>>(
    issued: &IssuedToken<T>,
    client: &T::Client,
    binding: Option<&TokenBinding>,
    context: &C,
) -> Result<(), OAuth2Error> {
    let jkt = binding
        .and_then(|binding| binding.confirmation.as_ref())
        .map(|confirmation| confirmation.jkt.as_str());
    let token = issued.token();
    let Some(confirmation) = &token.confirmation else {
        if jkt.is_none() || !client.dpop_bound_access_tokens() {
            return Ok(());
        }
        revoke_unbound(token, context).await;
        return Err(OAuth2Error::new(
            ErrorCode::Server,
            "grant did not bind the token to the DPoP key",
        ));
    };
    let store = context.token_store();
    let stored = store.get_token(token.access_token.expose_secret()).await?;
    let stored_refresh = match issued.refresh_token() {
        Some(refresh) => Some(
            store
                .get_refresh_token(refresh.refresh_token.expose_secret())
                .await?,
        ),
        None => None,
    };

    let refresh_kept = stored_refresh
        .is_none_or(|stored| jkt_of(stored.as_ref().map(|refresh| &refresh.token)) == jkt);
    if Some(confirmation.jkt.as_str()) != jkt || jkt_of(stored.as_ref()) != jkt || !refresh_kept {
        revoke_unbound(token, context).await;
        return Err(OAuth2Error::new(
            ErrorCode::Server,
            "token storage did not preserve the DPoP binding",
        ));
    }
    Ok(())
}

fn jkt_of<T: OAuth2Types>(token: Option<&Token<T>>) -> Option<&str> {
    token
        .and_then(|token| token.confirmation.as_ref())
        .map(|confirmation| confirmation.jkt.as_str())
}

async fn revoke_unbound<T: OAuth2Types, C: ServerContext<T>>(token: &Token<T>, context: &C) {
    if let Err(error) = context
        .token_store()
        .revoke(
            token.access_token.expose_secret(),
            TokenTypeHint::AccessToken,
        )
        .await
    {
        tracing::error!(%error, "could not revoke a token refused for its DPoP binding");
    }
}

async fn resolve_token<T: OAuth2Types, S: TokenStore<T> + ?Sized>(
    store: &S,
    value: &str,
    refresh_first: bool,
) -> Result<Option<(TokenTypeHint, T::Client)>, OAuth2Error> {
    if refresh_first && let Some(refresh) = store.get_refresh_token(value).await? {
        return Ok(Some((TokenTypeHint::RefreshToken, refresh.token.client)));
    }
    if let Some(token) = store.get_token(value).await? {
        return Ok(Some((TokenTypeHint::AccessToken, token.client)));
    }
    if refresh_first {
        return Ok(None);
    }
    Ok(store
        .get_refresh_token(value)
        .await?
        .map(|refresh| (TokenTypeHint::RefreshToken, refresh.token.client)))
}

fn seconds_until(now: SystemTime, expires_at: SystemTime) -> u64 {
    let millis = |time: SystemTime| match time.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(since) => i128::try_from(since.as_millis()).unwrap_or(i128::MAX),
        Err(before) => -i128::try_from(before.duration().as_millis()).unwrap_or(i128::MAX),
    };
    let remaining = millis(expires_at).saturating_sub(millis(now));
    u64::try_from((remaining.saturating_add(500)).div_euclid(1000)).unwrap_or(0)
}

fn json_response(
    status: StatusCode,
    body: &impl serde::Serialize,
) -> Result<Response, OAuth2Error> {
    let body = serde_json::to_vec(body).map_err(OAuth2Error::unexpected)?;
    http::Response::builder()
        .status(status)
        .header(CONTENT_TYPE, ERROR_RESPONSE_CONTENT_TYPE)
        .body(Bytes::from(body))
        .map_err(OAuth2Error::unexpected)
}

fn no_store(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

#[cfg(test)]
mod tests;
