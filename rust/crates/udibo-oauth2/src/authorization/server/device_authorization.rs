//! The device authorization endpoint (RFC 8628 section 3.1).

use std::time::Duration;

use http::StatusCode;

use super::{
    AuthorizationServer, assert_grant_authorized, assert_singletons, json_response, no_store,
};
use crate::authorization::ServerContext as _;
use crate::authorization::grants::parse_scope;
use crate::authorization::{
    DeviceAuthorizationContext, authenticate_client_credentials, extract_client_credentials,
};
use crate::error::{ErrorCode, OAuth2Error, error_response};
use crate::models::{DeviceAuthorizationResponse, GrantType};
use crate::services::Resolver;
use crate::{OAuth2Types, Request, Response};

impl<T: OAuth2Types, R: Resolver<T>> AuthorizationServer<T, R>
where
    R::Context: DeviceAuthorizationContext<T>,
{
    /// Handles a device authorization request (`POST /device_authorization`,
    /// RFC 8628 section 3.1): authenticates the client, which must be
    /// allowed the device code grant, and answers a new device code and user
    /// code with the context's verification URI, uncached.
    ///
    /// Needs the [`device_code`](super::AuthorizationServerBuilder::device_code)
    /// grant and a
    /// [`verification_uri`](DeviceAuthorizationContext::verification_uri);
    /// without either it answers 500 `server_error`. A wrong method or
    /// content type is a 400 `invalid_request`, as on the token endpoint, and
    /// a repeated `scope`, `client_id` or `client_secret` is refused before
    /// the context is resolved.
    pub async fn handle_device_authorization_request(&self, request: &Request) -> Response {
        self.try_handle_device_authorization_request(request)
            .await
            .unwrap_or_else(|error| error_response(&error))
    }

    /// [`handle_device_authorization_request`](Self::handle_device_authorization_request),
    /// returning a failure as the error, with the client authentication
    /// challenge a 401 carries.
    ///
    /// # Errors
    ///
    /// The errors described for
    /// [`handle_device_authorization_request`](Self::handle_device_authorization_request);
    /// `invalid_client` when client authentication fails;
    /// `unauthorized_client` for a client not allowed the device code grant;
    /// `invalid_scope` for a malformed scope; any error the resolver or
    /// device authorization service returns.
    pub async fn try_handle_device_authorization_request(
        &self,
        request: &Request,
    ) -> Result<Response, OAuth2Error> {
        self.device_authorization_request(request)
            .await
            .map_err(|error| self.prepare_client_auth_error(request, error))
    }

    async fn device_authorization_request(
        &self,
        request: &Request,
    ) -> Result<Response, OAuth2Error> {
        let form = self.read_form(request)?;
        assert_singletons(&form, &["client_id", "client_secret"])?;
        assert_singletons(&form, &["scope"])?;
        let context = self.context(request).await?;
        let presented = extract_client_credentials(request.headers(), &form)?;
        let client = authenticate_client_credentials(&presented, context.client_service())
            .await?
            .client;
        assert_grant_authorized(&client, &GrantType::DeviceCode)?;
        let grant = self.device_authorization.as_deref().ok_or_else(|| {
            OAuth2Error::new(
                ErrorCode::Server,
                "device authorization grant not configured",
            )
        })?;
        let scope = parse_scope(form.get("scope"))?;
        self.assert_scope_supported(scope.as_ref(), &context)?;
        let verification_uri = context
            .verification_uri()
            .filter(|uri| !uri.is_empty())
            .ok_or_else(|| {
                OAuth2Error::new(
                    ErrorCode::Server,
                    "verification_uri must be configured for the device authorization endpoint (RFC 8628)",
                )
            })?
            .to_owned();
        let authorization = grant
            .initiate_device_authorization(&client, &context, scope)
            .await?;
        let expires_in = authorization
            .expires_at
            .duration_since(self.clock.now())
            .unwrap_or(Duration::ZERO)
            .as_secs();
        let body = DeviceAuthorizationResponse {
            device_code: authorization.device_code,
            user_code: authorization.user_code,
            verification_uri,
            verification_uri_complete: None,
            expires_in,
            interval: Some(authorization.interval.as_secs()),
        };
        Ok(no_store(json_response(StatusCode::OK, &body)?))
    }
}
