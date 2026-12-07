use std::fmt;
use std::marker::PhantomData;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use super::grant::{Grant, IssuedToken, TokenBinding, TokenRequest};
use super::issue::{
    GenerateTokenRequest, accept_scope, binding_extensions, generate_token, settle_code_exchange,
};
use crate::OAuth2Types;
use crate::authorization::{AuthenticatedClient, DeviceAuthorizationContext};
use crate::clock::{Clock, SystemClock, is_stored_expired};
use crate::error::{ErrorCode, OAuth2Error};
use crate::models::GrantType;
use crate::models::{Client as _, DeviceAuthorization};
use crate::scope::Scope;
use crate::services::{
    CodeExchange, DeviceAuthorizationKey, DeviceAuthorizationService, DeviceCodeTokenStore,
};

const SLOW_DOWN_STEP: Duration = Duration::from_secs(5);
const DEVICE_CODE_ALREADY_USED: &str = "device_code already used";

/// The device authorization grant (RFC 8628) for devices without a browser
/// or with limited input, such as TVs and command line tools.
///
/// The device asks the device authorization endpoint for a device code and
/// a user code, the user enters the user code on another device and
/// approves, and the device polls the token endpoint with the device code
/// until it gets tokens, `access_denied` or `expired_token`.
///
/// A poll from a client other than the one the code was issued to is
/// refused `invalid_grant` and leaves the authorization untouched. An
/// approved code is claimed and its token saved in one
/// [`exchange_device_code`](DeviceCodeTokenStore::exchange_device_code)
/// call, acting on `spec/exchange.yaml`; a failed exchange counts as a poll,
/// so the retry waits out the interval or gets `slow_down`.
///
/// ```
/// use udibo_oauth2::OAuth2Types;
/// use udibo_oauth2::authorization::{AuthorizationServer, DeviceAuthorizationContext, ServerContext};
/// use udibo_oauth2::authorization::grants::DeviceAuthorizationGrant;
/// use udibo_oauth2::services::{DeviceCodeTokenStore, Resolver};
///
/// fn server<T: OAuth2Types, R: Resolver<T>>(resolver: R) -> AuthorizationServer<T, R>
/// where
///     R::Context: DeviceAuthorizationContext<T> + 'static,
///     <R::Context as ServerContext<T>>::TokenStore: DeviceCodeTokenStore<T>,
/// {
///     AuthorizationServer::builder(resolver)
///         .device_code(DeviceAuthorizationGrant::new())
///         .build()
///         .unwrap()
/// }
/// ```
pub struct DeviceAuthorizationGrant<T: OAuth2Types> {
    allow_refresh_token: bool,
    clock: Arc<dyn Clock>,
    types: PhantomData<fn() -> T>,
}

impl<T: OAuth2Types> fmt::Debug for DeviceAuthorizationGrant<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceAuthorizationGrant")
            .field("allow_refresh_token", &self.allow_refresh_token)
            .finish_non_exhaustive()
    }
}

impl<T: OAuth2Types> Default for DeviceAuthorizationGrant<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: OAuth2Types> DeviceAuthorizationGrant<T> {
    /// The grant issuing refresh tokens, on the system clock.
    pub fn new() -> Self {
        Self {
            allow_refresh_token: true,
            clock: Arc::new(SystemClock),
            types: PhantomData,
        }
    }

    /// Whether tokens are issued with a refresh token. Defaults to `true`.
    #[must_use]
    pub fn with_refresh_token(mut self, allow: bool) -> Self {
        self.allow_refresh_token = allow;
        self
    }

    /// Sets the time source for expiry, polling intervals and new refresh
    /// families.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Starts a device authorization for `client` (RFC 8628 section 3.1):
    /// generates both codes and the expiry through the context's device
    /// authorization service and saves the pending authorization.
    ///
    /// # Errors
    ///
    /// Any error the device authorization service returns.
    pub async fn initiate_device_authorization<C: DeviceAuthorizationContext<T> + ?Sized>(
        &self,
        client: &T::Client,
        context: &C,
        scope: Option<Scope>,
    ) -> Result<DeviceAuthorization<T>, OAuth2Error> {
        let service = context.device_authorization_service();
        let device_code = service.generate_device_code(client, scope.as_ref()).await?;
        let user_code = service.generate_user_code(client, scope.as_ref()).await?;
        let expires_at = service.expires_at(client, scope.as_ref()).await?;
        let mut authorization = DeviceAuthorization::new(
            device_code,
            user_code,
            expires_at,
            client.clone(),
            service.interval(),
        );
        authorization.scope = scope;
        Ok(service.save(authorization).await?)
    }

    async fn accepted_scope_or_spend(
        &self,
        service: &dyn DeviceAuthorizationService<T>,
        policy: &dyn crate::services::TokenPolicy<T>,
        authorization: &DeviceAuthorization<T>,
        user: &T::User,
        device_code: &str,
    ) -> Result<Option<Scope>, OAuth2Error> {
        let accepted = match accept_scope(
            policy,
            &authorization.client,
            Some(user),
            authorization.scope.clone(),
        )
        .await
        {
            Ok(accepted) => accepted,
            Err(error) => {
                if error.code() == ErrorCode::InvalidScope {
                    service
                        .revoke(DeviceAuthorizationKey::DeviceCode(device_code))
                        .await?;
                } else {
                    let _ = record_poll(service, authorization, device_code).await;
                }
                return Err(error);
            }
        };
        let within = match (&accepted, &authorization.scope) {
            (None, _) => true,
            (Some(accepted), _) if accepted.is_empty() => true,
            (Some(accepted), Some(approved)) => approved.contains_all(accepted),
            (Some(_), None) => false,
        };
        if !within {
            service
                .revoke(DeviceAuthorizationKey::DeviceCode(device_code))
                .await?;
            return Err(OAuth2Error::new(
                ErrorCode::InvalidScope,
                "accepted scope exceeds the approved scope",
            ));
        }
        Ok(accepted)
    }
}

/// Records a poll; when the write fails and the record is gone, a concurrent
/// poll claimed it, so the caller gets `invalid_grant`.
async fn record_poll<T: OAuth2Types>(
    service: &dyn DeviceAuthorizationService<T>,
    authorization: &DeviceAuthorization<T>,
    device_code: &str,
) -> Result<(), OAuth2Error> {
    let Err(error) = service
        .update_last_polled(
            DeviceAuthorizationKey::DeviceCode(device_code),
            authorization.interval,
        )
        .await
    else {
        return Ok(());
    };
    match service.get_by_device_code(device_code).await {
        Ok(None) => Err(invalid_grant(DEVICE_CODE_ALREADY_USED)),
        Ok(Some(_)) | Err(_) => Err(error.into()),
    }
}

fn invalid_grant(description: &'static str) -> OAuth2Error {
    OAuth2Error::new(ErrorCode::InvalidGrant, description)
}

#[async_trait]
impl<T: OAuth2Types, C: DeviceAuthorizationContext<T>> Grant<T, C> for DeviceAuthorizationGrant<T>
where
    C::TokenStore: DeviceCodeTokenStore<T>,
{
    fn grant_type(&self) -> &GrantType {
        &GrantType::DeviceCode
    }

    fn issues_id_token(&self) -> bool {
        true
    }

    fn singleton_parameters(&self) -> &[&str] {
        &["device_code"]
    }

    /// Answers a poll (RFC 8628 section 3.4 and 3.5).
    ///
    /// # Errors
    ///
    /// `invalid_request` without `device_code`; `invalid_grant` for an
    /// unknown code, one issued to another client, or one another poll
    /// already claimed; `expired_token`, spending the code; `slow_down` for a
    /// poll inside the interval, which grows by five seconds;
    /// `access_denied` with status 400 when the user denied, spending the
    /// code; `authorization_pending` before approval; `invalid_scope` when
    /// the token policy refuses the approved scope or returns one beyond it,
    /// spending the code; any store or generator error.
    async fn token(
        &self,
        request: &TokenRequest<'_>,
        context: &C,
        client: &AuthenticatedClient<T>,
        binding: Option<&TokenBinding>,
    ) -> Result<IssuedToken<T>, OAuth2Error> {
        let client = &client.client;
        let service = context.device_authorization_service();
        let device_code = request.form.get("device_code").ok_or_else(|| {
            OAuth2Error::new(ErrorCode::InvalidRequest, "device_code parameter required")
        })?;
        if crate::secret::is_secret_placeholder(device_code) {
            return Err(invalid_grant("invalid device_code"));
        }
        let mut authorization = service
            .get_by_device_code(device_code)
            .await?
            .ok_or_else(|| invalid_grant("invalid device_code"))?;
        if authorization.client.id() != client.id() {
            return Err(invalid_grant("device_code was issued to another client"));
        }
        let now = self.clock.now();
        if is_stored_expired(now, authorization.expires_at, Duration::ZERO) {
            service
                .revoke(DeviceAuthorizationKey::DeviceCode(device_code))
                .await?;
            return Err(OAuth2Error::new(
                ErrorCode::ExpiredToken,
                "device_code has expired",
            ));
        }
        if let Some(last_polled) = authorization.last_polled
            && now
                .duration_since(last_polled)
                .map_or(true, |elapsed| elapsed < authorization.interval)
        {
            authorization.interval += SLOW_DOWN_STEP;
            record_poll(service, &authorization, device_code).await?;
            return Err(OAuth2Error::new(
                ErrorCode::SlowDown,
                "polling too frequently",
            ));
        }
        if authorization.denied {
            service
                .revoke(DeviceAuthorizationKey::DeviceCode(device_code))
                .await?;
            return Err(OAuth2Error::new(
                ErrorCode::AccessDenied,
                "authorization request was denied",
            )
            .with_status(http::StatusCode::BAD_REQUEST));
        }
        let user = match (&authorization.user, authorization.authorized) {
            (Some(user), true) => user.clone(),
            _ => {
                record_poll(service, &authorization, device_code).await?;
                return Err(OAuth2Error::new(
                    ErrorCode::AuthorizationPending,
                    "authorization request is pending user approval",
                ));
            }
        };
        let scope = self
            .accepted_scope_or_spend(
                service,
                context.token_policy(),
                &authorization,
                &user,
                device_code,
            )
            .await?;

        let mut generate = GenerateTokenRequest::new(client);
        generate.user = Some(&user);
        generate.scope = scope;
        generate.extensions = binding_extensions(binding);
        let token = match generate_token(
            context.token_policy(),
            context.token_generator(),
            generate,
            self.allow_refresh_token.then_some(&*self.clock),
        )
        .await
        {
            Ok(token) => token,
            Err(error) => {
                service
                    .revoke(DeviceAuthorizationKey::DeviceCode(device_code))
                    .await?;
                return Err(error);
            }
        };
        request.prepare_response(token.token()).await?;
        let exchange = settle_code_exchange(
            context
                .token_store()
                .exchange_device_code(device_code, &authorization, token)
                .await,
        );
        match exchange {
            Ok(CodeExchange::Exchanged(token)) => Ok(token),
            Ok(CodeExchange::Claimed) => Err(invalid_grant(DEVICE_CODE_ALREADY_USED)),
            Ok(CodeExchange::Refused(error)) => {
                if let Err(revoke_error) = service
                    .revoke(DeviceAuthorizationKey::DeviceCode(device_code))
                    .await
                {
                    tracing::error!(
                        error = %revoke_error,
                        "could not consume the device code of a refused exchange"
                    );
                }
                Err(error)
            }
            Err(error) => {
                let _ = record_poll(service, &authorization, device_code).await;
                Err(error)
            }
        }
    }
}
