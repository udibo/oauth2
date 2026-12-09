//! One axum process that runs its own authorization server, sign-in pages,
//! a backend-for-frontend and a resource server: the Rust port of the
//! TypeScript `examples/hono/app-with-own-auth`, with server-rendered pages
//! in place of its React front end.
//!
//! - `/`: a page that signs in and calls the API, showing how scope governs
//!   access.
//! - `/login`, `/create-account`, `/forgot-password`, `/reset-password`,
//!   `/verify-email`, `/logout`: the identity provider's own pages, over
//!   [`udibo_oauth2_identity`]'s `IdentityService` ([`identity`]).
//! - `/consent`: records the user's consent decision server-side, once.
//! - `/device`: the device-code verification page (RFC 8628).
//! - `/oauth2`: every OAuth2 endpoint.
//! - `/auth`: the BFF's browser-facing routes.
//! - `/api`: protected endpoints; the BFF turns the session cookie into a
//!   bearer token and the resource server checks it, all in-process.

pub mod config;
pub mod html;
pub mod identity;
mod routes;
pub mod seams;
pub mod server;
pub mod sessions;

use std::sync::Arc;

use udibo_oauth2::authorization::grants::{
    AuthorizationCodeGrant, ClientCredentialsGrant, DeviceAuthorizationGrant, RefreshTokenGrant,
};
use udibo_oauth2::authorization::{AuthorizationServer, Endpoints};
use udibo_oauth2::bff::{
    Bff, BffCookieOptions, CsrfOptions, MemoryAuthRequestStorageFactory, MemorySessionStore,
    ResolveUser,
};
use udibo_oauth2::client::{
    AuthorizationServerEndpoints, DirectClient, DirectClientOptions, IdTokenKeySet, TokenBundle,
    UserInfoClaims,
};
use udibo_oauth2::error::ServiceError;
use udibo_oauth2::resource::ResourceServer;
use udibo_oauth2::services::{OpaqueTokenGenerator, StaticResolver, TokenReader as _};
use udibo_oauth2_axum::bff::{BffRoutes, tokio_spawn};
use udibo_oauth2_axum::identity::tokio_sleep;
use udibo_oauth2_identity::delivery::DeliveryHooks;
use udibo_oauth2_identity::password::{PasswordHasher as _, PasswordIdentityService};
use udibo_oauth2_identity::password_policy::PasswordPolicy;
use udibo_oauth2_identity::service::IdentityService;
use udibo_oauth2_identity::token_flow::TokenFlowService;
use udibo_oauth2_testing::{
    MemoryAuthorizationCodeService, MemoryClientService, MemoryDeviceAuthorizationService,
    MemoryTokenStore, MemoryUserService,
};

pub use crate::config::Config;
use crate::identity::{AppSessions, DemoUsers, Mailbox, token_flow_store};
use crate::seams::{SeamGenerator, SeamTokenStore, Seams};
use crate::server::{
    DEMO_CLIENT_ID, DEMO_CLIENT_SECRET, Demo, DemoContext, DemoTokenPolicy, LocalHttpClient,
    SessionBoundCodes, SessionBoundDevices, admin_user, demo_client, handle, standard_user,
};
use crate::sessions::IdpSessions;

/// The authorization server.
pub type AuthServer = AuthorizationServer<Demo, StaticResolver<DemoContext>>;
/// The resource server.
pub type Resource = ResourceServer<Demo, StaticResolver<DemoContext>>;

/// Everything the routes share.
pub struct App {
    /// The settings.
    pub config: Config,
    /// The IDP sign-in sessions.
    pub idp: Arc<IdpSessions>,
    /// The application's users, for the identity flows.
    pub users: Arc<DemoUsers>,
    /// The identity flows.
    pub identity: Arc<IdentityService<DemoUsers>>,
    /// The token flow the identity service mints links with, for pages that
    /// check a link without spending it.
    pub flow_tokens: TokenFlowService,
    /// The console mailer.
    pub mailbox: Arc<Mailbox>,
    /// What the servers resolve.
    pub context: DemoContext,
    /// The authorization server.
    pub server: Arc<AuthServer>,
    /// The resource server.
    pub resource: Arc<Resource>,
    /// The BFF and its axum routes.
    pub bff: BffRoutes,
    /// The BFF's server-side sessions.
    pub bff_sessions: Arc<MemorySessionStore>,
    /// Ends a user's sessions on a password change.
    pub app_sessions: Arc<AppSessions>,
    /// Where the tests pause requests.
    pub seams: Arc<Seams>,
    consents: routes::consent::Consents,
}

/// Fills the BFF session's user from the token store: this server issues
/// no ID tokens, so there are no claims to decode. A BFF in front of
/// another provider would call its UserInfo endpoint here.
struct DemoUserResolver(Arc<MemoryTokenStore<Demo>>);

#[udibo_oauth2::services::async_trait]
impl ResolveUser for DemoUserResolver {
    async fn resolve_user(
        &self,
        tokens: &TokenBundle,
        _claims: Option<UserInfoClaims>,
    ) -> Result<Option<UserInfoClaims>, ServiceError> {
        let Some(token) = self
            .0
            .get_token(tokens.access_token.expose_secret())
            .await?
        else {
            return Ok(None);
        };
        let Some(user) = token.user else {
            return Ok(None);
        };
        let mut claims = UserInfoClaims::new();
        claims.insert("sub".to_owned(), user.id.into());
        claims.insert("username".to_owned(), user.username.into());
        claims.insert("name".to_owned(), user.name.into());
        Ok(Some(claims))
    }
}

impl App {
    /// Builds the app for `config`, seeding the two demo users and the
    /// page's client.
    ///
    /// # Errors
    ///
    /// When a part cannot be built.
    pub async fn new(
        config: Config,
    ) -> Result<Arc<Self>, Box<dyn std::error::Error + Send + Sync>> {
        let issuer = config.public_url.clone();
        let idp = Arc::new(IdpSessions::default());
        let user_records = Arc::new(MemoryUserService::<Demo>::new());
        let clients = Arc::new(MemoryClientService::new(user_records.clone()));
        let plain_codes = Arc::new(MemoryAuthorizationCodeService::new(
            clients.clone(),
            user_records.clone(),
        ));
        let plain_devices = Arc::new(MemoryDeviceAuthorizationService::new(
            clients.clone(),
            user_records.clone(),
        ));
        let tokens = Arc::new(
            MemoryTokenStore::new(clients.clone(), user_records.clone())
                .with_authorization_code_service(plain_codes.clone())
                .with_device_authorization_service(plain_devices.clone()),
        );
        let seams = Arc::new(Seams::default());
        let codes = Arc::new(SessionBoundCodes::new(
            plain_codes,
            idp.clone(),
            seams.clone(),
        ));
        let devices = Arc::new(SessionBoundDevices::new(
            plain_devices,
            idp.clone(),
            seams.clone(),
        ));

        let mut endpoints = Endpoints::default();
        endpoints.authorization = Some(format!("{issuer}/oauth2/authorize"));
        endpoints.token = Some(format!("{issuer}/oauth2/token"));
        endpoints.revocation = Some(format!("{issuer}/oauth2/revoke"));
        endpoints.introspection = Some(format!("{issuer}/oauth2/introspect"));
        endpoints.device_authorization = Some(format!("{issuer}/oauth2/device_authorization"));
        let context = DemoContext {
            issuer: issuer.clone(),
            endpoints,
            clients: clients.clone(),
            tokens: Arc::new(SeamTokenStore::new(tokens.clone(), seams.clone())),
            policy: Arc::new(DemoTokenPolicy::default()),
            generator: Arc::new(SeamGenerator::new(
                Arc::new(OpaqueTokenGenerator),
                seams.clone(),
            )),
            codes: codes.clone(),
            devices: devices.clone(),
            verification_uri: format!("{issuer}/device"),
            scopes_supported: ["read", "write", "admin"].map(str::to_owned).to_vec(),
        };

        let server = Arc::new(
            AuthorizationServer::builder(StaticResolver::new(context.clone()))
                .authorization_code(AuthorizationCodeGrant::new().with_refresh_token(true))
                .client_credentials(ClientCredentialsGrant::new())
                .refresh_token(RefreshTokenGrant::new())
                .device_code(DeviceAuthorizationGrant::new().with_refresh_token(true))
                .build()?,
        );
        let resource = Arc::new(ResourceServer::new(StaticResolver::new(context.clone())));

        let local = {
            let token = server.clone();
            let revoke = server.clone();
            let introspect = server.clone();
            LocalHttpClient::new(vec![
                (
                    "/oauth2/token".to_owned(),
                    handle(move |request| {
                        let server = token.clone();
                        async move { server.handle_token_request(&request).await }
                    }),
                ),
                (
                    "/oauth2/revoke".to_owned(),
                    handle(move |request| {
                        let server = revoke.clone();
                        async move { server.handle_revocation_request(&request).await }
                    }),
                ),
                (
                    "/oauth2/introspect".to_owned(),
                    handle(move |request| {
                        let server = introspect.clone();
                        async move { server.handle_introspection_request(&request).await }
                    }),
                ),
            ])
        };
        let client = Arc::new(DirectClient::new(
            DirectClientOptions::new(DEMO_CLIENT_ID, Arc::new(local))
                .with_client_secret(DEMO_CLIENT_SECRET)
                .with_redirect_uri(format!("{issuer}/auth/callback"))
                .with_allow_insecure_endpoints(true)
                .with_endpoints(
                    AuthorizationServerEndpoints::new()
                        .with_authorization(format!("{issuer}/oauth2/authorize"))
                        .with_token(format!("{issuer}/oauth2/token"))
                        .with_revocation(format!("{issuer}/oauth2/revoke")),
                )
                .with_id_token_keys(Arc::new(IdTokenKeySet::from_jwks(
                    &serde_json::json!({ "keys": [] }),
                )?))
                .with_expected_issuer(issuer.clone()),
        )?);

        let bff_sessions = Arc::new(MemorySessionStore::new());
        let mut cookie = BffCookieOptions::default();
        cookie.cookie.secure = Some(false);
        let bff = Bff::builder(
            client,
            bff_sessions.clone(),
            Arc::new(MemoryAuthRequestStorageFactory::new()),
        )
        .spawn(tokio_spawn())
        .default_return_to("/")
        .scope("read write admin")
        .resolve_user(Arc::new(DemoUserResolver(tokens.clone())))
        .cookie(cookie)
        .csrf(CsrfOptions::disabled())
        .build()?;

        let app_sessions = Arc::new(AppSessions::new(
            idp.clone(),
            codes,
            devices,
            tokens,
            bff_sessions.clone(),
        ));
        let users = Arc::new(DemoUsers::new(user_records, app_sessions.clone()));
        let hasher = PasswordIdentityService::new();
        for user in [admin_user(), standard_user()] {
            users.seed(user, hasher.hash("password").await)?;
        }
        clients.add(
            demo_client(
                &issuer,
                &config.api_service_origin,
                &config.external_app_origin,
            ),
            Some(DEMO_CLIENT_SECRET),
            None,
        )?;

        let mailbox = Arc::new(Mailbox::default());
        let mut delivery = DeliveryHooks::default();
        delivery.send_password_reset = Some(mailbox.hook("password-reset"));
        delivery.send_email_verification = Some(mailbox.hook("email-verification"));
        let flow_tokens = TokenFlowService::new(token_flow_store());
        let identity = Arc::new(
            IdentityService::builder(users.clone(), tokio_sleep())
                .tokens(flow_tokens.clone())
                .sessions(app_sessions.clone())
                .delivery(delivery)
                .base_url(issuer)
                .password_policy(PasswordPolicy::new().with_min_length(8))
                .build()?,
        );

        Ok(Arc::new(Self {
            config,
            idp,
            users,
            identity,
            flow_tokens,
            mailbox,
            context,
            server,
            resource,
            bff: BffRoutes::new(bff),
            bff_sessions,
            app_sessions,
            seams,
            consents: routes::consent::Consents::default(),
        }))
    }

    /// The app's routes.
    ///
    /// # Errors
    ///
    /// When a route cannot be mounted.
    pub fn router(
        self: &Arc<Self>,
    ) -> Result<axum::Router, Box<dyn std::error::Error + Send + Sync>> {
        routes::router(self)
    }
}
