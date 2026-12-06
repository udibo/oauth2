//! [`FakeTenant`]: a stand-in for a Udibo Identity tenant, for testing an
//! app that signs in against one without running the identity service.
//!
//! It answers the tenant's protocol surface (discovery, authorize, token,
//! revocation, introspection, UserInfo, JWKS), the caller's own
//! `GET /api/memberships`, `POST /api/check` and `POST /api/check/batch`,
//! the organization API under `/api/organizations`, and the account API
//! under `/api/account`, with the same shapes and refusals a real tenant
//! uses. To the app itself it answers the `client_credentials` grant and
//! `GET /api/resource-grants` under that machine token, which lists who
//! holds a grant on one resource once the application holds
//! `resource_grants.read`.
//!
//! Nothing here is interactive: [`FakeTenant::sign_in_as`] decides who the
//! next authorization request authenticates, and there is no consent step.
//!
//! The tenant is an [`HttpClient`]: hand it to the code under test wherever
//! that takes one, and requests to its issuer's origin are answered
//! in-process. To serve it on a real port, for a browser or another
//! process, route requests to [`FakeTenant::handle`]:
//!
//! ```
//! # fn example() -> Result<(), Box<dyn std::error::Error>> {
//! use axum::body::{Body, to_bytes};
//! use udibo_oauth2_testing::tenant::{FakeTenant, FakeTenantOptions};
//!
//! let tenant = FakeTenant::new(FakeTenantOptions::new("http://127.0.0.1:8787"))?;
//! let app: axum::Router = axum::Router::new().fallback(move |request: http::Request<Body>| {
//!     let tenant = tenant.clone();
//!     async move {
//!         let (parts, body) = request.into_parts();
//!         let body = to_bytes(body, 1 << 20).await.unwrap_or_default();
//!         tenant
//!             .handle(http::Request::from_parts(parts, body))
//!             .await
//!             .map(Body::from)
//!     }
//! });
//! // Serve `app` on 127.0.0.1:8787, for example with `axum::serve`.
//! # drop(app);
//! # Ok(())
//! # }
//! ```

mod api;
mod protocol;
mod records;
mod state;
mod util;

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use bytes::Bytes;
use udibo_oauth2::Response;
use udibo_oauth2::authorization::AuthorizationServer;
use udibo_oauth2::authorization::grants::{GenerateTokenRequest, generate_token};
use udibo_oauth2::clock::{Clock, SystemClock};
use udibo_oauth2::error::{ErrorCode, OAuth2Error};
use udibo_oauth2::models::GrantType;
use udibo_oauth2::resource::ResourceServer;
use udibo_oauth2::scope::Scope;
use udibo_oauth2::services::{StaticResolver, TokenStore, async_trait};
use udibo_oauth2::transport::{HttpClient, HttpError, HttpLimits};

pub use records::{
    FakeTenantClient, FakeTenantClientType, FakeTenantGrant, FakeTenantLinkedAccount,
    FakeTenantMachinePermission, FakeTenantMembership, FakeTenantOrganization,
    FakeTenantOrganizationRole, FakeTenantSignIn, FakeTenantSubject, FakeTenantTokenRequest,
    FakeTenantTypes, FakeTenantUser,
};
use state::{ChosenSignIn, Issuance, LinkedAccount, Organization, ResourceGrant, State};

use crate::MemoryContext;

type Context = MemoryContext<FakeTenantTypes>;
type Resolver = StaticResolver<Context>;

/// Options for [`FakeTenant::new`].
#[derive(Clone)]
#[non_exhaustive]
pub struct FakeTenantOptions {
    /// The origin the tenant is served on, exactly as the app under test
    /// configures its issuer. Every advertised endpoint and every JWT `iss`
    /// is built from it.
    pub issuer: String,
    /// Time source for tokens, sessions and invitations, so a test can cross
    /// expiries with a [`ManualClock`](crate::clock::ManualClock). Defaults
    /// to the system clock.
    pub clock: Arc<dyn Clock>,
}

impl FakeTenantOptions {
    /// A tenant at `issuer` on the system clock.
    pub fn new(issuer: impl Into<String>) -> Self {
        Self {
            issuer: issuer.into(),
            clock: Arc::new(SystemClock),
        }
    }

    /// Uses `clock`.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }
}

impl fmt::Debug for FakeTenantOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FakeTenantOptions")
            .field("issuer", &self.issuer)
            .finish_non_exhaustive()
    }
}

/// State the protocol hooks and the routes share.
struct Shared {
    issuer: String,
    clock: Arc<dyn Clock>,
    state: Mutex<State>,
    /// The issuance a token being minted for a user belongs to, keyed by
    /// user id, while [`Shared::issuing`] is held.
    pending: Mutex<HashMap<String, Issuance>>,
    issuing: futures_util::lock::Mutex<()>,
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn pending(&self) -> MutexGuard<'_, HashMap<String, Issuance>> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn now(&self) -> std::time::SystemTime {
        self.clock.now()
    }
}

struct Inner {
    shared: Arc<Shared>,
    server: AuthorizationServer<FakeTenantTypes, Resolver>,
    resource: ResourceServer<FakeTenantTypes, Resolver>,
}

impl Inner {
    fn context(&self) -> &Arc<Context> {
        self.server.resolver().context()
    }
}

/// A stand-in for one Udibo Identity tenant, in memory. See the [module
/// docs](self). Clones share the tenant.
#[derive(Clone)]
pub struct FakeTenant {
    inner: Arc<Inner>,
}

impl fmt::Debug for FakeTenant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FakeTenant")
            .field("issuer", &self.inner.shared.issuer)
            .finish_non_exhaustive()
    }
}

impl FakeTenant {
    /// A tenant with no users, clients or organizations, signing with a new
    /// ES256 key.
    ///
    /// # Errors
    ///
    /// `server_error` when `issuer` is not an absolute URL or the key cannot
    /// be generated.
    pub fn new(options: FakeTenantOptions) -> Result<Self, OAuth2Error> {
        let issuer = origin_of(&options.issuer).ok_or_else(|| {
            OAuth2Error::new(
                ErrorCode::Server,
                "the fake tenant's issuer must be an absolute URL",
            )
        })?;
        let shared = Arc::new(Shared {
            issuer,
            clock: options.clock,
            state: Mutex::new(State::default()),
            pending: Mutex::new(HashMap::new()),
            issuing: futures_util::lock::Mutex::new(()),
        });
        let (server, resource) = protocol::build(&shared)?;
        Ok(Self {
            inner: Arc::new(Inner {
                shared,
                server,
                resource,
            }),
        })
    }

    /// The origin this tenant answers as.
    pub fn issuer(&self) -> &str {
        &self.inner.shared.issuer
    }

    /// Answers one request to the tenant, by method and path. Serve it on
    /// [`issuer`](Self::issuer).
    pub async fn handle(&self, request: http::Request<Bytes>) -> Response {
        self.inner.route(&request).await
    }

    /// Registers an application.
    ///
    /// # Errors
    ///
    /// `server_error` on a duplicate id, or for a `client_credentials`
    /// application that states no [`scopes`](FakeTenantClient::scopes).
    pub fn add_client(&self, client: FakeTenantClient) -> Result<(), OAuth2Error> {
        if client.grants.contains(&GrantType::ClientCredentials) && client.scopes.is_none() {
            return Err(OAuth2Error::new(
                ErrorCode::Server,
                "A client_credentials application has to state the scopes its tokens may be granted: set `scopes`, an empty list to deny every scope.",
            ));
        }
        let secret = client.secret.clone();
        let id = client.id.clone();
        let origins: Vec<String> = client
            .redirect_uris
            .iter()
            .filter_map(|uri| origin_of(uri))
            .collect();
        self.inner
            .context()
            .clients
            .add(client, secret.as_deref(), None)?;
        let mut state = self.inner.shared.state();
        if secret.is_some() {
            state.confidential_clients.insert(id);
        }
        state.redirect_origins.extend(origins);
        Ok(())
    }

    /// Adds a person.
    ///
    /// # Errors
    ///
    /// `server_error` on a duplicate id or username.
    pub fn add_user(&self, user: FakeTenantUser) -> Result<(), OAuth2Error> {
        self.inner
            .context()
            .users
            .add(user.clone(), &util::uuid())?;
        let mut state = self.inner.shared.state();
        state
            .user_metadata
            .insert(user.id.clone(), user.user_metadata.clone());
        state.users.insert(user.id.clone(), user);
        Ok(())
    }

    /// Adds an organization.
    ///
    /// # Errors
    ///
    /// `server_error` on a duplicate id.
    pub fn add_organization(
        &self,
        organization: FakeTenantOrganization,
    ) -> Result<(), OAuth2Error> {
        let now = self.inner.shared.now();
        let mut state = self.inner.shared.state();
        if state.organizations.contains_key(&organization.id) {
            return Err(OAuth2Error::new(
                ErrorCode::Server,
                format!("Organization \"{}\" already exists", organization.id),
            ));
        }
        state.organizations.insert(
            organization.id.clone(),
            Organization {
                name: organization
                    .name
                    .unwrap_or_else(|| organization.slug.clone()),
                id: organization.id,
                slug: organization.slug,
                metadata: serde_json::Map::new(),
                created_at: now,
                updated_at: now,
                grants: Vec::new(),
                permissions: HashMap::new(),
            },
        );
        Ok(())
    }

    /// Makes a person a member of an organization, replacing their earlier
    /// membership grants there, pending ones included. Invitations to their
    /// address remain.
    ///
    /// # Errors
    ///
    /// `server_error` when the organization does not exist.
    pub fn add_member(
        &self,
        organization_id: &str,
        user_id: &str,
        membership: FakeTenantMembership,
    ) -> Result<(), OAuth2Error> {
        let now = self.inner.shared.now();
        let mut state = self.inner.shared.state();
        let Some(organization) = state.organizations.get_mut(organization_id) else {
            return Err(OAuth2Error::new(
                ErrorCode::Server,
                format!("Organization \"{organization_id}\" does not exist"),
            ));
        };
        organization.grants.retain(|grant| grant.user_id != user_id);
        let roles = if membership.roles.is_empty() {
            vec!["member".to_owned()]
        } else {
            state::unique(&membership.roles)
        };
        for role in roles {
            api::push_grant(organization, user_id, &role, None, Some(now), None, now);
        }
        organization
            .permissions
            .insert(user_id.to_owned(), membership.permissions);
        Ok(())
    }

    /// Ends a membership, with the application roles it held there, and
    /// removes the person's pending membership grants. From then on
    /// introspection and `/api/check` stop answering for that organization
    /// on credentials issued in it, and UserInfo drops its `org_*` claims; a
    /// JWT already minted keeps its claims until it expires. An unknown
    /// organization is ignored.
    pub fn remove_member(&self, organization_id: &str, user_id: &str) {
        let mut state = self.inner.shared.state();
        let Some(organization) = state.organizations.get_mut(organization_id) else {
            return;
        };
        organization.grants.retain(|grant| grant.user_id != user_id);
        organization.permissions.remove(user_id);
        state.end_app_roles(organization_id, Some(user_id));
    }

    /// Defines a tenant-wide role beside the built-in tiers and returns its
    /// id. Defining a slug again changes its name and permissions and keeps
    /// its id.
    ///
    /// # Errors
    ///
    /// `server_error` on a built-in slug, an id another role holds, a new id
    /// for a slug already defined, or a key
    /// [`deregister_permission`](Self::deregister_permission) removed.
    pub fn define_organization_role(
        &self,
        role: FakeTenantOrganizationRole,
    ) -> Result<String, OAuth2Error> {
        let refuse = |message: String| Err(OAuth2Error::new(ErrorCode::Server, message));
        let mut state = self.inner.shared.state();
        if state::is_built_in_role(&role.slug) {
            return refuse(format!("\"{}\" is a built-in organization role", role.slug));
        }
        let existing = state
            .defined_roles
            .get(&role.slug)
            .map(|role| role.id.clone());
        if let (Some(id), Some(existing)) = (&role.id, &existing)
            && id != existing
        {
            return refuse(format!(
                "Role \"{}\" already has the id \"{existing}\"",
                role.slug
            ));
        }
        let role_id = role.id.clone().or(existing).unwrap_or_else(util::uuid);
        if let Some(holder) = state.defined_role_by_id(&role_id)
            && holder.slug != role.slug
        {
            return refuse(format!(
                "Role id \"{role_id}\" belongs to \"{}\"",
                holder.slug
            ));
        }
        if let Some(key) = role.permissions.iter().find(|key| !state.registered(key)) {
            return refuse(format!("Permission \"{key}\" is not registered"));
        }
        state.defined_roles.insert(
            role.slug.clone(),
            state::DefinedRole {
                id: role_id.clone(),
                name: role.name.unwrap_or_else(|| role.slug.clone()),
                slug: role.slug,
                permissions: role.permissions,
            },
        );
        Ok(role_id)
    }

    /// Removes a permission key from the tenant's registry, as an
    /// administrator deleting it does. Every role, person, membership and
    /// grant naming the key keeps it but confers it no more. The removal
    /// lasts for the tenant's life.
    pub fn deregister_permission(&self, key: &str) {
        self.inner
            .shared
            .state()
            .deregistered_permissions
            .insert(key.to_owned());
    }

    /// Registers a resource type, so `/api/check` accepts it.
    pub fn register_resource_type(&self, kind: &str) {
        self.inner
            .shared
            .state()
            .resource_types
            .insert(kind.to_owned());
    }

    /// Adds a resource grant, which `/api/check` answers from and
    /// `GET /api/resource-grants` lists.
    pub fn grant(&self, grant: FakeTenantGrant) {
        let mut state = self.inner.shared.state();
        let role = grant
            .role
            .clone()
            .unwrap_or_else(|| state::role_slug_of(&grant.permissions));
        let role_id = if state::is_built_in_role(&role) {
            None
        } else if let Some(id) = state
            .defined_roles
            .get(&role)
            .map(|role| role.id.clone())
            .or_else(|| state.resource_role_ids.get(&role).cloned())
        {
            Some(id)
        } else {
            let id = util::uuid();
            state.resource_role_ids.insert(role.clone(), id.clone());
            Some(id)
        };
        state.grants.push(ResourceGrant {
            id: util::uuid(),
            grant,
            role,
            role_id,
        });
    }

    /// Links an external account to a person, as the account API lists it,
    /// and returns its id.
    ///
    /// # Errors
    ///
    /// `server_error` when the person does not exist.
    pub fn link_account(
        &self,
        user_id: &str,
        account: FakeTenantLinkedAccount,
    ) -> Result<String, OAuth2Error> {
        let now = self.inner.shared.now();
        let mut state = self.inner.shared.state();
        if !state.users.contains_key(user_id) {
            return Err(OAuth2Error::new(
                ErrorCode::Server,
                format!("User \"{user_id}\" does not exist"),
            ));
        }
        let id = util::uuid();
        state.linked_accounts.insert(
            id.clone(),
            LinkedAccount {
                id: id.clone(),
                user_id: user_id.to_owned(),
                display_name: account
                    .display_name
                    .unwrap_or_else(|| account.provider.clone()),
                provider: account.provider,
                email: account.email,
                created_at: now,
            },
        );
        Ok(id)
    }

    /// Chooses who the next authorization requests authenticate as, until
    /// called again; `None` makes authorize answer `access_denied`. An
    /// unknown person is refused the same way when a request arrives.
    ///
    /// Each authorization request is a sign-in that starts a new login
    /// session, which the account API lists, and sets a cookie naming it on
    /// the tenant's origin. A request that sends that cookie back continues
    /// the session while it is live and belongs to the person chosen. When a
    /// first-party application signs in again in a session it continues, the
    /// credentials the session issued before are revoked.
    pub fn sign_in_as(&self, user_id: Option<&str>, sign_in: FakeTenantSignIn) {
        self.inner.shared.state().signed_in = user_id.map(|user_id| ChosenSignIn {
            user_id: user_id.to_owned(),
            sign_in,
        });
    }

    /// Mints an access token without the browser flow, for testing an API
    /// directly. JWT or opaque as the client is registered; it belongs to no
    /// login session.
    ///
    /// # Errors
    ///
    /// `server_error` when the client or person does not exist; any error
    /// the token policy or store returns.
    pub async fn issue_access_token(
        &self,
        request: FakeTenantTokenRequest,
    ) -> Result<String, OAuth2Error> {
        let shared = &self.inner.shared;
        let context = self.inner.context();
        let client =
            udibo_oauth2::services::ClientService::get(&*context.clients, &request.client_id)
                .await
                .map_err(OAuth2Error::from)?
                .ok_or_else(|| {
                    OAuth2Error::new(
                        ErrorCode::Server,
                        format!("Client \"{}\" does not exist", request.client_id),
                    )
                })?;
        let (user, organization_id) = {
            let state = shared.state();
            let user = state.users.get(&request.user_id).cloned().ok_or_else(|| {
                OAuth2Error::new(
                    ErrorCode::Server,
                    format!("User \"{}\" does not exist", request.user_id),
                )
            })?;
            let organization_id = request
                .organization_id
                .clone()
                .or_else(|| state.sole_organization_of(&user.id));
            (user, organization_id)
        };
        let scope: Scope = request
            .scope
            .as_deref()
            .unwrap_or("openid")
            .parse()
            .map_err(|_| OAuth2Error::new(ErrorCode::InvalidScope, "the scope is not valid"))?;
        let issuance = Issuance {
            organization_id,
            session_id: None,
        };
        let _issuing = shared.issuing.lock().await;
        shared.pending().insert(user.id.clone(), issuance);
        let mut token_request = GenerateTokenRequest::new(&client);
        token_request.user = Some(&user);
        token_request.scope = Some(scope);
        let issued =
            generate_token(&*context.policy, &*context.generator, token_request, None).await;
        shared.pending().remove(&user.id);
        let token = issued?.into_token();
        let access_token = token.access_token.expose_secret().to_owned();
        context
            .tokens
            .save(token)
            .await
            .map_err(OAuth2Error::from)?;
        Ok(access_token)
    }
}

#[async_trait]
impl HttpClient for FakeTenant {
    /// Answers a request to the tenant's own origin; any other is a
    /// transport error, as an unreachable host would be.
    async fn send(
        &self,
        request: http::Request<Bytes>,
        _limits: HttpLimits,
    ) -> Result<http::Response<Bytes>, HttpError> {
        let target = request.uri().to_string();
        if origin_of(&target).as_deref() != Some(self.issuer()) {
            return Err(HttpError::transport(std::io::Error::other(format!(
                "the fake tenant at {} does not serve {target}",
                self.issuer()
            ))));
        }
        Ok(self.handle(request).await)
    }
}

/// `url`'s origin, as the WHATWG URL standard serializes it.
fn origin_of(url: &str) -> Option<String> {
    let parsed = url::Url::parse(url).ok()?;
    let origin = parsed.origin();
    origin.is_tuple().then(|| origin.ascii_serialization())
}

#[cfg(test)]
mod tests;
