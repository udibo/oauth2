//! What a test seeds a [`FakeTenant`](super::FakeTenant) with.

use std::borrow::Cow;

use serde_json::{Map, Value};
use udibo_oauth2::OAuth2Types;
use udibo_oauth2::models::{AccessTokenFormat, Client, GrantType, User};

/// The [`OAuth2Types`] a [`FakeTenant`](super::FakeTenant) serves.
#[derive(Clone, Copy, Debug)]
pub struct FakeTenantTypes;

impl OAuth2Types for FakeTenantTypes {
    type Client = FakeTenantClient;
    type User = FakeTenantUser;
}

/// A person in a [`FakeTenant`](super::FakeTenant).
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct FakeTenantUser {
    /// The subject every token and answer names.
    pub id: String,
    /// The `username` introspection reports.
    pub username: String,
    /// The `name` claim UserInfo reports, and the name the organization
    /// API's member listing gives the person, which falls back to
    /// `username`.
    pub name: Option<String>,
    /// The `email` claim UserInfo reports. An invitation to this address
    /// offers the person a pending membership instead of an invitation.
    pub email: Option<String>,
    /// The `email_verified` claim UserInfo reports. While it is `false`,
    /// invitations to the address stay hidden from the person's offers and
    /// cannot be accepted. Defaults to `true`.
    pub email_verified: bool,
    /// Permissions held tenant-wide, in every organization and on every
    /// resource.
    pub permissions: Vec<String>,
    /// The person's own metadata bucket, as `GET /api/account` first
    /// reports it. Defaults to `{}`.
    pub user_metadata: Map<String, Value>,
    /// Whether the person has a password. Without one, a linked account is
    /// their only way in, and the account API refuses to disconnect the last
    /// of them. Defaults to `true`.
    pub has_password: bool,
}

impl FakeTenantUser {
    /// A person with `id` and `username`, a verified address of none, no
    /// permissions, and a password.
    pub fn new(id: impl Into<String>, username: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            username: username.into(),
            name: None,
            email: None,
            email_verified: true,
            permissions: Vec::new(),
            user_metadata: Map::new(),
            has_password: true,
        }
    }

    /// Sets the display name.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Sets the address and whether it is verified.
    #[must_use]
    pub fn with_email(mut self, email: impl Into<String>, verified: bool) -> Self {
        self.email = Some(email.into());
        self.email_verified = verified;
        self
    }

    /// Sets the tenant-wide permissions.
    #[must_use]
    pub fn with_permissions(
        mut self,
        permissions: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.permissions = permissions.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the metadata `GET /api/account` first reports.
    #[must_use]
    pub fn with_user_metadata(mut self, metadata: Map<String, Value>) -> Self {
        self.user_metadata = metadata;
        self
    }

    /// Sets whether the person has a password.
    #[must_use]
    pub fn with_password(mut self, has_password: bool) -> Self {
        self.has_password = has_password;
        self
    }
}

impl User for FakeTenantUser {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.id)
    }

    fn username(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(&self.username))
    }
}

/// A management permission a tenant administrator assigns a machine
/// application, apart from any permission a role carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FakeTenantMachinePermission {
    /// `resource_grants.read`: what `GET /api/resource-grants` requires.
    ResourceGrantsRead,
}

/// Whose application a [`FakeTenantClient`] is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum FakeTenantClientType {
    /// Its credentials belong to the login session they were issued from: a
    /// later sign-in in that browser revokes them, revoking one ends the
    /// session, and ending the session revokes them.
    #[default]
    FirstParty,
    /// Its credentials only name the session they came from, and outlive it.
    ThirdParty,
}

/// An OAuth 2.0 application registered in a [`FakeTenant`](super::FakeTenant).
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct FakeTenantClient {
    /// The client id.
    pub id: String,
    /// The grants it may use. Defaults to `authorization_code` and
    /// `refresh_token`; name `client_credentials` for a machine
    /// application, whose token from that grant names no person.
    pub grants: Vec<GrantType>,
    /// Its registered redirect URIs.
    pub redirect_uris: Vec<String>,
    /// Its secret; `None` for a public client. Only a confidential client
    /// may use `client_credentials` or introspect, and it introspects only
    /// the tokens issued to it.
    pub secret: Option<String>,
    /// The scopes a `client_credentials` token may carry. An application
    /// allowed that grant has to state them, as a tenant refuses to register
    /// one that does not. The machine vocabulary is
    /// `identity:organizations:read` and `identity:organizations:write`; any
    /// other scope, an OpenID Connect scope included, is refused with
    /// `invalid_scope`. Ignored on every other grant.
    pub scopes: Option<Vec<String>>,
    /// The permissions a tenant administrator assigned it.
    pub machine_permissions: Vec<FakeTenantMachinePermission>,
    /// `Jwt` issues RFC 9068 access tokens signed with the tenant's key, for
    /// a resource server that validates locally. Defaults to `Opaque`.
    pub access_token_format: AccessTokenFormat,
    /// A JWT access token's `aud`. Defaults to the client id.
    pub audience: Option<String>,
    /// Whose application it is.
    pub client_type: FakeTenantClientType,
}

impl FakeTenantClient {
    /// A first-party public client allowed `authorization_code` and
    /// `refresh_token`, issued opaque access tokens.
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            grants: vec![GrantType::AuthorizationCode, GrantType::RefreshToken],
            redirect_uris: Vec::new(),
            secret: None,
            scopes: None,
            machine_permissions: Vec::new(),
            access_token_format: AccessTokenFormat::Opaque,
            audience: None,
            client_type: FakeTenantClientType::FirstParty,
        }
    }

    /// A confidential machine application allowed only
    /// `client_credentials`, whose tokens may carry `scopes`.
    pub fn machine(
        id: impl Into<String>,
        secret: impl Into<String>,
        scopes: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self::new(id)
            .with_grants([GrantType::ClientCredentials])
            .with_secret(secret)
            .with_scopes(scopes)
    }

    /// Sets the grants.
    #[must_use]
    pub fn with_grants(mut self, grants: impl IntoIterator<Item = GrantType>) -> Self {
        self.grants = grants.into_iter().collect();
        self
    }

    /// Sets the redirect URIs.
    #[must_use]
    pub fn with_redirect_uris(mut self, uris: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.redirect_uris = uris.into_iter().map(Into::into).collect();
        self
    }

    /// Makes it confidential with `secret`.
    #[must_use]
    pub fn with_secret(mut self, secret: impl Into<String>) -> Self {
        self.secret = Some(secret.into());
        self
    }

    /// Sets the scopes its `client_credentials` tokens may carry.
    #[must_use]
    pub fn with_scopes(mut self, scopes: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.scopes = Some(scopes.into_iter().map(Into::into).collect());
        self
    }

    /// Sets the management permissions an administrator assigned it.
    #[must_use]
    pub fn with_machine_permissions(
        mut self,
        permissions: impl IntoIterator<Item = FakeTenantMachinePermission>,
    ) -> Self {
        self.machine_permissions = permissions.into_iter().collect();
        self
    }

    /// Issues JWT access tokens with `aud` set to `audience`, or the client
    /// id when `None`.
    #[must_use]
    pub fn with_jwt_access_tokens(mut self, audience: Option<String>) -> Self {
        self.access_token_format = AccessTokenFormat::Jwt;
        self.audience = audience;
        self
    }

    /// Sets whose application it is.
    #[must_use]
    pub fn with_client_type(mut self, client_type: FakeTenantClientType) -> Self {
        self.client_type = client_type;
        self
    }
}

impl Client for FakeTenantClient {
    fn id(&self) -> &str {
        &self.id
    }

    fn grants(&self) -> &[GrantType] {
        &self.grants
    }

    fn redirect_uris(&self) -> &[String] {
        &self.redirect_uris
    }

    fn access_token_format(&self) -> AccessTokenFormat {
        self.access_token_format
    }
}

/// An organization in a [`FakeTenant`](super::FakeTenant).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct FakeTenantOrganization {
    /// The id `org_id` carries and every scoped answer is keyed by.
    pub id: String,
    /// The handle `org_slug` carries. Never an authorization key.
    pub slug: String,
    /// The display name `/api/memberships` reports. Defaults to the slug.
    pub name: Option<String>,
}

impl FakeTenantOrganization {
    /// An organization with `id` and `slug`, named by its slug.
    pub fn new(id: impl Into<String>, slug: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            slug: slug.into(),
            name: None,
        }
    }

    /// Sets the display name.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }
}

/// A person's place in one organization.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct FakeTenantMembership {
    /// The roles the membership holds, as `org_roles`, `/api/memberships`
    /// and the organization API report them. `owner`, `admin` and `member`
    /// are the built-in tiers; `owner` and `admin` may manage the
    /// organization, and only `owner` may delete it or deal in the `owner`
    /// tier. Empty means `["member"]`, since a membership always holds a
    /// role.
    pub roles: Vec<String>,
    /// Permissions held inside this organization only. They end with the
    /// membership.
    pub permissions: Vec<String>,
}

impl FakeTenantMembership {
    /// A `member` holding no permissions of its own.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the roles.
    #[must_use]
    pub fn with_roles(mut self, roles: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.roles = roles.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the permissions held inside the organization.
    #[must_use]
    pub fn with_permissions(
        mut self,
        permissions: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.permissions = permissions.into_iter().map(Into::into).collect();
        self
    }
}

/// Who a resource grant is for.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FakeTenantSubject {
    /// One person.
    User(String),
    /// Every member of an organization.
    Organization(String),
}

impl FakeTenantSubject {
    pub(super) fn kind(&self) -> &'static str {
        match self {
            Self::User(_) => "user",
            Self::Organization(_) => "organization",
        }
    }

    pub(super) fn id(&self) -> &str {
        match self {
            Self::User(id) | Self::Organization(id) => id,
        }
    }
}

/// Permissions on one resource instance, for one subject.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct FakeTenantGrant {
    /// A type registered with
    /// [`register_resource_type`](super::FakeTenant::register_resource_type).
    pub resource_type: String,
    /// Your id for the instance.
    pub resource_id: String,
    /// Who it is for.
    pub subject: FakeTenantSubject,
    /// What the subject may do on that one resource.
    pub permissions: Vec<String>,
    /// The slug of the role it confers, as `GET /api/resource-grants`
    /// reports it. Defaults to a slug built from `permissions`. It changes
    /// only how the grant is listed.
    pub role: Option<String>,
}

impl FakeTenantGrant {
    /// `permissions` on the `resource_type` instance `resource_id` for
    /// `subject`.
    pub fn new(
        resource_type: impl Into<String>,
        resource_id: impl Into<String>,
        subject: FakeTenantSubject,
        permissions: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            resource_type: resource_type.into(),
            resource_id: resource_id.into(),
            subject,
            permissions: permissions.into_iter().map(Into::into).collect(),
            role: None,
        }
    }

    /// Sets the role slug it is listed under.
    #[must_use]
    pub fn with_role(mut self, role: impl Into<String>) -> Self {
        self.role = Some(role.into());
        self
    }
}

/// A tenant-wide role beside the built-in tiers.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct FakeTenantOrganizationRole {
    /// The slug a membership, an invitation or `org_roles` names.
    pub slug: String,
    /// How the role is named to people. Defaults to the slug.
    pub name: Option<String>,
    /// The id `member-roles` lists and `POST …/members/{user}/roles` takes.
    /// Defaults to a new UUID, or the id the slug already has.
    pub id: Option<String>,
    /// What the role confers inside an organization on a member it is
    /// granted to there.
    pub permissions: Vec<String>,
}

impl FakeTenantOrganizationRole {
    /// A role with `slug` conferring `permissions`.
    pub fn new(
        slug: impl Into<String>,
        permissions: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            slug: slug.into(),
            name: None,
            id: None,
            permissions: permissions.into_iter().map(Into::into).collect(),
        }
    }

    /// Sets the display name.
    #[must_use]
    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Sets the id.
    #[must_use]
    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }
}

/// An external account a person can sign in with.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct FakeTenantLinkedAccount {
    /// The provider's key, such as `google`.
    pub provider: String,
    /// How the provider is named to the person. Defaults to the key.
    pub display_name: Option<String>,
    /// The address the provider reported, if any.
    pub email: Option<String>,
}

impl FakeTenantLinkedAccount {
    /// An account at `provider` with no address.
    pub fn new(provider: impl Into<String>) -> Self {
        Self {
            provider: provider.into(),
            display_name: None,
            email: None,
        }
    }

    /// Sets the provider's display name.
    #[must_use]
    pub fn with_display_name(mut self, name: impl Into<String>) -> Self {
        self.display_name = Some(name.into());
        self
    }

    /// Sets the address the provider reported.
    #[must_use]
    pub fn with_email(mut self, email: impl Into<String>) -> Self {
        self.email = Some(email.into());
        self
    }
}

/// How the next sign-in resolves.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct FakeTenantSignIn {
    /// The organization the person picks while signing in; tokens from that
    /// sign-in carry its `org_id`, `org_slug` and `org_roles`. When `None`,
    /// a person in exactly one organization gets that one and a person in
    /// several gets none. An `organization` parameter on the authorization
    /// request, by id or slug, overrides both, and is refused with
    /// `invalid_request` when the person is not a member.
    pub organization_id: Option<String>,
    /// The browser `GET /api/account/sessions` reports for a new session.
    pub user_agent: Option<String>,
    /// The address `GET /api/account/sessions` reports for a new session.
    pub ip_address: Option<String>,
}

impl FakeTenantSignIn {
    /// A sign-in that picks no organization.
    pub fn new() -> Self {
        Self::default()
    }

    /// Picks `organization_id`.
    #[must_use]
    pub fn in_organization(mut self, organization_id: impl Into<String>) -> Self {
        self.organization_id = Some(organization_id.into());
        self
    }

    /// Sets the browser a new session reports.
    #[must_use]
    pub fn with_user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = Some(user_agent.into());
        self
    }

    /// Sets the address a new session reports.
    #[must_use]
    pub fn with_ip_address(mut self, ip_address: impl Into<String>) -> Self {
        self.ip_address = Some(ip_address.into());
        self
    }
}

/// What [`issue_access_token`](super::FakeTenant::issue_access_token) mints
/// a token for.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct FakeTenantTokenRequest {
    /// The registered client the token is issued to.
    pub client_id: String,
    /// The person the token is for.
    pub user_id: String,
    /// The organization it answers for. When `None`, a person in exactly one
    /// organization gets that one and a person in several gets none.
    pub organization_id: Option<String>,
    /// The granted scope. Defaults to `openid`.
    pub scope: Option<String>,
}

impl FakeTenantTokenRequest {
    /// A token for `user_id` issued to `client_id`.
    pub fn new(client_id: impl Into<String>, user_id: impl Into<String>) -> Self {
        Self {
            client_id: client_id.into(),
            user_id: user_id.into(),
            organization_id: None,
            scope: None,
        }
    }

    /// Issues it in `organization_id`.
    #[must_use]
    pub fn in_organization(mut self, organization_id: impl Into<String>) -> Self {
        self.organization_id = Some(organization_id.into());
        self
    }

    /// Sets the granted scope.
    #[must_use]
    pub fn with_scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }
}
