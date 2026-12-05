use indexmap::IndexSet;
use serde_json::{Map, Value};

use crate::scope::Scope;

/// The active organization a credential was issued in: the one organization
/// whose roles and permissions it carries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrganizationContext {
    /// The organization's id, the `org_id` claim.
    pub id: String,
    /// The organization's handle, the `org_slug` claim, when issued. A slug can
    /// be renamed or reused; store the id.
    pub slug: Option<String>,
    /// The subject's roles in this organization, the `org_roles` claim.
    pub roles: IndexSet<String>,
}

/// Names one organization: [`Id`](Self::Id) matches only the `org_id` claim and
/// [`Slug`](Self::Slug) only the `org_slug` claim. The two never mix, so a slug
/// that spells another organization's id cannot pass an id check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OrganizationMatch {
    /// An organization id.
    Id(String),
    /// An organization slug.
    Slug(String),
}

/// The organization condition of [`RequireConditions`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OrganizationRequirement {
    /// Any active organization.
    Any,
    /// The named organization.
    Is(OrganizationMatch),
}

/// Conditions for [`Authorization::unmet`] and the resource servers'
/// `require` middleware. Every condition must hold, and each list means all of
/// its entries. Any-of checks are deliberately not expressible here; branch on
/// the [`Authorization`] in a handler instead.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct RequireConditions {
    /// The scope the client must have been granted, parsed once when the
    /// conditions are built. [`Authorization::unmet`] ignores it: the
    /// resource server asserts scope itself, with its scope predicate, so
    /// its `insufficient_scope` challenge stays the same.
    pub scope: Option<Scope>,
    /// Permissions the subject must hold ([`Authorization::can`]).
    pub permission: Vec<String>,
    /// Issuer-wide roles the subject must hold ([`Authorization::has_role`]).
    pub role: Vec<String>,
    /// Roles the subject must hold in the active organization
    /// ([`Authorization::has_org_role`]).
    pub org_role: Vec<String>,
    /// The organization the credential must be issued in
    /// ([`Authorization::in_organization`]).
    pub organization: Option<OrganizationRequirement>,
}

/// The first condition of a [`RequireConditions`] an authorization does not
/// meet, with what it asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthorizationFailure {
    /// The organization condition.
    Organization(OrganizationRequirement),
    /// An issuer-wide role.
    Role(String),
    /// A role in the active organization.
    OrgRole(String),
    /// A permission.
    Permission(String),
}

/// What a verified credential authorizes, as one checkable value: `scope` for
/// what the client was delegated, permissions and roles for what the person
/// holds, and the active organization.
///
/// Build one with [`authorization_from_claims`], or with [`Authorization::new`]
/// when your claims use other names. Predicates return booleans and never
/// fail; turning a failed check into a response is the resource server's job.
///
/// # Example
///
/// ```
/// use serde_json::json;
/// use udibo_oauth2::models::{authorization_from_claims, OrganizationMatch};
/// use udibo_oauth2::scope::Scope;
///
/// let claims = json!({
///     "roles": ["editor"],
///     "permissions": ["posts:write"],
///     "org_id": "org-1",
///     "org_slug": "acme",
///     "org_roles": ["admin"],
/// });
/// let authorization = authorization_from_claims(claims.as_object(), None);
/// assert!(authorization.can("posts:write"));
/// assert!(authorization.in_organization(Some(&OrganizationMatch::Id("org-1".into()))));
/// assert!(authorization.in_organization(Some(&OrganizationMatch::Slug("acme".into()))));
/// assert!(!authorization.in_organization(Some(&OrganizationMatch::Id("acme".into()))));
/// assert!(!authorization.has_role("admin")); // an organization role
/// ```
#[derive(Clone, Debug, PartialEq)]
pub struct Authorization {
    scope: Option<Scope>,
    roles: IndexSet<String>,
    permissions: IndexSet<String>,
    organization: Option<OrganizationContext>,
}

impl Default for Authorization {
    fn default() -> Self {
        Self {
            scope: None,
            roles: IndexSet::new(),
            permissions: IndexSet::new(),
            organization: None,
        }
    }
}

impl Authorization {
    /// An authorization from already-parsed parts.
    pub fn new(
        scope: Option<Scope>,
        roles: impl IntoIterator<Item = String>,
        permissions: impl IntoIterator<Item = String>,
        organization: Option<OrganizationContext>,
    ) -> Self {
        Self {
            scope,
            roles: roles.into_iter().collect(),
            permissions: permissions.into_iter().collect(),
            organization,
        }
    }

    /// The scope granted to the client, when known.
    pub fn scope(&self) -> Option<&Scope> {
        self.scope.as_ref()
    }

    /// The issuer-wide roles the subject holds, in claim order.
    pub fn roles(&self) -> &IndexSet<String> {
        &self.roles
    }

    /// The permissions the subject holds, in claim order.
    pub fn permissions(&self) -> &IndexSet<String> {
        &self.permissions
    }

    /// The active organization, when the credential names one.
    pub fn organization(&self) -> Option<&OrganizationContext> {
        self.organization.as_ref()
    }

    /// Whether the client was granted every token of the space-delimited
    /// `scope`: the delegation check, distinct from what the person may do.
    /// `false` when the granted scope is unknown or `scope` does not parse.
    ///
    /// This is literal containment. It does not apply a resource server's
    /// scope predicate: on a server built `with_scope_predicate`, a handler
    /// asks the server's `has_scope` instead, so it gets the answer the
    /// server's own check gave.
    pub fn has_scope(&self, scope: &str) -> bool {
        let Some(granted) = &self.scope else {
            return false;
        };
        scope
            .parse::<Scope>()
            .is_ok_and(|wanted| granted.contains_all(&wanted))
    }

    /// Whether the subject holds `permission`. Prefer it to role checks: a
    /// permission is the contract, role names are presentation.
    pub fn can(&self, permission: &str) -> bool {
        self.permissions.contains(permission)
    }

    /// Whether the subject holds the issuer-wide role `role`.
    pub fn has_role(&self, role: &str) -> bool {
        self.roles.contains(role)
    }

    /// Whether the subject holds `role` in the active organization.
    pub fn has_org_role(&self, role: &str) -> bool {
        self.organization
            .as_ref()
            .is_some_and(|organization| organization.roles.contains(role))
    }

    /// Whether the credential was issued in an active organization: any one
    /// for `None`, or the one `organization` names.
    pub fn in_organization(&self, organization: Option<&OrganizationMatch>) -> bool {
        let Some(active) = &self.organization else {
            return false;
        };
        match organization {
            None => true,
            Some(OrganizationMatch::Id(id)) => &active.id == id,
            Some(OrganizationMatch::Slug(slug)) => active.slug.as_ref() == Some(slug),
        }
    }

    /// The first condition this authorization does not meet, or `None` when
    /// all hold. Checked in order: organization, role, organization role,
    /// permission. Scope conditions are ignored.
    pub fn unmet(&self, conditions: &RequireConditions) -> Option<AuthorizationFailure> {
        if let Some(requirement) = &conditions.organization {
            let wanted = match requirement {
                OrganizationRequirement::Any => None,
                OrganizationRequirement::Is(organization) => Some(organization),
            };
            if !self.in_organization(wanted) {
                return Some(AuthorizationFailure::Organization(requirement.clone()));
            }
        }
        if let Some(role) = conditions.role.iter().find(|role| !self.has_role(role)) {
            return Some(AuthorizationFailure::Role(role.clone()));
        }
        if let Some(role) = conditions
            .org_role
            .iter()
            .find(|role| !self.has_org_role(role))
        {
            return Some(AuthorizationFailure::OrgRole(role.clone()));
        }
        conditions
            .permission
            .iter()
            .find(|permission| !self.can(permission))
            .map(|permission| AuthorizationFailure::Permission(permission.clone()))
    }
}

fn strings_of(value: Option<&Value>) -> impl Iterator<Item = String> + '_ {
    value
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
}

/// Builds an [`Authorization`] from a credential's verified claims: an RFC
/// 9068 access token's payload, an RFC 7662 introspection response or an ID
/// token's claims.
///
/// Reads `roles`, `permissions`, `org_id`, `org_slug` and `org_roles`. A
/// malformed claim counts as absent, since claim shapes vary by issuer, and
/// there is no active organization unless `org_id` is a string. The claims
/// are trusted: verify them first. `scope` comes separately because an access
/// token's scope arrives already parsed and ID tokens carry none.
pub fn authorization_from_claims(
    claims: Option<&Map<String, Value>>,
    scope: Option<Scope>,
) -> Authorization {
    let claim = |name: &str| claims.and_then(|claims| claims.get(name));
    let organization = claim("org_id")
        .and_then(Value::as_str)
        .map(|id| OrganizationContext {
            id: id.to_owned(),
            slug: claim("org_slug").and_then(Value::as_str).map(str::to_owned),
            roles: strings_of(claim("org_roles")).collect(),
        });
    Authorization::new(
        scope,
        strings_of(claim("roles")),
        strings_of(claim("permissions")),
        organization,
    )
}

#[cfg(test)]
mod tests;
