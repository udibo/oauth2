//! The tenant's in-memory model and the questions every route asks of it.

use std::collections::{BTreeSet, HashMap, HashSet};

use indexmap::IndexMap;
use std::time::SystemTime;

use serde_json::{Map, Value, json};

use super::records::{FakeTenantGrant, FakeTenantSignIn, FakeTenantSubject, FakeTenantUser};

pub(super) const BUILT_IN_ROLES: [(&str, &str); 3] =
    [("owner", "Owner"), ("admin", "Admin"), ("member", "Member")];
pub(super) const OWNER: &str = "owner";
pub(super) const MANAGER_ROLES: [&str; 2] = ["owner", "admin"];

/// Where a credential was issued: its organization and login session.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Issuance {
    pub(super) organization_id: Option<String>,
    pub(super) session_id: Option<String>,
}

/// A browser sign-in: who, in which organization, from which session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SignIn {
    pub(super) id: u64,
    pub(super) user_id: String,
    pub(super) issuance: Issuance,
}

#[derive(Clone, Debug, Default)]
pub(super) struct Credential {
    pub(super) issuance: Issuance,
    pub(super) bound_session_id: Option<String>,
    pub(super) refresh_token: Option<String>,
    pub(super) sign_in: Option<u64>,
}

#[derive(Clone, Debug)]
pub(super) struct ChosenSignIn {
    pub(super) user_id: String,
    pub(super) sign_in: FakeTenantSignIn,
}

#[derive(Clone, Debug)]
pub(super) struct DefinedRole {
    pub(super) id: String,
    pub(super) slug: String,
    pub(super) name: String,
    pub(super) permissions: Vec<String>,
}

#[derive(Clone, Debug)]
pub(super) struct AppRoleAssignment {
    pub(super) id: String,
    pub(super) organization_id: String,
    pub(super) user_id: String,
    pub(super) role_id: String,
}

#[derive(Clone, Debug)]
pub(super) struct MembershipGrant {
    pub(super) id: String,
    pub(super) organization_id: String,
    pub(super) user_id: String,
    pub(super) role: String,
    pub(super) invited_by_user_id: Option<String>,
    pub(super) accepted_at: Option<SystemTime>,
    pub(super) return_to: Option<String>,
    pub(super) created_at: SystemTime,
    pub(super) updated_at: SystemTime,
}

#[derive(Clone, Debug)]
pub(super) struct Organization {
    pub(super) id: String,
    pub(super) slug: String,
    pub(super) name: String,
    pub(super) metadata: Map<String, Value>,
    pub(super) created_at: SystemTime,
    pub(super) updated_at: SystemTime,
    pub(super) grants: Vec<MembershipGrant>,
    pub(super) permissions: HashMap<String, Vec<String>>,
}

#[derive(Clone, Debug)]
pub(super) struct Invitation {
    pub(super) id: String,
    pub(super) organization_id: String,
    pub(super) email: String,
    pub(super) role: String,
    pub(super) invited_by_user_id: Option<String>,
    pub(super) expires_at: SystemTime,
    pub(super) accepted_at: Option<SystemTime>,
    pub(super) accepted_by_user_id: Option<String>,
    pub(super) return_to: Option<String>,
    pub(super) created_at: SystemTime,
    pub(super) updated_at: SystemTime,
    pub(super) deleted_at: Option<SystemTime>,
}

impl Invitation {
    pub(super) fn is_open(&self) -> bool {
        self.accepted_at.is_none() && self.deleted_at.is_none()
    }
}

#[derive(Clone, Debug)]
pub(super) struct LoginSession {
    pub(super) id: String,
    pub(super) secret: String,
    pub(super) user_id: String,
    pub(super) created_at: SystemTime,
    pub(super) last_active_at: SystemTime,
    pub(super) ip_address: Option<String>,
    pub(super) user_agent: Option<String>,
}

#[derive(Clone, Debug)]
pub(super) struct LinkedAccount {
    pub(super) id: String,
    pub(super) user_id: String,
    pub(super) provider: String,
    pub(super) display_name: String,
    pub(super) email: Option<String>,
    pub(super) created_at: SystemTime,
}

#[derive(Clone, Debug)]
pub(super) struct ResourceGrant {
    pub(super) id: String,
    pub(super) grant: FakeTenantGrant,
    pub(super) role: String,
    pub(super) role_id: Option<String>,
}

/// Everything the tenant knows. Only ever locked for synchronous work.
#[derive(Debug, Default)]
pub(super) struct State {
    pub(super) users: IndexMap<String, FakeTenantUser>,
    pub(super) user_metadata: HashMap<String, Map<String, Value>>,
    pub(super) organizations: IndexMap<String, Organization>,
    pub(super) defined_roles: IndexMap<String, DefinedRole>,
    pub(super) deregistered_permissions: HashSet<String>,
    pub(super) app_roles: Vec<AppRoleAssignment>,
    pub(super) invitations: IndexMap<String, Invitation>,
    pub(super) resource_types: HashSet<String>,
    pub(super) grants: Vec<ResourceGrant>,
    pub(super) resource_role_ids: HashMap<String, String>,
    pub(super) login_sessions: IndexMap<String, LoginSession>,
    pub(super) linked_accounts: IndexMap<String, LinkedAccount>,
    pub(super) credentials: HashMap<String, Credential>,
    pub(super) redirect_origins: HashSet<String>,
    pub(super) confidential_clients: HashSet<String>,
    pub(super) signed_in: Option<ChosenSignIn>,
    pub(super) sign_ins: HashMap<u64, SignIn>,
    pub(super) next_sign_in: u64,
    pub(super) sign_in_of_code: HashMap<String, u64>,
    pub(super) sign_in_of_refresh_token: HashMap<String, u64>,
}

impl State {
    pub(super) fn accepted_roles(
        &self,
        organization_id: Option<&str>,
        user_id: &str,
    ) -> Vec<String> {
        organization_id
            .and_then(|id| self.organizations.get(id))
            .map(|organization| {
                organization
                    .grants
                    .iter()
                    .filter(|grant| grant.user_id == user_id && grant.accepted_at.is_some())
                    .map(|grant| grant.role.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(super) fn is_member(&self, organization_id: Option<&str>, user_id: &str) -> bool {
        !self.accepted_roles(organization_id, user_id).is_empty()
    }

    pub(super) fn holds_any(&self, organization_id: &str, user_id: &str, roles: &[&str]) -> bool {
        self.accepted_roles(Some(organization_id), user_id)
            .iter()
            .any(|role| roles.contains(&role.as_str()))
    }

    pub(super) fn defined_role_by_id(&self, role_id: &str) -> Option<&DefinedRole> {
        self.defined_roles.values().find(|role| role.id == role_id)
    }

    pub(super) fn app_roles_held<'a>(
        &'a self,
        organization_id: &'a str,
        user_id: &'a str,
    ) -> impl Iterator<Item = &'a AppRoleAssignment> + 'a {
        self.app_roles.iter().filter(move |assignment| {
            assignment.organization_id == organization_id && assignment.user_id == user_id
        })
    }

    pub(super) fn registered(&self, key: &str) -> bool {
        !self.deregistered_permissions.contains(key)
    }

    /// Permissions held tenant-wide plus, for a member, inside
    /// `organization_id`, in first-seen order.
    pub(super) fn permissions_in(
        &self,
        user_id: &str,
        organization_id: Option<&str>,
    ) -> Vec<String> {
        let mut held: Vec<String> = Vec::new();
        let mut add = |key: &String| {
            if self.registered(key) && !held.contains(key) {
                held.push(key.clone());
            }
        };
        if let Some(user) = self.users.get(user_id) {
            user.permissions.iter().for_each(&mut add);
        }
        if let Some(organization_id) =
            organization_id.filter(|id| self.is_member(Some(id), user_id))
        {
            if let Some(organization) = self.organizations.get(organization_id) {
                organization
                    .permissions
                    .get(user_id)
                    .into_iter()
                    .flatten()
                    .for_each(&mut add);
            }
            for assignment in self.app_roles_held(organization_id, user_id) {
                if let Some(role) = self.defined_role_by_id(&assignment.role_id) {
                    role.permissions.iter().for_each(&mut add);
                }
            }
        }
        held
    }

    pub(super) fn organization_claims(
        &self,
        user_id: &str,
        organization_id: Option<&str>,
    ) -> Map<String, Value> {
        let mut claims = Map::new();
        let Some(organization_id) = organization_id.filter(|id| self.is_member(Some(id), user_id))
        else {
            return claims;
        };
        let Some(organization) = self.organizations.get(organization_id) else {
            return claims;
        };
        claims.insert("org_id".to_owned(), json!(organization_id));
        claims.insert("org_slug".to_owned(), json!(organization.slug));
        claims.insert(
            "org_roles".to_owned(),
            json!(self.accepted_roles(Some(organization_id), user_id)),
        );
        claims
    }

    pub(super) fn authorization_claims(
        &self,
        user_id: &str,
        organization_id: Option<&str>,
    ) -> Map<String, Value> {
        let mut claims = self.organization_claims(user_id, organization_id);
        let organization_id = claims
            .get("org_id")
            .and_then(Value::as_str)
            .map(str::to_owned);
        claims.insert(
            "permissions".to_owned(),
            json!(self.permissions_in(user_id, organization_id.as_deref())),
        );
        claims
    }

    pub(super) fn resource_permissions(&self, user_id: &str, kind: &str, id: &str) -> Vec<String> {
        let mut held = self.permissions_in(user_id, None);
        for entry in &self.grants {
            let grant = &entry.grant;
            if grant.resource_type != kind || grant.resource_id != id {
                continue;
            }
            let admits = match &grant.subject {
                FakeTenantSubject::User(subject) => subject == user_id,
                FakeTenantSubject::Organization(organization) => {
                    self.is_member(Some(organization), user_id)
                }
            };
            if admits {
                for key in &grant.permissions {
                    if self.registered(key) && !held.contains(key) {
                        held.push(key.clone());
                    }
                }
            }
        }
        held
    }

    pub(super) fn sole_organization_of(&self, user_id: &str) -> Option<String> {
        let mut joined = self
            .organizations
            .values()
            .filter(|organization| self.is_member(Some(&organization.id), user_id));
        match (joined.next(), joined.next()) {
            (Some(only), None) => Some(only.id.clone()),
            _ => None,
        }
    }

    pub(super) fn organization_by_id_or_slug(&self, requested: &str) -> Option<&Organization> {
        self.organizations
            .get(requested)
            .or_else(|| self.organizations.values().find(|o| o.slug == requested))
    }

    pub(super) fn role_vocabulary(&self) -> Vec<(Option<String>, String, String)> {
        let mut roles: Vec<(Option<String>, String, String)> = BUILT_IN_ROLES
            .iter()
            .map(|(slug, name)| (None, (*slug).to_owned(), (*name).to_owned()))
            .collect();
        roles.extend(
            self.defined_roles
                .values()
                .map(|role| (Some(role.id.clone()), role.slug.clone(), role.name.clone())),
        );
        roles
    }

    pub(super) fn role_name(&self, slug: &str) -> String {
        self.role_vocabulary()
            .into_iter()
            .find(|(_, role, _)| role == slug)
            .map_or_else(|| slug.to_owned(), |(_, _, name)| name)
    }

    pub(super) fn user_by_email(&self, email: &str) -> Option<&FakeTenantUser> {
        self.users
            .values()
            .find(|user| user.email.as_deref().map(str::to_lowercase).as_deref() == Some(email))
    }

    pub(super) fn end_app_roles(&mut self, organization_id: &str, user_id: Option<&str>) {
        self.app_roles.retain(|assignment| {
            assignment.organization_id != organization_id
                || user_id.is_some_and(|user_id| assignment.user_id != user_id)
        });
    }

    pub(super) fn end_membership_standing(
        &mut self,
        organization_id: &str,
        user_id: &str,
        now: SystemTime,
    ) {
        self.end_app_roles(organization_id, Some(user_id));
        if let Some(organization) = self.organizations.get_mut(organization_id) {
            organization.permissions.remove(user_id);
            organization
                .grants
                .retain(|grant| grant.user_id != user_id || grant.accepted_at.is_some());
        }
        let Some(email) = self
            .users
            .get(user_id)
            .and_then(|user| user.email.as_deref())
            .map(str::to_lowercase)
        else {
            return;
        };
        for invitation in self.invitations.values_mut() {
            if invitation.organization_id == organization_id
                && invitation.email == email
                && invitation.is_open()
            {
                invitation.deleted_at = Some(now);
                invitation.updated_at = now;
            }
        }
    }

    pub(super) fn pending_grants_of(&self, user_id: &str) -> Vec<MembershipGrant> {
        self.organizations
            .values()
            .flat_map(|organization| organization.grants.iter())
            .filter(|grant| grant.user_id == user_id && grant.accepted_at.is_none())
            .cloned()
            .collect()
    }

    pub(super) fn linked_accounts_of(&self, user_id: &str) -> Vec<&LinkedAccount> {
        self.linked_accounts
            .values()
            .filter(|account| account.user_id == user_id)
            .collect()
    }

    pub(super) fn continued_session(&self, secret: Option<&str>, user_id: &str) -> Option<String> {
        let secret = secret?;
        self.login_sessions
            .values()
            .find(|session| session.secret == secret && session.user_id == user_id)
            .map(|session| session.id.clone())
    }

    pub(super) fn new_sign_in(&mut self, user_id: String, issuance: Issuance) -> u64 {
        self.next_sign_in += 1;
        let id = self.next_sign_in;
        self.sign_ins.insert(
            id,
            SignIn {
                id,
                user_id,
                issuance,
            },
        );
        id
    }
}

/// The slug a resource grant is listed under when it names no role.
pub(super) fn role_slug_of(permissions: &[String]) -> String {
    let parts: Vec<String> = permissions
        .iter()
        .map(|permission| {
            let lowered = permission.to_lowercase();
            let mut slug = String::new();
            let mut gap = false;
            for character in lowered.chars() {
                if character.is_ascii_lowercase() || character.is_ascii_digit() {
                    if gap && !slug.is_empty() {
                        slug.push('-');
                    }
                    gap = false;
                    slug.push(character);
                } else {
                    gap = true;
                }
            }
            slug
        })
        .filter(|slug| !slug.is_empty())
        .collect();
    if parts.is_empty() {
        "grant".to_owned()
    } else {
        parts.join("-")
    }
}

pub(super) fn is_built_in_role(slug: &str) -> bool {
    BUILT_IN_ROLES.iter().any(|(role, _)| *role == slug)
}

/// Keeps the order of first appearance while dropping duplicates.
pub(super) fn unique(values: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    values
        .iter()
        .filter(|value| seen.insert(value.as_str()))
        .cloned()
        .collect()
}
