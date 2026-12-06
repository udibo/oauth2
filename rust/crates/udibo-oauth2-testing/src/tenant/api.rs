//! The tenant's own API: memberships, permission checks, organizations,
//! the account, and resource grants.

#![allow(
    clippy::result_large_err,
    reason = "a refusal is the response itself, returned at once"
)]

use std::time::{Duration, SystemTime};

use http::Method;
use serde_json::{Map, Value, json};
use udibo_oauth2::url::{SafeReturnToOptions, safe_return_to};
use udibo_oauth2::{Request, Response};

use super::Inner;
use super::protocol::{Caller, ORGANIZATIONS_READ};
use super::records::{FakeTenantMachinePermission, FakeTenantSubject};
use super::state::{
    Invitation, MANAGER_ROLES, MembershipGrant, OWNER, Organization, ResourceGrant, State,
    is_built_in_role,
};
use super::util::{
    created, extension, has_control_character, invalid, is_email, is_empty_body, iso, iso_or_null,
    js_length, json_body, metadata_problem, name_problem, no_content, no_store, not_found, ok,
    page, problem, problem_reason, problem_with, query, query_get, slug_problem, uuid,
};

const MAX_PERMISSIONS: usize = 50;
const MAX_REGISTERED_PERMISSIONS: usize = 500;
const MAX_BATCH_IDS: usize = 100;
const INVITATION_LIFETIME: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const RETURN_TO_MAX_LENGTH: usize = 2048;
const RESOURCE_TYPE_MAX_LENGTH: usize = 64;
const RESOURCE_ID_MAX_LENGTH: usize = 255;
const BUILT_IN_APP_ROLES: [&str; 4] = ["owner", "admin", "support", "member"];
const ORGANIZATION_NOT_FOUND: &str = "Organization not found";
const MEMBER_NOT_FOUND: &str = "organization member not found";

/// Adds a membership grant to `organization` and returns it.
pub(super) fn push_grant(
    organization: &mut Organization,
    user_id: &str,
    role: &str,
    invited_by_user_id: Option<String>,
    accepted_at: Option<SystemTime>,
    return_to: Option<String>,
    now: SystemTime,
) -> MembershipGrant {
    let grant = MembershipGrant {
        id: uuid(),
        organization_id: organization.id.clone(),
        user_id: user_id.to_owned(),
        role: role.to_owned(),
        invited_by_user_id,
        accepted_at,
        return_to,
        created_at: now,
        updated_at: now,
    };
    organization.grants.push(grant.clone());
    grant
}

fn as_permissions(value: Option<&Value>) -> Option<Vec<String>> {
    let list: Vec<&Value> = match value? {
        Value::String(_) => vec![value?],
        Value::Array(list) => list.iter().collect(),
        _ => return None,
    };
    if list.is_empty() || list.len() > MAX_PERMISSIONS {
        return None;
    }
    list.into_iter()
        .map(|entry| {
            entry
                .as_str()
                .filter(|entry| !entry.is_empty())
                .map(str::to_owned)
        })
        .collect()
}

fn answer(asked: &[String], held: &[String]) -> Value {
    Value::Object(
        asked
            .iter()
            .map(|permission| (permission.clone(), json!(held.contains(permission))))
            .collect(),
    )
}

fn organization_json(organization: &Organization) -> Value {
    json!({
        "id": organization.id,
        "name": organization.name,
        "slug": organization.slug,
        "metadata": organization.metadata,
        "createdAt": iso(organization.created_at),
        "updatedAt": iso(organization.updated_at),
        "deletedAt": null,
    })
}

fn grant_json(grant: &MembershipGrant) -> Value {
    json!({
        "id": grant.id,
        "organizationId": grant.organization_id,
        "role": grant.role,
        "userId": grant.user_id,
        "invitedByUserId": grant.invited_by_user_id,
        "acceptedAt": iso_or_null(grant.accepted_at),
        "returnTo": grant.return_to,
        "createdAt": iso(grant.created_at),
        "updatedAt": iso(grant.updated_at),
        "deletedAt": null,
    })
}

fn invitation_json(invitation: &Invitation) -> Value {
    json!({
        "id": invitation.id,
        "organizationId": invitation.organization_id,
        "email": invitation.email,
        "role": invitation.role,
        "invitedByUserId": invitation.invited_by_user_id,
        "expiresAt": iso(invitation.expires_at),
        "acceptedAt": iso_or_null(invitation.accepted_at),
        "acceptedByUserId": invitation.accepted_by_user_id,
        "returnTo": invitation.return_to,
        "createdAt": iso(invitation.created_at),
        "updatedAt": iso(invitation.updated_at),
        "deletedAt": iso_or_null(invitation.deleted_at),
    })
}

fn role_vocabulary_json(state: &State, keep: impl Fn(Option<&str>) -> bool) -> Value {
    Value::Array(
        state
            .role_vocabulary()
            .into_iter()
            .filter(|(id, _, _)| keep(id.as_deref()))
            .map(|(id, slug, name)| match id {
                Some(id) => json!({ "id": id, "slug": slug, "name": name }),
                None => json!({ "slug": slug, "name": name }),
            })
            .collect(),
    )
}

fn slug_taken() -> Response {
    problem_with(
        409,
        "An organization with this slug already exists",
        extension("constraint", json!("organizations_tenant_slug_unique")),
    )
}

fn readable<'a>(state: &'a State, caller: &Caller, id: &str) -> Result<&'a Organization, Response> {
    state
        .organizations
        .get(id)
        .filter(|organization| state.is_member(Some(&organization.id), &caller.user.id))
        .ok_or_else(|| problem(404, ORGANIZATION_NOT_FOUND))
}

fn managed(state: &State, caller: &Caller, id: &str) -> Result<(), Response> {
    if state.organizations.contains_key(id) && state.holds_any(id, &caller.user.id, &MANAGER_ROLES)
    {
        Ok(())
    } else {
        Err(problem(404, ORGANIZATION_NOT_FOUND))
    }
}

fn owner_tier_refusal(
    state: &State,
    organization_id: &str,
    caller: &Caller,
    role: &str,
) -> Option<Response> {
    (role == OWNER && !state.holds_any(organization_id, &caller.user.id, &[OWNER])).then(|| {
        problem(
            403,
            "Only an owner of this organization can offer or revoke its owner role.",
        )
    })
}

/// Accepts the `role` grant `user_id` holds in `organization_id`, adding it
/// when absent.
fn grant_accepted(
    state: &mut State,
    organization_id: &str,
    user_id: &str,
    role: &str,
    invited_by_user_id: Option<String>,
    now: SystemTime,
) -> Option<MembershipGrant> {
    let organization = state.organizations.get_mut(organization_id)?;
    if let Some(existing) = organization
        .grants
        .iter_mut()
        .find(|grant| grant.user_id == user_id && grant.role == role)
    {
        if existing.accepted_at.is_none() {
            existing.accepted_at = Some(now);
            existing.updated_at = now;
            existing.return_to = None;
        }
        return Some(existing.clone());
    }
    Some(push_grant(
        organization,
        user_id,
        role,
        invited_by_user_id,
        Some(now),
        None,
        now,
    ))
}

fn decode_segment(segment: &str) -> Option<String> {
    let bytes = segment.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        if byte == b'%' {
            let hex = segment.get(index + 1..index + 3)?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            index += 3;
        } else {
            out.push(byte);
            index += 1;
        }
    }
    String::from_utf8(out).ok()
}

impl Inner {
    fn resolve_return_to(&self, value: &str) -> Option<String> {
        if js_length(value) > RETURN_TO_MAX_LENGTH || has_control_character(value) {
            return None;
        }
        if value.starts_with('/') {
            let options = SafeReturnToOptions::default();
            let path = safe_return_to(Some(value), "", &options);
            return (!path.is_empty()).then(|| path.to_owned());
        }
        let url = url::Url::parse(value).ok()?;
        let origin = url.origin().ascii_serialization();
        (matches!(url.scheme(), "https" | "http")
            && self.shared.state().redirect_origins.contains(&origin))
        .then(|| url.to_string())
    }

    /// Routes `/api/…`.
    pub(super) async fn api(&self, request: &Request) -> Response {
        let path = request.uri().path();
        let raw: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        let Some(segments) = raw
            .iter()
            .map(|segment| decode_segment(segment))
            .collect::<Option<Vec<String>>>()
        else {
            return not_found();
        };
        let parts: Vec<&str> = segments.iter().map(String::as_str).collect();
        let method = request.method().clone();
        match (method, parts.as_slice()) {
            (Method::GET, ["api", "memberships"]) => self.memberships(request).await,
            (Method::POST, ["api", "check"]) => self.check(request).await,
            (Method::POST, ["api", "check", "batch"]) => self.check_batch(request).await,
            (Method::GET, ["api", "resource-grants"]) => {
                no_store(self.resource_grants(request).await)
            }
            (method, ["api", "organizations", rest @ ..]) => {
                let caller = match self.caller(request, Map::new()).await {
                    Ok(caller) => caller,
                    Err(refusal) => return no_store(refusal),
                };
                no_store(self.organizations(&caller, request, &method, rest))
            }
            (method, ["api", "account", rest @ ..]) => {
                let caller = match self.person(request).await {
                    Ok(caller) => caller,
                    Err(refusal) => return no_store(refusal),
                };
                no_store(self.account(&caller, request, &method, rest).await)
            }
            _ => not_found(),
        }
    }

    async fn memberships(&self, request: &Request) -> Response {
        let caller = match self.person(request).await {
            Ok(caller) => caller,
            Err(refusal) => return refusal,
        };
        let state = self.shared.state();
        let memberships: Vec<Value> = state
            .organizations
            .values()
            .filter(|organization| state.is_member(Some(&organization.id), &caller.user.id))
            .map(|organization| {
                json!({
                    "org_id": organization.id,
                    "org_slug": organization.slug,
                    "name": organization.name,
                    "roles": state.accepted_roles(Some(&organization.id), &caller.user.id),
                })
            })
            .collect();
        ok(&json!({ "memberships": memberships, "cursor": null }))
    }

    async fn check(&self, request: &Request) -> Response {
        let caller = match self.person(request).await {
            Ok(caller) => caller,
            Err(refusal) => return refusal,
        };
        let body = json_body(request.body()).unwrap_or(Value::Null);
        let Some(asked) = as_permissions(body.get("permissions")) else {
            return problem(400, "permissions is invalid");
        };
        let state = self.shared.state();
        let user_id = &caller.user.id;
        let Some(resource) = body.get("resource") else {
            let scope = caller.organization_id.as_deref();
            return ok(&json!({
                "subject": user_id,
                "resource": scope.map(|id| json!({ "type": "organization", "id": id })),
                "results": answer(&asked, &state.permissions_in(user_id, scope)),
            }));
        };
        let (Some(kind), Some(id)) = (
            resource.get("type").and_then(Value::as_str),
            resource.get("id").and_then(Value::as_str),
        ) else {
            return problem(400, "resource is invalid");
        };
        if kind == "organization" {
            if !state.organizations.contains_key(id) {
                return problem(404, ORGANIZATION_NOT_FOUND);
            }
            return ok(&json!({
                "subject": user_id,
                "resource": { "type": "organization", "id": id },
                "results": answer(&asked, &state.permissions_in(user_id, Some(id))),
            }));
        }
        if !state.resource_types.contains(kind) {
            return problem(400, &format!("resource.type \"{kind}\" is not registered"));
        }
        ok(&json!({
            "subject": user_id,
            "resource": { "type": kind, "id": id },
            "results": answer(&asked, &state.resource_permissions(user_id, kind, id)),
        }))
    }

    async fn check_batch(&self, request: &Request) -> Response {
        let caller = match self.person(request).await {
            Ok(caller) => caller,
            Err(refusal) => return refusal,
        };
        let body = json_body(request.body()).unwrap_or(Value::Null);
        let Some(asked) = as_permissions(body.get("permissions")) else {
            return problem(400, "permissions is invalid");
        };
        let resource = body.get("resource");
        let kind = resource
            .and_then(|resource| resource.get("type"))
            .and_then(Value::as_str);
        let ids: Option<Vec<String>> = resource
            .and_then(|resource| resource.get("ids"))
            .and_then(Value::as_array)
            .filter(|ids| !ids.is_empty() && ids.len() <= MAX_BATCH_IDS)
            .and_then(|ids| {
                ids.iter()
                    .map(|id| id.as_str().filter(|id| !id.is_empty()).map(str::to_owned))
                    .collect()
            });
        let (Some(kind), Some(ids)) = (kind, ids) else {
            return problem(400, "resource is invalid");
        };
        let state = self.shared.state();
        if !state.resource_types.contains(kind) {
            return problem(400, &format!("resource.type \"{kind}\" is not registered"));
        }
        let results: Map<String, Value> = ids
            .iter()
            .map(|id| {
                (
                    id.clone(),
                    answer(
                        &asked,
                        &state.resource_permissions(&caller.user.id, kind, id),
                    ),
                )
            })
            .collect();
        ok(&json!({ "subject": caller.user.id, "resource": { "type": kind }, "results": results }))
    }

    async fn resource_grants(&self, request: &Request) -> Response {
        let caller = match self.machine_caller(request).await {
            Ok(caller) => caller,
            Err(refusal) => return refusal,
        };
        if !caller
            .scopes
            .iter()
            .any(|scope| scope == ORGANIZATIONS_READ)
            || !caller
                .client
                .machine_permissions
                .contains(&FakeTenantMachinePermission::ResourceGrantsRead)
        {
            return not_found();
        }
        let params = query(request.uri());
        let kind = query_get(&params, "type").filter(|kind| !kind.is_empty());
        let id = query_get(&params, "id").filter(|id| !id.is_empty());
        let (Some(kind), Some(id)) = (kind, id) else {
            return invalid(
                "resource",
                "Pass the resource as `type` and `id` query parameters.",
            );
        };
        if js_length(kind) > RESOURCE_TYPE_MAX_LENGTH
            || js_length(id) > RESOURCE_ID_MAX_LENGTH
            || id.chars().any(|c| c.is_ascii_control())
        {
            return invalid(
                "resource",
                "Pass the resource as `type` and `id` query parameters.",
            );
        }
        let state = self.shared.state();
        if !state.resource_types.contains(kind) {
            return invalid(
                "type",
                &format!("No resource type \"{kind}\" is registered for this tenant."),
            );
        }
        let mut grants: Vec<Value> = state
            .grants
            .iter()
            .filter(|entry| entry.grant.resource_type == kind && entry.grant.resource_id == id)
            .map(|entry| resource_grant_json(&state, entry))
            .collect();
        grants.sort_by(|a, b| {
            let name = |value: &Value| {
                value
                    .get("roleName")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_lowercase()
            };
            name(a).cmp(&name(b))
        });
        ok(&json!({ "resource": { "type": kind, "id": id }, "grants": grants }))
    }

    fn organizations(
        &self,
        caller: &Caller,
        request: &Request,
        method: &Method,
        rest: &[&str],
    ) -> Response {
        let params = query(request.uri());
        let body = || json_body(request.body());
        match (method, rest) {
            (&Method::GET, []) => {
                let state = self.shared.state();
                let rows = state
                    .organizations
                    .values()
                    .filter(|organization| state.is_member(Some(&organization.id), &caller.user.id))
                    .map(organization_json)
                    .collect();
                ok(&page(rows, &params))
            }
            (&Method::POST, []) => self.create_organization(caller, body()),
            (&Method::GET, ["offers"]) => self.list_offers(caller),
            (&Method::POST, ["offers", offer_id, "accept"]) => self.accept_offer(caller, offer_id),
            (&Method::GET, [id]) => {
                let state = self.shared.state();
                match readable(&state, caller, id) {
                    Ok(organization) => ok(&organization_json(organization)),
                    Err(refusal) => refusal,
                }
            }
            (&Method::PATCH, [id]) => self.patch_organization(caller, id, body()),
            (&Method::DELETE, [id]) => self.delete_organization(caller, id),
            (&Method::GET, [id, "members"]) => self.list_members(caller, id, &params),
            (&Method::GET, [id, "member-roles"]) => self.list_member_roles(caller, id, &params),
            (&Method::GET, [id, "members", user_id, "roles"]) => {
                self.list_member_app_roles(caller, id, user_id)
            }
            (&Method::POST, [id, "members", user_id, "roles"]) => {
                self.grant_member_app_role(caller, id, user_id, body())
            }
            (&Method::DELETE, [id, "members", user_id, "roles", role_id]) => {
                self.revoke_member_app_role(caller, id, user_id, role_id)
            }
            (&Method::DELETE, [id, "members", user_id, role]) => {
                self.revoke_membership(caller, id, user_id, role)
            }
            (&Method::POST, [id, "invitations"]) => self.invite(caller, id, body()),
            (&Method::GET, [id, "invitations"]) => self.list_invitations(caller, id, &params),
            (&Method::DELETE, [id, "invitations", invitation_id]) => {
                self.withdraw_invitation(caller, id, invitation_id)
            }
            _ => not_found(),
        }
    }

    fn create_organization(&self, caller: &Caller, body: Option<Value>) -> Response {
        let Some(Value::Object(body)) = body else {
            return problem(400, "Invalid organization");
        };
        if let Some(refusal) = name_problem(body.get("name")) {
            return invalid("name", refusal);
        }
        if let Some(refusal) = slug_problem(body.get("slug")) {
            return invalid("slug", refusal);
        }
        if let Some(refusal) = body.get("metadata").and_then(metadata_problem) {
            return invalid("metadata", &refusal);
        }
        let slug = body
            .get("slug")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let now = self.shared.now();
        let mut state = self.shared.state();
        if state
            .organizations
            .values()
            .any(|organization| organization.slug == slug)
        {
            return slug_taken();
        }
        let organization = Organization {
            id: uuid(),
            slug,
            name: body
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            metadata: body
                .get("metadata")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default(),
            created_at: now,
            updated_at: now,
            grants: Vec::new(),
            permissions: std::collections::HashMap::new(),
        };
        let id = organization.id.clone();
        state.organizations.insert(id.clone(), organization);
        grant_accepted(&mut state, &id, &caller.user.id, OWNER, None, now);
        match state.organizations.get(&id) {
            Some(organization) => created(&organization_json(organization)),
            None => not_found(),
        }
    }

    fn patch_organization(&self, caller: &Caller, id: &str, body: Option<Value>) -> Response {
        let now = self.shared.now();
        let mut state = self.shared.state();
        if let Err(refusal) = managed(&state, caller, id) {
            return refusal;
        }
        let Some(Value::Object(body)) = body else {
            return problem(400, "Invalid organization");
        };
        if body.contains_key("name")
            && let Some(refusal) = name_problem(body.get("name"))
        {
            return invalid("name", refusal);
        }
        if let Some(slug) = body.get("slug") {
            if let Some(refusal) = slug_problem(Some(slug)) {
                return invalid("slug", refusal);
            }
            if state.organizations.values().any(|organization| {
                Some(organization.slug.as_str()) == slug.as_str() && organization.id != id
            }) {
                return slug_taken();
            }
        }
        if let Some(refusal) = body.get("metadata").and_then(metadata_problem) {
            return invalid("metadata", &refusal);
        }
        let Some(organization) = state.organizations.get_mut(id) else {
            return problem(404, ORGANIZATION_NOT_FOUND);
        };
        if let Some(name) = body.get("name").and_then(Value::as_str) {
            name.clone_into(&mut organization.name);
        }
        if let Some(slug) = body.get("slug").and_then(Value::as_str) {
            slug.clone_into(&mut organization.slug);
        }
        if let Some(metadata) = body.get("metadata").and_then(Value::as_object) {
            organization.metadata = metadata.clone();
        }
        organization.updated_at = now;
        ok(&organization_json(organization))
    }

    fn delete_organization(&self, caller: &Caller, id: &str) -> Response {
        let mut state = self.shared.state();
        if let Err(refusal) = managed(&state, caller, id) {
            return refusal;
        }
        if !state.holds_any(id, &caller.user.id, &[OWNER]) {
            return problem(403, "Only an owner of this organization can delete it.");
        }
        let held: Vec<String> = state
            .grants
            .iter()
            .filter(|entry| entry.grant.subject == FakeTenantSubject::Organization(id.to_owned()))
            .take(3)
            .map(|entry| format!("{} {}", entry.grant.resource_type, entry.grant.resource_id))
            .collect();
        if !held.is_empty() {
            return problem(
                409,
                &format!(
                    "This organization still holds a role on {}. Revoke what it holds before deleting it.",
                    held.join(", ")
                ),
            );
        }
        state.organizations.shift_remove(id);
        state.end_app_roles(id, None);
        no_content()
    }

    fn list_members(&self, caller: &Caller, id: &str, params: &[(String, String)]) -> Response {
        let state = self.shared.state();
        let organization = match readable(&state, caller, id) {
            Ok(organization) => organization,
            Err(refusal) => return refusal,
        };
        let rows = organization
            .grants
            .iter()
            .filter(|grant| grant.accepted_at.is_some())
            .map(|grant| {
                let mut row = grant_json(grant);
                let holder = state.users.get(&grant.user_id);
                if let Value::Object(row) = &mut row {
                    row.remove("returnTo");
                    row.insert(
                        "name".to_owned(),
                        json!(holder.map_or("Unknown user", |holder| {
                            holder.name.as_deref().unwrap_or(&holder.username)
                        })),
                    );
                    row.insert(
                        "email".to_owned(),
                        json!(holder.and_then(|holder| holder.email.clone())),
                    );
                }
                row
            })
            .collect();
        ok(&page(rows, params))
    }

    fn list_member_roles(
        &self,
        caller: &Caller,
        id: &str,
        params: &[(String, String)],
    ) -> Response {
        let state = self.shared.state();
        if let Err(refusal) = managed(&state, caller, id) {
            return refusal;
        }
        let keys: Vec<&str> = params
            .iter()
            .filter(|(name, _)| name == "permission")
            .map(|(_, value)| value.as_str())
            .collect();
        if !params.iter().any(|(name, _)| name == "permission") {
            return ok(&role_vocabulary_json(&state, |_| true));
        }
        if keys.len() > MAX_REGISTERED_PERMISSIONS {
            return invalid(
                "permission",
                &format!(
                    "Name at most {MAX_REGISTERED_PERMISSIONS} permission keys, as many as a tenant may register"
                ),
            );
        }
        if keys.contains(&"") {
            return invalid(
                "permission",
                "Name a permission key in every permission parameter",
            );
        }
        let named: Vec<&str> = keys
            .into_iter()
            .filter(|key| state.registered(key))
            .collect();
        let matching: Vec<String> = state
            .defined_roles
            .values()
            .filter(|role| {
                role.permissions
                    .iter()
                    .any(|key| named.contains(&key.as_str()))
            })
            .map(|role| role.id.clone())
            .collect();
        ok(&role_vocabulary_json(&state, |id| {
            id.is_none_or(|id| matching.iter().any(|matched| matched == id))
        }))
    }

    fn revoke_membership(&self, caller: &Caller, id: &str, user_id: &str, role: &str) -> Response {
        let now = self.shared.now();
        let mut state = self.shared.state();
        if let Err(refusal) = managed(&state, caller, id) {
            return refusal;
        }
        if let Some(refusal) = owner_tier_refusal(&state, id, caller, role) {
            return refusal;
        }
        let Some(organization) = state.organizations.get_mut(id) else {
            return problem(404, ORGANIZATION_NOT_FOUND);
        };
        let position = organization
            .grants
            .iter()
            .position(|grant| grant.user_id == user_id && grant.role == role);
        let accepted = position
            .and_then(|index| organization.grants.get(index))
            .is_some_and(|grant| grant.accepted_at.is_some());
        let owners = organization
            .grants
            .iter()
            .filter(|grant| grant.role == OWNER && grant.accepted_at.is_some())
            .count();
        if role == OWNER && accepted && owners <= 1 {
            return problem(
                409,
                "This is the organization's last owner — make someone else an owner before revoking this membership.",
            );
        }
        let Some(index) = position else {
            return problem(404, "Organization membership not found");
        };
        organization.grants.remove(index);
        if accepted && !state.is_member(Some(id), user_id) {
            state.end_membership_standing(id, user_id, now);
        }
        no_content()
    }

    fn list_member_app_roles(&self, caller: &Caller, id: &str, user_id: &str) -> Response {
        let state = self.shared.state();
        if let Err(refusal) = managed(&state, caller, id) {
            return refusal;
        }
        if !state.is_member(Some(id), user_id) {
            return problem(404, MEMBER_NOT_FOUND);
        }
        let mut roles: Vec<(String, Value)> = state
            .app_roles_held(id, user_id)
            .filter_map(|assignment| state.defined_role_by_id(&assignment.role_id))
            .map(|role| {
                (
                    role.name.to_lowercase(),
                    json!({
                        "id": role.id,
                        "builtInRole": null,
                        "organizationId": null,
                        "slug": role.slug,
                        "name": role.name,
                        "permissions": role.permissions.iter().filter(|key| state.registered(key)).collect::<Vec<_>>(),
                    }),
                )
            })
            .collect();
        roles.sort_by(|a, b| a.0.cmp(&b.0));
        ok(&Value::Array(
            roles.into_iter().map(|(_, role)| role).collect(),
        ))
    }

    fn grant_member_app_role(
        &self,
        caller: &Caller,
        id: &str,
        user_id: &str,
        body: Option<Value>,
    ) -> Response {
        let mut state = self.shared.state();
        if let Err(refusal) = managed(&state, caller, id) {
            return refusal;
        }
        let Some(role_id) = body
            .as_ref()
            .and_then(Value::as_object)
            .and_then(|body| body.get("roleId"))
            .and_then(Value::as_str)
            .filter(|role_id| !role_id.is_empty())
            .map(str::to_owned)
        else {
            return invalid("roleId", "A role id is required");
        };
        if !state.is_member(Some(id), user_id) {
            return problem(404, MEMBER_NOT_FOUND);
        }
        let Some(role_id) = state
            .defined_role_by_id(&role_id)
            .map(|role| role.id.clone())
        else {
            return problem(404, "organization role not found");
        };
        let held = state
            .app_roles_held(id, user_id)
            .find(|assignment| assignment.role_id == role_id)
            .map(|assignment| assignment.id.clone());
        let assignment_id = match &held {
            Some(id) => id.clone(),
            None => {
                let assignment = super::state::AppRoleAssignment {
                    id: uuid(),
                    organization_id: id.to_owned(),
                    user_id: user_id.to_owned(),
                    role_id: role_id.clone(),
                };
                let assignment_id = assignment.id.clone();
                state.app_roles.push(assignment);
                assignment_id
            }
        };
        created(&json!({
            "id": assignment_id,
            "subjectId": user_id,
            "subjectRole": null,
            "roleId": role_id,
            "builtInRole": null,
            "scopeType": "organization",
            "scopeId": id,
            "created": held.is_none(),
        }))
    }

    fn revoke_member_app_role(
        &self,
        caller: &Caller,
        id: &str,
        user_id: &str,
        role_id: &str,
    ) -> Response {
        let mut state = self.shared.state();
        if let Err(refusal) = managed(&state, caller, id) {
            return refusal;
        }
        if BUILT_IN_APP_ROLES.contains(&role_id) {
            let who = if role_id == OWNER {
                "Only an owner"
            } else {
                "Only an admin or owner"
            };
            return problem(403, &format!("{who} can grant or revoke {role_id} access."));
        }
        let Some(index) = state.app_roles.iter().position(|assignment| {
            assignment.organization_id == id
                && assignment.user_id == user_id
                && assignment.role_id == role_id
        }) else {
            return problem(404, "role assignment not found");
        };
        state.app_roles.remove(index);
        no_content()
    }

    fn invite(&self, caller: &Caller, id: &str, body: Option<Value>) -> Response {
        if let Err(refusal) = managed(&self.shared.state(), caller, id) {
            return refusal;
        }
        let Some(Value::Object(body)) = body else {
            return problem(400, "Invalid invitation");
        };
        let Some(email) = body
            .get("email")
            .and_then(Value::as_str)
            .filter(|email| is_email(email))
        else {
            return invalid("email", "Enter a valid email address");
        };
        if let Some(refusal) = slug_problem(body.get("role")) {
            return invalid("role", refusal);
        }
        let return_to = body.get("return_to");
        if return_to.is_some_and(|value| value.as_str().is_none_or(str::is_empty)) {
            return invalid("return_to", "return_to must be a non-empty string");
        }
        let email = email.to_lowercase();
        let role = body
            .get("role")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        if let Some(refusal) = owner_tier_refusal(&self.shared.state(), id, caller, &role) {
            return refusal;
        }
        let return_to = match return_to.and_then(Value::as_str) {
            Some(value) => match self.resolve_return_to(value) {
                Some(resolved) => Some(resolved),
                None => {
                    return invalid(
                        "return_to",
                        "return_to must be a path on this tenant's host or an absolute URL on the origin of a redirect URI registered on one of its live applications",
                    );
                }
            },
            None => None,
        };
        let now = self.shared.now();
        let mut state = self.shared.state();
        if state.invitations.values().any(|invitation| {
            invitation.organization_id == id
                && invitation.email == email
                && invitation.role == role
                && invitation.is_open()
        }) {
            return problem(
                409,
                &format!(
                    "{email} was already invited to the {role} role. Withdraw that invitation before sending another."
                ),
            );
        }
        let defined = state
            .role_vocabulary()
            .iter()
            .any(|(_, slug, _)| *slug == role);
        let undefined_role = || invalid("role", &format!("The role \"{role}\" is not defined"));
        if let Some(subject) = state.user_by_email(&email).map(|user| user.id.clone()) {
            let holds = state.organizations.get(id).is_some_and(|organization| {
                organization
                    .grants
                    .iter()
                    .any(|grant| grant.user_id == subject && grant.role == role)
            });
            if holds {
                return problem_with(
                    409,
                    &format!("That person already holds the {role} role."),
                    extension("constraint", json!("organization_memberships_unique")),
                );
            }
            if !defined {
                return undefined_role();
            }
            let Some(organization) = state.organizations.get_mut(id) else {
                return problem(404, ORGANIZATION_NOT_FOUND);
            };
            let membership = push_grant(
                organization,
                &subject,
                &role,
                Some(caller.user.id.clone()),
                None,
                return_to,
                now,
            );
            return created(
                &json!({ "status": "membership", "membership": grant_json(&membership) }),
            );
        }
        if !defined {
            return undefined_role();
        }
        let invitation = Invitation {
            id: uuid(),
            organization_id: id.to_owned(),
            email,
            role,
            invited_by_user_id: Some(caller.user.id.clone()),
            expires_at: now + INVITATION_LIFETIME,
            accepted_at: None,
            accepted_by_user_id: None,
            return_to,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        let body = json!({ "status": "invitation", "invitation": invitation_json(&invitation) });
        state.invitations.insert(invitation.id.clone(), invitation);
        created(&body)
    }

    fn list_invitations(&self, caller: &Caller, id: &str, params: &[(String, String)]) -> Response {
        let state = self.shared.state();
        if let Err(refusal) = managed(&state, caller, id) {
            return refusal;
        }
        let status = query_get(params, "status").unwrap_or_default();
        if !["", "outstanding", "unaccepted"].contains(&status) {
            return invalid("status", "status must be outstanding or unaccepted");
        }
        let now = self.shared.now();
        let rows = state
            .invitations
            .values()
            .filter(|invitation| {
                invitation.organization_id == id
                    && invitation.deleted_at.is_none()
                    && (status.is_empty() || invitation.accepted_at.is_none())
                    && (status != "outstanding" || invitation.expires_at > now)
            })
            .map(invitation_json)
            .collect();
        ok(&page(rows, params))
    }

    fn withdraw_invitation(&self, caller: &Caller, id: &str, invitation_id: &str) -> Response {
        let now = self.shared.now();
        let mut state = self.shared.state();
        if let Err(refusal) = managed(&state, caller, id) {
            return refusal;
        }
        match state.invitations.get_mut(invitation_id) {
            Some(invitation) if invitation.organization_id == id && invitation.is_open() => {
                invitation.deleted_at = Some(now);
                invitation.updated_at = now;
                no_content()
            }
            _ => problem(404, "Organization invitation not found"),
        }
    }

    fn list_offers(&self, caller: &Caller) -> Response {
        let state = self.shared.state();
        let user = &caller.user;
        let unverified_email = user.email.clone().filter(|_| !user.email_verified);
        let address = user.email.as_deref().map(str::to_lowercase);
        let now = self.shared.now();
        let pending = state.pending_grants_of(&user.id);
        let mut offers: Vec<(String, String, String)> = pending
            .iter()
            .map(|grant| {
                (
                    grant.id.clone(),
                    grant.organization_id.clone(),
                    grant.role.clone(),
                )
            })
            .collect();
        if let (Some(address), None) = (&address, &unverified_email) {
            offers.extend(
                state
                    .invitations
                    .values()
                    .filter(|invitation| {
                        invitation.email == *address
                            && invitation.is_open()
                            && invitation.expires_at > now
                    })
                    .map(|invitation| {
                        (
                            invitation.id.clone(),
                            invitation.organization_id.clone(),
                            invitation.role.clone(),
                        )
                    }),
            );
        }
        let offers: Vec<Value> = offers
            .into_iter()
            .filter_map(|(id, organization_id, role)| {
                let organization = state.organizations.get(&organization_id)?;
                Some(json!({
                    "id": id,
                    "organizationName": organization.name,
                    "roleName": state.role_name(&role),
                }))
            })
            .collect();
        ok(&json!({ "offers": offers, "unverifiedEmail": unverified_email }))
    }

    fn accept_offer(&self, caller: &Caller, offer_id: &str) -> Response {
        let now = self.shared.now();
        let mut state = self.shared.state();
        if let Some(invitation) = state
            .invitations
            .get(offer_id)
            .filter(|invitation| invitation.is_open())
            .cloned()
        {
            let email = caller.user.email.as_deref().map(str::to_lowercase);
            if email.as_deref() != Some(invitation.email.as_str()) || !caller.user.email_verified {
                return ok(&json!({ "status": "wrong-account" }));
            }
            if invitation.expires_at <= now {
                return ok(&json!({ "status": "expired" }));
            }
            if !state
                .organizations
                .contains_key(&invitation.organization_id)
            {
                return ok(&json!({ "status": "invalid" }));
            }
            if let Some(stored) = state.invitations.get_mut(offer_id) {
                stored.accepted_at = Some(now);
                stored.accepted_by_user_id = Some(caller.user.id.clone());
                stored.updated_at = now;
            }
            let membership = grant_accepted(
                &mut state,
                &invitation.organization_id,
                &caller.user.id,
                &invitation.role,
                invitation.invited_by_user_id.clone(),
                now,
            );
            return match membership {
                Some(membership) => {
                    ok(&json!({ "status": "accepted", "membership": grant_json(&membership) }))
                }
                None => ok(&json!({ "status": "invalid" })),
            };
        }
        let offered = state
            .organizations
            .values_mut()
            .flat_map(|organization| organization.grants.iter_mut())
            .find(|grant| {
                grant.id == offer_id
                    && grant.user_id == caller.user.id
                    && grant.accepted_at.is_none()
            });
        let Some(grant) = offered else {
            return ok(&json!({ "status": "invalid" }));
        };
        grant.accepted_at = Some(now);
        grant.updated_at = now;
        grant.return_to = None;
        ok(&json!({ "status": "accepted", "membership": grant_json(grant) }))
    }

    async fn account(
        &self,
        caller: &Caller,
        request: &Request,
        method: &Method,
        rest: &[&str],
    ) -> Response {
        match (method, rest) {
            (&Method::GET, []) => {
                let state = self.shared.state();
                ok(
                    &json!({ "userMetadata": state.user_metadata.get(&caller.user.id).cloned().unwrap_or_default() }),
                )
            }
            (&Method::PATCH, []) => self.patch_account(caller, request),
            (&Method::GET, ["sessions"]) => self.list_sessions(caller),
            (&Method::POST, ["sessions", "revoke-others"]) => {
                self.revoke_other_sessions(caller, request).await
            }
            (&Method::DELETE, ["sessions", session_id]) => {
                self.revoke_session(caller, request, session_id).await
            }
            (&Method::GET, ["linked-accounts"]) => {
                let state = self.shared.state();
                let identities: Vec<Value> = state
                    .linked_accounts_of(&caller.user.id)
                    .into_iter()
                    .map(|account| {
                        json!({
                            "id": account.id,
                            "provider": account.provider,
                            "displayName": account.display_name,
                            "email": account.email,
                            "createdAt": iso(account.created_at),
                        })
                    })
                    .collect();
                ok(
                    &json!({ "identities": identities, "hasPassword": caller.user.has_password, "connectable": [] }),
                )
            }
            (&Method::DELETE, ["linked-accounts", identity_id]) => {
                self.unlink_account(caller, request, identity_id)
            }
            _ => not_found(),
        }
    }

    fn patch_account(&self, caller: &Caller, request: &Request) -> Response {
        let body = json_body(request.body());
        let Some(incoming) = body
            .as_ref()
            .and_then(Value::as_object)
            .filter(|body| body.len() == 1)
            .and_then(|body| body.get("userMetadata"))
        else {
            return problem(400, "Only userMetadata may be written here");
        };
        if let Some(refusal) = metadata_problem(incoming) {
            return invalid("userMetadata", &refusal);
        }
        let mut state = self.shared.state();
        let mut merged = state
            .user_metadata
            .get(&caller.user.id)
            .cloned()
            .unwrap_or_default();
        for (key, value) in incoming.as_object().into_iter().flatten() {
            if value.is_null() {
                merged.remove(key);
            } else {
                merged.insert(key.clone(), value.clone());
            }
        }
        if let Some(refusal) = metadata_problem(&Value::Object(merged.clone())) {
            return invalid("userMetadata", &refusal);
        }
        state
            .user_metadata
            .insert(caller.user.id.clone(), merged.clone());
        ok(&json!({ "userMetadata": merged }))
    }

    fn current_session_of(&self, state: &State, caller: &Caller) -> Option<String> {
        state
            .credentials
            .get(&caller.access_token)
            .and_then(|credential| credential.issuance.session_id.clone())
            .filter(|id| state.login_sessions.contains_key(id))
    }

    fn list_sessions(&self, caller: &Caller) -> Response {
        let state = self.shared.state();
        let current = self.current_session_of(&state, caller);
        let mut sessions: Vec<&super::state::LoginSession> = state
            .login_sessions
            .values()
            .filter(|session| session.user_id == caller.user.id)
            .collect();
        sessions.sort_by(|a, b| {
            let is_current =
                |session: &super::state::LoginSession| Some(&session.id) == current.as_ref();
            is_current(b)
                .cmp(&is_current(a))
                .then_with(|| b.last_active_at.cmp(&a.last_active_at))
        });
        let sessions: Vec<Value> = sessions
            .into_iter()
            .map(|session| {
                json!({
                    "id": session.id,
                    "createdAt": iso(session.created_at),
                    "lastActiveAt": iso(session.last_active_at),
                    "ipAddress": session.ip_address,
                    "userAgent": session.user_agent,
                    "current": Some(&session.id) == current.as_ref(),
                })
            })
            .collect();
        ok(&json!({ "sessions": sessions }))
    }

    async fn revoke_session(
        &self,
        caller: &Caller,
        request: &Request,
        session_id: &str,
    ) -> Response {
        if !is_empty_body(request.body()) {
            return problem(400, "The request body must be empty");
        }
        {
            let state = self.shared.state();
            if self.current_session_of(&state, caller).as_deref() == Some(session_id) {
                return problem_reason(
                    409,
                    "This is your current session — use sign out instead.",
                    "current_session",
                );
            }
            if state
                .login_sessions
                .get(session_id)
                .map(|session| &session.user_id)
                != Some(&caller.user.id)
            {
                return problem(404, "Session not found.");
            }
        }
        self.end_session(session_id).await;
        no_content()
    }

    async fn revoke_other_sessions(&self, caller: &Caller, request: &Request) -> Response {
        if !is_empty_body(request.body()) {
            return problem(400, "The request body must be empty");
        }
        let others: Vec<String> = {
            let state = self.shared.state();
            let Some(current) = self.current_session_of(&state, caller) else {
                return problem_reason(409, "Session not found.", "current_session_required");
            };
            state
                .login_sessions
                .values()
                .filter(|session| session.user_id == caller.user.id && session.id != current)
                .map(|session| session.id.clone())
                .collect()
        };
        for session_id in &others {
            self.end_session(session_id).await;
        }
        ok(&json!({ "revoked": others.len() }))
    }

    fn unlink_account(&self, caller: &Caller, request: &Request, identity_id: &str) -> Response {
        if !is_empty_body(request.body()) {
            return problem(400, "Only an empty request body is accepted");
        }
        let mut state = self.shared.state();
        if state
            .linked_accounts
            .get(identity_id)
            .map(|account| &account.user_id)
            != Some(&caller.user.id)
        {
            return problem(404, "Connected account not found.");
        }
        let others_remain = state.linked_accounts_of(&caller.user.id).len() > 1;
        if !others_remain && !caller.user.has_password {
            return problem_reason(
                409,
                "This is your only way to sign in. Set a password or connect another provider before disconnecting it.",
                "last_method",
            );
        }
        state.linked_accounts.shift_remove(identity_id);
        no_content()
    }
}

fn resource_grant_json(state: &State, entry: &ResourceGrant) -> Value {
    let subject = &entry.grant.subject;
    let holder = match subject {
        FakeTenantSubject::User(id) => state.users.get(id),
        FakeTenantSubject::Organization(_) => None,
    };
    let organization = match subject {
        FakeTenantSubject::Organization(id) => state.organizations.get(id),
        FakeTenantSubject::User(_) => None,
    };
    let subject_name = holder
        .map(|holder| {
            holder
                .name
                .clone()
                .unwrap_or_else(|| holder.username.clone())
        })
        .or_else(|| organization.map(|organization| organization.name.clone()));
    json!({
        "id": entry.id,
        "subjectType": subject.kind(),
        "subjectId": subject.id(),
        "subjectRole": null,
        "subjectName": subject_name,
        "subjectActive": holder.is_some() || organization.is_some(),
        "roleId": entry.role_id,
        "builtInRole": is_built_in_role(&entry.role).then(|| entry.role.clone()),
        "roleSlug": entry.role,
        "roleName": state.role_name(&entry.role),
    })
}
