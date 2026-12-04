use serde_json::{Value, json};

use super::*;

fn claims() -> Value {
    json!({
        "roles": ["editor"],
        "permissions": ["posts:write", "billing:read"],
        "org_id": "org-1",
        "org_slug": "acme",
        "org_roles": ["admin"],
    })
}

fn from(claims: &Value) -> Authorization {
    authorization_from_claims(claims.as_object(), None)
}

fn id(id: &str) -> OrganizationMatch {
    OrganizationMatch::Id(id.to_owned())
}

fn slug(slug: &str) -> OrganizationMatch {
    OrganizationMatch::Slug(slug.to_owned())
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|&value| value.to_owned()).collect()
}

#[test]
fn answers_each_check_from_its_own_claim() {
    let authorization = authorization_from_claims(
        claims().as_object(),
        Some("openid posts:read".parse::<BasicScope>().unwrap()),
    );

    assert!(authorization.has_scope("posts:read"));
    assert!(authorization.has_scope("openid posts:read"));
    assert!(!authorization.has_scope("posts:write"));

    assert!(authorization.can("posts:write"));
    assert!(!authorization.can("posts:read"));

    assert!(authorization.has_role("editor"));
    assert!(!authorization.has_role("admin"));

    assert!(authorization.has_org_role("admin"));
    assert!(!authorization.has_org_role("editor"));

    assert!(authorization.in_organization(None));
    assert!(authorization.in_organization(Some(&id("org-1"))));
    assert!(authorization.in_organization(Some(&slug("acme"))));
    assert!(!authorization.in_organization(Some(&id("northwind"))));
}

#[test]
fn treats_absent_claims_as_no_authorization_never_as_an_error() {
    let authorization = from(&json!({}));

    assert!(!authorization.has_scope("read"));
    assert!(!authorization.can("posts:write"));
    assert!(!authorization.has_role("editor"));
    assert!(!authorization.has_org_role("admin"));
    assert!(!authorization.in_organization(None));
    assert_eq!(authorization.organization(), None);
    assert!(authorization.roles().is_empty());
    assert!(authorization.permissions().is_empty());
}

#[test]
fn treats_malformed_claim_shapes_as_absent() {
    let authorization = from(&json!({
        "roles": "editor",
        "permissions": [1, null, "posts:write"],
        "org_id": 42,
        "org_roles": ["admin"],
    }));

    assert!(!authorization.has_role("editor"));
    assert_eq!(
        authorization.permissions().iter().collect::<Vec<_>>(),
        ["posts:write"]
    );
    assert_eq!(authorization.organization(), None);
    assert!(!authorization.has_org_role("admin"));
}

#[test]
fn has_no_organization_without_an_org_id_whatever_else_is_present() {
    let authorization = from(&json!({ "org_slug": "acme", "org_roles": ["admin"] }));
    assert_eq!(authorization.organization(), None);
    assert!(!authorization.in_organization(Some(&id("acme"))));
}

#[test]
fn matches_an_organization_id_against_the_id_only() {
    let slug_spells_another_id = from(&json!({
        "org_id": "org-attacker",
        "org_slug": "org-victim",
    }));
    assert!(!slug_spells_another_id.in_organization(Some(&id("org-victim"))));
    assert_eq!(
        slug_spells_another_id.unmet(&RequireConditions {
            organization: Some(OrganizationRequirement::Is(id("org-victim"))),
            ..RequireConditions::default()
        }),
        Some(AuthorizationFailure::Organization(
            OrganizationRequirement::Is(id("org-victim"))
        ))
    );
    assert!(slug_spells_another_id.in_organization(Some(&id("org-attacker"))));
}

#[test]
fn matches_a_slug_only_when_asked_for_one_explicitly() {
    let authorization = from(&claims());

    assert!(authorization.in_organization(Some(&slug("acme"))));
    assert!(!authorization.in_organization(Some(&slug("org-1"))));
    assert!(!authorization.in_organization(Some(&id("acme"))));
    let organization = |requirement| RequireConditions {
        organization: Some(OrganizationRequirement::Is(requirement)),
        ..RequireConditions::default()
    };
    assert_eq!(authorization.unmet(&organization(slug("acme"))), None);
    assert_eq!(
        authorization.unmet(&organization(slug("northwind"))),
        Some(AuthorizationFailure::Organization(
            OrganizationRequirement::Is(slug("northwind"))
        ))
    );
}

#[test]
fn never_matches_a_slug_condition_when_the_credential_has_no_slug() {
    let authorization = from(&json!({ "org_id": "org-1" }));
    assert!(!authorization.in_organization(Some(&slug("org-1"))));
}

#[test]
fn accepts_missing_claims() {
    let authorization = authorization_from_claims::<BasicScope>(None, None);
    assert!(!authorization.in_organization(None));
    assert!(!authorization.can("posts:write"));
}

#[test]
fn unmet_returns_none_when_every_condition_holds() {
    let authorization = from(&claims());
    let conditions = RequireConditions {
        permission: strings(&["posts:write", "billing:read"]),
        role: strings(&["editor"]),
        org_role: strings(&["admin"]),
        organization: Some(OrganizationRequirement::Is(id("org-1"))),
        ..RequireConditions::default()
    };
    assert_eq!(authorization.unmet(&conditions), None);
}

#[test]
fn unmet_names_the_first_failed_check_with_what_it_required() {
    let authorization = from(&claims());
    assert_eq!(
        authorization.unmet(&RequireConditions {
            organization: Some(OrganizationRequirement::Is(id("northwind"))),
            ..RequireConditions::default()
        }),
        Some(AuthorizationFailure::Organization(
            OrganizationRequirement::Is(id("northwind"))
        ))
    );
    assert_eq!(
        authorization.unmet(&RequireConditions {
            role: strings(&["editor", "owner"]),
            ..RequireConditions::default()
        }),
        Some(AuthorizationFailure::Role("owner".to_owned()))
    );
    assert_eq!(
        authorization.unmet(&RequireConditions {
            org_role: strings(&["owner"]),
            ..RequireConditions::default()
        }),
        Some(AuthorizationFailure::OrgRole("owner".to_owned()))
    );
    assert_eq!(
        authorization.unmet(&RequireConditions {
            permission: strings(&["posts:delete"]),
            ..RequireConditions::default()
        }),
        Some(AuthorizationFailure::Permission("posts:delete".to_owned()))
    );
}

#[test]
fn unmet_checks_organization_then_role_then_org_role_then_permission() {
    let authorization = from(&json!({}));
    let mut conditions = RequireConditions {
        permission: strings(&["p"]),
        role: strings(&["r"]),
        org_role: strings(&["o"]),
        organization: Some(OrganizationRequirement::Any),
        ..RequireConditions::default()
    };
    assert_eq!(
        authorization.unmet(&conditions),
        Some(AuthorizationFailure::Organization(
            OrganizationRequirement::Any
        ))
    );
    conditions.organization = None;
    assert_eq!(
        authorization.unmet(&conditions),
        Some(AuthorizationFailure::Role("r".to_owned()))
    );
    conditions.role.clear();
    assert_eq!(
        authorization.unmet(&conditions),
        Some(AuthorizationFailure::OrgRole("o".to_owned()))
    );
    conditions.org_role.clear();
    assert_eq!(
        authorization.unmet(&conditions),
        Some(AuthorizationFailure::Permission("p".to_owned()))
    );
}

#[test]
fn unmet_requires_any_active_organization_for_any() {
    let any = RequireConditions {
        organization: Some(OrganizationRequirement::Any),
        ..RequireConditions::default()
    };
    assert_eq!(from(&claims()).unmet(&any), None);
    assert_eq!(
        from(&json!({})).unmet(&any),
        Some(AuthorizationFailure::Organization(
            OrganizationRequirement::Any
        ))
    );
}

#[test]
fn unmet_ignores_scope_conditions() {
    let conditions = RequireConditions {
        scope: strings(&["anything"]),
        ..RequireConditions::default()
    };
    assert_eq!(from(&claims()).unmet(&conditions), None);
}

#[test]
fn has_scope_is_false_for_a_scope_that_does_not_parse() {
    let authorization =
        authorization_from_claims(None, Some("read".parse::<BasicScope>().unwrap()));
    assert!(authorization.has_scope("read"));
    assert!(authorization.has_scope(""));
    assert!(!authorization.has_scope("read  write"));
    assert!(!authorization.has_scope("\"read\""));
}
