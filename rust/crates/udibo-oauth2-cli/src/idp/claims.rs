//! Which of a seeded user's claims a token may carry.

use std::collections::BTreeSet;

use serde_json::{Map, Value};
use udibo_oauth2::scope::Scope;

/// The scope OpenID Connect Core section 5.4 maps each standard claim to.
const SCOPE_CLAIMS: &[(&str, &[&str])] = &[
    (
        "profile",
        &[
            "name",
            "family_name",
            "given_name",
            "middle_name",
            "nickname",
            "preferred_username",
            "profile",
            "picture",
            "website",
            "gender",
            "birthdate",
            "zoneinfo",
            "locale",
            "updated_at",
        ],
    ),
    ("email", &["email", "email_verified"]),
    ("address", &["address"]),
    ("phone", &["phone_number", "phone_number_verified"]),
];

fn scope_of(claim: &str) -> Option<&'static str> {
    SCOPE_CLAIMS
        .iter()
        .find(|(_, claims)| claims.contains(&claim))
        .map(|(scope, _)| *scope)
}

/// The claims a token for `scope` may carry: each standard claim only when
/// the scope OpenID Connect Core section 5.4 maps it to was granted, and
/// every other claim whatever the scope.
pub(crate) fn claims_for_scope(
    claims: &Map<String, Value>,
    scope: Option<&Scope>,
) -> Map<String, Value> {
    claims
        .iter()
        .filter(|(name, _)| {
            scope_of(name).is_none_or(|required| {
                scope.is_some_and(|scope| scope.tokens().any(|token| token == required))
            })
        })
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect()
}

/// The `claims_supported` list for the seeded users: `sub` and every claim
/// any of them carries, sorted.
pub(crate) fn claims_supported_by<'a>(
    users: impl IntoIterator<Item = &'a Map<String, Value>>,
) -> Vec<String> {
    let mut names = BTreeSet::from(["sub".to_owned()]);
    for claims in users {
        names.extend(claims.keys().cloned());
    }
    names.into_iter().collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests fail by panicking")]

    use serde_json::json;

    use super::*;

    fn claims() -> Map<String, Value> {
        json!({
            "name": "Alice",
            "email": "alice@example.com",
            "phone_number": "+1 555 0100",
            "team": "blue",
        })
        .as_object()
        .unwrap()
        .clone()
    }

    #[test]
    fn releases_a_standard_claim_only_with_its_scope() {
        let scope = "openid email".parse::<Scope>().unwrap();
        let released = claims_for_scope(&claims(), Some(&scope));
        assert_eq!(
            Value::Object(released),
            json!({ "email": "alice@example.com", "team": "blue" })
        );
    }

    #[test]
    fn releases_only_non_standard_claims_without_a_scope() {
        let released = claims_for_scope(&claims(), None);
        assert_eq!(Value::Object(released), json!({ "team": "blue" }));
    }

    #[test]
    fn lists_sub_and_every_seeded_claim_sorted() {
        let other = json!({ "locale": "en" }).as_object().unwrap().clone();
        assert_eq!(
            claims_supported_by([&claims(), &other]),
            ["email", "locale", "name", "phone_number", "sub", "team"]
        );
    }
}
