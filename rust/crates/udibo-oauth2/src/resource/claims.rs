use std::time::{Duration, SystemTime};

use serde_json::{Map, Value};

use crate::models::{ActorClaim, TokenConfirmation};

const MAX_ACTOR_DEPTH: usize = 8;

/// A claim that is present but not in the shape its specification gives it,
/// which a token reader refuses rather than ignores.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Malformed;

/// The RFC 8693 `act` chain in verified claims: `None` when there is none,
/// [`Malformed`] when a level lacks a non-empty string `sub` or `client_id`,
/// or the chain is nested deeper than 8 levels.
pub(crate) fn actor_from_claims(
    claims: &Map<String, Value>,
) -> Result<Option<ActorClaim>, Malformed> {
    claims.get("act").map(|act| actor_of(act, 1)).transpose()
}

fn actor_of(value: &Value, depth: usize) -> Result<ActorClaim, Malformed> {
    if depth > MAX_ACTOR_DEPTH {
        return Err(Malformed);
    }
    let object = value.as_object().ok_or(Malformed)?;
    let sub = non_empty_string(object.get("sub"))?;
    let client_id = non_empty_string(object.get("client_id"))?;
    let act = object
        .get("act")
        .map(|inner| actor_of(inner, depth + 1).map(Box::new))
        .transpose()?;
    Ok(ActorClaim {
        sub,
        client_id,
        act,
    })
}

/// The RFC 7800 `cnf` key binding in verified claims: `None` when there is
/// none, [`Malformed`] when it lacks a non-empty string `jkt`, which must not
/// be read as a bearer token.
pub(crate) fn confirmation_from_claims(
    claims: &Map<String, Value>,
) -> Result<Option<TokenConfirmation>, Malformed> {
    let Some(cnf) = claims.get("cnf") else {
        return Ok(None);
    };
    let jkt = non_empty_string(cnf.as_object().ok_or(Malformed)?.get("jkt"))?;
    Ok(Some(TokenConfirmation { jkt }))
}

fn non_empty_string(value: Option<&Value>) -> Result<String, Malformed> {
    match value {
        Some(Value::String(text)) if !text.is_empty() => Ok(text.clone()),
        _ => Err(Malformed),
    }
}

/// The time `seconds` after the Unix epoch, as a JWT NumericDate gives it
/// (fractional, and negative before the epoch), or `None` when it is out of
/// [`SystemTime`]'s range.
pub(crate) fn time_from_epoch_seconds(seconds: f64) -> Option<SystemTime> {
    let offset = Duration::try_from_secs_f64(seconds.abs()).ok()?;
    if seconds >= 0.0 {
        SystemTime::UNIX_EPOCH.checked_add(offset)
    } else {
        SystemTime::UNIX_EPOCH.checked_sub(offset)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests fail by panicking")]

    use serde_json::json;

    use super::*;

    fn claims(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap()
    }

    #[test]
    fn reads_a_nested_actor_chain() {
        let actor = actor_from_claims(&claims(json!({
            "act": {"sub": "svc", "client_id": "api", "act": {"sub": "u", "client_id": "web"}}
        })))
        .unwrap()
        .unwrap();
        assert_eq!(actor.sub, "svc");
        assert_eq!(actor.client_id, "api");
        let inner = actor.act.unwrap();
        assert_eq!((inner.sub.as_str(), inner.client_id.as_str()), ("u", "web"));
        assert!(inner.act.is_none());
    }

    #[test]
    fn has_no_actor_without_an_act_claim() {
        assert_eq!(actor_from_claims(&claims(json!({"sub": "u"}))), Ok(None));
    }

    #[test]
    fn refuses_a_malformed_actor_at_any_level() {
        for act in [
            json!("svc"),
            json!({"sub": "svc"}),
            json!({"client_id": "api"}),
            json!({"sub": "", "client_id": "api"}),
            json!({"sub": "svc", "client_id": 7}),
            json!({"sub": "svc", "client_id": "api", "act": {"sub": "u"}}),
        ] {
            assert_eq!(
                actor_from_claims(&claims(json!({ "act": act }))),
                Err(Malformed),
                "{act}"
            );
        }
    }

    #[test]
    fn refuses_an_actor_chain_deeper_than_eight_levels() {
        let nest = |levels: usize| {
            let mut act = json!({"sub": "s", "client_id": "c"});
            for _ in 1..levels {
                act = json!({"sub": "s", "client_id": "c", "act": act});
            }
            claims(json!({ "act": act }))
        };
        assert!(actor_from_claims(&nest(8)).unwrap().is_some());
        assert_eq!(actor_from_claims(&nest(9)), Err(Malformed));
    }

    #[test]
    fn reads_a_key_binding_and_refuses_one_without_a_jkt() {
        assert_eq!(
            confirmation_from_claims(&claims(json!({"cnf": {"jkt": "thumb"}}))),
            Ok(Some(TokenConfirmation {
                jkt: "thumb".to_owned()
            }))
        );
        assert_eq!(confirmation_from_claims(&claims(json!({}))), Ok(None));
        for cnf in [
            json!("thumb"),
            json!({}),
            json!({"jkt": ""}),
            json!({"jkt": 1}),
        ] {
            assert_eq!(
                confirmation_from_claims(&claims(json!({ "cnf": cnf }))),
                Err(Malformed),
                "{cnf}"
            );
        }
    }
}
