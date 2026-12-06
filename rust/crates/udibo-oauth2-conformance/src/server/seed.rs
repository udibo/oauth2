//! The body of `POST /__conformance/reset`, as
//! `conformance/schema/seed.schema.json` describes it.

use serde::Deserialize;
use serde_json::{Map, Value};

/// A harness seed.
#[derive(Debug, Deserialize)]
pub(crate) struct Seed {
    pub(crate) issuer: Option<String>,
    pub(crate) clock: Option<i64>,
    pub(crate) random: Option<Value>,
    #[serde(default)]
    pub(crate) signing_keys: Vec<Map<String, Value>>,
    pub(crate) scopes: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) users: Vec<SeedUser>,
    pub(crate) clients: Vec<SeedClient>,
    pub(crate) login: Option<Login>,
    #[serde(default)]
    pub(crate) options: Map<String, Value>,
}

/// A seeded user.
#[derive(Debug, Deserialize)]
pub(crate) struct SeedUser {
    pub(crate) id: String,
    pub(crate) username: String,
    pub(crate) password: String,
    #[serde(default)]
    pub(crate) claims: Map<String, Value>,
}

/// A seeded client.
#[derive(Debug, Deserialize)]
pub(crate) struct SeedClient {
    pub(crate) id: String,
    pub(crate) secret: Option<String>,
    #[serde(default)]
    pub(crate) redirect_uris: Vec<String>,
    #[serde(default)]
    pub(crate) post_logout_redirect_uris: Vec<String>,
    pub(crate) grant_types: Vec<String>,
    pub(crate) access_token_format: Option<String>,
    pub(crate) id_token_signed_response_alg: Option<String>,
    pub(crate) access_token_signed_response_alg: Option<String>,
    pub(crate) owner_user_id: Option<String>,
    pub(crate) scopes: Option<Vec<String>>,
    pub(crate) audience: Option<String>,
    #[serde(default)]
    pub(crate) dpop_bound_access_tokens: bool,
}

/// Who `/authorize` treats as signed in, and what they approve.
#[derive(Clone, Debug, Default, Deserialize)]
pub(crate) struct Login {
    pub(crate) user: Option<String>,
    #[serde(default)]
    pub(crate) approve: Approve,
    pub(crate) acr: Option<String>,
    pub(crate) amr: Option<Vec<String>>,
    pub(crate) auth_time: Option<u64>,
    pub(crate) actor: Option<serde_json::Value>,
}

/// What a user approves: everything requested, a subset, or nothing.
#[derive(Clone, Debug, Default)]
pub(crate) enum Approve {
    #[default]
    Requested,
    Deny,
    Scopes(Vec<String>),
}

impl<'de> Deserialize<'de> for Approve {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Word(String),
            Scopes(Vec<String>),
        }
        match Raw::deserialize(deserializer)? {
            Raw::Word(word) if word == "requested" => Ok(Self::Requested),
            Raw::Word(word) if word == "deny" => Ok(Self::Deny),
            Raw::Word(word) => Err(serde::de::Error::custom(format!(
                "approve is \"requested\", \"deny\" or a list of scopes, not {word:?}"
            ))),
            Raw::Scopes(scopes) => Ok(Self::Scopes(scopes)),
        }
    }
}

/// The body of `POST /__conformance/device`.
#[derive(Debug, Deserialize)]
pub(crate) struct DeviceDecision {
    pub(crate) user_code: String,
    #[serde(default)]
    pub(crate) approve: Approve,
    pub(crate) user: Option<String>,
}
