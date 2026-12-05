//! The W3C JSON forms the browser exchanges with the server
//! (`PublicKeyCredential.parseCreationOptionsFromJSON`, `toJSON()`), with
//! the members names the specification gives them. Every response member
//! defaults when missing, so an incomplete response verifies as `invalid`
//! rather than failing to deserialize.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// The relying party in registration options.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKeyCredentialRpEntity {
    /// The name a browser may show.
    pub name: String,
    /// The RP ID.
    pub id: String,
}

/// The account in registration options.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeyCredentialUserEntity {
    /// The user handle, base64url.
    pub id: String,
    /// The account name.
    pub name: String,
    /// The friendlier name.
    pub display_name: String,
}

/// One algorithm a new credential may use.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKeyCredentialParameters {
    /// The COSE algorithm id.
    pub alg: i64,
    /// Always `public-key`.
    #[serde(rename = "type")]
    pub kind: String,
}

/// A credential to exclude or allow.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKeyCredentialDescriptor {
    /// The credential id, base64url.
    pub id: String,
    /// Always `public-key`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Transport hints.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transports: Option<Vec<String>>,
}

/// What kind of authenticator registration asks for.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthenticatorSelectionCriteria {
    /// `required`: a discoverable credential.
    pub resident_key: String,
    /// The Level 1 form of `resident_key`.
    pub require_resident_key: bool,
    /// `preferred`: ask for user verification without requiring it.
    pub user_verification: String,
}

/// The options a browser passes to `navigator.credentials.create()`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyRegistrationOptions {
    /// The base64url challenge.
    pub challenge: String,
    /// The relying party.
    pub rp: PublicKeyCredentialRpEntity,
    /// The account.
    pub user: PublicKeyCredentialUserEntity,
    /// The algorithms offered, most preferred first.
    pub pub_key_cred_params: Vec<PublicKeyCredentialParameters>,
    /// How long the ceremony stays open, in milliseconds.
    pub timeout: u64,
    /// Always `none`.
    pub attestation: String,
    /// The user's existing passkeys under this relying party.
    pub exclude_credentials: Vec<PublicKeyCredentialDescriptor>,
    /// What kind of authenticator to use.
    pub authenticator_selection: AuthenticatorSelectionCriteria,
    /// Always `{ "credProps": true }`.
    pub extensions: Map<String, Value>,
    /// Always empty.
    pub hints: Vec<String>,
}

/// The options a browser passes to `navigator.credentials.get()`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyAuthenticationOptions {
    /// The RP ID.
    pub rp_id: String,
    /// The base64url challenge.
    pub challenge: String,
    /// The identified user's passkeys; absent for passkey sign-in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_credentials: Option<Vec<PublicKeyCredentialDescriptor>>,
    /// How long the ceremony stays open, in milliseconds.
    pub timeout: u64,
    /// Always `preferred`.
    pub user_verification: String,
}

/// The `response` member of a registration response.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AuthenticatorAttestationResponseJson {
    /// The client data, base64url.
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    /// The attestation object, base64url.
    pub attestation_object: String,
    /// Transport hints the browser reported.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transports: Option<Vec<String>>,
}

/// The browser's `navigator.credentials.create()` result, as `toJSON()`
/// serializes it.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PasskeyRegistrationResponse {
    /// The credential id, base64url.
    pub id: String,
    /// The credential id again, base64url.
    pub raw_id: String,
    /// The attestation.
    pub response: AuthenticatorAttestationResponseJson,
    /// `platform` or `cross-platform`, when the browser says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authenticator_attachment: Option<String>,
    /// Client extension outputs; not read.
    pub client_extension_results: Map<String, Value>,
    /// Always `public-key`.
    #[serde(rename = "type")]
    pub kind: String,
}

/// The `response` member of an authentication response.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AuthenticatorAssertionResponseJson {
    /// The client data, base64url.
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    /// The authenticator data, base64url.
    pub authenticator_data: String,
    /// The signature, base64url.
    pub signature: String,
    /// The user handle. A `null` one never verifies, as in the TypeScript
    /// service.
    #[serde(skip_serializing_if = "UserHandle::is_absent")]
    pub user_handle: UserHandle,
}

/// The `userHandle` member of an assertion response, whose absence and
/// `null` mean different things.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum UserHandle {
    /// The member is absent.
    #[default]
    Absent,
    /// The member is `null`.
    Null,
    /// The user handle, base64url.
    Present(String),
}

impl UserHandle {
    /// Whether the member is absent.
    #[must_use]
    pub fn is_absent(&self) -> bool {
        matches!(self, Self::Absent)
    }
}

impl Serialize for UserHandle {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Absent | Self::Null => serializer.serialize_none(),
            Self::Present(handle) => serializer.serialize_str(handle),
        }
    }
}

impl<'de> Deserialize<'de> for UserHandle {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(Option::<String>::deserialize(deserializer)?.map_or(Self::Null, Self::Present))
    }
}

/// The browser's `navigator.credentials.get()` result, as `toJSON()`
/// serializes it.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PasskeyAuthenticationResponse {
    /// The credential id, base64url.
    pub id: String,
    /// The credential id again, base64url.
    pub raw_id: String,
    /// The assertion.
    pub response: AuthenticatorAssertionResponseJson,
    /// `platform` or `cross-platform`, when the browser says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authenticator_attachment: Option<String>,
    /// Client extension outputs; not read.
    pub client_extension_results: Map<String, Value>,
    /// Always `public-key`.
    #[serde(rename = "type")]
    pub kind: String,
}
