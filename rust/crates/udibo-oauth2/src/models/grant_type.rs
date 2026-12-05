use std::error::Error as StdError;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A `grant_type` value (RFC 6749 section 4): one of the grant types this
/// library serves, or an extension grant type.
///
/// Parsing maps every name the library knows to its named variant, so a known
/// grant type is never held as an [`Extension`](Self::Extension) and a check
/// such as "may this client use the refresh token grant" cannot be passed by
/// another spelling. Names compare by exact string: `Password` and `password`
/// are different grant types.
///
/// Match an extension grant type by name, with [`as_str`](Self::as_str) or
/// `grant_type == "urn:example:grant"`, not by destructuring
/// [`Extension`](Self::Extension): a later release may give a name its own
/// variant, and a pattern on the `Extension` case would then stop matching it.
///
/// Deserializing an invalid name fails, so a stored list of grant types with
/// one bad entry fails to load as a whole rather than loading and never
/// matching.
///
/// # Example
///
/// ```
/// use udibo_oauth2::models::GrantType;
///
/// let code: GrantType = "authorization_code".parse().unwrap();
/// assert_eq!(code, GrantType::AuthorizationCode);
///
/// let saml: GrantType = "urn:ietf:params:oauth:grant-type:saml2-bearer"
///     .parse()
///     .unwrap();
/// assert!(saml.is_extension());
/// assert_eq!(saml.as_str(), "urn:ietf:params:oauth:grant-type:saml2-bearer");
///
/// assert!("".parse::<GrantType>().is_err());
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum GrantType {
    /// `authorization_code` (RFC 6749 section 4.1).
    AuthorizationCode,
    /// `urn:ietf:params:oauth:grant-type:device_code` (RFC 8628).
    DeviceCode,
    /// `refresh_token` (RFC 6749 section 6).
    RefreshToken,
    /// `client_credentials` (RFC 6749 section 4.4).
    ClientCredentials,
    /// `password` (RFC 6749 section 4.3).
    Password,
    /// `urn:ietf:params:oauth:grant-type:token-exchange` (RFC 8693).
    TokenExchange,
    /// Any other grant type (RFC 6749 section 4.5), such as
    /// `urn:ietf:params:oauth:grant-type:jwt-bearer`. Built only by parsing,
    /// so it never holds a name with a variant of its own.
    Extension(ExtensionGrantType),
}

/// The name of an extension grant type: non-empty visible ASCII that is not
/// one of [`GrantType`]'s named variants. Get one by parsing a [`GrantType`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ExtensionGrantType(String);

impl ExtensionGrantType {
    /// The grant type's name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl GrantType {
    /// The grant types with named variants, in the order the server lists
    /// them in `grant_types_supported`.
    pub const KNOWN: &'static [GrantType] = &[
        GrantType::AuthorizationCode,
        GrantType::DeviceCode,
        GrantType::RefreshToken,
        GrantType::ClientCredentials,
        GrantType::Password,
        GrantType::TokenExchange,
    ];

    /// The `grant_type` value as sent on the wire.
    pub fn as_str(&self) -> &str {
        match self {
            Self::AuthorizationCode => "authorization_code",
            Self::DeviceCode => "urn:ietf:params:oauth:grant-type:device_code",
            Self::RefreshToken => "refresh_token",
            Self::ClientCredentials => "client_credentials",
            Self::Password => "password",
            Self::TokenExchange => "urn:ietf:params:oauth:grant-type:token-exchange",
            Self::Extension(name) => name.as_str(),
        }
    }

    /// Whether this is an extension grant type rather than one with a named
    /// variant.
    pub fn is_extension(&self) -> bool {
        matches!(self, Self::Extension(_))
    }

    fn known(name: &str) -> Option<Self> {
        Self::KNOWN
            .iter()
            .find(|grant_type| grant_type.as_str() == name)
            .cloned()
    }
}

/// Why a string is not a [`GrantType`]: it is empty or holds a character
/// other than visible ASCII.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidGrantType;

impl fmt::Display for InvalidGrantType {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a grant type must be a non-empty string of visible ASCII")
    }
}

impl StdError for InvalidGrantType {}

fn checked(name: &str) -> Result<(), InvalidGrantType> {
    if !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_graphic()) {
        Ok(())
    } else {
        Err(InvalidGrantType)
    }
}

impl FromStr for GrantType {
    type Err = InvalidGrantType;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        checked(name)?;
        Ok(Self::known(name)
            .unwrap_or_else(|| Self::Extension(ExtensionGrantType(name.to_owned()))))
    }
}

impl TryFrom<&str> for GrantType {
    type Error = InvalidGrantType;

    fn try_from(name: &str) -> Result<Self, Self::Error> {
        name.parse()
    }
}

impl TryFrom<String> for GrantType {
    type Error = InvalidGrantType;

    fn try_from(name: String) -> Result<Self, Self::Error> {
        checked(&name)?;
        Ok(Self::known(&name).unwrap_or(Self::Extension(ExtensionGrantType(name))))
    }
}

impl fmt::Display for GrantType {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl PartialEq<str> for GrantType {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for GrantType {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl Serialize for GrantType {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for GrantType {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::try_from(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_known_name_parses_to_its_named_variant() {
        for grant_type in GrantType::KNOWN {
            let parsed: GrantType = grant_type.as_str().parse().unwrap();
            assert_eq!(&parsed, grant_type);
            assert!(!parsed.is_extension());
            let owned = GrantType::try_from(grant_type.as_str().to_owned()).unwrap();
            assert_eq!(&owned, grant_type);
        }
    }

    #[test]
    fn an_unknown_name_is_an_extension_that_keeps_its_exact_spelling() {
        let parsed: GrantType = "Password".parse().unwrap();
        assert!(parsed.is_extension());
        assert_ne!(parsed, GrantType::Password);
        assert_eq!(parsed.as_str(), "Password");
    }

    #[test]
    fn an_empty_or_non_visible_ascii_name_is_refused() {
        for name in ["", " ", "a b", "refresh_token\n", "caf\u{e9}", "\u{7f}"] {
            assert_eq!(name.parse::<GrantType>(), Err(InvalidGrantType), "{name:?}");
        }
    }

    #[test]
    fn grant_types_serialize_as_their_wire_names() {
        let json =
            serde_json::to_string(&[GrantType::DeviceCode, "urn:example:custom".parse().unwrap()])
                .unwrap();
        assert_eq!(
            json,
            r#"["urn:ietf:params:oauth:grant-type:device_code","urn:example:custom"]"#
        );
        let back: Vec<GrantType> = serde_json::from_str(&json).unwrap();
        assert_eq!(back[0], GrantType::DeviceCode);
        assert_eq!(back[1], "urn:example:custom");
        assert!(serde_json::from_str::<GrantType>(r#""""#).is_err());
    }

    #[test]
    fn a_list_with_one_invalid_name_fails_to_deserialize() {
        let error = serde_json::from_str::<Vec<GrantType>>(r#"["authorization_code","bad name"]"#)
            .unwrap_err();
        assert!(error.to_string().contains("visible ASCII"), "{error}");
    }
}
