use async_trait::async_trait;
use serde_json::Value;

use super::jwks::normalize_type;
use crate::OAuth2Types;
use crate::crypto::base64url_decode;
use crate::error::{ErrorCode, OAuth2Error, ServiceError};
use crate::models::Token;
use crate::services::TokenReader;

/// Reads access tokens of either format: a compact JWS whose `typ` header
/// names a JWT access token type (`at+jwt` by default) goes to the JWT
/// reader, normally a [`JwksTokenReader`](super::JwksTokenReader), and
/// anything else to the introspection reader, normally an
/// [`IntrospectionTokenReader`](super::IntrospectionTokenReader).
///
/// Use it for an API whose authorization server may move a client between
/// JWT and opaque access tokens, or change the algorithm it signs with:
/// tokens of both formats keep working during the switch. Each reader keeps
/// its own checks, and the JWT reader's answer is final: a JWT it refuses is
/// never sent to introspection. A JWT whose `typ` is not listed, or that has
/// none, is checked by introspection alone, without the JWT reader's issuer
/// and audience checks.
#[derive(Debug)]
pub struct CombinedTokenReader<J, I> {
    jwt: J,
    introspection: I,
    jwt_types: Vec<String>,
}

impl<J, I> CombinedTokenReader<J, I> {
    /// A reader that sends `at+jwt` tokens to `jwt` and every other token
    /// to `introspection`.
    pub fn new(jwt: J, introspection: I) -> Self {
        Self {
            jwt,
            introspection,
            jwt_types: vec!["at+jwt".to_owned()],
        }
    }

    /// Routes JWTs whose `typ` is one of `jwt_types` to the JWT reader,
    /// compared case-insensitively with an optional `application/` prefix.
    /// Add the type your issuer puts on its JWT access tokens if it is not
    /// `at+jwt`.
    ///
    /// # Errors
    ///
    /// When `jwt_types` is empty, which would leave every JWT to
    /// introspection.
    pub fn with_jwt_types(
        mut self,
        jwt_types: impl IntoIterator<Item = impl AsRef<str>>,
    ) -> Result<Self, OAuth2Error> {
        let jwt_types: Vec<String> = jwt_types
            .into_iter()
            .map(|typ| normalize_type(typ.as_ref()))
            .collect();
        if jwt_types.is_empty() {
            return Err(OAuth2Error::new(
                ErrorCode::Server,
                "CombinedTokenReader jwt_types must name at least one JWT access token type",
            ));
        }
        self.jwt_types = jwt_types;
        Ok(self)
    }

    fn is_jwt_access_token(&self, access_token: &str) -> bool {
        let mut parts = access_token.split('.');
        let (Some(header), Some(_), Some(_), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        header_type(header).is_some_and(|typ| self.jwt_types.contains(&normalize_type(&typ)))
    }
}

fn header_type(encoded: &str) -> Option<String> {
    let header: Value = serde_json::from_slice(&base64url_decode(encoded).ok()?).ok()?;
    header.get("typ")?.as_str().map(str::to_owned)
}

#[async_trait]
impl<T, J, I> TokenReader<T> for CombinedTokenReader<J, I>
where
    T: OAuth2Types,
    J: TokenReader<T>,
    I: TokenReader<T>,
{
    /// What the reader the token's format calls for answers.
    ///
    /// # Errors
    ///
    /// Whatever that reader returns, such as `temporarily_unavailable` when
    /// the issuer cannot be reached.
    async fn get_token(&self, access_token: &str) -> Result<Option<Token<T>>, ServiceError> {
        if self.is_jwt_access_token(access_token) {
            self.jwt.get_token(access_token).await
        } else {
            self.introspection.get_token(access_token).await
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests fail by panicking")]

    use std::sync::Mutex;

    use futures_executor::block_on;

    use super::*;
    use crate::crypto::base64url_encode;
    use crate::models::Client;
    use crate::scope::BasicScope;

    #[derive(Clone, Debug)]
    struct TestClient;

    impl Client for TestClient {
        fn id(&self) -> &str {
            "client"
        }
    }

    #[derive(Clone, Debug)]
    struct App;

    impl OAuth2Types for App {
        type Client = TestClient;
        type User = String;
        type Scope = BasicScope;
    }

    #[derive(Debug, Default)]
    struct Recording {
        seen: Mutex<Vec<String>>,
        accepts: bool,
    }

    #[async_trait]
    impl TokenReader<App> for Recording {
        async fn get_token(&self, access_token: &str) -> Result<Option<Token<App>>, ServiceError> {
            self.seen.lock().unwrap().push(access_token.to_owned());
            Ok(self.accepts.then(|| Token::new(access_token, TestClient)))
        }
    }

    fn jws(header: &str) -> String {
        format!("{}.e30.sig", base64url_encode(header.as_bytes()))
    }

    fn routes(reader: &CombinedTokenReader<Recording, Recording>, token: &str) -> &'static str {
        block_on(TokenReader::<App>::get_token(reader, token)).unwrap();
        let to_jwt = reader.jwt.seen.lock().unwrap().last().map(String::as_str) == Some(token);
        let to_introspection = reader
            .introspection
            .seen
            .lock()
            .unwrap()
            .last()
            .map(String::as_str)
            == Some(token);
        match (to_jwt, to_introspection) {
            (true, false) => "jwt",
            (false, true) => "introspection",
            _ => "both or neither",
        }
    }

    #[test]
    fn routes_an_access_token_jwt_to_the_jwt_reader_and_anything_else_to_introspection() {
        let reader = CombinedTokenReader::new(Recording::default(), Recording::default());
        for (token, expected) in [
            (jws(r#"{"typ":"at+jwt"}"#), "jwt"),
            (jws(r#"{"typ":"application/AT+JWT"}"#), "jwt"),
            (jws(r#"{"typ":"JWT"}"#), "introspection"),
            (jws(r#"{"alg":"ES256"}"#), "introspection"),
            (jws(r#"{"typ":1}"#), "introspection"),
            (jws("[]"), "introspection"),
            (jws("not json"), "introspection"),
            ("opaque-token".to_owned(), "introspection"),
            (format!("{}.x", jws(r#"{"typ":"at+jwt"}"#)), "introspection"),
            ("!!.e30.sig".to_owned(), "introspection"),
        ] {
            assert_eq!(routes(&reader, &token), expected, "{token}");
        }
    }

    #[test]
    fn keeps_the_jwt_readers_refusal_final() {
        let reader = CombinedTokenReader::new(
            Recording::default(),
            Recording {
                accepts: true,
                ..Recording::default()
            },
        );
        let token = jws(r#"{"typ":"at+jwt"}"#);
        assert!(
            block_on(TokenReader::<App>::get_token(&reader, &token))
                .unwrap()
                .is_none()
        );
        assert!(reader.introspection.seen.lock().unwrap().is_empty());
    }

    #[test]
    fn routes_the_jwt_types_it_is_given_and_refuses_none() {
        let reader = CombinedTokenReader::new(Recording::default(), Recording::default())
            .with_jwt_types(["JWT", "application/token+jwt"])
            .unwrap();
        assert_eq!(routes(&reader, &jws(r#"{"typ":"jwt"}"#)), "jwt");
        assert_eq!(routes(&reader, &jws(r#"{"typ":"token+jwt"}"#)), "jwt");
        assert_eq!(
            routes(&reader, &jws(r#"{"typ":"at+jwt"}"#)),
            "introspection"
        );

        let error = CombinedTokenReader::new(Recording::default(), Recording::default())
            .with_jwt_types(Vec::<String>::new())
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::Server);
    }
}
