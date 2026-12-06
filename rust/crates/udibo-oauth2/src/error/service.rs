use std::error::Error as StdError;
use std::fmt;
use std::sync::Arc;

use super::OAuth2Error;

type BoxedError = Box<dyn StdError + Send + Sync + 'static>;

/// The error code the application writes returns: a store, and in time every
/// hook and policy in [`services`](crate::services). It holds whatever the
/// database or service gave it, or an [`OAuth2Error`] the code chose to answer
/// with.
///
/// Any `std::error::Error` converts into it, so an implementation uses `?` on
/// its database calls. Like `anyhow::Error`, it does not implement
/// `std::error::Error` itself, which is what lets that conversion cover every
/// error type, `OAuth2Error` included. For an `anyhow::Error` or a boxed
/// error, which do not implement `Error`, use [`from_boxed`](Self::from_boxed):
/// `.map_err(|error| ServiceError::from_boxed(error.into()))`.
///
/// The library converts it back at the endpoint (root `PORTING.md` rule 8):
///
/// - Only the outermost error is inspected. An [`OAuth2Error`] is answered as
///   itself unless it [is about an upstream server](OAuth2Error::is_upstream):
///   one the library's client raised about its exchange with another server,
///   which is answered as `server_error` like any other failure.
/// - The response carries only the headers `spec/errors.yaml` allows on the
///   error's code (see [`error_response`](crate::error::error_response)), so a
///   `Set-Cookie` or `Location` on it is dropped.
/// - Anything else is answered as `server_error` (500), with the original
///   kept as its unexposed [`source`](StdError::source). Nothing of it reaches
///   the response.
/// - An `OAuth2Error` wrapped inside your own error type (a `thiserror` enum
///   with `#[from] OAuth2Error`) is not looked for, so it becomes a 500, and in
///   a code exchange a failure that leaves the code claimable. Return the
///   `OAuth2Error` itself to refuse.
/// - Return `temporarily_unavailable` yourself to answer 503 for an outage.
/// - The library may log the `Display` text of the error, so a driver that
///   prints parameter values puts them in logs.
///
/// # Example
///
/// ```
/// use udibo_oauth2::error::{ErrorCode, OAuth2Error, ServiceError};
///
/// fn read(row: Option<&str>) -> Result<u32, ServiceError> {
///     let Some(row) = row else {
///         return Err(OAuth2Error::new(ErrorCode::InvalidGrant, "unknown code").into());
///     };
///     Ok(row.parse::<u32>()?)
/// }
///
/// let refused = OAuth2Error::from(read(None).unwrap_err());
/// assert_eq!(refused.code(), ErrorCode::InvalidGrant);
///
/// let failed = OAuth2Error::from(read(Some("x")).unwrap_err());
/// assert_eq!(failed.code(), ErrorCode::Server);
/// assert!(std::error::Error::source(&failed).is_some());
/// ```
pub struct ServiceError(BoxedError);

impl ServiceError {
    /// Wraps a boxed error, such as an `anyhow::Error` converted with
    /// `.into()`. A boxed [`OAuth2Error`] still passes through.
    pub fn from_boxed(error: Box<dyn StdError + Send + Sync + 'static>) -> Self {
        Self(error)
    }

    /// Wraps `error`. The same as `ServiceError::from(error)`.
    pub fn new(error: impl StdError + Send + Sync + 'static) -> Self {
        Self(Box::new(error))
    }

    /// An error with only a message, for a failure that has no error value
    /// of its own. It is answered as `server_error`; the message is kept for
    /// logs and never sent to the client.
    pub fn msg(message: impl fmt::Display + fmt::Debug + Send + Sync + 'static) -> Self {
        Self(Box::new(MessageError(message)))
    }

    /// Whether the wrapped error is an `E`.
    pub fn is<E: StdError + 'static>(&self) -> bool {
        self.0.is::<E>()
    }

    /// The wrapped error, if it is an `E`.
    pub fn downcast_ref<E: StdError + 'static>(&self) -> Option<&E> {
        self.0.downcast_ref()
    }

    /// The wrapped error, if it is an `E`; otherwise `self` unchanged.
    pub fn downcast<E: StdError + 'static>(self) -> Result<E, Self> {
        self.0.downcast().map(|error| *error).map_err(Self)
    }

    /// The wrapped error.
    pub fn into_inner(self) -> Box<dyn StdError + Send + Sync + 'static> {
        self.0
    }
}

impl<E: StdError + Send + Sync + 'static> From<E> for ServiceError {
    fn from(error: E) -> Self {
        Self(Box::new(error))
    }
}

impl fmt::Debug for ServiceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, formatter)
    }
}

impl fmt::Display for ServiceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, formatter)
    }
}

impl From<ServiceError> for Box<dyn StdError + Send + Sync + 'static> {
    fn from(error: ServiceError) -> Self {
        error.0
    }
}

impl From<ServiceError> for Box<dyn StdError + 'static> {
    fn from(error: ServiceError) -> Self {
        error.0
    }
}

impl From<ServiceError> for OAuth2Error {
    fn from(error: ServiceError) -> Self {
        match error.0.downcast::<OAuth2Error>() {
            Ok(error) if !error.is_upstream() => *error,
            Ok(upstream) => OAuth2Error::unexpected_boxed(Arc::new(*upstream)),
            Err(other) => OAuth2Error::unexpected_boxed(Arc::from(other)),
        }
    }
}

struct MessageError<M>(M);

impl<M: fmt::Debug> fmt::Debug for MessageError<M> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, formatter)
    }
}

impl<M: fmt::Display> fmt::Display for MessageError<M> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, formatter)
    }
}

impl<M: fmt::Display + fmt::Debug> StdError for MessageError<M> {}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::error::ErrorCode;

    #[derive(Debug)]
    struct Database;

    impl fmt::Display for Database {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("connection lost")
        }
    }

    impl StdError for Database {}

    #[derive(Debug)]
    struct Wrapper(OAuth2Error);

    impl fmt::Display for Wrapper {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("wrapped")
        }
    }

    impl StdError for Wrapper {
        fn source(&self) -> Option<&(dyn StdError + 'static)> {
            Some(&self.0)
        }
    }

    #[test]
    fn an_oauth2_error_passes_through_unchanged() {
        let original = OAuth2Error::new(ErrorCode::InvalidGrant, "spent").with_header(
            http::header::CACHE_CONTROL,
            http::HeaderValue::from_static("no-store"),
        );
        let converted = OAuth2Error::from(ServiceError::from(original.clone()));
        assert_eq!(converted, original);
        assert_eq!(converted.headers(), original.headers());
    }

    #[test]
    fn any_other_error_is_a_server_error_that_keeps_it_as_the_source() {
        let converted = OAuth2Error::from(ServiceError::new(Database));
        assert_eq!(converted.code(), ErrorCode::Server);
        assert_eq!(converted.description(), Some("unexpected error"));
        assert_eq!(converted.source().unwrap().to_string(), "connection lost");
    }

    #[test]
    fn an_upstream_oauth2_error_is_a_server_error_that_keeps_it_as_the_source() {
        let upstream = OAuth2Error::new(ErrorCode::InvalidClient, "upstream says no")
            .with_header(
                http::header::WWW_AUTHENTICATE,
                http::HeaderValue::from_static("Basic realm=\"upstream\""),
            )
            .into_upstream();
        let converted = OAuth2Error::from(ServiceError::from(upstream));
        assert_eq!(converted.code(), ErrorCode::Server);
        assert_eq!(converted.description(), Some("unexpected error"));
        assert!(converted.headers().is_empty());
        assert!(!converted.is_upstream());
        let source = converted
            .source()
            .unwrap()
            .downcast_ref::<OAuth2Error>()
            .unwrap();
        assert_eq!(source.code(), ErrorCode::InvalidClient);
    }

    #[test]
    fn an_oauth2_error_inside_another_error_is_not_searched_for() {
        let inner = OAuth2Error::new(ErrorCode::InvalidGrant, "spent");
        let converted = OAuth2Error::from(ServiceError::new(Wrapper(inner)));
        assert_eq!(converted.code(), ErrorCode::Server);
    }

    #[test]
    fn a_message_is_a_server_error_whose_source_keeps_the_message() {
        let converted = OAuth2Error::from(ServiceError::msg("row missing"));
        assert_eq!(converted.code(), ErrorCode::Server);
        assert_eq!(converted.source().unwrap().to_string(), "row missing");
    }

    #[test]
    fn downcast_returns_the_wrapped_error_or_the_store_error() {
        assert!(ServiceError::new(Database).is::<Database>());
        assert!(
            ServiceError::new(Database)
                .downcast_ref::<Database>()
                .is_some()
        );
        let error = ServiceError::new(Database)
            .downcast::<OAuth2Error>()
            .unwrap_err();
        assert!(error.downcast::<Database>().is_ok());
    }

    #[test]
    fn a_boxed_oauth2_error_still_passes_through() {
        let boxed: Box<dyn StdError + Send + Sync> =
            Box::new(OAuth2Error::new(ErrorCode::InvalidGrant, "spent"));
        let converted = OAuth2Error::from(ServiceError::from_boxed(boxed));
        assert_eq!(converted.code(), ErrorCode::InvalidGrant);
        let converted = OAuth2Error::from(ServiceError::from_boxed(Box::new(Database)));
        assert_eq!(converted.code(), ErrorCode::Server);
    }

    #[test]
    fn converts_into_a_boxed_error_for_callers_using_question_mark() {
        fn caller() -> Result<(), Box<dyn StdError + Send + Sync>> {
            Err(ServiceError::new(Database))?;
            Ok(())
        }
        assert_eq!(caller().unwrap_err().to_string(), "connection lost");
    }

    #[test]
    fn question_mark_converts_any_error() {
        fn parse(text: &str) -> Result<u32, ServiceError> {
            Ok(text.parse::<u32>()?)
        }
        assert_eq!(parse("7").unwrap(), 7);
        assert!(parse("x").unwrap_err().is::<std::num::ParseIntError>());
    }
}
