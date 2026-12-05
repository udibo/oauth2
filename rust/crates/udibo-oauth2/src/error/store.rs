use std::error::Error as StdError;
use std::fmt;
use std::sync::Arc;

use super::OAuth2Error;

type BoxedError = Box<dyn StdError + Send + Sync + 'static>;

/// The error a store returns: whatever its database or service gave it, or an
/// [`OAuth2Error`] the store chose to answer with.
///
/// Any `std::error::Error` converts into it, so a store implementation uses
/// `?` on its database calls. Like `anyhow::Error`, it does not implement
/// `std::error::Error` itself, which is what lets that conversion cover every
/// error type, `OAuth2Error` included.
///
/// The library converts it back at the endpoint (root `PORTING.md` rule 8).
/// It looks only at the outermost error: an [`OAuth2Error`] is answered as
/// itself, and anything else is answered as `server_error` with the original
/// kept as its unexposed [`source`](StdError::source). An error wrapped
/// inside another is never searched for an `OAuth2Error`.
///
/// # Example
///
/// ```
/// use udibo_oauth2::error::{ErrorCode, OAuth2Error, StoreError};
///
/// fn read(row: Option<&str>) -> Result<u32, StoreError> {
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
pub struct StoreError(BoxedError);

impl StoreError {
    /// Wraps `error`. The same as `StoreError::from(error)`.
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

impl<E: StdError + Send + Sync + 'static> From<E> for StoreError {
    fn from(error: E) -> Self {
        Self(Box::new(error))
    }
}

impl fmt::Debug for StoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.0, formatter)
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, formatter)
    }
}

impl From<StoreError> for OAuth2Error {
    fn from(error: StoreError) -> Self {
        match error.0.downcast::<OAuth2Error>() {
            Ok(error) => *error,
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
        let converted = OAuth2Error::from(StoreError::from(original.clone()));
        assert_eq!(converted, original);
        assert_eq!(converted.headers(), original.headers());
    }

    #[test]
    fn any_other_error_is_a_server_error_that_keeps_it_as_the_source() {
        let converted = OAuth2Error::from(StoreError::new(Database));
        assert_eq!(converted.code(), ErrorCode::Server);
        assert_eq!(converted.description(), Some("unexpected error"));
        assert_eq!(converted.source().unwrap().to_string(), "connection lost");
    }

    #[test]
    fn an_oauth2_error_inside_another_error_is_not_searched_for() {
        let inner = OAuth2Error::new(ErrorCode::InvalidGrant, "spent");
        let converted = OAuth2Error::from(StoreError::new(Wrapper(inner)));
        assert_eq!(converted.code(), ErrorCode::Server);
    }

    #[test]
    fn a_message_is_a_server_error_whose_source_keeps_the_message() {
        let converted = OAuth2Error::from(StoreError::msg("row missing"));
        assert_eq!(converted.code(), ErrorCode::Server);
        assert_eq!(converted.source().unwrap().to_string(), "row missing");
    }

    #[test]
    fn downcast_returns_the_wrapped_error_or_the_store_error() {
        assert!(StoreError::new(Database).is::<Database>());
        assert!(
            StoreError::new(Database)
                .downcast_ref::<Database>()
                .is_some()
        );
        let error = StoreError::new(Database)
            .downcast::<OAuth2Error>()
            .unwrap_err();
        assert!(error.downcast::<Database>().is_ok());
    }

    #[test]
    fn question_mark_converts_any_error() {
        fn parse(text: &str) -> Result<u32, StoreError> {
            Ok(text.parse::<u32>()?)
        }
        assert_eq!(parse("7").unwrap(), 7);
        assert!(parse("x").unwrap_err().is::<std::num::ParseIntError>());
    }
}
