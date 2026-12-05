//! [`OAuth2Types`], which names an application's client, user and scope types.

use std::fmt::Debug;

use crate::models::{Client, User};
use crate::scope::Scope;

/// The client, user and scope types an application uses, named once instead
/// of as three generic parameters on every model and service.
///
/// # Example
///
/// ```
/// use std::borrow::Cow;
///
/// use udibo_oauth2::models::{Client, GrantType, User};
/// use udibo_oauth2::scope::BasicScope;
/// use udibo_oauth2::OAuth2Types;
///
/// #[derive(Clone, Debug)]
/// struct MyClient {
///     id: String,
///     grants: Vec<GrantType>,
/// }
///
/// impl Client for MyClient {
///     fn id(&self) -> &str {
///         &self.id
///     }
///
///     fn grants(&self) -> &[GrantType] {
///         &self.grants
///     }
/// }
///
/// #[derive(Clone, Debug)]
/// struct MyUser {
///     id: String,
/// }
///
/// impl User for MyUser {
///     fn id(&self) -> Cow<'_, str> {
///         Cow::Borrowed(&self.id)
///     }
/// }
///
/// #[derive(Clone, Debug)]
/// struct App;
///
/// impl OAuth2Types for App {
///     type Client = MyClient;
///     type User = MyUser;
///     type Scope = BasicScope;
/// }
/// ```
pub trait OAuth2Types: Clone + Debug + Send + Sync + 'static {
    /// The application's client type.
    type Client: Client + Clone + Debug + Send + Sync + 'static;
    /// The application's user type, which names its id through [`User`].
    type User: User + Clone + Debug + Send + Sync + 'static;
    /// The application's scope type, usually [`BasicScope`](crate::scope::BasicScope).
    type Scope: Scope + Debug + Send + Sync + 'static;
}
