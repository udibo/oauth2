use std::borrow::Cow;

/// What the servers need from an application's user type: its id.
///
/// The id keys the user's tokens ([`revoke_by_user`]) and, through
/// [`subject`](Self::subject), is the `sub` of ID tokens, UserInfo and
/// introspection. It returns a [`Cow`] so a user keyed by a `String` borrows
/// it and one keyed by a number or UUID formats it.
///
/// [`revoke_by_user`]: crate::services::TokenStore::revoke_by_user
///
/// # Example
///
/// ```
/// use std::borrow::Cow;
///
/// use udibo_oauth2::models::User;
///
/// #[derive(Clone, Debug)]
/// struct Account {
///     id: u64,
///     email: String,
/// }
///
/// impl User for Account {
///     fn id(&self) -> Cow<'_, str> {
///         Cow::Owned(self.id.to_string())
///     }
/// }
///
/// let account = Account { id: 42, email: "a@example.com".into() };
/// assert_eq!(account.id(), "42");
/// assert_eq!(account.subject(), "42");
/// ```
pub trait User {
    /// The user's stable, unique id.
    fn id(&self) -> Cow<'_, str>;

    /// The `sub` claim the authorization server states for the user.
    /// Defaults to [`id`](Self::id); override it to issue another stable
    /// identifier, such as a pairwise subject.
    fn subject(&self) -> Cow<'_, str> {
        self.id()
    }

    /// The user's login name, stated as `username` in introspection
    /// responses (RFC 7662 section 2.2) and looked up by the password grant's
    /// in-memory store. Defaults to `None`; an empty name counts as none.
    fn username(&self) -> Option<Cow<'_, str>> {
        None
    }
}

/// A user that is its own id.
impl User for String {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed(self)
    }
}
