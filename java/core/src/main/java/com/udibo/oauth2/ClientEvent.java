package com.udibo.oauth2;

/**
 * A change to one {@link ClientSession}, delivered to its listeners after the change commits.
 *
 * <p>Token-carrying events hold an access-token bundle without the refresh token: the refresh
 * credential stays private to the session.
 */
public sealed interface ClientEvent
    permits ClientEvent.Authenticated,
        ClientEvent.TokenRefreshed,
        ClientEvent.LoggedOut,
        ClientEvent.Failed {

  /**
   * A sign-in completed and its tokens were committed.
   *
   * @param tokens the committed tokens, without the refresh token
   */
  record Authenticated(ClientToken tokens) implements ClientEvent {}

  /**
   * A refresh completed and the rotated tokens were committed.
   *
   * @param tokens the committed tokens, without the refresh token
   */
  record TokenRefreshed(ClientToken tokens) implements ClientEvent {}

  /**
   * The session's credentials were cleared.
   *
   * @param reason why
   */
  record LoggedOut(Reason reason) implements ClientEvent {}

  /**
   * An operation failed without changing the committed credentials (or while clearing them).
   *
   * @param error the failure
   */
  record Failed(Exception error) implements ClientEvent {}

  /** Why a session logged out. */
  enum Reason {
    /** The application called {@link ClientSession#logout}. */
    USER,
    /** The issuer answered a refresh with {@code invalid_grant}, so the session was dead. */
    INVALID_GRANT
  }
}
