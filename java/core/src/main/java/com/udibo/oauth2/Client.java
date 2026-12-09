package com.udibo.oauth2;

import java.util.List;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * A registered OAuth client, as the library reads it. An application implements this on its own
 * client type and names that type as {@code TClient} where the library is generic (rule 5 of the
 * repository's {@code PORTING.md}).
 *
 * <p>Every method but {@link #id()} has a default that is the safe choice: no grants, no redirect
 * URIs, no post-logout redirect URIs, no DPoP binding requirement, and JWT access tokens.
 *
 * <p>Client ids and user ids are a token's {@code sub}, so the application allocates them from
 * disjoint namespaces; {@link #subject(Client, User)} refuses a user id equal to its client's id.
 *
 * {@snippet :
 * record App(String id, Set<GrantType> grants, List<String> redirectUris) implements Client {}
 *
 * Client client =
 *     new App(
 *         "app",
 *         Set.of(GrantType.Standard.AUTHORIZATION_CODE, GrantType.Standard.REFRESH_TOKEN),
 *         List.of("https://app.example.com/callback"));
 * }
 */
public interface Client {
  /**
   * The client id. It must not be empty.
   *
   * @return the client id
   */
  String id();

  /**
   * The grant types the client may use. Empty, the default, allows none.
   *
   * @return the grant types
   */
  default Set<GrantType> grants() {
    return Set.of();
  }

  /**
   * The redirect URIs registered for the authorization code flow, matched as the authorization
   * server's redirect validation describes. Empty, the default, authorizes none.
   *
   * @return the registered redirect URIs
   */
  default List<String> redirectUris() {
    return List.of();
  }

  /**
   * Where the authorization server may send the browser after an RP-initiated logout, matched by
   * exact string only. Empty, the default, authorizes none.
   *
   * @return the registered post-logout redirect URIs
   */
  default List<String> postLogoutRedirectUris() {
    return List.of();
  }

  /**
   * Whether every access token this client is issued must be DPoP-bound. Defaults to {@code false}.
   *
   * @return whether DPoP is required
   */
  default boolean dpopBoundAccessTokens() {
    return false;
  }

  /**
   * The format of the access tokens this client is issued. Defaults to {@link
   * AccessTokenFormat#JWT}.
   *
   * @return the access token format
   */
  default AccessTokenFormat accessTokenFormat() {
    return AccessTokenFormat.JWT;
  }

  /**
   * The algorithm this client's JWT access tokens are signed with, or {@code null}, the default,
   * for the signing key provider's default key. The provider must hold a current key for it.
   *
   * @return the algorithm, or {@code null}
   */
  default @Nullable SigningAlgorithm accessTokenSignedResponseAlg() {
    return null;
  }

  /**
   * The algorithm this client's ID tokens are signed with, or {@code null}, the default, for the
   * signing key provider's default key. The provider must hold a current key for it.
   *
   * @return the algorithm, or {@code null}
   */
  default @Nullable SigningAlgorithm idTokenSignedResponseAlg() {
    return null;
  }

  /**
   * The {@code sub} for a grant: the user's id, or the client's id for a grant with no user.
   *
   * @param client the client the grant is for
   * @param user the resource owner, or {@code null} for a client acting on its own behalf
   * @return the subject
   * @throws IllegalArgumentException when an id is empty, or the user's id equals the client's
   */
  static String subject(Client client, @Nullable User user) {
    String clientId = client.id();
    if (clientId.isEmpty()) {
      throw new IllegalArgumentException("a client id cannot be empty");
    }
    if (user == null) {
      return clientId;
    }
    String userId = user.id();
    if (userId.isEmpty()) {
      throw new IllegalArgumentException("a user id cannot be empty");
    }
    if (userId.equals(clientId)) {
      throw new IllegalArgumentException(
          "a user id cannot equal its client's id: allocate them from disjoint namespaces");
    }
    return userId;
  }
}
