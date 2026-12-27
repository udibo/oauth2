package com.udibo.oauth2;

import java.time.Instant;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * What a grant asks a {@link TokenGenerator} to mint as an access token.
 *
 * <p>{@code user} is {@code null} for a client acting as its own resource owner (client
 * credentials); a signed-token generator names the client as the subject then, per RFC 9068 §2.2.
 * {@code expiresAt} is the expiry the grant will store, already clamped to the refresh family's
 * cap, so a signed token's {@code exp} never outlives what the server honors. {@code resource} is
 * the RFC 8707 target the token is bound to; a signed token must restrict its audience to it.
 *
 * @param client the client the token is issued to
 * @param user the resource owner, or {@code null} for client credentials
 * @param scope the granted scope, or {@code null}
 * @param authenticationContext the authentication event the token carries, or {@code null}
 * @param expiresAt the expiry the grant stores for this token, or {@code null}
 * @param resource the RFC 8707 resource the token is bound to, or {@code null}
 * @param extensions further claims the token states, such as {@code act} and {@code cnf}
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public record AccessTokenRequest<TClient extends Client, TUser extends User>(
    TClient client,
    @Nullable TUser user,
    @Nullable Scope scope,
    @Nullable AuthenticationContext authenticationContext,
    @Nullable Instant expiresAt,
    @Nullable String resource,
    AccessTokenExtensions extensions) {
  /** Checks the required fields. */
  public AccessTokenRequest {
    Objects.requireNonNull(client, "client");
    Objects.requireNonNull(extensions, "extensions");
  }

  /**
   * A request for {@code client} and {@code user} with nothing else set.
   *
   * @param client the client
   * @param user the resource owner, or {@code null}
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @return the request
   */
  public static <TClient extends Client, TUser extends User> AccessTokenRequest<TClient, TUser> of(
      TClient client, @Nullable TUser user) {
    return new AccessTokenRequest<>(
        client, user, null, null, null, null, AccessTokenExtensions.NONE);
  }
}
