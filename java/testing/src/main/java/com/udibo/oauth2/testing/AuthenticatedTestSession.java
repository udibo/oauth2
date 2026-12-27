package com.udibo.oauth2.testing;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.User;
import java.time.Duration;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * What {@link BffTesting#createAuthenticatedTestSession} mints.
 *
 * @param client the client the access token is issued to
 * @param user the user the access token is issued for, or {@code null}
 * @param scope the scope granted to the access token, or {@code null}
 * @param accessTokenLifetime the access token's lifetime
 * @param claims the user claims the session endpoint shows, or {@code null}
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public record AuthenticatedTestSession<TClient extends Client, TUser extends User>(
    TClient client,
    @Nullable TUser user,
    @Nullable Scope scope,
    Duration accessTokenLifetime,
    @Nullable Map<String, @Nullable Object> claims) {
  /** The access token's lifetime when none is set: one hour. */
  public static final Duration DEFAULT_ACCESS_TOKEN_LIFETIME = Duration.ofHours(1);

  /** Checks the parts and copies {@code claims} into an unmodifiable map. */
  public AuthenticatedTestSession {
    Objects.requireNonNull(client, "client");
    Objects.requireNonNull(accessTokenLifetime, "accessTokenLifetime");
    if (accessTokenLifetime.isNegative() || accessTokenLifetime.isZero()) {
      throw new IllegalArgumentException("accessTokenLifetime must be positive");
    }
    if (claims != null) {
      claims = Collections.unmodifiableMap(new LinkedHashMap<>(claims));
    }
  }

  /**
   * A token for {@code client} with no user, scope or claims, for an hour.
   *
   * @param client the client
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @return the session
   */
  public static <TClient extends Client, TUser extends User>
      AuthenticatedTestSession<TClient, TUser> of(TClient client) {
    return new AuthenticatedTestSession<>(client, null, null, DEFAULT_ACCESS_TOKEN_LIFETIME, null);
  }

  /**
   * This session, issuing the token for {@code value}.
   *
   * @param value the user
   * @return the session
   */
  public AuthenticatedTestSession<TClient, TUser> withUser(TUser value) {
    return new AuthenticatedTestSession<>(client, value, scope, accessTokenLifetime, claims);
  }

  /**
   * This session, granting {@code value}.
   *
   * @param value the scope
   * @return the session
   */
  public AuthenticatedTestSession<TClient, TUser> withScope(Scope value) {
    return new AuthenticatedTestSession<>(client, user, value, accessTokenLifetime, claims);
  }

  /**
   * This session, with an access token that lives for {@code value}.
   *
   * @param value the lifetime
   * @return the session
   */
  public AuthenticatedTestSession<TClient, TUser> withAccessTokenLifetime(Duration value) {
    return new AuthenticatedTestSession<>(client, user, scope, value, claims);
  }

  /**
   * This session, caching {@code value} as the session's user claims.
   *
   * @param value the claims
   * @return the session
   */
  public AuthenticatedTestSession<TClient, TUser> withClaims(Map<String, @Nullable Object> value) {
    return new AuthenticatedTestSession<>(client, user, scope, accessTokenLifetime, value);
  }
}
