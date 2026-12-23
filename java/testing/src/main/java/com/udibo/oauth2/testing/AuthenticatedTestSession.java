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
 * @param <C> the application's client type
 * @param <U> the application's user type
 */
public record AuthenticatedTestSession<C extends Client, U extends User>(
    C client,
    @Nullable U user,
    @Nullable Scope scope,
    Duration accessTokenLifetime,
    @Nullable Map<String, @Nullable Object> claims) {
  /** The access token's lifetime when none is set: one hour. */
  public static final Duration DEFAULT_ACCESS_TOKEN_LIFETIME = Duration.ofHours(1);

  /**
   * Checks the parts and copies {@code claims} into an unmodifiable map.
   *
   * @param client the client
   * @param user the user, or {@code null}
   * @param scope the scope, or {@code null}
   * @param accessTokenLifetime the lifetime, which must be positive
   * @param claims the claims, or {@code null}
   */
  public AuthenticatedTestSession(
      C client,
      @Nullable U user,
      @Nullable Scope scope,
      Duration accessTokenLifetime,
      @Nullable Map<String, @Nullable Object> claims) {
    this.client = Objects.requireNonNull(client, "client");
    this.user = user;
    this.scope = scope;
    Objects.requireNonNull(accessTokenLifetime, "accessTokenLifetime");
    if (accessTokenLifetime.isNegative() || accessTokenLifetime.isZero()) {
      throw new IllegalArgumentException("accessTokenLifetime must be positive");
    }
    this.accessTokenLifetime = accessTokenLifetime;
    Map<String, @Nullable Object> copy = null;
    if (claims != null) {
      Map<String, @Nullable Object> values = new LinkedHashMap<>(claims);
      copy = Collections.unmodifiableMap(values);
    }
    this.claims = copy;
  }

  /**
   * A token for {@code client} with no user, scope or claims, for an hour.
   *
   * @param client the client
   * @param <C> the application's client type
   * @param <U> the application's user type
   * @return the session
   */
  public static <C extends Client, U extends User> AuthenticatedTestSession<C, U> of(C client) {
    return new AuthenticatedTestSession<>(client, null, null, DEFAULT_ACCESS_TOKEN_LIFETIME, null);
  }

  /**
   * This session, issuing the token for {@code value}.
   *
   * @param value the user
   * @return the session
   */
  public AuthenticatedTestSession<C, U> withUser(U value) {
    return new AuthenticatedTestSession<>(client, value, scope, accessTokenLifetime, claims);
  }

  /**
   * This session, granting {@code value}.
   *
   * @param value the scope
   * @return the session
   */
  public AuthenticatedTestSession<C, U> withScope(Scope value) {
    return new AuthenticatedTestSession<>(client, user, value, accessTokenLifetime, claims);
  }

  /**
   * This session, with an access token that lives for {@code value}.
   *
   * @param value the lifetime
   * @return the session
   */
  public AuthenticatedTestSession<C, U> withAccessTokenLifetime(Duration value) {
    return new AuthenticatedTestSession<>(client, user, scope, value, claims);
  }

  /**
   * This session, caching {@code value} as the session's user claims.
   *
   * @param value the claims
   * @return the session
   */
  public AuthenticatedTestSession<C, U> withClaims(Map<String, @Nullable Object> value) {
    return new AuthenticatedTestSession<>(client, user, scope, accessTokenLifetime, value);
  }
}
