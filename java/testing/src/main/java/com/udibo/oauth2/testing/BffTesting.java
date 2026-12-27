package com.udibo.oauth2.testing;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.ClientToken;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.TokenStore;
import com.udibo.oauth2.User;
import com.udibo.oauth2.bff.Bff;
import com.udibo.oauth2.bff.SessionData;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import org.jspecify.annotations.Nullable;

/**
 * Helpers for testing an application behind a {@link Bff}: seed a session without the sign-in round
 * trip, age its access token so the next request refreshes it, and read what the store holds.
 *
 * <p>The port of TypeScript's {@code createTestSession}, {@code createAuthenticatedTestSession},
 * {@code forceTokenExpiry} and {@code readTestSession}. Each answers or takes a {@code Cookie}
 * header value ({@code name=value}); a bare cookie value is taken as is.
 */
public final class BffTesting {
  private static final SecureRandom RANDOM = new SecureRandom();

  private BffTesting() {}

  /**
   * Seeds a session with every default in {@code bff}'s store.
   *
   * @param bff the BFF
   * @return the {@code Cookie} header value for the session
   * @throws Exception when the store cannot create the session
   * @see #createTestSession(Bff, TestSession)
   */
  public static String createTestSession(Bff bff) throws Exception {
    return createTestSession(bff, TestSession.DEFAULTS);
  }

  /**
   * Seeds a session in {@code bff}'s store and answers a {@code Cookie} header value for it,
   * skipping the sign-in round trip.
   *
   * <p>The default access token is random and unknown to any resource server: enough for the
   * session endpoint, which shows the cached claims, but {@link Bff#protect} answers 401 for it.
   * Use {@link #createAuthenticatedTestSession} for protected routes.
   *
   * @param bff the BFF
   * @param session what to seed
   * @return the {@code Cookie} header value for the session
   * @throws Exception when the store cannot create the session
   */
  public static String createTestSession(Bff bff, TestSession session) throws Exception {
    Instant now = bff.clock().instant();
    ClientToken tokens = session.tokens();
    if (tokens == null) {
      tokens =
          new ClientToken(
              Secret.of(randomToken()),
              "Bearer",
              null,
              null,
              null,
              now.plus(AuthenticatedTestSession.DEFAULT_ACCESS_TOKEN_LIFETIME));
    }
    Secret refreshToken = session.refreshToken();
    if (refreshToken != null) {
      tokens =
          new ClientToken(
              tokens.accessToken(),
              tokens.tokenType(),
              refreshToken,
              tokens.idToken(),
              tokens.scope(),
              tokens.expiresAt());
    }
    Instant createdAt = session.createdAt();
    Instant updatedAt = session.updatedAt();
    SessionData data =
        new SessionData(
            tokens,
            session.user(),
            null,
            createdAt == null ? now : createdAt,
            updatedAt == null ? now : updatedAt);
    return bff.cookieName() + "=" + bff.sessionStore().create(data);
  }

  /**
   * Saves a real access token in {@code tokenStore} and seeds a BFF session that holds it,
   * answering its {@code Cookie} header value: the setup for a route guarded by {@link Bff#protect}
   * with a resource server that reads {@code tokenStore}.
   *
   * @param bff the BFF
   * @param tokenStore the token store the resource server reads
   * @param session what to mint
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @return the {@code Cookie} header value for the session
   * @throws Exception when the token store or the session store fails
   */
  public static <TClient extends Client, TUser extends User> String createAuthenticatedTestSession(
      Bff bff,
      TokenStore<TClient, TUser> tokenStore,
      AuthenticatedTestSession<TClient, TUser> session)
      throws Exception {
    Secret accessToken = Secret.of(randomToken());
    Instant expiresAt = bff.clock().instant().plus(session.accessTokenLifetime());
    tokenStore.save(
        Token.<TClient, TUser>builder(accessToken, session.client())
            .accessTokenExpiresAt(expiresAt)
            .user(session.user())
            .scope(session.scope())
            .build());
    ClientToken tokens = new ClientToken(accessToken, "Bearer", null, null, null, expiresAt);
    TestSession seeded = TestSession.DEFAULTS.withTokens(tokens);
    var claims = session.claims();
    if (claims != null) {
      seeded = seeded.withUser(claims);
    }
    return createTestSession(bff, seeded);
  }

  /**
   * Ages the access token of the session {@code cookieHeader} names to a second ago.
   *
   * @param bff the BFF
   * @param cookieHeader the {@code Cookie} header value, or the bare cookie value
   * @return the {@code Cookie} header value to send next
   * @throws Exception when the store fails
   * @see #forceTokenExpiry(Bff, String, Instant)
   */
  public static String forceTokenExpiry(Bff bff, String cookieHeader) throws Exception {
    return forceTokenExpiry(bff, cookieHeader, null);
  }

  /**
   * Ages the access token of the session {@code cookieHeader} names so the next request through
   * {@link Bff#attachToken} refreshes it, and answers the {@code Cookie} header value to send next:
   * the same for a stateful store, resealed for a stateless one.
   *
   * @param bff the BFF
   * @param cookieHeader the {@code Cookie} header value, or the bare cookie value
   * @param expiredAt the access token's new expiry, or {@code null} for a second ago
   * @return the {@code Cookie} header value to send next
   * @throws IllegalArgumentException when the header names no live session
   * @throws Exception when the store fails
   */
  public static String forceTokenExpiry(Bff bff, String cookieHeader, @Nullable Instant expiredAt)
      throws Exception {
    String value = cookieValue(cookieHeader, bff.cookieName());
    SessionData data = bff.sessionStore().read(value);
    if (data == null) {
      throw new IllegalArgumentException(
          "forceTokenExpiry: no session found for cookie value \"" + value + "\"");
    }
    Instant now = bff.clock().instant();
    ClientToken held = data.tokens();
    ClientToken aged =
        new ClientToken(
            held.accessToken(),
            held.tokenType(),
            held.refreshToken(),
            held.idToken(),
            held.scope(),
            expiredAt == null ? now.minus(Duration.ofSeconds(1)) : expiredAt);
    String next = bff.sessionStore().update(value, data.withTokens(aged).withUpdatedAt(now));
    return bff.cookieName() + "=" + next;
  }

  /**
   * The session the store holds under {@code cookieHeader}.
   *
   * @param bff the BFF
   * @param cookieHeader the {@code Cookie} header value, or the bare cookie value
   * @return the session, or {@code null} when the store holds none
   * @throws IllegalArgumentException when the header has no cookie of the BFF's name
   * @throws Exception when the store fails
   */
  public static @Nullable SessionData readTestSession(Bff bff, String cookieHeader)
      throws Exception {
    return bff.sessionStore().read(cookieValue(cookieHeader, bff.cookieName()));
  }

  static String cookieValue(String header, String name) {
    if (header.indexOf('=') < 0) {
      return header;
    }
    for (String cookie : header.split(";", -1)) {
      int eq = cookie.indexOf('=');
      if (eq >= 0 && cookie.substring(0, eq).trim().equals(name)) {
        return cookie.substring(eq + 1).trim();
      }
    }
    throw new IllegalArgumentException(
        "cookie \"" + name + "\" not found in header \"" + header + "\"");
  }

  private static String randomToken() {
    byte[] bytes = new byte[16];
    RANDOM.nextBytes(bytes);
    return HexFormat.of().formatHex(bytes);
  }
}
