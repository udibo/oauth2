package com.udibo.oauth2.testing;

import com.udibo.oauth2.ClientToken;
import com.udibo.oauth2.Secret;
import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import org.jspecify.annotations.Nullable;

/**
 * What {@link BffTesting#createTestSession(com.udibo.oauth2.bff.Bff, TestSession)} seeds. Anything
 * left {@code null} gets a default.
 *
 * @param tokens the tokens; by default a random bearer access token that expires in an hour
 * @param refreshToken the refresh token stored with the tokens, or {@code null}; it replaces the
 *     one {@code tokens} holds
 * @param user the user claims the session endpoint shows, or {@code null}
 * @param createdAt the session's creation time; now by default
 * @param updatedAt the session's last write; now by default
 */
public record TestSession(
    @Nullable ClientToken tokens,
    @Nullable Secret refreshToken,
    @Nullable Map<String, @Nullable Object> user,
    @Nullable Instant createdAt,
    @Nullable Instant updatedAt) {
  /** A session with every default. */
  public static final TestSession DEFAULTS = new TestSession(null, null, null, null, null);

  /**
   * Copies {@code user} into an unmodifiable map.
   *
   * @param tokens the tokens, or {@code null}
   * @param refreshToken the refresh token, or {@code null}
   * @param user the user claims, or {@code null}
   * @param createdAt the creation time, or {@code null}
   * @param updatedAt the last write, or {@code null}
   */
  public TestSession(
      @Nullable ClientToken tokens,
      @Nullable Secret refreshToken,
      @Nullable Map<String, @Nullable Object> user,
      @Nullable Instant createdAt,
      @Nullable Instant updatedAt) {
    this.tokens = tokens;
    this.refreshToken = refreshToken;
    Map<String, @Nullable Object> claims = null;
    if (user != null) {
      Map<String, @Nullable Object> copy = new LinkedHashMap<>(user);
      claims = Collections.unmodifiableMap(copy);
    }
    this.user = claims;
    this.createdAt = createdAt;
    this.updatedAt = updatedAt;
  }

  /**
   * This session, seeding {@code value} instead of a random bundle.
   *
   * @param value the tokens
   * @return the session
   */
  public TestSession withTokens(ClientToken value) {
    return new TestSession(value, refreshToken, user, createdAt, updatedAt);
  }

  /**
   * This session, storing {@code value} with the tokens.
   *
   * @param value the refresh token
   * @return the session
   */
  public TestSession withRefreshToken(Secret value) {
    return new TestSession(tokens, value, user, createdAt, updatedAt);
  }

  /**
   * This session, caching {@code value} as the user claims.
   *
   * @param value the claims
   * @return the session
   */
  public TestSession withUser(Map<String, @Nullable Object> value) {
    return new TestSession(tokens, refreshToken, value, createdAt, updatedAt);
  }

  /**
   * This session, created at {@code value}.
   *
   * @param value the creation time
   * @return the session
   */
  public TestSession withCreatedAt(Instant value) {
    return new TestSession(tokens, refreshToken, user, value, updatedAt);
  }

  /**
   * This session, last written at {@code value}.
   *
   * @param value the last write
   * @return the session
   */
  public TestSession withUpdatedAt(Instant value) {
    return new TestSession(tokens, refreshToken, user, createdAt, value);
  }
}
