package com.udibo.oauth2.bff;

import com.udibo.oauth2.ClientToken;
import com.udibo.oauth2.Secret;
import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * What a BFF keeps per session.
 *
 * <p>The refresh token travels inside {@link #tokens()}, where {@link ClientToken} keeps it, rather
 * than beside it as TypeScript's {@code SessionData.refreshToken} does; {@link #refreshToken()}
 * reads it from there.
 *
 * @param tokens the current tokens, the refresh token included when one was issued
 * @param user user claims the session endpoint shows the browser instead of tokens: the ID token's
 *     claims at sign-in, or what the BFF's user resolver answered; {@code null} when none are kept
 * @param sid the OP session id (the ID token's {@code sid}), which back-channel logout targets, or
 *     {@code null}
 * @param sub the OP subject (the ID token's {@code sub}), kept apart from {@code user}, which the
 *     BFF's user resolver may replace with the application's own id; back-channel logout matches on
 *     it, and a session stored before it existed falls back to {@code user.sub}; or {@code null}
 * @param iss the OP issuer (the ID token's {@code iss}); with {@code sub}, what a refreshed ID
 *     token is checked against when the session no longer holds the ID token it signed in with; or
 *     {@code null}
 * @param createdAt when the session was created; it carries the session's absolute age
 * @param updatedAt when the session was last written
 */
public record SessionData(
    ClientToken tokens,
    @Nullable Map<String, @Nullable Object> user,
    @Nullable Secret sid,
    @Nullable String sub,
    @Nullable String iss,
    Instant createdAt,
    Instant updatedAt) {
  /**
   * Checks the parts and copies {@code user} into an unmodifiable map.
   *
   * @param tokens the current tokens
   * @param user the cached user claims, or {@code null}
   * @param sid the OP session id, or {@code null}
   * @param sub the OP subject, or {@code null}
   * @param iss the OP issuer, or {@code null}
   * @param createdAt when the session was created
   * @param updatedAt when the session was last written
   */
  public SessionData(
      ClientToken tokens,
      @Nullable Map<String, @Nullable Object> user,
      @Nullable Secret sid,
      @Nullable String sub,
      @Nullable String iss,
      Instant createdAt,
      Instant updatedAt) {
    this.tokens = Objects.requireNonNull(tokens, "tokens");
    Map<String, @Nullable Object> claims = null;
    if (user != null) {
      Map<String, @Nullable Object> copy = new LinkedHashMap<>(user);
      claims = Collections.unmodifiableMap(copy);
    }
    this.user = claims;
    this.sid = sid;
    this.sub = sub;
    this.iss = iss;
    this.createdAt = Objects.requireNonNull(createdAt, "createdAt");
    this.updatedAt = Objects.requireNonNull(updatedAt, "updatedAt");
  }

  /**
   * A session with no OP issuer.
   *
   * @param tokens the current tokens
   * @param user the cached user claims, or {@code null}
   * @param sid the OP session id, or {@code null}
   * @param sub the OP subject, or {@code null}
   * @param createdAt when the session was created
   * @param updatedAt when the session was last written
   */
  public SessionData(
      ClientToken tokens,
      @Nullable Map<String, @Nullable Object> user,
      @Nullable Secret sid,
      @Nullable String sub,
      Instant createdAt,
      Instant updatedAt) {
    this(tokens, user, sid, sub, null, createdAt, updatedAt);
  }

  /**
   * A session with no OP subject.
   *
   * @param tokens the current tokens
   * @param user the cached user claims, or {@code null}
   * @param sid the OP session id, or {@code null}
   * @param createdAt when the session was created
   * @param updatedAt when the session was last written
   */
  public SessionData(
      ClientToken tokens,
      @Nullable Map<String, @Nullable Object> user,
      @Nullable Secret sid,
      Instant createdAt,
      Instant updatedAt) {
    this(tokens, user, sid, null, null, createdAt, updatedAt);
  }

  /**
   * A session for {@code tokens}, created and updated at {@code now}, with no user claims and no OP
   * session id.
   *
   * @param tokens the tokens
   * @param now the creation time
   * @return the session
   */
  public static SessionData of(ClientToken tokens, Instant now) {
    return new SessionData(tokens, null, null, null, null, now, now);
  }

  /**
   * The refresh token, when one was issued.
   *
   * @return the refresh token, or {@code null}
   */
  public @Nullable Secret refreshToken() {
    return tokens.refreshToken();
  }

  /**
   * This session with other tokens.
   *
   * @param tokens the new tokens
   * @return the changed copy
   */
  public SessionData withTokens(ClientToken tokens) {
    return new SessionData(tokens, user, sid, sub, iss, createdAt, updatedAt);
  }

  /**
   * This session with other user claims.
   *
   * @param user the claims, or {@code null}
   * @return the changed copy
   */
  public SessionData withUser(@Nullable Map<String, @Nullable Object> user) {
    return new SessionData(tokens, user, sid, sub, iss, createdAt, updatedAt);
  }

  /**
   * This session with another OP session id.
   *
   * @param sid the OP session id, or {@code null}
   * @return the changed copy
   */
  public SessionData withSid(@Nullable Secret sid) {
    return new SessionData(tokens, user, sid, sub, iss, createdAt, updatedAt);
  }

  /**
   * This session with another OP subject.
   *
   * @param sub the OP subject, or {@code null}
   * @return the changed copy
   */
  public SessionData withSub(@Nullable String sub) {
    return new SessionData(tokens, user, sid, sub, iss, createdAt, updatedAt);
  }

  /**
   * This session with another OP issuer.
   *
   * @param iss the OP issuer, or {@code null}
   * @return the changed copy
   */
  public SessionData withIss(@Nullable String iss) {
    return new SessionData(tokens, user, sid, sub, iss, createdAt, updatedAt);
  }

  /**
   * This session with another creation time.
   *
   * @param createdAt the creation time
   * @return the changed copy
   */
  public SessionData withCreatedAt(Instant createdAt) {
    return new SessionData(tokens, user, sid, sub, iss, createdAt, updatedAt);
  }

  /**
   * This session, last written at {@code updatedAt}.
   *
   * @param updatedAt the write time
   * @return the changed copy
   */
  public SessionData withUpdatedAt(Instant updatedAt) {
    return new SessionData(tokens, user, sid, sub, iss, createdAt, updatedAt);
  }

  /** Cached user claims may themselves carry the session id. */
  @Override
  public String toString() {
    return "SessionData[" + Secret.PLACEHOLDER + "]";
  }
}
