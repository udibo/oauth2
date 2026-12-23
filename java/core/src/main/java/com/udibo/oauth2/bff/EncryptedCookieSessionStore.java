package com.udibo.oauth2.bff;

import com.udibo.oauth2.ClientToken;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.crypto.Seal;
import com.udibo.oauth2.crypto.SealKey;
import com.udibo.oauth2.internal.Json;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import org.jspecify.annotations.Nullable;

/**
 * A stateless {@link SessionStore}: the cookie value is the session itself, sealed with AES-256-GCM
 * under a key derived from a server-held secret. Nothing is stored on the server.
 *
 * <ul>
 *   <li>Each secret must have at least 256 bits of entropy (16 bytes is the floor).
 *   <li>The key is derived with HKDF-SHA-256 under a label of this store's own, so a cookie another
 *       store sealed under the same secret does not open here.
 *   <li>Never share a secret across apps or deployments, and set {@link Builder#keyContext} to the
 *       app's client id or origin: with one secret and no key context, a session cookie copied from
 *       one app opens in the other.
 *   <li>{@code read} accepts only what {@code create} sealed: a tampered, malformed, foreign or
 *       wrongly shaped cookie, or one sealed longer ago than {@link #maxAge()}, reads as {@code
 *       null}.
 *   <li>{@code destroy} does nothing on the server: the response must clear the cookie, and the
 *       refresh token should be revoked. The max age (14 days unless set) bounds how long a
 *       captured cookie stays useful; choose a stateful store for real revocation.
 *   <li>Rotate the secret without signing everyone out with {@link Builder#previousSecret}.
 * </ul>
 *
 * <p>The whole session has to fit in one cookie, which browsers only promise to keep up to 4096
 * bytes. The ID token is kept while the cookie value stays within 3,800 characters; past that, such
 * as with an ID token signed with ML-DSA, the session keeps its claims, {@code sub} and {@code iss}
 * but not the ID token, so it still fits. Sign-out from such a session sends no {@code
 * id_token_hint}, and a refreshed ID token is checked against the kept {@code sub} and {@code iss}.
 * An access token signed with ML-DSA does not fit: issue such a client opaque access tokens, or use
 * a stateful store.
 *
 * <p>Sealed cookies open in every port: the sealed JSON is {@code {issuedAt, data}} with camelCase
 * members and epoch-millisecond times ({@code conformance/vectors/bff-session-cookie.json}).
 *
 * {@snippet class="com.udibo.oauth2.snippets.SessionStoreSnippets" region="encrypted-cookie"}
 */
public final class EncryptedCookieSessionStore implements BoundedSessionStore {
  private static final int MAX_SEALED_SESSION_WITH_ID_TOKEN = 3800;

  private final List<SealKey> keys;
  private final Duration maxAge;
  private final Clock clock;

  private EncryptedCookieSessionStore(List<SealKey> keys, Duration maxAge, Clock clock) {
    this.keys = keys;
    this.maxAge = maxAge;
    this.clock = clock;
  }

  /**
   * A builder sealing under {@code secret}.
   *
   * @param secret the current secret, at least 16 bytes as UTF-8 (32 or more recommended)
   * @return the builder
   */
  public static Builder builder(Secret secret) {
    return new Builder(secret);
  }

  /** Builds an {@link EncryptedCookieSessionStore}. */
  public static final class Builder {
    private final List<Secret> secrets = new ArrayList<>();
    private @Nullable String keyContext;
    private Duration maxAge = DEFAULT_SESSION_MAX_AGE;
    private Clock clock = Clock.systemUTC();

    private Builder(Secret secret) {
      secrets.add(Objects.requireNonNull(secret, "secret"));
    }

    /**
     * An older secret that still opens cookies but seals none, for rotating the secret: deploy the
     * new secret with the old one here, then drop the old one once the max age has passed. Call it
     * again for each older secret, newest first.
     *
     * @param secret the older secret
     * @return this builder
     */
    public Builder previousSecret(Secret secret) {
      secrets.add(Objects.requireNonNull(secret, "secret"));
      return this;
    }

    /**
     * A value unique to the app or deployment, such as its client id or origin, bound into every
     * key, so a cookie sealed by another app under the same secret is refused. Recommended. Every
     * instance of one app passes the same value; setting, changing or removing it signs every
     * session out.
     *
     * @param keyContext the context, not empty
     * @return this builder
     */
    public Builder keyContext(String keyContext) {
      this.keyContext = Objects.requireNonNull(keyContext, "keyContext");
      return this;
    }

    /**
     * How long a sealed cookie opens. {@code update} seals again with a fresh stamp, so for a
     * session the BFF keeps refreshing this is an inactivity window. Defaults to {@link
     * SessionStore#DEFAULT_SESSION_MAX_AGE}; there is no unbounded setting.
     *
     * @param maxAge the max age, longer than zero
     * @return this builder
     */
    public Builder maxAge(Duration maxAge) {
      this.maxAge = Objects.requireNonNull(maxAge, "maxAge");
      return this;
    }

    /**
     * The clock a sealed cookie's age is measured on. Defaults to the system clock.
     *
     * @param clock the clock
     * @return this builder
     */
    public Builder clock(Clock clock) {
      this.clock = Objects.requireNonNull(clock, "clock");
      return this;
    }

    /**
     * Builds the store.
     *
     * @return the store
     * @throws IllegalArgumentException when a secret is shorter than 16 bytes, the key context is
     *     empty, ill-formed Unicode or too long, or the max age is not longer than zero
     */
    public EncryptedCookieSessionStore build() {
      if (maxAge.isNegative() || maxAge.isZero()) {
        throw new IllegalArgumentException(
            "maxAge must be longer than zero, got "
                + maxAge
                + ". A cookie nobody can revoke has to expire on its own; pass a longer value for"
                + " a longer window.");
      }
      return new EncryptedCookieSessionStore(
          CookieKeys.derive(secrets, CookieKeys.SESSION_COOKIE_KEY_INFO, keyContext),
          maxAge,
          clock);
    }
  }

  /**
   * The age past which a sealed cookie stops opening.
   *
   * @return the max age
   */
  @Override
  public Duration maxAge() {
    return maxAge;
  }

  /**
   * Seals the session into the cookie value under the current secret, leaving out an ID token that
   * would take the value past 3,800 characters.
   *
   * @param data the session
   * @return the sealed cookie value
   */
  @Override
  public String create(SessionData data) {
    Objects.requireNonNull(data, "data");
    Object issuedAt = SessionJson.millis(clock.instant());
    String sealed = seal(issuedAt, data);
    ClientToken tokens = data.tokens();
    if (tokens.idToken() == null || sealed.length() <= MAX_SEALED_SESSION_WITH_ID_TOKEN) {
      return sealed;
    }
    return seal(
        issuedAt,
        data.withTokens(
            new ClientToken(
                tokens.accessToken(),
                tokens.tokenType(),
                tokens.refreshToken(),
                null,
                tokens.scope(),
                tokens.expiresAt())));
  }

  private String seal(Object issuedAt, SessionData data) {
    Map<String, @Nullable Object> sealed = new LinkedHashMap<>();
    sealed.put("issuedAt", issuedAt);
    sealed.put("data", SessionJson.write(data));
    return Seal.seal(keys.get(0), Json.write(sealed).getBytes(StandardCharsets.UTF_8));
  }

  /**
   * Opens the cookie value, trying each secret in turn.
   *
   * @return the session, or {@code null} when the value is tampered, malformed, sealed under an
   *     unknown secret, another key context or by another store, not in the shape {@code create}
   *     seals, or sealed longer ago than the max age
   */
  @Override
  public @Nullable SessionData read(String cookieValue) {
    for (SealKey key : keys) {
      Optional<byte[]> opened = Seal.unseal(key, cookieValue);
      if (opened.isEmpty()) {
        continue;
      }
      Object value;
      try {
        value = Json.parse(opened.get());
      } catch (Json.JsonException e) {
        return null;
      }
      if (!(value instanceof Map<?, ?> sealed)
          || !(sealed.get("data") instanceof Map<?, ?> data)
          || sealed.get("issuedAt") == null) {
        return null;
      }
      Instant issuedAt = SessionJson.instant(Objects.requireNonNull(sealed.get("issuedAt")));
      if (issuedAt == null || expired(issuedAt)) {
        return null;
      }
      return SessionJson.read(data);
    }
    return null;
  }

  private boolean expired(Instant issuedAt) {
    return Duration.between(issuedAt, clock.instant()).compareTo(maxAge) > 0;
  }

  /**
   * Seals the data again into a fresh cookie value under the current secret.
   *
   * @param cookieValue ignored
   * @param data the session
   * @return the new cookie value
   */
  @Override
  public String update(String cookieValue, SessionData data) {
    return create(data);
  }

  /**
   * Does nothing: the server keeps nothing. The response must clear the cookie.
   *
   * @param cookieValue ignored
   */
  @Override
  public void destroy(String cookieValue) {}

  /**
   * Answers {@code true}: the cookie is the whole session.
   *
   * @return {@code true}
   */
  @Override
  public boolean keepsSessionInCookie() {
    return true;
  }

  /**
   * A summary without key material.
   *
   * @return the summary
   */
  @Override
  public String toString() {
    return "EncryptedCookieSessionStore[keys=" + keys.size() + ", maxAge=" + maxAge + "]";
  }
}
