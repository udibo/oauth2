package com.udibo.oauth2;

import com.udibo.oauth2.crypto.Crypto;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.function.LongSupplier;
import org.jspecify.annotations.Nullable;

/**
 * Validates opaque access tokens at the issuer's introspection endpoint (RFC 7662), through a
 * confidential {@link DirectClient}.
 *
 * <p>A token is accepted when the response says {@code active: true} (the JSON boolean), names a
 * {@code token_type} of {@code Bearer} or {@code DPoP} (a {@code DPoP} token must carry {@code
 * cnf.jkt}), carries the configured {@code iss} and {@code aud} when they are set, an {@code exp}
 * not passed and an {@code nbf} not ahead, and a {@code client_id} the client projection resolves.
 * Anything else comes back {@code null}. A failed introspection request throws {@code
 * temporarily_unavailable}; projection failures propagate.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public final class IntrospectionTokenReader<TClient extends Client, TUser extends User>
    implements TokenReader<TClient, TUser> {
  /** The longest an active answer may be reused, five minutes. */
  public static final Duration MAX_CACHE_TTL = Duration.ofMinutes(5);

  /** How many active answers a caching reader keeps by default. */
  public static final int DEFAULT_CACHE_MAX_ENTRIES = 10_000;

  private final DirectClient client;
  private final ClaimProjection<TClient> clients;
  private final @Nullable ClaimProjection<TUser> users;
  private final @Nullable String issuer;
  private final List<String> audiences;
  private final @Nullable IntrospectionCache cache;

  private IntrospectionTokenReader(Builder<TClient, TUser> b, ClaimProjection<TClient> clients) {
    this.client = b.client;
    this.clients = clients;
    this.users = b.users;
    this.issuer = b.issuer;
    this.audiences = List.copyOf(b.audiences);
    this.cache =
        b.cacheTtl.isZero()
            ? null
            : new IntrospectionCache(b.cacheTtl, b.cacheMaxEntries, b.nanoTime);
  }

  /**
   * A builder for a reader that introspects through {@code client}, which must authenticate to the
   * issuer.
   *
   * @param client the confidential client
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @return the builder
   */
  public static <TClient extends Client, TUser extends User> Builder<TClient, TUser> builder(
      DirectClient client) {
    return new Builder<>(client);
  }

  @Override
  public @Nullable Token<TClient, TUser> getToken(String accessToken) throws Exception {
    if (Secret.isPlaceholder(accessToken) || accessToken.isEmpty()) {
      return null;
    }
    Map<String, @Nullable Object> claims;
    try {
      claims = introspect(accessToken);
    } catch (UpstreamOAuth2Exception e) {
      throw OAuth2Exception.builder(ErrorCode.Standard.TEMPORARILY_UNAVAILABLE)
          .description("token introspection failed")
          .cause(e)
          .build();
    }
    if (!Boolean.TRUE.equals(claims.get("active"))) {
      return null;
    }
    String type = claims.get("token_type") instanceof String t ? t : "";
    boolean dpop = type.equalsIgnoreCase("DPoP");
    if (!dpop && !type.equalsIgnoreCase("Bearer")) {
      return null;
    }
    if (issuer != null && !issuer.equals(claims.get("iss"))) {
      return null;
    }
    if (!audiences.isEmpty() && !Claims.hasAudience(claims.get("aud"), audiences)) {
      return null;
    }
    Instant now = client.clock().instant();
    Instant expiresAt = null;
    if (claims.containsKey("exp")) {
      expiresAt = Claims.numericDate(claims.get("exp"));
      if (expiresAt == null || Expiry.isStoredExpired(expiresAt, now, java.time.Duration.ZERO)) {
        return null;
      }
    }
    if (claims.containsKey("nbf")) {
      Instant nbf = Claims.numericDate(claims.get("nbf"));
      if (nbf == null || now.isBefore(nbf)) {
        return null;
      }
    }
    return Claims.token(
        Secret.of(accessToken), expiresAt, claims, "client_id", clients, users, dpop);
  }

  private Map<String, @Nullable Object> introspect(String accessToken) throws InterruptedException {
    IntrospectionCache answers = cache;
    if (answers == null) {
      return client.introspect(Secret.of(accessToken));
    }
    String key = Crypto.sha256Hex(accessToken);
    IntrospectionCache.Moment asked = answers.moment(client.clock().instant());
    Map<String, @Nullable Object> kept = answers.get(key, asked);
    if (kept != null) {
      return kept;
    }
    Map<String, @Nullable Object> claims = client.introspect(Secret.of(accessToken));
    answers.keep(key, claims, asked, client.clock().instant());
    return claims;
  }

  @Override
  public String toString() {
    return "IntrospectionTokenReader[" + client + "]";
  }

  /**
   * Builds an {@link IntrospectionTokenReader}.
   *
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  public static final class Builder<TClient extends Client, TUser extends User> {
    private final DirectClient client;
    private @Nullable ClaimProjection<TClient> clients;
    private @Nullable ClaimProjection<TUser> users;
    private @Nullable String issuer;
    private final java.util.ArrayList<String> audiences = new java.util.ArrayList<>();
    private Duration cacheTtl = Duration.ZERO;
    private int cacheMaxEntries = DEFAULT_CACHE_MAX_ENTRIES;
    private LongSupplier nanoTime = System::nanoTime;

    private Builder(DirectClient client) {
      this.client = client;
    }

    /**
     * Builds the client from the response's members (usually by {@code client_id}). Required.
     *
     * @param projection the projection
     * @return this builder
     */
    public Builder<TClient, TUser> client(ClaimProjection<TClient> projection) {
      this.clients = projection;
      return this;
    }

    /**
     * Builds the user from the response's members (usually by {@code sub}). Without it, tokens
     * whose {@code sub} is not the client id are refused.
     *
     * @param projection the projection
     * @return this builder
     */
    public Builder<TClient, TUser> user(ClaimProjection<TUser> projection) {
      this.users = projection;
      return this;
    }

    /**
     * Requires the response's {@code iss} to equal this value.
     *
     * @param issuer the issuer
     * @return this builder
     */
    public Builder<TClient, TUser> issuer(String issuer) {
      this.issuer = issuer;
      return this;
    }

    /**
     * Requires the response's {@code aud} to hold this value (or another one added).
     *
     * @param audience the audience
     * @return this builder
     */
    public Builder<TClient, TUser> audience(String audience) {
      if (audience.isEmpty()) {
        throw new IllegalArgumentException("an audience cannot be empty");
      }
      audiences.add(audience);
      return this;
    }

    /**
     * Reuses an active answer for the same token for up to {@code ttl} instead of asking again. Off
     * by default (zero), so every request is introspected.
     *
     * <p>A reused answer is checked and projected again on every request and never outlives the
     * token's {@code exp}. The cache is keyed by a SHA-256 digest, never the token, and its window
     * ends by whichever of the monotonic clock and the client's clock says so first. For up to
     * {@code ttl}, a token the authorization server revoked, or whose user lost a permission, still
     * authenticates here, so keep it short where that matters.
     *
     * @param ttl how long to reuse an answer, at most {@link #MAX_CACHE_TTL}
     * @return this builder
     * @throws IllegalArgumentException when {@code ttl} is negative or too long
     */
    public Builder<TClient, TUser> cacheTtl(Duration ttl) {
      if (ttl.isNegative() || ttl.compareTo(MAX_CACHE_TTL) > 0) {
        throw new IllegalArgumentException("a cache lifetime must be from zero to five minutes");
      }
      this.cacheTtl = ttl;
      return this;
    }

    /**
     * The most answers the cache holds, {@link #DEFAULT_CACHE_MAX_ENTRIES} by default. The oldest
     * is dropped first.
     *
     * @param entries the limit
     * @return this builder
     * @throws IllegalArgumentException when {@code entries} is not positive
     */
    public Builder<TClient, TUser> cacheMaxEntries(int entries) {
      if (entries < 1) {
        throw new IllegalArgumentException("a cache must hold at least one entry");
      }
      this.cacheMaxEntries = entries;
      return this;
    }

    Builder<TClient, TUser> nanoTime(LongSupplier source) {
      this.nanoTime = source;
      return this;
    }

    /**
     * Builds the reader.
     *
     * @return the reader
     * @throws IllegalArgumentException when no client projection is set or the issuer is empty
     */
    public IntrospectionTokenReader<TClient, TUser> build() {
      ClaimProjection<TClient> projection = clients;
      if (projection == null) {
        throw new IllegalArgumentException("a client projection is required");
      }
      if (issuer != null && issuer.isEmpty()) {
        throw new IllegalArgumentException("an issuer cannot be empty");
      }
      return new IntrospectionTokenReader<>(this, projection);
    }
  }
}
