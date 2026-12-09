package com.udibo.oauth2;

import java.time.Instant;
import java.util.List;
import java.util.Map;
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
 * @param <C> the application's client type
 * @param <U> the application's user type
 */
public final class IntrospectionTokenReader<C extends Client, U extends User>
    implements TokenReader<C, U> {
  private final DirectClient client;
  private final ClaimProjection<C> clients;
  private final @Nullable ClaimProjection<U> users;
  private final @Nullable String issuer;
  private final List<String> audiences;

  private IntrospectionTokenReader(Builder<C, U> b, ClaimProjection<C> clients) {
    this.client = b.client;
    this.clients = clients;
    this.users = b.users;
    this.issuer = b.issuer;
    this.audiences = List.copyOf(b.audiences);
  }

  /**
   * A builder for a reader that introspects through {@code client}, which must authenticate to the
   * issuer.
   *
   * @param client the confidential client
   * @param <C> the application's client type
   * @param <U> the application's user type
   * @return the builder
   */
  public static <C extends Client, U extends User> Builder<C, U> builder(DirectClient client) {
    return new Builder<>(client);
  }

  @Override
  public @Nullable Token<C, U> getToken(String accessToken) throws Exception {
    if (Secret.isPlaceholder(accessToken) || accessToken.isEmpty()) {
      return null;
    }
    Map<String, @Nullable Object> claims;
    try {
      claims = client.introspect(Secret.of(accessToken));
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

  @Override
  public String toString() {
    return "IntrospectionTokenReader[" + client + "]";
  }

  /**
   * Builds an {@link IntrospectionTokenReader}.
   *
   * @param <C> the application's client type
   * @param <U> the application's user type
   */
  public static final class Builder<C extends Client, U extends User> {
    private final DirectClient client;
    private @Nullable ClaimProjection<C> clients;
    private @Nullable ClaimProjection<U> users;
    private @Nullable String issuer;
    private final java.util.ArrayList<String> audiences = new java.util.ArrayList<>();

    private Builder(DirectClient client) {
      this.client = client;
    }

    /**
     * Builds the client from the response's members (usually by {@code client_id}). Required.
     *
     * @param projection the projection
     * @return this builder
     */
    public Builder<C, U> client(ClaimProjection<C> projection) {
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
    public Builder<C, U> user(ClaimProjection<U> projection) {
      this.users = projection;
      return this;
    }

    /**
     * Requires the response's {@code iss} to equal this value.
     *
     * @param issuer the issuer
     * @return this builder
     */
    public Builder<C, U> issuer(String issuer) {
      this.issuer = issuer;
      return this;
    }

    /**
     * Requires the response's {@code aud} to hold this value (or another one added).
     *
     * @param audience the audience
     * @return this builder
     */
    public Builder<C, U> audience(String audience) {
      if (audience.isEmpty()) {
        throw new IllegalArgumentException("an audience cannot be empty");
      }
      audiences.add(audience);
      return this;
    }

    /**
     * Builds the reader.
     *
     * @return the reader
     * @throws IllegalArgumentException when no client projection is set or the issuer is empty
     */
    public IntrospectionTokenReader<C, U> build() {
      ClaimProjection<C> projection = clients;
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
