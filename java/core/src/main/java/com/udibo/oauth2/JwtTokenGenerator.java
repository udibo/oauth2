package com.udibo.oauth2;

import com.udibo.oauth2.crypto.Crypto;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import org.jspecify.annotations.Nullable;

/**
 * A {@link TokenGenerator} that issues signed JWT access tokens (RFC 9068 {@code at+jwt}), which
 * resource servers can verify offline against the JWKS endpoint, and opaque refresh tokens. A
 * client whose {@link Client#accessTokenFormat()} is {@link AccessTokenFormat#OPAQUE} gets an
 * opaque access token instead.
 *
 * <p>The token store keeps the JWT like any access token, so revocation and introspection work for
 * readers that consult the store. A resource server that verifies the JWT offline does not see a
 * revocation and accepts the token until its {@code exp}.
 *
 * {@snippet :
 * SigningKeyProvider keys =
 *     new StaticSigningKeyProvider(List.of(SigningKey.generate(SigningAlgorithm.ES256)));
 * TokenGenerator<MyClient, MyUser> generator =
 *     JwtTokenGenerator.<MyClient, MyUser>builder(keys, "https://auth.example.com")
 *         .audience("https://api.example.com")
 *         .build();
 * }
 *
 * @param <C> the application's client type
 * @param <U> the application's user type
 */
public final class JwtTokenGenerator<C extends Client, U extends User>
    implements TokenGenerator<C, U> {
  /**
   * The default largest JWT access token, in bytes. Common proxies cap one request header at 8 KB,
   * and the token travels in the {@code Authorization} header. Every algorithm fits with typical
   * claims.
   */
  public static final int DEFAULT_MAX_ACCESS_TOKEN_BYTES = 7900;

  /** The default longest lifetime of a token's {@code exp}. */
  public static final Duration DEFAULT_LIFETIME = Duration.ofHours(1);

  private static final Set<String> PROTOCOL_CLAIMS =
      Set.of("iss", "sub", "aud", "client_id", "iat", "exp", "jti", "scope", "scp", "act", "cnf");

  private final SigningKeyProvider signingKeys;
  private final String issuer;
  private final @Nullable String audience;
  private final Duration lifetime;
  private final int maxTokenBytes;
  private final Clock clock;
  private final @Nullable UserClaims<C, U> userClaims;

  private JwtTokenGenerator(Builder<C, U> b) {
    this.signingKeys = b.signingKeys;
    this.issuer = b.issuer;
    this.audience = b.audience;
    this.lifetime = b.lifetime;
    this.maxTokenBytes = b.maxTokenBytes;
    this.clock = b.clock;
    this.userClaims = b.userClaims;
  }

  /**
   * A builder for a generator signing with {@code signingKeys} and stating {@code issuer} as {@code
   * iss}, which must match the advertised issuer. Tokens last at most an hour and are at most
   * {@link #DEFAULT_MAX_ACCESS_TOKEN_BYTES}.
   *
   * @param signingKeys the keys tokens are signed with
   * @param issuer the {@code iss} claim
   * @param <C> the application's client type
   * @param <U> the application's user type
   * @return the builder
   */
  public static <C extends Client, U extends User> Builder<C, U> builder(
      SigningKeyProvider signingKeys, String issuer) {
    return new Builder<>(signingKeys, issuer);
  }

  /**
   * Signs an access token, or mints an opaque one for a client with opaque access tokens.
   *
   * @throws OAuth2Exception {@code server_error} when the token is over its size budget, the
   *     client's algorithm has no current key, or the subject is invalid
   * @throws Exception any failure of the signing keys or the user claims
   */
  @Override
  public Secret generateAccessToken(AccessTokenRequest<C, U> request) throws Exception {
    C client = request.client();
    if (client.accessTokenFormat() == AccessTokenFormat.OPAQUE) {
      return Secret.of(Crypto.randomToken());
    }
    SigningKey key =
        SigningKeyProvider.clientSigningKey(
            signingKeys, client.id(), client.accessTokenSignedResponseAlg(), "access tokens");
    long now = Expiry.epochSeconds(clock);
    U user = request.user();
    Map<String, @Nullable Object> payload = new LinkedHashMap<>();
    if (user != null && userClaims != null) {
      Map<String, ? extends @Nullable Object> extra =
          userClaims.claims(user, request.scope(), client, request.authenticationContext());
      for (Map.Entry<String, ? extends @Nullable Object> entry : extra.entrySet()) {
        if (entry.getValue() != null && !PROTOCOL_CLAIMS.contains(entry.getKey())) {
          payload.put(entry.getKey(), entry.getValue());
        }
      }
    }
    long limit = now + lifetime.toSeconds();
    Instant expiresAt = request.expiresAt();
    long exp =
        expiresAt == null ? limit : Math.min(limit, Math.floorDiv(expiresAt.toEpochMilli(), 1000L));
    String subject;
    try {
      subject = Client.subject(client, user);
    } catch (IllegalArgumentException e) {
      throw OAuth2Exception.of(ErrorCode.Standard.SERVER_ERROR, String.valueOf(e.getMessage()));
    }
    String resource = request.resource();
    payload.put("iss", issuer);
    payload.put("sub", subject);
    payload.put("client_id", client.id());
    payload.put("aud", resource != null ? resource : audience != null ? audience : client.id());
    payload.put("iat", now);
    payload.put("exp", exp);
    payload.put("jti", UUID.randomUUID().toString());
    Scope scope = request.scope();
    String scopeText = scope == null ? "" : scope.toString();
    if (!scopeText.isEmpty()) {
      payload.put("scope", scopeText);
    }
    ActorClaim actor = request.extensions().actor();
    if (actor != null) {
      payload.put("act", Claims.actorJson(actor));
    }
    TokenConfirmation confirmation = request.extensions().confirmation();
    if (confirmation != null) {
      payload.put("cnf", Map.of("jkt", confirmation.jkt()));
    }
    String token = key.signJwt(payload, Map.of("typ", "at+jwt"));
    TokenBudget.assertWithin(
        token,
        maxTokenBytes,
        key.alg(),
        "access token",
        client.id(),
        "maxTokenBytes",
        "raise maxTokenBytes if every resource server accepts larger headers");
    return Secret.of(token);
  }

  /** Mints an opaque refresh token: 32 random bytes as base64url. */
  @Override
  public Secret generateRefreshToken(RefreshTokenRequest<C, U> request) {
    return Secret.of(Crypto.randomToken());
  }

  /**
   * Builds a {@link JwtTokenGenerator}.
   *
   * @param <C> the application's client type
   * @param <U> the application's user type
   */
  public static final class Builder<C extends Client, U extends User> {
    private final SigningKeyProvider signingKeys;
    private final String issuer;
    private @Nullable String audience;
    private Duration lifetime = DEFAULT_LIFETIME;
    private int maxTokenBytes = DEFAULT_MAX_ACCESS_TOKEN_BYTES;
    private Clock clock = Clock.systemUTC();
    private @Nullable UserClaims<C, U> userClaims;

    private Builder(SigningKeyProvider signingKeys, String issuer) {
      this.signingKeys = Objects.requireNonNull(signingKeys, "signingKeys");
      this.issuer = Objects.requireNonNull(issuer, "issuer");
    }

    /**
     * Sets the {@code aud} claim when the request names no {@code resource}: per RFC 9068 an
     * identifier of the resource servers the token is for. Defaults to the client id, which
     * single-resource validators must then accept.
     *
     * @param value the audience
     * @return this builder
     */
    public Builder<C, U> audience(String value) {
      this.audience = Objects.requireNonNull(value, "audience");
      return this;
    }

    /**
     * Sets the longest a token lasts. Its {@code exp} is the earlier of this and the expiry the
     * grant stores, so an offline verifier never accepts it past the server's own expiry. Whole
     * seconds count.
     *
     * @param value the lifetime
     * @return this builder
     * @throws IllegalArgumentException when it is not positive
     */
    public Builder<C, U> lifetime(Duration value) {
      if (value.isNegative() || value.isZero()) {
        throw new IllegalArgumentException("lifetime must be positive");
      }
      this.lifetime = value;
      return this;
    }

    /**
     * Sets the largest access token, in bytes, the generator issues. A larger token fails with
     * {@code server_error} naming its size instead of reaching a client or API that cannot carry
     * it.
     *
     * @param value the budget
     * @return this builder
     * @throws IllegalArgumentException when it is not positive
     */
    public Builder<C, U> maxTokenBytes(int value) {
      this.maxTokenBytes = TokenBudget.check(value, "maxTokenBytes");
      return this;
    }

    /**
     * Issues tokens of any size.
     *
     * @return this builder
     */
    public Builder<C, U> noMaxTokenBytes() {
      this.maxTokenBytes = 0;
      return this;
    }

    /**
     * Sets the time source for {@code iat} and the default {@code exp}.
     *
     * @param value the clock
     * @return this builder
     */
    public Builder<C, U> clock(Clock value) {
      this.clock = Objects.requireNonNull(value, "clock");
      return this;
    }

    /**
     * Sets extra claims for a user's tokens; a client credentials token has no user and never
     * carries them. The protocol claims ({@code iss}, {@code sub}, {@code aud}, {@code client_id},
     * {@code iat}, {@code exp}, {@code jti}, {@code scope}, {@code act}, {@code cnf}) always win,
     * and {@code scp}, which readers take as the scope, is never emitted: a returned claim of one
     * of those names is dropped.
     *
     * @param value the claims source
     * @return this builder
     */
    public Builder<C, U> userClaims(UserClaims<C, U> value) {
      this.userClaims = Objects.requireNonNull(value, "userClaims");
      return this;
    }

    /**
     * Builds the generator.
     *
     * @return the generator
     */
    public JwtTokenGenerator<C, U> build() {
      return new JwtTokenGenerator<>(this);
    }
  }
}
