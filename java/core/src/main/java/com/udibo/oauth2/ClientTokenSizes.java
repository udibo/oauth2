package com.udibo.oauth2;

import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * The expected sizes of the tokens a client receives, from {@link #check(Client, Options)}. Run the
 * check when a client is created or its settings change, so a choice such as ML-DSA-65 ID tokens is
 * refused at configuration time instead of failing every sign-in.
 *
 * {@snippet :
 * ClientTokenSizes sizes =
 *     ClientTokenSizes.check(
 *         client,
 *         ClientTokenSizes.Options.builder(signingKeys, "https://auth.example.com")
 *             .idTokenClaims(Map.of("name", "Ada Lovelace", "email", "ada@example.com"))
 *             .build());
 * }
 *
 * @param idToken the client's ID token, or {@code null} when the check skipped it
 * @param accessToken the client's JWT access token, or {@code null} when it gets opaque tokens
 */
public record ClientTokenSizes(@Nullable TokenSize idToken, @Nullable TokenSize accessToken) {
  private static final String PLACEHOLDER_ID = "00000000-0000-0000-0000-000000000000";
  private static final String PLACEHOLDER_43 = "x".repeat(43);

  /**
   * The algorithm and expected length of one token.
   *
   * @param alg the algorithm the token is signed with
   * @param bytes the token's expected length in bytes
   */
  public record TokenSize(SigningAlgorithm alg, int bytes) {}

  /**
   * Signs representative tokens with the client's algorithms and returns their expected sizes. The
   * estimate assumes a 43-character nonce, {@code auth_time} and a DPoP binding; a longer nonce, an
   * {@code acr} claim or a token exchange {@code act} claim makes the issued token larger, and
   * issuance still enforces the budget then.
   *
   * @param client the client
   * @param options what the tokens carry and their budgets
   * @return the expected sizes
   * @throws IllegalArgumentException when a token would exceed its budget, naming the expected size
   * @throws OAuth2Exception {@code server_error} when an algorithm the client requests has no
   *     current key
   * @throws Exception any failure of the signing keys
   */
  public static ClientTokenSizes check(Client client, Options options) throws Exception {
    long now = Expiry.epochSeconds(options.clock);
    TokenSize idSize = null;
    if (options.idToken) {
      SigningKey idKey =
          SigningKeyProvider.clientSigningKey(
              options.signingKeys, client.id(), client.idTokenSignedResponseAlg(), "ID tokens");
      Map<String, @Nullable Object> claims = new LinkedHashMap<>();
      claims.put("sub", options.subject);
      claims.putAll(options.idTokenClaims);
      claims.put("iss", options.issuer);
      claims.put("aud", client.id());
      claims.put("iat", now);
      claims.put("exp", now + 3600);
      claims.put("nonce", PLACEHOLDER_43);
      claims.put("auth_time", now);
      String idToken = idKey.signJwt(claims, Map.of());
      idSize = new TokenSize(idKey.alg(), idToken.length());
      assertExpectedSize(client, "ID token", idSize, options.maxIdTokenBytes, "maxIdTokenBytes");
    }
    if (client.accessTokenFormat() == AccessTokenFormat.OPAQUE) {
      return new ClientTokenSizes(idSize, null);
    }
    SigningKey accessKey =
        SigningKeyProvider.clientSigningKey(
            options.signingKeys,
            client.id(),
            client.accessTokenSignedResponseAlg(),
            "access tokens");
    Map<String, @Nullable Object> payload = new LinkedHashMap<>(options.accessTokenClaims);
    payload.put("iss", options.issuer);
    payload.put("sub", options.subject);
    payload.put("client_id", client.id());
    payload.put("aud", options.audience != null ? options.audience : client.id());
    payload.put("iat", now);
    payload.put("exp", now + 3600);
    payload.put("jti", PLACEHOLDER_ID);
    payload.put("cnf", Map.of("jkt", PLACEHOLDER_43));
    if (options.scope != null && !options.scope.isEmpty()) {
      payload.put("scope", options.scope);
    }
    String accessToken = accessKey.signJwt(payload, Map.of("typ", "at+jwt"));
    TokenSize accessSize = new TokenSize(accessKey.alg(), accessToken.length());
    assertExpectedSize(
        client, "access token", accessSize, options.maxAccessTokenBytes, "maxAccessTokenBytes");
    return new ClientTokenSizes(idSize, accessSize);
  }

  private static void assertExpectedSize(
      Client client, String kind, TokenSize size, int budget, String option) {
    if (size.bytes() <= budget) {
      return;
    }
    throw new IllegalArgumentException(
        "the "
            + size.alg()
            + " "
            + kind
            + " for client "
            + client.id()
            + " would be about "
            + size.bytes()
            + " bytes, over the "
            + budget
            + "-byte "
            + option
            + " budget");
  }

  /** What {@link #check(Client, Options)} signs and the budgets it holds the tokens to. */
  public static final class Options {
    private final SigningKeyProvider signingKeys;
    private final String issuer;
    private final Clock clock;
    private final boolean idToken;
    private final Map<String, Object> idTokenClaims;
    private final Map<String, Object> accessTokenClaims;
    private final String subject;
    private final @Nullable String audience;
    private final @Nullable String scope;
    private final int maxIdTokenBytes;
    private final int maxAccessTokenBytes;

    private Options(Builder b) {
      this.signingKeys = b.signingKeys;
      this.issuer = b.issuer;
      this.clock = b.clock;
      this.idToken = b.idToken;
      this.idTokenClaims = b.idTokenClaims;
      this.accessTokenClaims = b.accessTokenClaims;
      this.subject = b.subject;
      this.audience = b.audience;
      this.scope = b.scope;
      this.maxIdTokenBytes = b.maxIdTokenBytes;
      this.maxAccessTokenBytes = b.maxAccessTokenBytes;
    }

    /**
     * A builder for the provider the server signs with and the issuer the tokens carry.
     *
     * @param signingKeys the signing keys
     * @param issuer the issuer
     * @return the builder
     */
    public static Builder builder(SigningKeyProvider signingKeys, String issuer) {
      return new Builder(signingKeys, issuer);
    }

    /** Builds {@link Options}. */
    public static final class Builder {
      private final SigningKeyProvider signingKeys;
      private final String issuer;
      private Clock clock = Clock.systemUTC();
      private boolean idToken = true;
      private Map<String, Object> idTokenClaims = Map.of();
      private Map<String, Object> accessTokenClaims = Map.of();
      private String subject = PLACEHOLDER_ID;
      private @Nullable String audience;
      private @Nullable String scope;
      private int maxIdTokenBytes = AuthorizationServer.DEFAULT_MAX_ID_TOKEN_BYTES;
      private int maxAccessTokenBytes = JwtTokenGenerator.DEFAULT_MAX_ACCESS_TOKEN_BYTES;

      private Builder(SigningKeyProvider signingKeys, String issuer) {
        this.signingKeys = Objects.requireNonNull(signingKeys, "signingKeys");
        this.issuer = Objects.requireNonNull(issuer, "issuer");
      }

      /**
       * Sets the time source for the sample tokens' {@code iat}.
       *
       * @param value the clock
       * @return this builder
       */
      public Builder clock(Clock value) {
        this.clock = Objects.requireNonNull(value, "clock");
        return this;
      }

      /**
       * Skips the ID token, for a client whose grants never issue one.
       *
       * @return this builder
       */
      public Builder withoutIdToken() {
        this.idToken = false;
        return this;
      }

      /**
       * Sets the claims a typical user of this client receives in the ID token, as the user claims
       * return them. Use the largest realistic values.
       *
       * @param value the claims
       * @return this builder
       */
      public Builder idTokenClaims(Map<String, Object> value) {
        this.idTokenClaims = Map.copyOf(value);
        return this;
      }

      /**
       * Sets the extra claims a typical user receives in the access token.
       *
       * @param value the claims
       * @return this builder
       */
      public Builder accessTokenClaims(Map<String, Object> value) {
        this.accessTokenClaims = Map.copyOf(value);
        return this;
      }

      /**
       * Sets the {@code sub} the tokens carry. Defaults to a 36-character placeholder.
       *
       * @param value the subject
       * @return this builder
       */
      public Builder subject(String value) {
        this.subject = Objects.requireNonNull(value, "subject");
        return this;
      }

      /**
       * Sets the access token's {@code aud}. Defaults to the client id.
       *
       * @param value the audience
       * @return this builder
       */
      public Builder audience(String value) {
        this.audience = Objects.requireNonNull(value, "audience");
        return this;
      }

      /**
       * Sets the {@code scope} the access token carries.
       *
       * @param value the scope
       * @return this builder
       */
      public Builder scope(String value) {
        this.scope = Objects.requireNonNull(value, "scope");
        return this;
      }

      /**
       * Sets the ID token budget. Defaults to {@link
       * AuthorizationServer#DEFAULT_MAX_ID_TOKEN_BYTES}.
       *
       * @param value the budget
       * @return this builder
       * @throws IllegalArgumentException when it is not positive
       */
      public Builder maxIdTokenBytes(int value) {
        this.maxIdTokenBytes = TokenBudget.check(value, "maxIdTokenBytes");
        return this;
      }

      /**
       * Sets the access token budget. Defaults to {@link
       * JwtTokenGenerator#DEFAULT_MAX_ACCESS_TOKEN_BYTES}.
       *
       * @param value the budget
       * @return this builder
       * @throws IllegalArgumentException when it is not positive
       */
      public Builder maxAccessTokenBytes(int value) {
        this.maxAccessTokenBytes = TokenBudget.check(value, "maxAccessTokenBytes");
        return this;
      }

      /**
       * Builds the options.
       *
       * @return the options
       */
      public Options build() {
        return new Options(this);
      }
    }
  }
}
