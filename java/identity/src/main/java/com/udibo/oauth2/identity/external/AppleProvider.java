package com.udibo.oauth2.identity.external;

import static com.udibo.oauth2.identity.external.ExternalShared.assertAuthorizationResponseIssuer;
import static com.udibo.oauth2.identity.external.ExternalShared.describe;
import static com.udibo.oauth2.identity.external.ExternalShared.stringMember;
import static com.udibo.oauth2.identity.external.ExternalShared.withQueryParams;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.http.SocketHttpTransport;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * The Sign in with Apple connector (id {@code apple}, scopes {@code name email}, nonce, no PKCE).
 *
 * <p>Any requested scope adds {@code response_mode=form_post}, so the callback arrives as a form
 * body; pass it to {@link ExternalAuthFlow#finish} as it is. The code is redeemed at Apple's token
 * endpoint with the client-secret JWT (by default cached and signed again an hour before it
 * expires), and the {@code id_token}'s RS256 signature is verified against Apple's published keys
 * (an unknown {@code kid} fetches them again at most once every 30 seconds) before its claims are
 * checked ({@code iss}, {@code aud}, {@code azp}, {@code exp}, {@code nbf} and {@code iat} with 120
 * seconds of clock tolerance, and {@code nonce}). A callback {@code iss} (RFC 9207) other than
 * {@code https://appleid.apple.com} is refused before the code is redeemed; Apple does not
 * advertise the parameter, so a callback without one is accepted. {@code emailVerified} is true
 * when Apple's claim is {@code true} or {@code "true"}; private-relay addresses are returned as
 * they are, and every claim stays in {@link ExternalProfile#raw()}.
 *
 * <p>Apple sends the user's name only on the first authorization, in the form body's {@code user}
 * field, never in the {@code id_token}: capturing it is the callback route's job.
 *
 * <pre>{@code
 * ExternalProvider apple =
 *     AppleProvider.builder(
 *             AppleClientSecretOptions.builder(teamId, keyId, "com.example.web", p8).build())
 *         .build();
 * }</pre>
 */
public final class AppleProvider implements ExternalProvider {
  private static final String APPLE_ID = "apple";
  private static final String APPLE_ISSUER = "https://appleid.apple.com";
  private static final String APPLE_AUTHORIZE_URL = "https://appleid.apple.com/auth/authorize";
  private static final String APPLE_TOKEN_URL = "https://appleid.apple.com/auth/token";
  private static final String APPLE_JWKS_URL = "https://appleid.apple.com/auth/keys";

  private final String clientId;
  private final AppleClientSecretFactory clientSecret;
  private final List<String> defaultScopes;
  private final HttpTransport transport;
  private final Clock clock;
  private final Duration clockTolerance;
  private final ProviderKeySet keySet;

  private AppleProvider(Builder builder) {
    this.clientId = builder.clientId;
    this.clientSecret = builder.clientSecret;
    this.defaultScopes = builder.scopes;
    HttpTransport chosen = builder.transport;
    this.transport = chosen == null ? SocketHttpTransport.create() : chosen;
    this.clock = builder.clock;
    this.clockTolerance = builder.clockTolerance;
    this.keySet = new ProviderKeySet(APPLE_ID, "Apple", List.of("RS256"), true, transport, clock);
  }

  /**
   * Starts a connector that signs its client secrets from {@code keys} with {@link
   * AppleClientSecretFactory#create(AppleClientSecretOptions)}. The Services ID is the keys' client
   * id, and their clock also drives the JWKS cache and the {@code id_token} expiry check.
   *
   * @param keys the Apple developer key material
   * @return the builder
   */
  public static Builder builder(AppleClientSecretOptions keys) {
    AppleClientSecretOptions named =
        AppleClientSecretOptions.builder(
                keys.teamId(), keys.keyId(), keys.clientId(), keys.privateKey())
            .expiresIn(keys.expiresIn())
            .providerId(APPLE_ID)
            .clock(keys.clock())
            .build();
    return new Builder(keys.clientId(), AppleClientSecretFactory.create(named)).clock(keys.clock());
  }

  /**
   * Starts a connector for the Services ID {@code clientId}, taking each exchange's client secret
   * from {@code clientSecret}.
   *
   * @param clientId the Services ID
   * @param clientSecret the client-secret source
   * @return the builder
   */
  public static Builder builder(String clientId, AppleClientSecretFactory clientSecret) {
    return new Builder(clientId, clientSecret);
  }

  @Override
  public String id() {
    return APPLE_ID;
  }

  @Override
  public String displayName() {
    return "Apple";
  }

  @Override
  public List<String> defaultScopes() {
    return defaultScopes;
  }

  @Override
  public boolean usesPkce() {
    return false;
  }

  @Override
  public boolean usesNonce() {
    return true;
  }

  @Override
  public String buildAuthorizationUrl(ExternalAuthorizationUrlInput input)
      throws ExternalAuthException {
    List<Map.Entry<String, String>> params = new ArrayList<>();
    params.add(Map.entry("response_type", "code"));
    params.add(Map.entry("client_id", clientId));
    params.add(Map.entry("redirect_uri", input.redirectUri()));
    params.add(Map.entry("scope", String.join(" ", input.scopes())));
    params.add(Map.entry("state", input.state()));
    String nonce = input.nonce();
    if (nonce != null && !nonce.isEmpty()) {
      params.add(Map.entry("nonce", nonce));
    }
    if (!input.scopes().isEmpty()) {
      params.add(Map.entry("response_mode", "form_post"));
    }
    try {
      return withQueryParams(APPLE_AUTHORIZE_URL, params);
    } catch (IllegalArgumentException e) {
      throw new ExternalAuthException(
          APPLE_ID,
          ExternalAuthErrorCode.CONFIGURATION,
          "could not build the Apple authorization URL (" + describe(e) + ").",
          e);
    }
  }

  @Override
  public ExternalProfile fetchProfile(ExternalProfileInput input) throws Exception {
    assertAuthorizationResponseIssuer(APPLE_ID, input.iss(), APPLE_ISSUER, false);
    Secret secret = clientSecret.clientSecret();
    List<Map.Entry<String, String>> form = new ArrayList<>();
    form.add(Map.entry("grant_type", "authorization_code"));
    form.add(Map.entry("code", input.code().expose()));
    form.add(Map.entry("redirect_uri", input.redirectUri()));
    form.add(Map.entry("client_id", clientId));
    form.add(Map.entry("client_secret", secret.expose()));
    TokenExchange.Result result =
        TokenExchange.run(
            transport,
            APPLE_ID,
            "Apple",
            APPLE_TOKEN_URL,
            form,
            "id_token",
            "An \"invalid_client\" here means the client-secret JWT is wrong — check the team id,"
                + " key id, and Services ID (client id).",
            AppleProvider::tokenErrorHint);
    Map<String, @Nullable Object> claims = keySet.verify(APPLE_JWKS_URL, result.value());
    IdTokenClaimCheck.check(
        APPLE_ID,
        claims,
        APPLE_ISSUER,
        clientId,
        input.nonce(),
        AzpPolicy.CONDITIONAL,
        clockTolerance,
        clock.instant());
    String subject = stringMember(claims, "sub");
    if (subject == null || subject.isEmpty()) {
      throw new ExternalAuthException(
          APPLE_ID,
          ExternalAuthErrorCode.PROVIDER_ERROR,
          "Apple id_token is missing the required \"sub\" claim.");
    }
    Object verified = claims.get("email_verified");
    return new ExternalProfile(
        APPLE_ID,
        subject,
        stringMember(claims, "email"),
        Boolean.TRUE.equals(verified) || "true".equals(verified),
        null,
        null,
        null,
        null,
        claims);
  }

  private static String tokenErrorHint(@Nullable String error) {
    if (error == null) {
      return "Ensure the sign-in requested the \"openid\" flow scopes.";
    }
    if (error.equals("invalid_client")) {
      return "The client-secret JWT is wrong — check the team id, key id, and Services ID (client"
          + " id).";
    }
    if (error.equals("invalid_grant")) {
      return "Apple rejected the code — it expired, was already used, or the redirect URI does not"
          + " match the Services ID configuration. Ask the user to start again.";
    }
    return "See Apple's \"Generate and validate tokens\" documentation for the error's meaning.";
  }

  @Override
  public String toString() {
    return "AppleProvider[clientId=" + clientId + "]";
  }

  /** Builds an {@link AppleProvider}. */
  public static final class Builder {
    private final String clientId;
    private final AppleClientSecretFactory clientSecret;
    private List<String> scopes = List.of("name", "email");
    private @Nullable HttpTransport transport;
    private Clock clock = Clock.systemUTC();
    private Duration clockTolerance = OidcProvider.DEFAULT_CLOCK_TOLERANCE;

    private Builder(String clientId, AppleClientSecretFactory clientSecret) {
      this.clientId = Objects.requireNonNull(clientId, "clientId");
      this.clientSecret = Objects.requireNonNull(clientSecret, "clientSecret");
    }

    /**
     * The scopes requested when the caller names none. Defaults to {@code name email}.
     *
     * @param scopes the scopes
     * @return this builder
     */
    public Builder scopes(List<String> scopes) {
      this.scopes = List.copyOf(scopes);
      return this;
    }

    /**
     * The time source for the JWKS cache and the {@code id_token} expiry check. Defaults to the
     * system clock, or the key material's clock with {@link
     * AppleProvider#builder(AppleClientSecretOptions)}.
     *
     * @param clock the clock
     * @return this builder
     */
    public Builder clock(Clock clock) {
      this.clock = Objects.requireNonNull(clock, "clock");
      return this;
    }

    /**
     * The clock tolerance for the {@code id_token}'s {@code exp}, {@code nbf} and {@code iat}.
     * Defaults to {@link OidcProvider#DEFAULT_CLOCK_TOLERANCE}.
     *
     * @param tolerance a non-negative duration
     * @return this builder
     * @throws IllegalArgumentException when {@code tolerance} is negative
     */
    public Builder clockTolerance(Duration tolerance) {
      if (tolerance.isNegative()) {
        throw new IllegalArgumentException("the clock tolerance must not be negative");
      }
      this.clockTolerance = tolerance;
      return this;
    }

    /**
     * The transport for all Apple traffic. Defaults to {@link SocketHttpTransport#create()}.
     *
     * @param transport the transport
     * @return this builder
     */
    public Builder transport(HttpTransport transport) {
      this.transport = Objects.requireNonNull(transport, "transport");
      return this;
    }

    /**
     * Builds the connector.
     *
     * @return the connector
     */
    public AppleProvider build() {
      return new AppleProvider(this);
    }
  }
}
