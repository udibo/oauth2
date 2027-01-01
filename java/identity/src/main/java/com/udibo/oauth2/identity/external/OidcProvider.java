package com.udibo.oauth2.identity.external;

import static com.udibo.oauth2.identity.external.ExternalShared.assertAuthorizationResponseIssuer;
import static com.udibo.oauth2.identity.external.ExternalShared.describe;
import static com.udibo.oauth2.identity.external.ExternalShared.get;
import static com.udibo.oauth2.identity.external.ExternalShared.isSuccess;
import static com.udibo.oauth2.identity.external.ExternalShared.sanitizeProviderText;
import static com.udibo.oauth2.identity.external.ExternalShared.stringMember;
import static com.udibo.oauth2.identity.external.ExternalShared.stripTrailingSlash;
import static com.udibo.oauth2.identity.external.ExternalShared.withQueryParams;

import com.udibo.oauth2.BasicAuth;
import com.udibo.oauth2.ClientAuthMethod;
import com.udibo.oauth2.ClientToken;
import com.udibo.oauth2.DirectClient;
import com.udibo.oauth2.DiscoveryCache;
import com.udibo.oauth2.ErrorCode;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.UpstreamOAuth2Exception;
import com.udibo.oauth2.crypto.Crypto;
import com.udibo.oauth2.http.HttpLimits;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.http.HttpTransportException;
import com.udibo.oauth2.http.SocketHttpTransport;
import com.udibo.oauth2.internal.ClientAccess;
import com.udibo.oauth2.internal.Json;
import com.udibo.oauth2.internal.Sha256;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * A generic OpenID Connect connector over discovery (id {@code oidc}, scopes {@code openid email
 * profile}, PKCE and nonce). The issuer must be {@code https} ({@code http} only on localhost);
 * every request the connector sends must be too, and no redirect is followed.
 *
 * <p>The code is redeemed through {@link DirectClient}. The ID token's signature is verified
 * against the discovered {@code jwks_uri} (ES256 or RS256; a JWKS that cannot be fetched refuses
 * the sign-in), then {@code iss}, {@code aud}, {@code azp}, {@code exp}, {@code nbf}, {@code iat}
 * (with {@link Builder#clockTolerance}), {@code nonce} and, when present, {@code at_hash} are
 * checked.
 *
 * <p>UserInfo claims are merged over the ID token's, except its protocol claims. A UserInfo
 * response for another {@code sub} refuses the sign-in; a failed UserInfo read keeps the ID token's
 * claims. {@code email} and {@code email_verified} come from one source as a pair: a UserInfo
 * address wins, and is verified only if UserInfo itself says {@code email_verified: true}.
 */
public final class OidcProvider implements ExternalProvider {
  /**
   * The default clock tolerance for an ID token's {@code exp}, {@code nbf} and {@code iat} ({@code
   * id_token_clock_tolerance} in {@code spec/defaults.yaml}).
   */
  public static final Duration DEFAULT_CLOCK_TOLERANCE = Duration.ofMinutes(2);

  private static final String GOOGLE_ISSUER = "https://accounts.google.com";

  /** The ID token's protocol claims, which UserInfo never overrides. */
  private static final Set<String> ID_TOKEN_CLAIMS =
      Set.of(
          "iss",
          "aud",
          "azp",
          "exp",
          "iat",
          "nbf",
          "nonce",
          "sub",
          "at_hash",
          "auth_time",
          "acr",
          "amr",
          "sid",
          "events",
          "c_hash",
          "s_hash",
          "jti",
          "cnf",
          "sub_jwk");

  /** Member names UserInfo may not add to the profile's raw claims. */
  private static final Set<String> PROTOTYPE_KEYS = Set.of("__proto__", "constructor", "prototype");

  private final String id;
  private final String displayName;
  private final String issuer;
  private final String clientId;
  private final @Nullable Secret clientSecret;
  private final List<String> defaultScopes;
  private final AzpPolicy azp;
  private final Duration clockTolerance;
  private final Clock clock;
  private final HttpTransport transport;
  private final ProviderKeySet keySet;
  private final DirectClient client;

  private OidcProvider(Builder builder) throws ExternalAuthException {
    this.id = builder.id;
    this.displayName = builder.displayName;
    this.issuer = builder.issuer;
    this.clientId = builder.clientId;
    this.clientSecret = builder.clientSecret;
    assertSecureUrl(id, issuer);
    this.defaultScopes = builder.scopes;
    this.azp = builder.azp;
    this.clockTolerance = builder.clockTolerance;
    this.clock = builder.clock;
    HttpTransport inner = builder.transport;
    this.transport = new SecureOnly(id, inner == null ? SocketHttpTransport.create() : inner);
    this.keySet =
        new ProviderKeySet(
            id,
            "issuer \"" + issuer + "\"",
            ProviderKeySet.DEFAULT_ALGORITHMS,
            false,
            transport,
            clock);
    DirectClient.Builder client =
        ClientAccess.idTokenVerifiedByCaller(DirectClient.builder(clientId))
            .issuer(issuer)
            .clock(clock)
            .transport(transport)
            .allowLoopbackHttp(true);
    Secret secret = builder.clientSecret;
    if (secret != null) {
      client.clientSecret(secret);
    }
    ClientAuthMethod authMethod = builder.authMethod;
    if (authMethod != null) {
      if (authMethod == ClientAuthMethod.NONE) {
        throw new ExternalAuthException(
            id,
            ExternalAuthErrorCode.CONFIGURATION,
            "tokenEndpointAuthMethod must be CLIENT_SECRET_BASIC or CLIENT_SECRET_POST.");
      }
      client.tokenEndpointAuthMethod(authMethod);
    }
    DiscoveryCache cache = builder.discoveryCache;
    if (cache != null) {
      client.discoveryCache(cache);
    }
    try {
      this.client = client.build();
    } catch (IllegalArgumentException e) {
      throw new ExternalAuthException(
          id,
          ExternalAuthErrorCode.CONFIGURATION,
          "could not build the OpenID Connect client (" + describe(e) + ").",
          e);
    }
  }

  /**
   * Starts a connector for {@code issuer} as {@code clientId}.
   *
   * @param issuer the issuer identifier, an absolute {@code https} URL ({@code http} only on
   *     localhost)
   * @param clientId the client id registered with the provider
   * @return the builder
   */
  public static Builder builder(String issuer, String clientId) {
    return new Builder(issuer, clientId);
  }

  /**
   * The Google connector: an OpenID Connect connector for {@code https://accounts.google.com} with
   * id {@code google}. Change the scopes, {@code azp} policy, clock tolerance, discovery cache or
   * transport on the builder, then build it.
   *
   * @param clientId the Google OAuth client id
   * @param clientSecret the Google OAuth client secret
   * @return the builder
   */
  public static Builder google(String clientId, Secret clientSecret) {
    return builder(GOOGLE_ISSUER, clientId)
        .id("google")
        .displayName("Google")
        .clientSecret(clientSecret);
  }

  /**
   * The connector's issuer.
   *
   * @return the issuer
   */
  public String issuer() {
    return issuer;
  }

  @Override
  public String id() {
    return id;
  }

  @Override
  public String displayName() {
    return displayName;
  }

  @Override
  public List<String> defaultScopes() {
    return defaultScopes;
  }

  @Override
  public boolean usesPkce() {
    return true;
  }

  @Override
  public boolean usesNonce() {
    return true;
  }

  private ExternalAuthException fail(ExternalAuthErrorCode code, String message) {
    return new ExternalAuthException(id, code, message);
  }

  private static boolean isLoopback(@Nullable String host) {
    return "localhost".equals(host) || "127.0.0.1".equals(host) || "[::1]".equals(host);
  }

  static void assertSecureUrl(String id, String url) throws ExternalAuthException {
    URI parsed;
    try {
      parsed = new URI(url);
    } catch (java.net.URISyntaxException e) {
      parsed = null;
    }
    if (parsed == null || !parsed.isAbsolute() || parsed.isOpaque() || parsed.getHost() == null) {
      throw new ExternalAuthException(
          id,
          ExternalAuthErrorCode.CONFIGURATION,
          "issuer \"" + url + "\" is not a valid absolute URL.");
    }
    String scheme = parsed.getScheme().toLowerCase(java.util.Locale.ROOT);
    if (scheme.equals("https") || (scheme.equals("http") && isLoopback(parsed.getHost()))) {
      return;
    }
    throw new ExternalAuthException(
        id,
        ExternalAuthErrorCode.CONFIGURATION,
        "issuer \""
            + url
            + "\" must use https — discovery, the token exchange and the JWKS all depend on TLS."
            + " Only localhost may use http, for development.");
  }

  /** Refuses any URL that is not secure, and any redirect, before an answer reaches the client. */
  private record SecureOnly(String id, HttpTransport inner) implements HttpTransport {
    @Override
    public HttpResponse send(HttpRequest request, HttpLimits limits) throws Exception {
      try {
        assertSecureUrl(id, request.uri().toString());
      } catch (ExternalAuthException e) {
        throw new HttpTransportException(
            HttpTransportException.Kind.REFUSED, String.valueOf(e.getMessage()), e);
      }
      HttpResponse response = inner.send(request, limits);
      if (response.status() >= 300 && response.status() <= 399) {
        throw new HttpTransportException(
            HttpTransportException.Kind.REFUSED,
            "the provider answered with a redirect (HTTP "
                + response.status()
                + "), which this connector does not follow");
      }
      return response;
    }
  }

  private static String describeUpstream(UpstreamOAuth2Exception error, SentCredentials sent) {
    String code = sanitizeProviderText(sent.redact(error.code().value()));
    String description = sanitizeProviderText(sent.redact(error.description().orElse("")));
    return description.isEmpty() || description.equals(code) ? code : code + ": " + description;
  }

  private Map<String, @Nullable Object> discover()
      throws ExternalAuthException, InterruptedException {
    Map<String, @Nullable Object> metadata;
    try {
      metadata = client.discover();
    } catch (UpstreamOAuth2Exception e) {
      throw new ExternalAuthException(
          id,
          ExternalAuthErrorCode.CONFIGURATION,
          "OIDC discovery failed for issuer \""
              + issuer
              + "\" ("
              + describeUpstream(e, SentCredentials.NONE)
              + "). Check that the issuer URL is correct and serves \""
              + stripTrailingSlash(issuer)
              + "/.well-known/openid-configuration\".",
          e);
    }
    String reported = stringMember(metadata, "issuer");
    if (reported == null || !stripTrailingSlash(reported).equals(stripTrailingSlash(issuer))) {
      throw fail(
          ExternalAuthErrorCode.CONFIGURATION,
          "discovery document \"issuer\" is \""
              + sanitizeProviderText(reported == null ? "" : reported)
              + "\" but the configured issuer is \""
              + issuer
              + "\" — OpenID Connect Discovery §4.3 / RFC 8414 §3.3 require them to be identical."
              + " The configured issuer likely points at a proxy or the wrong tenant.");
    }
    for (String name :
        List.of("authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri")) {
      String endpoint = stringMember(metadata, name);
      if (endpoint != null) {
        assertSecureUrl(id, endpoint);
      }
    }
    return metadata;
  }

  @Override
  public String buildAuthorizationUrl(ExternalAuthorizationUrlInput input)
      throws ExternalAuthException, InterruptedException {
    Map<String, @Nullable Object> metadata = discover();
    String endpoint = stringMember(metadata, "authorization_endpoint");
    if (endpoint == null) {
      throw fail(
          ExternalAuthErrorCode.CONFIGURATION,
          "issuer \""
              + issuer
              + "\" metadata does not advertise an authorization_endpoint — it cannot drive a"
              + " browser sign-in.");
    }
    return authorizationUrl(id, clientId, endpoint, input);
  }

  static String authorizationUrl(
      String provider, String clientId, String endpoint, ExternalAuthorizationUrlInput input)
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
    ExternalShared.addPkceAndPrompt(params, input);
    try {
      return withQueryParams(endpoint, params);
    } catch (IllegalArgumentException e) {
      throw new ExternalAuthException(
          provider,
          ExternalAuthErrorCode.CONFIGURATION,
          "authorization endpoint \"" + endpoint + "\" is not a valid URL (" + describe(e) + ").");
    }
  }

  @Override
  public ExternalProfile fetchProfile(ExternalProfileInput input)
      throws ExternalAuthException, InterruptedException {
    Map<String, @Nullable Object> metadata = discover();
    String metadataIssuer = Objects.requireNonNull(stringMember(metadata, "issuer"));
    assertAuthorizationResponseIssuer(
        id,
        input.iss(),
        metadataIssuer,
        Boolean.TRUE.equals(metadata.get("authorization_response_iss_parameter_supported")));
    ClientToken token = exchangeCode(input);
    Map<String, @Nullable Object> claims =
        new LinkedHashMap<>(validateIdToken(token, metadata, metadataIssuer, input.nonce()));
    Map<String, @Nullable Object> info = userInfo(metadata, token, claims.get("sub"));
    if (info != null) {
      mergeUserInfo(claims, info);
    }
    String subject = stringMember(claims, "sub");
    if (subject == null || subject.isEmpty()) {
      throw fail(
          ExternalAuthErrorCode.PROVIDER_ERROR, "id_token is missing the required \"sub\" claim.");
    }
    return new ExternalProfile(
        id,
        subject,
        stringMember(claims, "email"),
        Boolean.TRUE.equals(claims.get("email_verified")),
        stringMember(claims, "name"),
        stringMember(claims, "given_name"),
        stringMember(claims, "family_name"),
        stringMember(claims, "picture"),
        claims);
  }

  private ClientToken exchangeCode(ExternalProfileInput input)
      throws ExternalAuthException, InterruptedException {
    Secret verifier = input.codeVerifier();
    try {
      return client.exchangeAuthorizationCode(
          input.code().expose(), input.redirectUri(), verifier == null ? Secret.of("") : verifier);
    } catch (UpstreamOAuth2Exception e) {
      SentCredentials sent =
          new SentCredentials()
              .withBasic(clientSecret == null ? null : BasicAuth.encode(clientId, clientSecret))
              .with(input.code())
              .with(verifier);
      throw new ExternalAuthException(
          id,
          ExternalAuthErrorCode.PROVIDER_ERROR,
          "token exchange failed ("
              + describeUpstream(e, sent)
              + "). "
              + tokenExchangeHint(e.code()),
          sent.quotedIn(e) ? null : e);
    } catch (IllegalArgumentException e) {
      throw new ExternalAuthException(
          id,
          ExternalAuthErrorCode.PROVIDER_ERROR,
          "token exchange failed ("
              + describe(e)
              + "). "
              + tokenExchangeHint(ErrorCode.Standard.INVALID_REQUEST),
          e);
    }
  }

  private static String tokenExchangeHint(ErrorCode code) {
    String value = code.value();
    if (value.equals("invalid_client")) {
      return "The provider rejected the client credentials — check clientId and clientSecret"
          + " against the provider's app registration.";
    }
    if (value.equals("invalid_grant")) {
      return "The provider rejected the code — most often the redirectUri does not exactly match"
          + " the URI registered with the provider, or the code expired or was already used.";
    }
    return "Check the provider's app registration (client credentials and redirect URI) if this"
        + " persists.";
  }

  private Map<String, @Nullable Object> validateIdToken(
      ClientToken token,
      Map<String, @Nullable Object> metadata,
      String metadataIssuer,
      @Nullable String expectedNonce)
      throws ExternalAuthException, InterruptedException {
    Secret idToken = token.idToken();
    if (idToken == null || idToken.expose().isEmpty()) {
      throw fail(
          ExternalAuthErrorCode.PROVIDER_ERROR,
          "token response contained no id_token. Ensure the \"openid\" scope is requested and"
              + " that issuer \""
              + issuer
              + "\" is an OpenID Connect provider (for plain OAuth2 providers, implement"
              + " ExternalProvider directly).");
    }
    String jwksUri = stringMember(metadata, "jwks_uri");
    if (jwksUri == null) {
      throw fail(
          ExternalAuthErrorCode.CONFIGURATION,
          "issuer \""
              + issuer
              + "\" metadata does not advertise a jwks_uri, so its id_token signatures cannot be"
              + " verified.");
    }
    Map<String, @Nullable Object> claims = keySet.verify(jwksUri, idToken.expose());
    IdTokenClaimCheck.check(
        id, claims, metadataIssuer, clientId, expectedNonce, azp, clockTolerance, clock.instant());
    if (claims.containsKey("at_hash")) {
      String accessToken = token.accessToken().expose();
      if (!(claims.get("at_hash") instanceof String atHash)
          || accessToken.isEmpty()
          || !Crypto.timingSafeEqual(atHash, accessTokenHash(accessToken))) {
        throw fail(
            ExternalAuthErrorCode.PROVIDER_ERROR,
            "id_token \"at_hash\" does not match the access token it came with (OpenID Connect"
                + " Core §3.1.3.8).");
      }
    }
    return claims;
  }

  /** The left half of the access token's SHA-256 digest, base64url (OIDC Core 3.1.3.6). */
  static String accessTokenHash(String accessToken) {
    byte[] digest = Sha256.digest(accessToken.getBytes(StandardCharsets.US_ASCII));
    return Crypto.base64urlEncode(Arrays.copyOf(digest, digest.length / 2));
  }

  private @Nullable Map<String, @Nullable Object> userInfo(
      Map<String, @Nullable Object> metadata, ClientToken token, @Nullable Object idTokenSub)
      throws ExternalAuthException, InterruptedException {
    String endpoint = stringMember(metadata, "userinfo_endpoint");
    if (endpoint == null) {
      return null;
    }
    HttpResponse response;
    try {
      response =
          get(
              transport,
              endpoint,
              Map.of(
                  "authorization",
                  "Bearer " + token.accessToken().expose(),
                  "accept",
                  "application/json"));
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      return null;
    }
    if (!isSuccess(response.status())) {
      return null;
    }
    Object parsed;
    try {
      parsed = Json.parse(response.body());
    } catch (Json.JsonException e) {
      return null;
    }
    if (!(parsed instanceof Map<?, ?>)) {
      return null;
    }
    @SuppressWarnings("unchecked")
    Map<String, @Nullable Object> info = (Map<String, @Nullable Object>) parsed;
    if (!Objects.equals(info.get("sub"), idTokenSub)) {
      throw fail(
          ExternalAuthErrorCode.PROVIDER_ERROR,
          "the UserInfo response's \"sub\" does not match the id_token's — the provider described"
              + " another user (OpenID Connect Core §5.3.2).");
    }
    return info;
  }

  /**
   * Merges UserInfo over the ID token's claims, keeping the protocol claims. {@code email} and
   * {@code email_verified} travel as a pair ({@code external-email-pairing} in {@code
   * spec/identity.yaml}).
   */
  static void mergeUserInfo(
      Map<String, @Nullable Object> claims, Map<String, @Nullable Object> info) {
    for (Map.Entry<String, @Nullable Object> entry : info.entrySet()) {
      String name = entry.getKey();
      if (name.equals("email")
          || name.equals("email_verified")
          || ID_TOKEN_CLAIMS.contains(name)
          || PROTOTYPE_KEYS.contains(name)) {
        continue;
      }
      claims.put(name, entry.getValue());
    }
    if (info.get("email") instanceof String email && !email.isEmpty()) {
      if (info.containsKey("email_verified")) {
        claims.put("email_verified", info.get("email_verified"));
      } else if (!email.equals(claims.get("email"))) {
        claims.remove("email_verified");
      }
      claims.put("email", email);
    }
  }

  @Override
  public String toString() {
    return "OidcProvider[id=" + id + ", issuer=" + issuer + ", clientId=" + clientId + "]";
  }

  /** Builds an {@link OidcProvider}. */
  public static final class Builder {
    private final String issuer;
    private final String clientId;
    private String id = "oidc";
    private String displayName = "OpenID Connect";
    private @Nullable Secret clientSecret;
    private @Nullable ClientAuthMethod authMethod;
    private List<String> scopes = List.of("openid", "email", "profile");
    private AzpPolicy azp = AzpPolicy.CONDITIONAL;
    private @Nullable DiscoveryCache discoveryCache;
    private Clock clock = Clock.systemUTC();
    private Duration clockTolerance = DEFAULT_CLOCK_TOLERANCE;
    private @Nullable HttpTransport transport;

    private Builder(String issuer, String clientId) {
      this.issuer = Objects.requireNonNull(issuer, "issuer");
      this.clientId = Objects.requireNonNull(clientId, "clientId");
    }

    /**
     * The id used in profiles and errors. Defaults to {@code oidc}.
     *
     * @param id the id
     * @return this builder
     */
    public Builder id(String id) {
      this.id = Objects.requireNonNull(id, "id");
      return this;
    }

    /**
     * The name used in messages. Defaults to {@code OpenID Connect}.
     *
     * @param displayName the name
     * @return this builder
     */
    public Builder displayName(String displayName) {
      this.displayName = Objects.requireNonNull(displayName, "displayName");
      return this;
    }

    /**
     * The client secret. Without one the client is public.
     *
     * @param clientSecret the secret
     * @return this builder
     */
    public Builder clientSecret(Secret clientSecret) {
      this.clientSecret = Objects.requireNonNull(clientSecret, "clientSecret");
      return this;
    }

    /**
     * How the client secret reaches the token endpoint. Defaults to {@link
     * ClientAuthMethod#CLIENT_SECRET_BASIC}; choose {@link ClientAuthMethod#CLIENT_SECRET_POST} for
     * a provider that refuses HTTP Basic. It needs a {@link #clientSecret}.
     *
     * @param method the method; {@link #build} refuses {@link ClientAuthMethod#NONE}, and the
     *     others without a client secret
     * @return this builder
     */
    public Builder tokenEndpointAuthMethod(ClientAuthMethod method) {
      this.authMethod = Objects.requireNonNull(method, "method");
      return this;
    }

    /**
     * The scopes requested when the caller names none. Defaults to {@code openid email profile}.
     *
     * @param scopes the scopes
     * @return this builder
     */
    public Builder scopes(List<String> scopes) {
      this.scopes = List.copyOf(scopes);
      return this;
    }

    /**
     * How the ID token's {@code azp} is checked. Defaults to {@link AzpPolicy#CONDITIONAL}.
     *
     * @param azp the policy
     * @return this builder
     */
    public Builder azp(AzpPolicy azp) {
      this.azp = Objects.requireNonNull(azp, "azp");
      return this;
    }

    /**
     * A discovery cache shared by connectors built per request.
     *
     * @param cache the cache
     * @return this builder
     */
    public Builder discoveryCache(DiscoveryCache cache) {
      this.discoveryCache = Objects.requireNonNull(cache, "cache");
      return this;
    }

    /**
     * The time source for ID token expiry and the JWKS cache. Defaults to the system clock.
     *
     * @param clock the clock
     * @return this builder
     */
    public Builder clock(Clock clock) {
      this.clock = Objects.requireNonNull(clock, "clock");
      return this;
    }

    /**
     * The clock tolerance for the ID token's {@code exp}, {@code nbf} and {@code iat}. Defaults to
     * {@link #DEFAULT_CLOCK_TOLERANCE}.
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
     * The transport for all provider traffic. Defaults to {@link SocketHttpTransport#create()},
     * which refuses private networks. Each URL must be {@code https} ({@code http} only on
     * localhost), and a redirect is refused.
     *
     * @param transport the transport
     * @return this builder
     */
    public Builder transport(HttpTransport transport) {
      this.transport = Objects.requireNonNull(transport, "transport");
      return this;
    }

    /**
     * Builds the connector. Nothing is fetched until the first sign-in.
     *
     * @return the connector
     * @throws ExternalAuthException {@code configuration} when the issuer is not an absolute {@code
     *     https} URL ({@code http} only on localhost)
     */
    public OidcProvider build() throws ExternalAuthException {
      return new OidcProvider(this);
    }
  }
}
