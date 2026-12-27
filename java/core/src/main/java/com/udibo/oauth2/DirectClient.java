package com.udibo.oauth2;

import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpLimits;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.http.HttpTransportException;
import com.udibo.oauth2.http.SocketHttpTransport;
import com.udibo.oauth2.internal.Challenges;
import com.udibo.oauth2.internal.Hosts;
import com.udibo.oauth2.internal.Json;
import com.udibo.oauth2.internal.Jws;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * An OAuth 2.0 client that talks to an authorization server directly from the application's server:
 * discovery, client credentials and introspection, with the code flow, refresh, revocation, the
 * device flow and DPoP following in the same class.
 *
 * <p>One client can serve many users: it holds configuration and the discovery cache, never a
 * user's tokens. Every endpoint must be HTTPS (or HTTP to a literal loopback address when {@link
 * Builder#allowLoopbackHttp(boolean)} is set), protocol requests never follow redirects, responses
 * are capped at 64 KiB (256 KiB for discovery), and the request timeout covers the whole exchange.
 *
 * <p>Every failure of an exchange throws {@link UpstreamOAuth2Exception}: an error the server
 * reported keeps its code, a transport failure, timeout or {@code 5xx} is {@code
 * temporarily_unavailable}, and anything else the client finds wrong is {@code server_error}. A
 * server boundary never relays it (rule 8). Interruption throws {@link InterruptedException}.
 */
public final class DirectClient {
  /** Default timeout for one exchange with the authorization server, ten seconds. */
  public static final Duration DEFAULT_REQUEST_TIMEOUT = Duration.ofSeconds(10);

  /** The ID token signature algorithms accepted by default: ES256 and RS256. */
  public static final Set<String> DEFAULT_ID_TOKEN_ALGORITHMS = Set.of("ES256", "RS256");

  private static final String LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout";

  static final int MAX_RESPONSE_BYTES = 65536;
  static final int MAX_DISCOVERY_BYTES = 262144;

  private static final List<String> METADATA_ENDPOINTS =
      List.of(
          "authorization_endpoint",
          "token_endpoint",
          "introspection_endpoint",
          "revocation_endpoint",
          "userinfo_endpoint",
          "end_session_endpoint",
          "device_authorization_endpoint",
          "jwks_uri");

  private final @Nullable String issuer;
  private final String clientId;
  private final @Nullable Secret clientSecret;
  private final ClientAuthMethod authMethod;
  private final Map<String, String> endpoints;
  private final Clock clock;
  private final DiscoveryCache discoveryCache;
  private final HttpTransport transport;
  private final boolean allowLoopbackHttp;
  private final boolean idTokenVerifiedByCaller;

  static {
    com.udibo.oauth2.internal.ClientAccess.install(
        b -> b.idTokenVerifiedByCaller = true,
        (client, iss, origin) ->
            client.issuerProblem(iss, origin == null ? null : client.checkedOrigin(origin)));
  }

  private final Duration requestTimeout;
  private final boolean requireResponseIssuer;
  private final Sleeper sleeper;
  private final @Nullable DpopKey dpopKey;
  private final Set<String> idTokenAlgorithms;
  private volatile @Nullable IdKeys idKeys;
  private volatile @Nullable TokenNonce tokenNonce;

  private record TokenNonce(String endpoint, String value) {}

  private static final long MAX_SAFE_INTEGER = (1L << 53) - 1;

  /** The issuer's key set reader, kept while the key set URL stays the same. */
  private record IdKeys(String uri, JwksTokenReader<Client, User> reader) {}

  private volatile @Nullable DiscoveryEntry discovered;

  /** The issuer as checked metadata spells it, which is how the provider writes {@code iss}. */
  private volatile @Nullable String reportedIssuer;

  private DirectClient(Builder b) {
    this.issuer = b.issuer == null ? null : trimSlashes(b.issuer);
    this.clientId = b.clientId;
    this.clientSecret = b.clientSecret;
    this.authMethod = b.authMethod;
    this.endpoints = Map.copyOf(b.endpoints);
    this.clock = b.clock;
    this.discoveryCache = b.discoveryCache;
    this.transport = b.transport;
    this.allowLoopbackHttp = b.allowLoopbackHttp;
    this.idTokenVerifiedByCaller = b.idTokenVerifiedByCaller;
    this.requestTimeout = b.requestTimeout;
    this.requireResponseIssuer = b.requireResponseIssuer;
    this.sleeper = b.sleeper;
    this.dpopKey = b.dpopKey;
    this.idTokenAlgorithms = b.idTokenAlgorithms;
  }

  /**
   * A builder for a client with the given registered id.
   *
   * @param clientId the OAuth client identifier
   * @return the builder
   */
  public static Builder builder(String clientId) {
    return new Builder(clientId);
  }

  /** Configures a {@link DirectClient}; {@link #build()} checks every destination. */
  public static final class Builder {
    private final String clientId;
    private @Nullable String issuer;
    private @Nullable Secret clientSecret;
    private @Nullable ClientAuthMethod requestedAuthMethod;
    private ClientAuthMethod authMethod = ClientAuthMethod.NONE;
    private final Map<String, String> endpoints = new LinkedHashMap<>();
    private Clock clock = Clock.systemUTC();
    private @Nullable DiscoveryCache requestedCache;
    private DiscoveryCache discoveryCache = MemoryDiscoveryCache.create();
    private @Nullable HttpTransport requestedTransport;
    private HttpTransport transport = SocketHttpTransport.create();
    private boolean allowLoopbackHttp;
    private boolean allowPrivateNetwork;
    private boolean idTokenVerifiedByCaller;
    private Duration requestTimeout = DEFAULT_REQUEST_TIMEOUT;
    private boolean requireResponseIssuer = true;
    private Sleeper sleeper = Thread::sleep;
    private @Nullable DpopKey dpopKey;
    private Set<String> idTokenAlgorithms = DEFAULT_ID_TOKEN_ALGORITHMS;

    private Builder(String clientId) {
      this.clientId = clientId;
    }

    /**
     * The issuer identifier, used for discovery and checked against the metadata it returns.
     *
     * @param issuer an HTTPS URL without query or fragment
     * @return this builder
     */
    public Builder issuer(String issuer) {
      this.issuer = issuer;
      return this;
    }

    /**
     * The client secret of a confidential client.
     *
     * @param clientSecret the secret
     * @return this builder
     */
    public Builder clientSecret(Secret clientSecret) {
      this.clientSecret = clientSecret;
      return this;
    }

    /**
     * How the client authenticates. Defaults to {@link ClientAuthMethod#CLIENT_SECRET_BASIC} with a
     * secret and {@link ClientAuthMethod#NONE} without one.
     *
     * @param method the method
     * @return this builder
     */
    public Builder tokenEndpointAuthMethod(ClientAuthMethod method) {
      this.requestedAuthMethod = method;
      return this;
    }

    /**
     * An endpoint to use instead of the one discovery reports, such as {@code token_endpoint}.
     *
     * @param name the metadata name: {@code authorization_endpoint}, {@code token_endpoint}, {@code
     *     introspection_endpoint}, {@code revocation_endpoint}, {@code userinfo_endpoint}, {@code
     *     end_session_endpoint}, {@code device_authorization_endpoint} or {@code jwks_uri} (the
     *     issuer's signing keys, for {@link DirectClient#verifyIdToken})
     * @param url the endpoint URL
     * @return this builder
     * @throws IllegalArgumentException for another name
     */
    public Builder endpoint(String name, String url) {
      if (!METADATA_ENDPOINTS.contains(name)) {
        throw new IllegalArgumentException("unknown endpoint name");
      }
      endpoints.put(name, url);
      return this;
    }

    /**
     * The clock for token lifetimes. Defaults to the system clock.
     *
     * @param clock the clock
     * @return this builder
     */
    public Builder clock(Clock clock) {
      this.clock = clock;
      return this;
    }

    /**
     * A discovery cache shared with other clients. Defaults to a cache of this client's own, on the
     * client's clock.
     *
     * @param cache the cache
     * @return this builder
     */
    public Builder discoveryCache(DiscoveryCache cache) {
      this.requestedCache = cache;
      return this;
    }

    /**
     * The transport for every request. Defaults to {@link SocketHttpTransport}, which refuses
     * private networks. A supplied transport owns its own network policy.
     *
     * @param transport the transport
     * @return this builder
     */
    public Builder transport(HttpTransport transport) {
      this.requestedTransport = transport;
      return this;
    }

    /**
     * Allows {@code http} endpoints on a literal loopback address, for development.
     *
     * @param allow whether to allow them
     * @return this builder
     */
    public Builder allowLoopbackHttp(boolean allow) {
      this.allowLoopbackHttp = allow;
      return this;
    }

    /**
     * Lets the default transport reach private and loopback addresses, for development or an
     * authorization server on a private network.
     *
     * @param allow whether to allow them
     * @return this builder
     */
    public Builder allowPrivateNetwork(boolean allow) {
      this.allowPrivateNetwork = allow;
      return this;
    }

    /**
     * The timeout for one exchange. Defaults to {@link #DEFAULT_REQUEST_TIMEOUT}.
     *
     * @param timeout a positive duration
     * @return this builder
     */
    public Builder requestTimeout(Duration timeout) {
      this.requestTimeout = timeout;
      return this;
    }

    /**
     * Binds tokens to a DPoP key (RFC 9449): every token request carries a proof, a {@code
     * use_dpop_nonce} answer is retried once with the server's nonce, and only {@code DPoP} tokens
     * are accepted.
     *
     * @param key the key
     * @return this builder
     */
    public Builder dpopKey(DpopKey key) {
      this.dpopKey = key;
      return this;
    }

    /**
     * How {@link DirectClient#pollDeviceToken} waits between polls. {@link Thread#sleep} by
     * default; a test can pass one that advances its own clock.
     *
     * @param sleeper the wait
     * @return this builder
     */
    public Builder sleeper(Sleeper sleeper) {
      this.sleeper = sleeper;
      return this;
    }

    /**
     * Whether an authorization response must carry {@code iss} (RFC 9207) when the authorization
     * endpoint is configured with {@link #endpoint}. {@code true} by default. With discovery, the
     * issuer's {@code authorization_response_iss_parameter_supported} decides instead.
     *
     * @param require whether {@code iss} is required
     * @return this builder
     */
    public Builder requireAuthorizationResponseIssuer(boolean require) {
      this.requireResponseIssuer = require;
      return this;
    }

    /**
     * The signature algorithms {@link DirectClient#verifyIdToken} accepts; {@link
     * DirectClient#DEFAULT_ID_TOKEN_ALGORITHMS} by default. Name {@code ML-DSA-44}, {@code
     * ML-DSA-65} or {@code ML-DSA-87} to accept post-quantum ID tokens. Use JDK 24 or later or a
     * JDK 21 build with ML-DSA support.
     *
     * @param algorithms JWS algorithm names
     * @return this builder
     */
    public Builder idTokenAlgorithms(Set<String> algorithms) {
      this.idTokenAlgorithms = Set.copyOf(algorithms);
      return this;
    }

    /**
     * The client.
     *
     * @return the client
     * @throws IllegalArgumentException when the configuration is unsafe or incomplete: an empty
     *     client id, an ID token algorithm this JDK lacks, no issuer and no endpoint, an endpoint
     *     that is not HTTPS, an issuer with a query, a secret with {@link ClientAuthMethod#NONE} or
     *     a secret method without one
     */
    public DirectClient build() {
      if (idTokenAlgorithms.isEmpty() || !Jws.ALGORITHMS.containsAll(idTokenAlgorithms)) {
        throw new IllegalArgumentException("unsupported or empty ID token algorithm list");
      }
      for (String algorithm : idTokenAlgorithms) {
        if (!Jws.isAvailable(algorithm)) {
          throw new IllegalArgumentException(
              algorithm + " ID token verification is unavailable. " + Jws.ML_DSA_GUIDANCE);
        }
      }
      if (clientId.isEmpty()) {
        throw new IllegalArgumentException("a client id is required");
      }
      if (issuer == null && endpoints.isEmpty()) {
        throw new IllegalArgumentException("an issuer or an explicit endpoint is required");
      }
      if (endpoints.containsKey("authorization_endpoint") && issuer == null) {
        throw new IllegalArgumentException("a fixed authorization endpoint requires its issuer");
      }
      if (requestTimeout.isNegative() || requestTimeout.isZero()) {
        throw new IllegalArgumentException("the request timeout must be positive");
      }
      boolean hasSecret = clientSecret != null && !clientSecret.isEmpty();
      authMethod =
          requestedAuthMethod != null
              ? requestedAuthMethod
              : hasSecret ? ClientAuthMethod.CLIENT_SECRET_BASIC : ClientAuthMethod.NONE;
      if (authMethod == ClientAuthMethod.NONE && hasSecret) {
        throw new IllegalArgumentException("a public client must not have a secret");
      }
      if (authMethod != ClientAuthMethod.NONE && !hasSecret) {
        throw new IllegalArgumentException("client authentication requires a secret");
      }
      if (issuer != null) {
        checkEndpoint(issuer, allowLoopbackHttp);
        if (URI.create(issuer).getRawQuery() != null || issuer.contains("?")) {
          throw new IllegalArgumentException("the issuer must not contain a query");
        }
      }
      for (String url : endpoints.values()) {
        checkEndpoint(url, allowLoopbackHttp);
      }
      discoveryCache =
          requestedCache != null
              ? requestedCache
              : MemoryDiscoveryCache.builder().clock(clock).build();
      if (requestedTransport != null) {
        transport = requestedTransport;
      } else if (allowPrivateNetwork) {
        transport = SocketHttpTransport.builder().allowPrivateNetwork(true).build();
      }
      return new DirectClient(this);
    }
  }

  /**
   * The configured issuer, without trailing slashes.
   *
   * @return the issuer, or {@code null} when the client uses explicit endpoints only
   */
  public @Nullable String issuer() {
    return issuer;
  }

  /**
   * The registered client id.
   *
   * @return the client id
   */
  public String clientId() {
    return clientId;
  }

  /**
   * Whether the client binds its tokens to a DPoP key.
   *
   * @return whether a DPoP key is configured
   */
  public boolean usesDpop() {
    return dpopKey != null;
  }

  /**
   * The authorization endpoint known without a request: the configured one, else the one the last
   * discovery found.
   *
   * @return the endpoint, or {@code null} when neither is known yet
   */
  public @Nullable String authorizationEndpoint() {
    String configured = endpoints.get("authorization_endpoint");
    if (configured != null) {
      return configured;
    }
    DiscoveryEntry entry = discovered;
    if (entry == null) {
      return null;
    }
    try {
      return Json.parseObject(entry.metadata().getBytes(StandardCharsets.UTF_8))
                  .get("authorization_endpoint")
              instanceof String found
          ? found
          : null;
    } catch (IllegalArgumentException e) {
      return null;
    }
  }

  /**
   * The issuer's validated metadata: fetched from {@code /.well-known/oauth-authorization-server},
   * then {@code /.well-known/openid-configuration}, with the {@code issuer} member required to
   * equal the configured issuer and every endpoint required to be safe.
   *
   * @return the metadata members, unmodifiable
   * @throws UpstreamOAuth2Exception when discovery fails or the metadata is not valid
   * @throws InterruptedException when the thread is interrupted
   */
  public Map<String, @Nullable Object> discover() throws InterruptedException {
    String expected = issuer;
    if (expected == null) {
      throw serverError("no issuer is configured for discovery", null);
    }
    DiscoveryEntry entry = discovered;
    if (entry == null || !entry.expiresAt().isAfter(clock.instant())) {
      try {
        entry = discoveryCache.resolve(expected, () -> fetchMetadata(expected));
      } catch (InterruptedException | UpstreamOAuth2Exception e) {
        throw e;
      } catch (Exception e) {
        throw serverError("discovery failed", e);
      }
      discovered = entry;
    }
    Map<String, @Nullable Object> metadata;
    try {
      metadata = Json.parseObject(entry.metadata().getBytes(StandardCharsets.UTF_8));
    } catch (IllegalArgumentException e) {
      throw serverError("cached discovery metadata is not a JSON object", e);
    }
    // A shared cache is trusted no further than the network: check what it returns too.
    checkMetadata(metadata, expected);
    reportedIssuer = (String) metadata.get("issuer");
    return Collections.unmodifiableMap(metadata);
  }

  private String fetchMetadata(String expected) throws InterruptedException {
    UpstreamOAuth2Exception last = null;
    for (String path :
        List.of("/.well-known/oauth-authorization-server", "/.well-known/openid-configuration")) {
      Map<String, @Nullable Object> metadata;
      try {
        metadata = request(expected + path, null, MAX_DISCOVERY_BYTES);
        checkMetadata(metadata, expected);
      } catch (UpstreamOAuth2Exception e) {
        last = e;
        continue;
      }
      return Json.write(metadata);
    }
    throw last != null ? last : serverError("discovery failed", null);
  }

  private void checkMetadata(Map<String, @Nullable Object> metadata, String expected) {
    if (!(metadata.get("issuer") instanceof String reported)
        || !trimSlashes(reported).equals(expected)) {
      throw serverError("the discovery document names another issuer", null);
    }
    for (String name : METADATA_ENDPOINTS) {
      Object value = metadata.get(name);
      if (value == null) {
        continue;
      }
      if (!(value instanceof String url)) {
        throw serverError("discovery member " + name + " is not a string", null);
      }
      if (!url.isEmpty()) {
        try {
          checkEndpoint(url, allowLoopbackHttp);
        } catch (IllegalArgumentException e) {
          throw serverError("discovery member " + name + " is not a safe endpoint", e);
        }
      }
    }
  }

  /**
   * The URL of an endpoint: the configured one, or the one discovery reports.
   *
   * @param name the metadata name, such as {@code token_endpoint}
   * @return the URL
   * @throws UpstreamOAuth2Exception when discovery fails or reports no such endpoint
   * @throws InterruptedException when the thread is interrupted
   */
  String endpoint(String name) throws InterruptedException {
    String explicit = endpoints.get(name);
    if (explicit != null) {
      return explicit;
    }
    if (!(discover().get(name) instanceof String url) || url.isEmpty()) {
      throw serverError("the authorization server has no " + name, null);
    }
    return url;
  }

  /**
   * Builds the issuer's RP-initiated logout URL (OpenID Connect RP-Initiated Logout 1.0) for a
   * registered post-logout redirect. A discovered {@code end_session_endpoint} must share the
   * issuer's origin. The endpoint's own {@code client_id}, {@code post_logout_redirect_uri} and
   * {@code id_token_hint} are replaced. Clear the local session first: this only builds the URL.
   *
   * @param postLogoutRedirectUri where the issuer sends the browser afterwards, or {@code null}
   * @param idTokenHint the session's ID token, or {@code null}
   * @return the logout URL, or {@code postLogoutRedirectUri} when the issuer has no end-session
   *     endpoint (or the client has neither one configured nor an issuer to discover it from)
   * @throws IllegalArgumentException when the redirect URI is unsafe
   * @throws UpstreamOAuth2Exception when discovery fails or the endpoint is on another origin
   * @throws InterruptedException when the thread is interrupted
   */
  public @Nullable String endSessionUrl(
      @Nullable String postLogoutRedirectUri, @Nullable Secret idTokenHint)
      throws InterruptedException {
    if (postLogoutRedirectUri != null) {
      checkRedirectUri(postLogoutRedirectUri);
    }
    String target = endpoints.get("end_session_endpoint");
    if (target == null) {
      if (issuer == null
          || !(discover().get("end_session_endpoint") instanceof String found)
          || found.isEmpty()) {
        return postLogoutRedirectUri;
      }
      URI endpoint = URI.create(found);
      URI origin = URI.create(issuer);
      if (!endpoint.getScheme().equals(origin.getScheme())
          || !java.util.Objects.equals(endpoint.getRawAuthority(), origin.getRawAuthority())) {
        throw serverError("the end-session endpoint is not on the issuer's origin", null);
      }
      target = found;
    }
    StringBuilder query = new StringBuilder();
    String existing = URI.create(target).getRawQuery();
    for (Map.Entry<String, String> pair : FormUrl.parse(existing == null ? "" : existing)) {
      String name = pair.getKey();
      if (!name.equals("client_id")
          && !name.equals("post_logout_redirect_uri")
          && !name.equals("id_token_hint")) {
        appendParam(query, name, pair.getValue());
      }
    }
    appendParam(query, "client_id", clientId);
    if (postLogoutRedirectUri != null) {
      appendParam(query, "post_logout_redirect_uri", postLogoutRedirectUri);
    }
    if (idTokenHint != null && !idTokenHint.isEmpty()) {
      appendParam(query, "id_token_hint", idTokenHint.expose());
    }
    int cut = target.indexOf('?');
    int hash = target.indexOf('#');
    String base = target.substring(0, cut >= 0 ? cut : hash >= 0 ? hash : target.length());
    return base + "?" + query;
  }

  /**
   * Verifies a code-flow ID token before its claims identify a user, with {@link
   * IdTokenAudiencePolicy#SOLE_AUDIENCE}.
   *
   * @param token the token response holding the ID token
   * @param nonce the {@code nonce} sent at authorization, or {@code null} when none was sent
   * @return the verified claims, unmodifiable
   * @throws InvalidIdTokenException when the token is refused
   * @throws UpstreamOAuth2Exception when discovery or the key set fetch fails
   * @throws InterruptedException when the thread is interrupted
   * @see #verifyIdToken(ClientToken, String, IdTokenAudiencePolicy)
   */
  public Map<String, @Nullable Object> verifyIdToken(ClientToken token, @Nullable String nonce)
      throws InterruptedException {
    return verifyIdToken(token, nonce, IdTokenAudiencePolicy.SOLE_AUDIENCE);
  }

  /**
   * Verifies a code-flow ID token (OpenID Connect Core 1.0 section 3.1.3.7, Go's {@code
   * VerifyIDToken}): signed by one of the issuer's keys ({@code jwks_uri}, configured or
   * discovered) with an algorithm from {@link Builder#idTokenAlgorithms}, {@code typ} absent or
   * {@code JWT}; {@code iss} the issuer; a non-empty {@code sub}; this client among the audiences,
   * with {@code azp} by the policy; not a logout token; the {@code nonce} when one was sent or the
   * token carries one; {@code iat} not in the future, {@code exp} after {@code iat} and now, {@code
   * nbf} not in the future, with no skew; and {@code at_hash}, when present, matching the access
   * token.
   *
   * @param token the token response holding the ID token
   * @param nonce the {@code nonce} sent at authorization, or {@code null} when none was sent
   * @param policy how {@code aud} and {@code azp} are checked
   * @return the verified claims, unmodifiable
   * @throws InvalidIdTokenException when the token is refused
   * @throws UpstreamOAuth2Exception when discovery or the key set fetch fails
   * @throws InterruptedException when the thread is interrupted
   */
  public Map<String, @Nullable Object> verifyIdToken(
      ClientToken token, @Nullable String nonce, IdTokenAudiencePolicy policy)
      throws InterruptedException {
    return verifyIdToken(token, nonce, policy, VerifyIssuerOptions.DEFAULTS);
  }

  /**
   * Verifies a code-flow ID token as {@link #verifyIdToken(ClientToken, String,
   * IdTokenAudiencePolicy)} does, also accepting as {@code iss} the issuer at {@code
   * options.origin()}, for a sign-in {@link AuthorizeOptions.Builder#origin(String)} moved.
   *
   * @param token the token response holding the ID token
   * @param nonce the {@code nonce} sent at authorization, or {@code null} when none was sent
   * @param policy how {@code aud} and {@code azp} are checked
   * @param options the origin the sign-in was moved to
   * @return the verified claims, unmodifiable
   * @throws InvalidIdTokenException when the token is refused
   * @throws UpstreamOAuth2Exception when discovery or the key set fetch fails
   * @throws InterruptedException when the thread is interrupted
   */
  public Map<String, @Nullable Object> verifyIdToken(
      ClientToken token,
      @Nullable String nonce,
      IdTokenAudiencePolicy policy,
      VerifyIssuerOptions options)
      throws InterruptedException {
    String origin = options.origin() == null ? null : checkedOrigin(options.origin());
    Secret idToken = token.idToken();
    String expected = issuer;
    if (idToken == null || idToken.isEmpty() || expected == null) {
      throw new InvalidIdTokenException(InvalidIdTokenException.Reason.INVALID);
    }
    String compact = idToken.expose();
    Map<String, @Nullable Object> claims;
    try {
      claims = idKeyReader().verifyJwt(compact);
    } catch (OAuth2Exception e) {
      throw new UpstreamOAuth2Exception(e.code(), e.description(), null, e);
    }
    if (claims == null) {
      throw new InvalidIdTokenException(InvalidIdTokenException.Reason.INVALID);
    }
    if (!(claims.get("iss") instanceof String iss && acceptedIssuer(iss, origin))) {
      throw new InvalidIdTokenException("ID token issuer does not match the configured issuer");
    }
    if (!(claims.get("sub") instanceof String sub && !sub.isEmpty())
        || !Claims.hasAudience(claims.get("aud"), List.of(clientId))
        || (claims.get("events") instanceof Map<?, ?> events && events.get(LOGOUT_EVENT) != null)) {
      throw new InvalidIdTokenException(InvalidIdTokenException.Reason.INVALID);
    }
    Object aud = claims.get("aud");
    boolean single =
        aud instanceof String one
            ? one.equals(clientId)
            : aud instanceof List<?> many && many.size() == 1 && clientId.equals(many.get(0));
    if ((policy == IdTokenAudiencePolicy.SOLE_AUDIENCE && !single)
        || (policy != IdTokenAudiencePolicy.AUDIENCE_ONLY
            && (!single || claims.containsKey("azp"))
            && !clientId.equals(claims.get("azp")))) {
      throw new InvalidIdTokenException(InvalidIdTokenException.Reason.INVALID);
    }
    String sent = nonce == null || nonce.isEmpty() ? null : nonce;
    if (sent != null || claims.containsKey("nonce")) {
      if (sent == null
          || !(claims.get("nonce") instanceof String got)
          || !com.udibo.oauth2.crypto.Crypto.timingSafeEqual(sent, got)) {
        throw new InvalidIdTokenException(InvalidIdTokenException.Reason.NONCE);
      }
    }
    Instant now = Instant.ofEpochSecond(clock.instant().getEpochSecond());
    Instant issued = Claims.numericDate(claims.get("iat"));
    Instant expires = Claims.numericDate(claims.get("exp"));
    if (issued != null && issued.isAfter(now)) {
      throw new InvalidIdTokenException(
          "ID token is not valid yet. Check the client and provider clocks.");
    }
    if (issued == null || expires == null || !expires.isAfter(issued) || !now.isBefore(expires)) {
      throw new InvalidIdTokenException(InvalidIdTokenException.Reason.INVALID);
    }
    if (claims.containsKey("nbf")) {
      Instant nbf = Claims.numericDate(claims.get("nbf"));
      if (nbf != null && nbf.isAfter(now)) {
        throw new InvalidIdTokenException(
            "ID token is not valid yet. Check the client and provider clocks.");
      }
      if (nbf == null) {
        throw new InvalidIdTokenException(InvalidIdTokenException.Reason.INVALID);
      }
    }
    if (claims.containsKey("at_hash") && !atHashMatches(compact, token.accessToken(), claims)) {
      throw new InvalidIdTokenException(InvalidIdTokenException.Reason.INVALID);
    }
    return Collections.unmodifiableMap(claims);
  }

  /** The cap on a UserInfo response, 256 KiB. */
  static final int MAX_USERINFO_BYTES = 262144;

  /**
   * Fetches the OpenID Connect UserInfo claims (Go's {@code UserInfo}) from the configured or
   * discovered {@code userinfo_endpoint}, sending the access token as {@link #sendResource} does.
   * When the token carries an ID token, or a nonce is given, the ID token is verified first and the
   * UserInfo {@code sub} must equal its {@code sub}; it must be a non-empty string either way.
   *
   * @param token the token response
   * @param nonce the {@code nonce} sent at authorization, or {@code null} when none was sent
   * @return the claims, unmodifiable
   * @throws IllegalArgumentException when the token has no access token, or as {@link
   *     #authorizeResourceRequest} does
   * @throws InvalidIdTokenException when the ID token is refused
   * @throws UpstreamOAuth2Exception when discovery fails, there is no UserInfo endpoint, the
   *     request fails, or the answer is not a JSON object with the right subject
   * @throws InterruptedException when the thread is interrupted
   */
  public Map<String, @Nullable Object> userInfo(ClientToken token, @Nullable String nonce)
      throws InterruptedException {
    return userInfo(token, nonce, IdTokenAudiencePolicy.SOLE_AUDIENCE);
  }

  /**
   * Fetches UserInfo as {@link #userInfo(ClientToken, String)} does, with an explicit ID token
   * audience policy. Only trust additional audiences you recognize. For multiple audiences, {@link
   * IdTokenAudiencePolicy#CONDITIONAL_AUTHORIZED_PARTY} requires this client's ID in both {@code
   * aud} and {@code azp}.
   *
   * @param token the token response
   * @param nonce the original authorization nonce, or {@code null} if none was sent
   * @param policy the policy for verifying the ID token before sending the access token
   * @return the claims, unmodifiable
   * @throws IllegalArgumentException for a policy that ignores {@code azp}, or as {@link
   *     #userInfo(ClientToken, String)} does
   * @throws InvalidIdTokenException when the ID token is refused
   * @throws UpstreamOAuth2Exception when discovery or the UserInfo exchange fails
   * @throws InterruptedException when the thread is interrupted
   */
  public Map<String, @Nullable Object> userInfo(
      ClientToken token, @Nullable String nonce, IdTokenAudiencePolicy policy)
      throws InterruptedException {
    if (policy != IdTokenAudiencePolicy.SOLE_AUDIENCE
        && policy != IdTokenAudiencePolicy.CONDITIONAL_AUTHORIZED_PARTY) {
      throw new IllegalArgumentException("UserInfo cannot ignore azp");
    }
    if (token.accessToken().isEmpty()) {
      throw new IllegalArgumentException("UserInfo needs an access token");
    }
    String subject = null;
    Secret idToken = token.idToken();
    if ((idToken != null && !idToken.isEmpty()) || (nonce != null && !nonce.isEmpty())) {
      subject = (String) verifyIdToken(token, nonce, policy).get("sub");
    }
    String target = endpoint("userinfo_endpoint");
    URI uri = URI.create(target);
    String origin =
        uri.getScheme() + "://" + uri.getHost() + (uri.getPort() < 0 ? "" : ":" + uri.getPort());
    HttpResponse response;
    try {
      response =
          sendResource(
              HttpRequest.builder("GET", uri).header("Accept", "application/json").build(),
              origin,
              token);
    } catch (InterruptedException | RuntimeException e) {
      throw e;
    } catch (Exception e) {
      throw new UpstreamOAuth2Exception(
          ErrorCode.Standard.TEMPORARILY_UNAVAILABLE, "the UserInfo request failed", null, e);
    }
    if (response.status() < 200 || response.status() >= 300) {
      throw serverError("UserInfo answered HTTP " + response.status(), null);
    }
    if (response.body().length > MAX_USERINFO_BYTES) {
      throw serverError("the UserInfo response is too large", null);
    }
    Map<String, @Nullable Object> claims;
    try {
      claims = Json.parseObject(response.body());
    } catch (IllegalArgumentException e) {
      throw serverError("the UserInfo response is not a JSON object", null);
    }
    if (!(claims.get("sub") instanceof String got)
        || got.isEmpty()
        || (subject != null && !subject.equals(got))) {
      throw serverError("the UserInfo subject is missing or does not match the ID token", null);
    }
    return Collections.unmodifiableMap(claims);
  }

  /** {@code at_hash} is the left half of the access token's SHA-256, for RS256 and ES256 only. */
  private static boolean atHashMatches(
      String compact, Secret accessToken, Map<String, @Nullable Object> claims) {
    Map<String, @Nullable Object> header;
    try {
      header =
          Json.parseObject(
              com.udibo.oauth2.internal.Base64Url.decodeStrict(
                  compact.substring(0, compact.indexOf('.'))));
    } catch (IllegalArgumentException e) {
      return false;
    }
    Object alg = header.get("alg");
    if (!"RS256".equals(alg) && !"ES256".equals(alg)) {
      return false;
    }
    if (accessToken.isEmpty() || !(claims.get("at_hash") instanceof String atHash)) {
      return false;
    }
    byte[] digest;
    try {
      digest =
          java.security.MessageDigest.getInstance("SHA-256")
              .digest(accessToken.expose().getBytes(StandardCharsets.US_ASCII));
    } catch (java.security.NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
    String expected =
        com.udibo.oauth2.crypto.Crypto.base64urlEncode(java.util.Arrays.copyOf(digest, 16));
    return com.udibo.oauth2.crypto.Crypto.timingSafeEqual(expected, atHash);
  }

  /** The reader of the issuer's keys, rebuilt when the key set URL changes. */
  private JwksTokenReader<Client, User> idKeyReader() throws InterruptedException {
    String issuerId = issuer;
    if (issuerId == null) {
      throw new InvalidIdTokenException(InvalidIdTokenException.Reason.INVALID);
    }
    String uri = endpoint("jwks_uri");
    IdKeys current = idKeys;
    if (current != null && current.uri().equals(uri)) {
      return current.reader();
    }
    JwksTokenReader<Client, User> reader =
        JwksTokenReader.<Client, User>builder(issuerId, clientId)
            .jwksUri(uri)
            .algorithms(idTokenAlgorithms)
            .types(List.of("jwt"))
            .acceptUntyped(true)
            // verifyIdToken checks exp again with no skew; a token response gets the tolerance.
            .clockSkew(ID_TOKEN_CLOCK_TOLERANCE)
            .clock(clock)
            .fetchTimeout(requestTimeout)
            .transport(transport)
            .allowLoopbackHttp(allowLoopbackHttp)
            .client(claims -> null)
            .build();
    idKeys = new IdKeys(uri, reader);
    return reader;
  }

  /**
   * Requests a token with the client credentials grant (RFC 6749 section 4.4).
   *
   * @param scope the scope to request, or {@code null} for the server's default
   * @return the validated token
   * @throws UpstreamOAuth2Exception when the client is public or the exchange fails
   * @throws InterruptedException when the thread is interrupted
   */
  public ClientToken clientCredentialsToken(@Nullable Scope scope) throws InterruptedException {
    if (authMethod == ClientAuthMethod.NONE) {
      throw new UpstreamOAuth2Exception(
          ErrorCode.Standard.INVALID_CLIENT,
          "the client credentials grant requires a confidential client",
          null,
          null);
    }
    Map<String, String> form = new LinkedHashMap<>();
    form.put("grant_type", "client_credentials");
    if (scope != null) {
      form.put("scope", scope.toString());
    }
    return issuedToken(request(endpoint("token_endpoint"), form, MAX_RESPONSE_BYTES));
  }

  /**
   * Asks the introspection endpoint about a token (RFC 7662). A caller that makes an authorization
   * decision must still check {@code active}, the token type, times, audience and sender binding.
   *
   * @param token the token to introspect
   * @return the response members, unmodifiable
   * @throws UpstreamOAuth2Exception when the client is public or the exchange fails
   * @throws InterruptedException when the thread is interrupted
   */
  public Map<String, @Nullable Object> introspect(Secret token) throws InterruptedException {
    if (authMethod == ClientAuthMethod.NONE) {
      throw new UpstreamOAuth2Exception(
          ErrorCode.Standard.INVALID_CLIENT,
          "introspection requires client authentication",
          null,
          null);
    }
    Map<String, String> form = new LinkedHashMap<>();
    form.put("token", token.expose());
    return Collections.unmodifiableMap(
        request(endpoint("introspection_endpoint"), form, MAX_RESPONSE_BYTES));
  }

  /**
   * Starts an authorization code sign-in with PKCE: stores an {@link AuthRequestRecord} and returns
   * the URL to send the browser to.
   *
   * <p>The record is stored under a key derived from {@code browserBinding}, the redirect URI and
   * the {@code state}, so only the browser that started the sign-in can redeem it, whichever
   * instance serves the callback. {@code browserBinding} is a high-entropy secret from that
   * browser's session (a session id, or a random value in a sealed cookie); pass the same value to
   * {@link #callback}. Keep it out of URLs and logs.
   *
   * <p>A {@code max_age}, from the options or pinned in a configured authorization endpoint's
   * query, needs the {@code openid} scope; {@link #callback} then verifies the ID token and checks
   * its {@code auth_time}.
   *
   * @param storage where pending sign-ins live
   * @param browserBinding the initiating browser's binding secret
   * @param options the request
   * @return the authorization URL
   * @throws IllegalArgumentException when the binding is empty, the redirect URI is unsafe or
   *     carries a response parameter, or a {@code max_age} comes without the {@code openid} scope
   * @throws UpstreamOAuth2Exception when discovery fails or reports no authorization endpoint, or
   *     the endpoint pins a malformed {@code max_age}
   * @throws InterruptedException when the thread is interrupted
   * @throws Exception when the storage fails
   */
  public String authorize(
      AuthRequestStorage storage, Secret browserBinding, AuthorizeOptions options)
      throws Exception {
    if (browserBinding.isEmpty()) {
      throw new IllegalArgumentException("a browser binding is required");
    }
    String redirectUri = options.redirectUri();
    checkRedirectUri(redirectUri);
    String redirectQuery = URI.create(redirectUri).getRawQuery();
    for (Map.Entry<String, String> pair :
        FormUrl.parse(redirectQuery == null ? "" : redirectQuery)) {
      if (RESPONSE_PARAMS.contains(pair.getKey())) {
        throw new IllegalArgumentException("the redirect URI includes a response parameter");
      }
    }
    String target = endpoint("authorization_endpoint");
    String origin = options.origin();
    if (origin != null) {
      target = withOrigin(target, checkedOrigin(origin));
    }
    URI endpointUri = URI.create(target);
    StringBuilder query = new StringBuilder();
    String existing = endpointUri.getRawQuery();
    Presence<Long> maxAge = options.maxAge();
    List<String> pinnedMaxAge = new java.util.ArrayList<>();
    for (Map.Entry<String, String> pair : FormUrl.parse(existing == null ? "" : existing)) {
      String name = pair.getKey();
      if (name.equals("max_age")) {
        pinnedMaxAge.add(pair.getValue());
      }
      if (AuthorizeOptions.RESERVED_PARAMS.contains(name.toLowerCase(java.util.Locale.ROOT))
          || options.params().containsKey(name)) {
        continue;
      }
      appendParam(query, name, pair.getValue());
    }
    if (!(maxAge instanceof Presence.Value<Long>) && !pinnedMaxAge.isEmpty()) {
      maxAge = Presence.of(pinnedMaxAge(pinnedMaxAge));
    }
    options.params().forEach((name, value) -> appendParam(query, name, value));
    Secret verifier = Pkce.generateCodeVerifier();
    String state = com.udibo.oauth2.crypto.Crypto.randomToken();
    appendParam(query, "response_type", "code");
    appendParam(query, "client_id", clientId);
    appendParam(query, "redirect_uri", redirectUri);
    appendParam(query, "state", state);
    appendParam(query, "code_challenge_method", Pkce.S256);
    appendParam(query, "code_challenge", Pkce.codeChallenge(verifier));
    Scope scope = options.scope();
    if (scope != null && !scope.isEmpty()) {
      appendParam(query, "scope", scope.toString());
    }
    Presence<Long> recordedMaxAge = Presence.ofNull();
    if (maxAge instanceof Presence.Value<Long> seconds) {
      if (seconds.value() > MAX_SAFE_INTEGER || scope == null || !scope.contains("openid")) {
        throw new IllegalArgumentException("max_age requires the openid scope and a safe integer");
      }
      appendParam(query, "max_age", Long.toString(seconds.value()));
      recordedMaxAge = seconds;
    }
    AuthRequestRecord record =
        new AuthRequestRecord(
            verifier,
            options.returnTo(),
            scope == null || scope.isEmpty() ? null : scope.toString(),
            recordedMaxAge,
            options.scopeForwarded(),
            options.replacesSession(),
            clock.instant());
    storage.set(authRequestKey(browserBinding, redirectUri, state), record);
    int cut = target.indexOf('?');
    return (cut < 0 ? target : target.substring(0, cut)) + "?" + query;
  }

  /** The one {@code max_age} a configured authorization endpoint pins, a safe integer. */
  private static long pinnedMaxAge(List<String> values) {
    if (values.size() != 1 || !values.get(0).matches("[0-9]{1,16}")) {
      throw serverError("the authorization endpoint pins an invalid max_age", null);
    }
    long seconds = Long.parseLong(values.get(0));
    if (seconds > MAX_SAFE_INTEGER) {
      throw serverError("the authorization endpoint pins an invalid max_age", null);
    }
    return seconds;
  }

  /**
   * Completes a sign-in from the browser's return to the redirect URI: checks the response, claims
   * the pending request with {@link AuthRequestStorage#take} before calling the token endpoint, and
   * redeems the code.
   *
   * <p>The callback must arrive at {@code redirectUri} exactly, with one {@code state}, from the
   * browser that started the sign-in ({@code browserBinding}), within the record's lifetime. An
   * {@code iss} must name the issuer, and is required when the issuer advertises RFC 9207 support
   * (or the authorization endpoint is configured and {@link
   * Builder#requireAuthorizationResponseIssuer} is left on).
   *
   * @param storage where pending sign-ins live
   * @param browserBinding the binding passed to {@link #authorize}
   * @param redirectUri the redirect URI passed to {@link #authorize}
   * @param callbackUrl the full URL the browser returned to
   * @return the token response and the values recorded at sign-in
   * @throws UpstreamOAuth2Exception when the callback is malformed or reports an error ({@code
   *     invalid_request} for a malformed or mismatched response, the reported code for an
   *     authorization error, {@code invalid_grant} for an unknown, spent or expired request), or
   *     the exchange fails
   * @throws InterruptedException when the thread is interrupted
   * @throws Exception when the storage fails
   */
  public CodeExchange callback(
      AuthRequestStorage storage, Secret browserBinding, String redirectUri, String callbackUrl)
      throws Exception {
    return callback(
        storage, browserBinding, redirectUri, callbackUrl, VerifyIssuerOptions.DEFAULTS);
  }

  /**
   * Completes a sign-in as {@link #callback(AuthRequestStorage, Secret, String, String)} does, for
   * one that {@link AuthorizeOptions.Builder#origin(String)} moved: the issuer at {@code
   * options.origin()} is accepted as the callback's and the ID token's {@code iss}.
   *
   * @param storage where pending sign-ins live
   * @param browserBinding the binding passed to {@link #authorize}
   * @param redirectUri the redirect URI passed to {@link #authorize}
   * @param callbackUrl the full URL the browser returned to
   * @param options the origin the sign-in was moved to
   * @return the tokens and the values recorded at sign-in
   * @throws UpstreamOAuth2Exception when the callback is malformed or reports an error, or the
   *     exchange fails
   * @throws InterruptedException when the thread is interrupted
   * @throws Exception when the storage fails
   */
  public CodeExchange callback(
      AuthRequestStorage storage,
      Secret browserBinding,
      String redirectUri,
      String callbackUrl,
      VerifyIssuerOptions options)
      throws Exception {
    String origin = options.origin() == null ? null : checkedOrigin(options.origin());
    if (browserBinding.isEmpty()) {
      throw new IllegalArgumentException("a browser binding is required");
    }
    Map<String, List<String>> query = callbackQuery(redirectUri, callbackUrl);
    String state = single(query, "state");
    if (state == null || state.isEmpty()) {
      throw invalidCallback("the callback has no state");
    }
    AuthRequestRecord record = storage.take(authRequestKey(browserBinding, redirectUri, state));
    if (record == null || !record.isLive(clock.instant())) {
      throw new UpstreamOAuth2Exception(
          ErrorCode.Standard.INVALID_GRANT, "unknown or expired authorization request", null, null);
    }
    if (!Pkce.isValidCodeVerifier(record.codeVerifier().expose())) {
      throw invalidCallback("the stored authorization request is not valid");
    }
    String issuerProblem = issuerProblem(query.getOrDefault("iss", List.of()), origin);
    if (issuerProblem != null) {
      throw invalidCallback(issuerProblem);
    }
    String error = single(query, "error");
    if (error != null) {
      if (query.containsKey("code")) {
        throw invalidCallback("the callback carries both code and error");
      }
      Map<String, @Nullable Object> fields = new LinkedHashMap<>();
      fields.put("error", error);
      fields.put("error_description", single(query, "error_description"));
      fields.put("error_uri", single(query, "error_uri"));
      UpstreamOAuth2Exception reported = reportedError(fields);
      throw reported != null
          ? reported
          : invalidCallback("the authorization endpoint refused the request");
    }
    String code = single(query, "code");
    if (code == null || code.isEmpty()) {
      throw invalidCallback("the callback has no code");
    }
    ClientToken token = exchangeCode(code, redirectUri, record.codeVerifier(), origin);
    if (record.maxAge() instanceof Presence.Value<Long> limit) {
      checkAuthenticationAge(token, limit.value(), origin);
    }
    return new CodeExchange(
        token,
        record.maxAge(),
        record.returnTo(),
        record.replacesSession(),
        record.scopeForwarded());
  }

  /**
   * Verifies the ID token and checks that its {@code auth_time} is within {@code maxAge} seconds,
   * give or take 60. A {@code max_age} of 0 asks for a sign-in during this request, which lives at
   * most {@link AuthRequestRecord#LIFETIME}; an older {@code auth_time} shows the issuer reused a
   * session.
   */
  private void checkAuthenticationAge(ClientToken token, long maxAge, @Nullable String origin)
      throws InterruptedException {
    Map<String, @Nullable Object> claims =
        verifyIdToken(
            token, null, IdTokenAudiencePolicy.SOLE_AUDIENCE, new VerifyIssuerOptions(origin));
    Instant authTime = Claims.numericDate(claims.get("auth_time"));
    if (authTime == null) {
      throw new InvalidIdTokenException(InvalidIdTokenException.Reason.AUTHENTICATION_AGE);
    }
    long limit = maxAge == 0 ? AuthRequestRecord.LIFETIME.toSeconds() : maxAge;
    Duration age =
        Duration.between(authTime, Instant.ofEpochSecond(clock.instant().getEpochSecond()));
    if (age.compareTo(Duration.ofSeconds(-60)) < 0
        || age.compareTo(Duration.ofSeconds(limit).plusSeconds(60)) > 0) {
      throw new InvalidIdTokenException(InvalidIdTokenException.Reason.AUTHENTICATION_AGE);
    }
  }

  /**
   * Redeems an authorization code with its PKCE verifier. {@link #callback} calls it after checking
   * the response; a caller managing its own flow must check the callback's state, issuer, lifetime
   * and browser binding first.
   *
   * @param code the authorization code
   * @param redirectUri the redirect URI the authorization request carried
   * @param verifier the PKCE code verifier
   * @return the validated token response
   * @throws IllegalArgumentException when the code is empty, the verifier is not valid or the
   *     redirect URI is unsafe
   * @throws UpstreamOAuth2Exception when the exchange fails
   * @throws InterruptedException when the thread is interrupted
   */
  public ClientToken exchangeAuthorizationCode(String code, String redirectUri, Secret verifier)
      throws InterruptedException {
    return exchangeCode(code, redirectUri, verifier, null);
  }

  /**
   * Redeems an authorization code as {@link #exchangeAuthorizationCode(String, String, Secret)}
   * does, for a sign-in {@link AuthorizeOptions.Builder#origin(String)} moved: an ID token naming
   * the issuer at {@code options.origin()} is accepted.
   *
   * @param code the authorization code
   * @param redirectUri the redirect URI the authorization request carried
   * @param verifier the PKCE code verifier
   * @param options the origin the sign-in was moved to
   * @return the tokens
   * @throws IllegalArgumentException when the code is empty, the verifier is not valid, the
   *     redirect URI is unsafe or the origin is not a safe origin
   * @throws UpstreamOAuth2Exception when the exchange fails
   * @throws InterruptedException when the thread is interrupted
   */
  public ClientToken exchangeAuthorizationCode(
      String code, String redirectUri, Secret verifier, VerifyIssuerOptions options)
      throws InterruptedException {
    return exchangeCode(
        code,
        redirectUri,
        verifier,
        options.origin() == null ? null : checkedOrigin(options.origin()));
  }

  private ClientToken exchangeCode(
      String code, String redirectUri, Secret verifier, @Nullable String origin)
      throws InterruptedException {
    if (code.isEmpty() || !Pkce.isValidCodeVerifier(verifier.expose())) {
      throw new IllegalArgumentException("invalid authorization code or code verifier");
    }
    checkRedirectUri(redirectUri);
    Map<String, String> form = new LinkedHashMap<>();
    form.put("grant_type", "authorization_code");
    form.put("code", code);
    form.put("redirect_uri", redirectUri);
    form.put("code_verifier", verifier.expose());
    return issuedToken(request(endpoint("token_endpoint"), form, MAX_RESPONSE_BYTES), origin, null);
  }

  private static final java.util.Set<String> RESPONSE_PARAMS =
      java.util.Set.of("code", "state", "iss", "error", "error_description", "error_uri");

  private @Nullable String issuerProblem(List<String> iss, @Nullable String origin)
      throws InterruptedException {
    boolean required = responseIssuerRequired();
    if ((!iss.isEmpty() || required) && (iss.size() != 1 || !acceptedIssuer(iss.get(0), origin))) {
      return "the callback's iss does not name the issuer";
    }
    return null;
  }

  private boolean responseIssuerRequired() throws InterruptedException {
    if (endpoints.containsKey("authorization_endpoint")) {
      return requireResponseIssuer;
    }
    Object supported = discover().get("authorization_response_iss_parameter_supported");
    if (supported == null) {
      return false;
    }
    if (!(supported instanceof Boolean value)) {
      throw serverError("authorization_response_iss_parameter_supported is not a boolean", null);
    }
    return value;
  }

  /**
   * Whether {@code iss} is the issuer, or the issuer moved to {@code origin}. The metadata decides
   * whether the issuer ends in a slash; while none has been read, either spelling passes.
   */
  private boolean acceptedIssuer(String iss, @Nullable String origin) {
    if (issuer == null) {
      return false;
    }
    String reported = reportedIssuer;
    return reported != null
        ? names(iss, reported, origin)
        : names(iss, issuer, origin) || names(iss, issuer + "/", origin);
  }

  private static boolean names(String iss, String issuer, @Nullable String origin) {
    return iss.equals(issuer) || (origin != null && iss.equals(issuerAtOrigin(issuer, origin)));
  }

  /** {@code issuer} with its origin replaced by {@code origin}, its path kept. */
  static String issuerAtOrigin(String issuer, String origin) {
    URI uri = URI.create(issuer);
    String own = uri.getScheme() + "://" + uri.getRawAuthority();
    return origin + issuer.substring(own.length());
  }

  /** {@code url} with its origin replaced by {@code origin}, its path, query and fragment kept. */
  static String withOrigin(String url, String origin) {
    URI uri = URI.create(url);
    String own = uri.getScheme() + "://" + uri.getRawAuthority();
    return origin + url.substring(own.length());
  }

  /**
   * The origin {@code value} names, as {@code scheme://host[:port]} with the scheme and host in
   * lower case: an absolute URL with no user information, and nothing past the authority but an
   * empty path or {@code /}, held to the endpoint rule.
   */
  String checkedOrigin(String value) {
    URI uri;
    try {
      uri = new URI(value);
    } catch (URISyntaxException e) {
      throw new IllegalArgumentException("the origin is not a URL", e);
    }
    String path = uri.getRawPath();
    if (uri.getScheme() == null
        || uri.getHost() == null
        || uri.getRawUserInfo() != null
        || uri.getRawQuery() != null
        || uri.getRawFragment() != null
        || (path != null && !path.isEmpty() && !path.equals("/"))) {
      throw new IllegalArgumentException("the origin must be scheme://host[:port]");
    }
    String scheme = uri.getScheme().toLowerCase(java.util.Locale.ROOT);
    int port = uri.getPort();
    boolean defaultPort =
        port < 0
            || (scheme.equals("https") && port == 443)
            || (scheme.equals("http") && port == 80);
    String origin =
        scheme
            + "://"
            + uri.getHost().toLowerCase(java.util.Locale.ROOT)
            + (defaultPort ? "" : ":" + port);
    checkEndpoint(origin, allowLoopbackHttp);
    return origin;
  }

  /**
   * Refuses a redirect URI as {@link #checkEndpoint} refuses an endpoint, except that with {@code
   * allowLoopbackHttp} an {@code http} redirect URI may also name {@code localhost}: the browser,
   * not this client, resolves it, so the DNS-rebinding reason for literal addresses does not apply.
   */
  void checkRedirectUri(String redirectUri) {
    if (allowLoopbackHttp && redirectUri.startsWith("http://")) {
      String asHttps = "https" + redirectUri.substring(4);
      String host;
      try {
        host = new URI(asHttps).getHost();
      } catch (URISyntaxException e) {
        host = null;
      }
      if (host != null && host.equalsIgnoreCase("localhost")) {
        checkEndpoint(asHttps, false);
        return;
      }
    }
    checkEndpoint(redirectUri, allowLoopbackHttp);
  }

  private static void appendParam(StringBuilder query, String name, String value) {
    if (query.length() > 0) {
      query.append('&');
    }
    query.append(FormUrl.encode(name)).append('=').append(FormUrl.encode(value));
  }

  /** The storage key: SHA-256 over the length-prefixed client, redirect, binding and state. */
  private String authRequestKey(Secret browserBinding, String redirectUri, String state) {
    java.io.ByteArrayOutputStream raw = new java.io.ByteArrayOutputStream();
    for (String field :
        List.of(
            issuer == null ? "" : issuer,
            clientId,
            endpoints.getOrDefault("token_endpoint", ""),
            redirectUri,
            browserBinding.expose(),
            state)) {
      byte[] bytes = field.getBytes(StandardCharsets.UTF_8);
      raw.write(bytes.length >>> 24);
      raw.write(bytes.length >>> 16);
      raw.write(bytes.length >>> 8);
      raw.write(bytes.length);
      raw.writeBytes(bytes);
    }
    try {
      return java.util.HexFormat.of()
          .formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(raw.toByteArray()));
    } catch (java.security.NoSuchAlgorithmException e) {
      throw new IllegalStateException("every Java platform has SHA-256", e);
    }
  }

  /**
   * The callback's query, after checking it arrived at the redirect URI: same scheme, authority and
   * path, the redirect URI's own query parameters unchanged, no fragment or user info, and no
   * response parameter repeated.
   */
  private static Map<String, List<String>> callbackQuery(String redirectUri, String callbackUrl) {
    URI expected = URI.create(redirectUri);
    URI actual;
    try {
      actual = new URI(callbackUrl);
    } catch (URISyntaxException e) {
      throw invalidCallback("the callback URL is not valid");
    }
    if (actual.isOpaque()
        || actual.getRawUserInfo() != null
        || callbackUrl.indexOf('#') >= 0
        || !java.util.Objects.equals(expected.getScheme(), actual.getScheme())
        || !java.util.Objects.equals(expected.getRawAuthority(), actual.getRawAuthority())
        || !java.util.Objects.equals(expected.getRawPath(), actual.getRawPath())) {
      throw invalidCallback("the callback did not arrive at the redirect URI");
    }
    Map<String, List<String>> query = queryValues(actual.getRawQuery());
    for (Map.Entry<String, List<String>> fixed : queryValues(expected.getRawQuery()).entrySet()) {
      if (!fixed.getValue().equals(query.get(fixed.getKey()))) {
        throw invalidCallback("the callback changed the redirect URI's query");
      }
    }
    for (String name : RESPONSE_PARAMS) {
      if (query.getOrDefault(name, List.of()).size() > 1) {
        throw invalidCallback("the callback repeats " + name);
      }
    }
    return query;
  }

  private static Map<String, List<String>> queryValues(@Nullable String rawQuery) {
    Map<String, List<String>> values = new LinkedHashMap<>();
    for (Map.Entry<String, String> pair : FormUrl.parse(rawQuery == null ? "" : rawQuery)) {
      values.computeIfAbsent(pair.getKey(), k -> new java.util.ArrayList<>()).add(pair.getValue());
    }
    return values;
  }

  private static @Nullable String single(Map<String, List<String>> query, String name) {
    List<String> values = query.get(name);
    return values == null ? null : values.get(0);
  }

  private static UpstreamOAuth2Exception invalidCallback(String description) {
    return new UpstreamOAuth2Exception(ErrorCode.Standard.INVALID_REQUEST, description, null, null);
  }

  /**
   * {@code id_token_clock_tolerance} in spec/defaults.yaml: leeway on a token response's ID token.
   */
  static final Duration ID_TOKEN_CLOCK_TOLERANCE = Jws.ID_TOKEN_CLOCK_TOLERANCE;

  /**
   * Verifies an ID token from the token endpoint as TypeScript's client does (OpenID Connect Core
   * 1.0 section 3.1.3.7): signed by one of the issuer's keys ({@code jwks_uri}, configured or
   * discovered) with an allowed algorithm; {@code iss} the issuer (or the issuer at {@code
   * origin}); this client among the audiences, with {@code azp} naming it when there are several
   * audiences or an {@code azp}; {@code exp} not passed and {@code iat} and {@code nbf} not ahead,
   * each within {@link #ID_TOKEN_CLOCK_TOLERANCE}; and on a refresh the {@code iss} and {@code sub}
   * of {@code original} (section 12.2). The nonce is the callback's to check, against its own
   * record.
   */
  private boolean verifiedIssuedIdToken(
      String raw, @Nullable String origin, @Nullable Secret original) throws InterruptedException {
    if (issuer == null) {
      return false;
    }
    Map<String, @Nullable Object> claims;
    try {
      claims = idKeyReader().verifyJwt(raw);
    } catch (UpstreamOAuth2Exception e) {
      throw e;
    } catch (OAuth2Exception e) {
      throw new UpstreamOAuth2Exception(e.code(), e.description(), null, e);
    }
    if (claims == null
        || !(claims.get("iss") instanceof String iss && acceptedIssuer(iss, origin))) {
      return false;
    }
    Object aud = claims.get("aud");
    int audiences;
    if (aud instanceof String one) {
      if (!one.equals(clientId)) {
        return false;
      }
      audiences = 1;
    } else if (aud instanceof List<?> many && many.contains(clientId)) {
      audiences = many.size();
    } else {
      return false;
    }
    if ((audiences > 1 || claims.containsKey("azp")) && !clientId.equals(claims.get("azp"))) {
      return false;
    }
    // The key check passes a token with no exp; an ID token must carry one.
    if (!(claims.get("exp") instanceof Number) || !claims.containsKey("iat")) {
      return false;
    }
    long latest = clock.instant().getEpochSecond() + ID_TOKEN_CLOCK_TOLERANCE.toSeconds();
    for (String name : List.of("iat", "nbf")) {
      if (claims.containsKey(name)
          && !(claims.get(name) instanceof Number time && time.doubleValue() <= latest)) {
        return false;
      }
    }
    if (original != null) {
      Map<String, @Nullable Object> held = unverifiedClaims(original.expose());
      return held != null
          && Objects.equals(held.get("iss"), claims.get("iss"))
          && Objects.equals(held.get("sub"), claims.get("sub"));
    }
    return true;
  }

  /** The payload of a compact JWS this client already accepted, or {@code null}. */
  private static @Nullable Map<String, @Nullable Object> unverifiedClaims(String compact) {
    String[] parts = compact.split("\\.", -1);
    if (parts.length != 3) {
      return null;
    }
    try {
      return Json.parseObject(com.udibo.oauth2.internal.Base64Url.decodeStrict(parts[1]));
    } catch (IllegalArgumentException e) {
      return null;
    }
  }

  /** Default cap on a protected resource's response body, 1 MiB. */
  public static final int DEFAULT_MAX_RESOURCE_RESPONSE_BYTES = 1 << 20;

  /**
   * Adds a token to a request for a trusted resource origin: {@code Authorization: Bearer} for a
   * bearer token on a client without a DPoP key, or {@code Authorization: DPoP} with a fresh proof
   * for a DPoP token on a client with one.
   *
   * @param request the request, which must target {@code resourceOrigin}
   * @param resourceOrigin the resource's origin, such as {@code https://api.example}
   * @param token the token
   * @return the request with its credentials
   * @throws IllegalArgumentException when the token is expired, the origin is unsafe or not an
   *     origin, the request targets another origin, or the token's type does not match the client
   */
  public HttpRequest authorizeResourceRequest(
      HttpRequest request, String resourceOrigin, ClientToken token) {
    return authorizeResourceRequest(request, resourceOrigin, token, null);
  }

  private HttpRequest authorizeResourceRequest(
      HttpRequest request, String resourceOrigin, ClientToken token, @Nullable String nonce) {
    Instant expiresAt = token.expiresAt();
    if (token.accessToken().isEmpty()
        || (expiresAt != null && !clock.instant().isBefore(expiresAt))) {
      throw new IllegalArgumentException("the access token is missing or expired");
    }
    checkEndpoint(resourceOrigin, allowLoopbackHttp);
    URI origin = URI.create(resourceOrigin);
    URI target = request.uri();
    if ((origin.getRawPath() != null
            && !origin.getRawPath().isEmpty()
            && !origin.getRawPath().equals("/"))
        || origin.getRawQuery() != null
        || !origin.getScheme().equals(target.getScheme())
        || !java.util.Objects.equals(origin.getRawAuthority(), target.getRawAuthority())
        || target.getRawFragment() != null) {
      throw new IllegalArgumentException("the request does not target the resource origin");
    }
    HttpHeaders.Builder headers = request.headers().toBuilder().remove("DPoP");
    DpopKey key = dpopKey;
    if (token.tokenType().equalsIgnoreCase("DPoP") && key != null) {
      headers.set(
          "DPoP",
          key.proof(request.method(), target.toString(), token.accessToken(), nonce, clock));
      headers.set("Authorization", "DPoP " + token.accessToken().expose());
    } else if (token.tokenType().equalsIgnoreCase("Bearer") && key == null) {
      headers.set("Authorization", "Bearer " + token.accessToken().expose());
    } else {
      throw new IllegalArgumentException("the token's type does not match the client's binding");
    }
    return request.toBuilder().headers(headers.build()).build();
  }

  /**
   * Sends a request to a trusted resource origin with the token's credentials. A DPoP client
   * answered {@code 401} with {@code use_dpop_nonce} and one {@code DPoP-Nonce} retries once with a
   * fresh proof carrying the nonce. Redirects are not followed.
   *
   * @param request the request, which must target {@code resourceOrigin}
   * @param resourceOrigin the resource's origin
   * @param token the token
   * @return the resource's response, read up to {@link #DEFAULT_MAX_RESOURCE_RESPONSE_BYTES}
   * @throws IllegalArgumentException as {@link #authorizeResourceRequest} does
   * @throws InterruptedException when the thread is interrupted
   * @throws Exception when the transport fails
   */
  public HttpResponse sendResource(HttpRequest request, String resourceOrigin, ClientToken token)
      throws Exception {
    HttpLimits limits = new HttpLimits(requestTimeout, DEFAULT_MAX_RESOURCE_RESPONSE_BYTES);
    HttpResponse response =
        transport.send(authorizeResourceRequest(request, resourceOrigin, token), limits);
    if (dpopKey == null
        || response.status() != 401
        || !Challenges.reportsError(
            response.headers().all("WWW-Authenticate"), "DPoP", "use_dpop_nonce")) {
      return response;
    }
    List<String> nonces = response.headers().all("DPoP-Nonce");
    if (nonces.size() != 1 || nonces.get(0).isEmpty()) {
      return response;
    }
    return transport.send(
        authorizeResourceRequest(request, resourceOrigin, token, nonces.get(0)), limits);
  }

  /**
   * Sends a request like {@link #sendResource}, and when the resource answers {@code 401} with an
   * {@code invalid_token} challenge for the token's scheme and the token has a refresh token,
   * refreshes once and retries with the new token. The caller persists the returned token even when
   * the retried response is an error, and serializes refreshes for each session.
   *
   * @param request the request, which must target {@code resourceOrigin}
   * @param resourceOrigin the resource's origin
   * @param token the token
   * @return the response and the token to keep
   * @throws UpstreamOAuth2Exception when the refresh fails
   * @throws InterruptedException when the thread is interrupted
   * @throws Exception when the transport fails
   */
  public ResourceResponse sendResourceWithRefresh(
      HttpRequest request, String resourceOrigin, ClientToken token) throws Exception {
    HttpResponse response = sendResource(request, resourceOrigin, token);
    Secret refreshToken = token.refreshToken();
    if (refreshToken == null || !needsRefresh(response, token)) {
      return new ResourceResponse(response, token);
    }
    ClientToken rotated = refresh(refreshToken, null);
    return new ResourceResponse(sendResource(request, resourceOrigin, rotated), rotated);
  }

  /** The endpoint the application configured under {@code name}, or {@code null}. */
  @Nullable String configuredEndpoint(String name) {
    return endpoints.get(name);
  }

  boolean allowsLoopbackHttp() {
    return allowLoopbackHttp;
  }

  Clock clock() {
    return clock;
  }

  /** True when a resource answered 401 with an {@code invalid_token} challenge for the token. */
  static boolean needsRefresh(HttpResponse response, ClientToken token) {
    return response.status() == 401
        && token.refreshToken() != null
        && Challenges.reportsError(
            response.headers().all("WWW-Authenticate"), token.tokenType(), "invalid_token");
  }

  /** The key a session opened on {@code store} under {@code sessionId} stores credentials at. */
  ClientCredentialKey credentialKey(String sessionId) {
    DpopKey key = dpopKey;
    return new ClientCredentialKey(
        sessionId,
        issuer,
        clientId,
        endpoints.get("token_endpoint"),
        key == null ? null : key.thumbprint());
  }

  /**
   * A session for one user that holds its own pending sign-in and credentials in memory. Use it for
   * a single-user application such as a CLI or a desktop app; a server keeps each user's
   * credentials in a {@link ClientCredentialStore} with {@link #openSession}.
   *
   * @return a new signed-out session
   */
  public ClientSession newSession() {
    return new ClientSession(this, null, null);
  }

  /**
   * Opens or restores a named session whose credentials live in {@code store}. Each operation
   * reloads the committed credential under the store's lease, so instances sharing the store see
   * each other's sign-ins, refreshes and logouts.
   *
   * @param store where the credentials live; it must protect them at rest
   * @param sessionId the application's id for the user's session
   * @return the session, with its stored credential loaded
   * @throws IllegalArgumentException when {@code sessionId} is empty
   * @throws InterruptedException when the thread is interrupted
   * @throws Exception when the store fails
   */
  public ClientSession openSession(ClientCredentialStore store, String sessionId) throws Exception {
    ClientSession session = new ClientSession(this, store, credentialKey(sessionId));
    session.readToken();
    return session;
  }

  /** Waits between device token polls. */
  @FunctionalInterface
  public interface Sleeper {
    /**
     * Waits for {@code duration}.
     *
     * @param duration how long to wait
     * @throws InterruptedException when the wait is cancelled
     */
    void sleep(Duration duration) throws InterruptedException;
  }

  /** Default polling interval for the device flow, five seconds (RFC 8628 section 3.2). */
  public static final Duration DEFAULT_DEVICE_INTERVAL = Duration.ofSeconds(5);

  /** How long polling lasts when the caller gives no expiry, thirty minutes. */
  public static final Duration DEFAULT_DEVICE_POLL_LIFETIME = Duration.ofMinutes(30);

  /**
   * Exchanges a refresh token (RFC 6749 section 6). When the response carries no new refresh token,
   * the returned token keeps {@code refreshToken}. The caller commits the result to its session,
   * and serializes refreshes for one session.
   *
   * @param refreshToken the refresh token
   * @param scope a narrower scope to request, or {@code null}
   * @return the validated token response
   * @throws IllegalArgumentException when the refresh token is empty
   * @throws UpstreamOAuth2Exception when the exchange fails
   * @throws InterruptedException when the thread is interrupted
   */
  public ClientToken refresh(Secret refreshToken, @Nullable Scope scope)
      throws InterruptedException {
    return refresh(refreshToken, scope, VerifyIssuerOptions.DEFAULTS);
  }

  /**
   * Refreshes as {@link #refresh(Secret, Scope)} does, for a session that signed in at the origin
   * {@link AuthorizeOptions.Builder#origin(String)} moved it to: a returned ID token naming the
   * issuer at {@code options.origin()} is accepted.
   *
   * @param refreshToken the refresh token
   * @param scope a narrower scope to request, or {@code null}
   * @param options the origin the session signed in at
   * @return the new tokens; the old refresh token is kept when the response has none
   * @throws IllegalArgumentException when the refresh token is empty or the origin is not a safe
   *     origin
   * @throws UpstreamOAuth2Exception when the exchange fails
   * @throws InterruptedException when the thread is interrupted
   */
  public ClientToken refresh(
      Secret refreshToken, @Nullable Scope scope, VerifyIssuerOptions options)
      throws InterruptedException {
    return refresh(refreshToken, scope, options, null);
  }

  /**
   * Refreshes as {@link #refresh(Secret, Scope, VerifyIssuerOptions)} does, checking a returned ID
   * token against the session's: it must keep {@code idToken}'s {@code iss} and {@code sub} (OpenID
   * Connect Core 1.0 section 12.2), or the refresh is refused.
   *
   * @param refreshToken the refresh token
   * @param scope a narrower scope to request, or {@code null}
   * @param options the origin the session signed in at
   * @param idToken the session's current ID token, or {@code null} when it holds none
   * @return the new tokens; the old refresh token is kept when the response has none
   * @throws IllegalArgumentException when the refresh token is empty or the origin is not a safe
   *     origin
   * @throws UpstreamOAuth2Exception when the exchange fails or the new ID token names another
   *     issuer or subject
   * @throws InterruptedException when the thread is interrupted
   */
  public ClientToken refresh(
      Secret refreshToken,
      @Nullable Scope scope,
      VerifyIssuerOptions options,
      @Nullable Secret idToken)
      throws InterruptedException {
    String origin = options.origin() == null ? null : checkedOrigin(options.origin());
    if (refreshToken.isEmpty()) {
      throw new IllegalArgumentException("a refresh token is required");
    }
    Map<String, String> form = new LinkedHashMap<>();
    form.put("grant_type", "refresh_token");
    form.put("refresh_token", refreshToken.expose());
    if (scope != null && !scope.isEmpty()) {
      form.put("scope", scope.toString());
    }
    ClientToken token =
        issuedToken(
            request(endpoint("token_endpoint"), form, MAX_RESPONSE_BYTES),
            origin,
            idToken == null || idToken.isEmpty() ? null : idToken);
    if (token.refreshToken() != null) {
      return token;
    }
    return new ClientToken(
        token.accessToken(),
        token.tokenType(),
        refreshToken,
        token.idToken(),
        token.scope(),
        token.expiresAt());
  }

  /**
   * Revokes a token at the issuer's revocation endpoint (RFC 7009). Only HTTP 200 counts as
   * success.
   *
   * @param token the token to revoke
   * @param hint the token's type, or {@code null}
   * @throws IllegalArgumentException when the token is empty
   * @throws UpstreamOAuth2Exception when the endpoint refuses or the exchange fails
   * @throws InterruptedException when the thread is interrupted
   */
  public void revoke(Secret token, @Nullable TokenTypeHint hint) throws InterruptedException {
    if (token.isEmpty()) {
      throw new IllegalArgumentException("a token is required");
    }
    revokeAt(endpoint("revocation_endpoint"), token, hint);
  }

  void revokeOnLogout(Secret token) throws InterruptedException {
    String target = endpoints.get("revocation_endpoint");
    if (target == null) {
      var metadata = discover();
      if (!metadata.containsKey("revocation_endpoint")) {
        System.getLogger(DirectClient.class.getName())
            .log(
                System.Logger.Level.WARNING,
                "Skipped refresh token revocation during sign-out: no revocation endpoint");
        return;
      }
      if (!(metadata.get("revocation_endpoint") instanceof String found) || found.isEmpty()) {
        throw serverError("the authorization server has no revocation_endpoint", null);
      }
      target = found;
    }
    revokeAt(target, token, TokenTypeHint.REFRESH_TOKEN);
  }

  private void revokeAt(String target, Secret token, @Nullable TokenTypeHint hint)
      throws InterruptedException {
    Map<String, String> form = new LinkedHashMap<>();
    form.put("token", token.expose());
    if (hint != null) {
      form.put("token_type_hint", hint.value());
    }
    HttpResponse response = send(target, form, MAX_RESPONSE_BYTES);
    if (response.status() != 200) {
      throw statusError(response);
    }
  }

  /**
   * Starts the device authorization grant (RFC 8628 section 3.1).
   *
   * @param scope the scope to request, or {@code null}
   * @return the codes to show and poll with
   * @throws UpstreamOAuth2Exception when the exchange fails or the response is not valid
   * @throws InterruptedException when the thread is interrupted
   */
  public DeviceAuthorizationResponse startDeviceAuthorization(@Nullable Scope scope)
      throws InterruptedException {
    Map<String, String> form = new LinkedHashMap<>();
    if (scope != null && !scope.isEmpty()) {
      form.put("scope", scope.toString());
    }
    String target = endpoint("device_authorization_endpoint");
    Instant started = clock.instant();
    Map<String, @Nullable Object> fields = request(target, form, MAX_RESPONSE_BYTES);
    Long lifetime = positiveSeconds(fields.get("expires_in"));
    if (fields.containsKey("error")
        || !(fields.get("device_code") instanceof String deviceCode)
        || deviceCode.isEmpty()
        || !(fields.get("user_code") instanceof String userCode)
        || userCode.isEmpty()
        || !(fields.get("verification_uri") instanceof String verificationUri)
        || !safeEndpoint(verificationUri)
        || lifetime == null) {
      throw serverError("the device authorization response is not valid", null);
    }
    Duration interval = DEFAULT_DEVICE_INTERVAL;
    if (fields.containsKey("interval")) {
      Long seconds = positiveSeconds(fields.get("interval"));
      if (seconds == null) {
        throw serverError("the device authorization response has an invalid interval", null);
      }
      interval = Duration.ofSeconds(seconds);
    }
    String complete = null;
    if (fields.containsKey("verification_uri_complete")) {
      if (!(fields.get("verification_uri_complete") instanceof String value)
          || !safeEndpoint(value)) {
        throw serverError("the device authorization response has an invalid complete URI", null);
      }
      complete = value;
    }
    Instant expiresAt;
    try {
      expiresAt = started.plusSeconds(lifetime);
    } catch (java.time.DateTimeException | ArithmeticException e) {
      throw serverError("the device authorization response has an invalid expires_in", e);
    }
    return new DeviceAuthorizationResponse(
        secret(deviceCode),
        secret(userCode),
        verificationUri,
        complete == null ? null : secret(complete),
        expiresAt,
        interval);
  }

  /**
   * Polls the token endpoint with a device code until the user approves or denies, the code
   * expires, or the thread is interrupted (RFC 8628 section 3.4). It polls at once, waits {@code
   * interval} (at least one second) after {@code authorization_pending}, and five seconds longer
   * after each {@code slow_down}.
   *
   * @param deviceCode the device code
   * @param interval the least time between polls, from the authorization response
   * @param expiresAt when to give up, or {@code null} for {@link #DEFAULT_DEVICE_POLL_LIFETIME}
   *     from now
   * @return the validated token response
   * @throws IllegalArgumentException when the device code is empty or the interval negative
   * @throws UpstreamOAuth2Exception when the user denies, the code expires ({@code invalid_grant}
   *     when it expires locally) or the exchange fails
   * @throws InterruptedException when the thread is interrupted
   */
  public ClientToken pollDeviceToken(
      Secret deviceCode, Duration interval, @Nullable Instant expiresAt)
      throws InterruptedException {
    if (deviceCode.isEmpty() || interval.isNegative()) {
      throw new IllegalArgumentException("a device code and a non-negative interval are required");
    }
    Duration wait = interval.isZero() ? DEFAULT_DEVICE_INTERVAL : interval;
    if (wait.compareTo(Duration.ofSeconds(1)) < 0) {
      wait = Duration.ofSeconds(1);
    }
    Instant deadline =
        expiresAt != null ? expiresAt : clock.instant().plus(DEFAULT_DEVICE_POLL_LIFETIME);
    String target = endpoint("token_endpoint");
    Map<String, String> form = new LinkedHashMap<>();
    form.put("grant_type", GrantType.Standard.DEVICE_CODE.value());
    form.put("device_code", deviceCode.expose());
    while (true) {
      if (Thread.interrupted()) {
        throw new InterruptedException();
      }
      if (!clock.instant().isBefore(deadline)) {
        throw new UpstreamOAuth2Exception(
            ErrorCode.Standard.INVALID_GRANT,
            "the device code expired before approval",
            null,
            null);
      }
      try {
        return issuedToken(request(target, form, MAX_RESPONSE_BYTES));
      } catch (UpstreamOAuth2Exception e) {
        if (e.code() == ErrorCode.Standard.SLOW_DOWN) {
          wait = wait.plusSeconds(5);
        } else if (e.code() != ErrorCode.Standard.AUTHORIZATION_PENDING) {
          throw e;
        }
      }
      Duration left = Duration.between(clock.instant(), deadline);
      Duration delay = left.compareTo(wait) < 0 ? left : wait;
      if (!delay.isNegative() && !delay.isZero()) {
        sleeper.sleep(delay);
      }
    }
  }

  private static @Nullable Long positiveSeconds(@Nullable Object value) {
    return value instanceof Long seconds && seconds > 0 ? seconds : null;
  }

  private boolean safeEndpoint(String url) {
    try {
      checkEndpoint(url, allowLoopbackHttp);
      return true;
    } catch (IllegalArgumentException e) {
      return false;
    }
  }

  /** Validates a successful token response (RFC 6749 section 5.1). */
  ClientToken issuedToken(Map<String, @Nullable Object> fields) throws InterruptedException {
    return issuedToken(fields, null, null);
  }

  /**
   * Validates a successful token response (RFC 6749 section 5.1). An ID token in it must verify
   * against the issuer's keys and pass the OpenID Connect Core 1.0 section 3.1.3.7 claim checks; on
   * a refresh, {@code original} is the session's ID token, whose {@code iss} and {@code sub} the
   * new one must keep (section 12.2).
   */
  private ClientToken issuedToken(
      Map<String, @Nullable Object> fields, @Nullable String origin, @Nullable Secret original)
      throws InterruptedException {
    if (fields.containsKey("error")) {
      throw serverError("the token response reports an error alongside success", null);
    }
    if (!(fields.get("access_token") instanceof String access) || access.isEmpty()) {
      throw serverError("the token response has no access_token", null);
    }
    String expectedType = dpopKey != null ? "DPoP" : "Bearer";
    if (!(fields.get("token_type") instanceof String type)
        || !type.equalsIgnoreCase(expectedType)) {
      throw serverError("the token response has an unexpected token_type", null);
    }
    Secret idToken = null;
    if (fields.containsKey("id_token")) {
      if (!(fields.get("id_token") instanceof String raw)
          || !(idTokenVerifiedByCaller || verifiedIssuedIdToken(raw, origin, original))) {
        throw serverError("the token response carries an invalid ID token", null);
      }
      idToken = secret(raw);
    }
    Secret refresh = null;
    if (fields.containsKey("refresh_token")) {
      if (!(fields.get("refresh_token") instanceof String value) || value.isEmpty()) {
        throw serverError("the token response has an invalid refresh_token", null);
      }
      refresh = secret(value);
    }
    Scope scope = null;
    if (fields.containsKey("scope")) {
      if (!(fields.get("scope") instanceof String value)) {
        throw serverError("the token response has an invalid scope", null);
      }
      try {
        scope = Scope.parse(value);
      } catch (ScopeSyntaxException e) {
        throw new UpstreamOAuth2Exception(
            ErrorCode.Standard.INVALID_SCOPE, "the token response has an invalid scope", null, e);
      }
    }
    Instant expiresAt = null;
    if (fields.containsKey("expires_in")) {
      if (!(fields.get("expires_in") instanceof Long seconds) || seconds < 0) {
        throw serverError("the token response has an invalid expires_in", null);
      }
      try {
        expiresAt = clock.instant().plusSeconds(seconds);
      } catch (ArithmeticException | java.time.DateTimeException e) {
        throw serverError("the token response has an invalid expires_in", e);
      }
    }
    return new ClientToken(secret(access), type, refresh, idToken, scope, expiresAt);
  }

  private static Secret secret(String value) {
    try {
      return Secret.of(value);
    } catch (IllegalArgumentException e) {
      throw serverError("the token response holds the redaction placeholder", e);
    }
  }

  /**
   * Sends a form POST (or a GET when {@code form} is {@code null}) and reads a JSON object. Client
   * authentication is added to every form request.
   */
  Map<String, @Nullable Object> request(
      String target, @Nullable Map<String, String> form, int limit) throws InterruptedException {
    HttpResponse response = send(target, form, limit);
    int status = response.status();
    if (status >= 200 && status < 300) {
      Map<String, @Nullable Object> fields = jsonObject(response);
      if (fields == null) {
        throw serverError("the response is not a JSON object", null);
      }
      return fields;
    }
    throw statusError(response);
  }

  /**
   * Sends a form POST (or a GET when {@code form} is {@code null}), with client authentication on
   * every form request, and maps transport failures.
   */
  HttpResponse send(String target, @Nullable Map<String, String> form, int limit)
      throws InterruptedException {
    URI uri;
    try {
      uri = new URI(target);
    } catch (URISyntaxException e) {
      throw serverError("an endpoint URL is not valid", e);
    }
    String method = form == null ? "GET" : "POST";
    HttpRequest.Builder builder =
        HttpRequest.builder(method, uri).header("Accept", "application/json");
    if (form != null) {
      Map<String, String> body = new LinkedHashMap<>(form);
      Secret secret = clientSecret;
      switch (authMethod) {
        case CLIENT_SECRET_BASIC ->
            builder.header("Authorization", BasicAuth.encode(clientId, requireSecret(secret)));
        case CLIENT_SECRET_POST -> {
          body.put("client_id", clientId);
          body.put("client_secret", requireSecret(secret).expose());
        }
        case NONE -> body.put("client_id", clientId);
      }
      builder.header("Content-Type", "application/x-www-form-urlencoded").body(encodeForm(body));
    }
    DpopKey key = form != null && form.containsKey("grant_type") ? dpopKey : null;
    HttpHeaders headers = builder.build().headers();
    TokenNonce saved = tokenNonce;
    String nonce = saved != null && saved.endpoint().equals(target) ? saved.value() : null;
    for (int attempt = 0; ; attempt++) {
      if (key != null) {
        builder.headers(
            headers.toBuilder().set("DPoP", key.proof(method, target, null, nonce, clock)).build());
      }
      HttpResponse response = transmit(builder.build(), limit);
      if (key != null) {
        List<String> nonces = response.headers().all("DPoP-Nonce");
        if (nonces.size() == 1 && !nonces.get(0).isEmpty()) {
          nonce = nonces.get(0);
          tokenNonce = new TokenNonce(target, nonce);
          if (attempt == 0 && (response.status() == 400 || response.status() == 401)) {
            Map<String, @Nullable Object> fields = jsonObject(response);
            if (fields != null && "use_dpop_nonce".equals(fields.get("error"))) {
              continue;
            }
          }
        }
      }
      return response;
    }
  }

  private HttpResponse transmit(HttpRequest request, int limit) throws InterruptedException {
    try {
      return transport.send(request, new HttpLimits(requestTimeout, limit));
    } catch (InterruptedException e) {
      throw e;
    } catch (HttpTransportException e) {
      ErrorCode code =
          switch (e.kind()) {
            case TIMEOUT, FAILED -> ErrorCode.Standard.TEMPORARILY_UNAVAILABLE;
            case REFUSED, RESPONSE_TOO_LARGE -> ErrorCode.Standard.SERVER_ERROR;
          };
      throw new UpstreamOAuth2Exception(code, e.getMessage(), null, e);
    } catch (Exception e) {
      throw new UpstreamOAuth2Exception(
          ErrorCode.Standard.TEMPORARILY_UNAVAILABLE, "the request failed", null, e);
    }
  }

  private static @Nullable Map<String, @Nullable Object> jsonObject(HttpResponse response) {
    try {
      return Json.parseObject(response.body());
    } catch (IllegalArgumentException e) {
      return null;
    }
  }

  /** The error for a response that is not a success: a reported error, or the status. */
  static UpstreamOAuth2Exception statusError(HttpResponse response) {
    int status = response.status();
    Map<String, @Nullable Object> fields = jsonObject(response);
    UpstreamOAuth2Exception reported =
        status >= 400 && status < 500 && fields != null ? reportedError(fields) : null;
    if (reported != null) {
      return reported;
    }
    if (status >= 500) {
      return new UpstreamOAuth2Exception(
          ErrorCode.Standard.TEMPORARILY_UNAVAILABLE, "HTTP " + status, null, null);
    }
    return serverError(
        status >= 300 && status < 400 ? "the endpoint answered with a redirect" : "HTTP " + status,
        null);
  }

  private static Secret requireSecret(@Nullable Secret secret) {
    if (secret == null) {
      throw new IllegalStateException("a confidential client has a secret");
    }
    return secret;
  }

  /** The RFC 6749 section 5.2 error a body names, with its text cleaned, or {@code null}. */
  static @Nullable UpstreamOAuth2Exception reportedError(Map<String, @Nullable Object> fields) {
    if (!(fields.get("error") instanceof String code) || !isErrorCode(code)) {
      return null;
    }
    String description =
        fields.get("error_description") instanceof String d ? providerText(d) : null;
    String uri = fields.get("error_uri") instanceof String u ? providerText(u) : null;
    return new UpstreamOAuth2Exception(ErrorCode.of(code), description, uri, null);
  }

  /** RFC 6749's error characters (printable ASCII but {@code "} and {@code \}), up to 64. */
  private static boolean isErrorCode(String code) {
    if (code.isEmpty() || code.length() > 64) {
      return false;
    }
    for (int i = 0; i < code.length(); i++) {
      char c = code.charAt(i);
      if (c < 0x20 || c > 0x7e || c == '"' || c == '\\') {
        return false;
      }
    }
    return true;
  }

  /** Provider text without control characters, capped at 512 characters. */
  static String providerText(String text) {
    StringBuilder out = new StringBuilder(Math.min(text.length(), 512));
    for (int i = 0; i < text.length() && out.length() < 512; i++) {
      char c = text.charAt(i);
      if (!Character.isISOControl(c) && Character.getType(c) != Character.FORMAT) {
        out.append(c);
      }
    }
    return out.toString();
  }

  private static byte[] encodeForm(Map<String, String> form) {
    StringBuilder out = new StringBuilder();
    for (Map.Entry<String, String> entry : form.entrySet()) {
      if (out.length() > 0) {
        out.append('&');
      }
      out.append(FormUrl.encode(entry.getKey()))
          .append('=')
          .append(FormUrl.encode(entry.getValue()));
    }
    return out.toString().getBytes(StandardCharsets.US_ASCII);
  }

  static UpstreamOAuth2Exception serverError(String description, @Nullable Throwable cause) {
    return new UpstreamOAuth2Exception(ErrorCode.Standard.SERVER_ERROR, description, null, cause);
  }

  /**
   * Refuses an endpoint that is not HTTPS, has no host, has user information, a fragment or a
   * backslash. {@code http} is allowed only to a literal loopback address when {@code
   * allowLoopbackHttp} is set.
   */
  static void checkEndpoint(String raw, boolean allowLoopbackHttp) {
    URI uri;
    try {
      uri = new URI(raw);
    } catch (URISyntaxException e) {
      throw new IllegalArgumentException("invalid endpoint URL", e);
    }
    if (uri.getHost() == null
        || uri.getRawUserInfo() != null
        || uri.isOpaque()
        || raw.indexOf('#') >= 0
        || raw.indexOf('\\') >= 0) {
      throw new IllegalArgumentException("invalid endpoint URL");
    }
    String scheme = uri.getScheme();
    if ("https".equals(scheme)) {
      return;
    }
    if (allowLoopbackHttp
        && "http".equals(scheme)
        && Hosts.parse(uri.getHost()) instanceof Hosts.Literal literal
        && literal.address().isLoopbackAddress()) {
      return;
    }
    throw new IllegalArgumentException("protocol endpoints require HTTPS");
  }

  private static String trimSlashes(String value) {
    int end = value.length();
    while (end > 0 && value.charAt(end - 1) == '/') {
      end--;
    }
    return value.substring(0, end);
  }

  /**
   * The client id and whether it is confidential; never the secret.
   *
   * @return text safe to log
   */
  @Override
  public String toString() {
    return "DirectClient[clientId=" + clientId + ", authMethod=" + authMethod.value() + "]";
  }
}
