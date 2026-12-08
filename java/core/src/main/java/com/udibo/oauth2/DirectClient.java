package com.udibo.oauth2;

import com.udibo.oauth2.http.HttpLimits;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.http.HttpTransportException;
import com.udibo.oauth2.http.SocketHttpTransport;
import com.udibo.oauth2.internal.Hosts;
import com.udibo.oauth2.internal.Json;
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
  private final Duration requestTimeout;
  private volatile @Nullable DiscoveryEntry discovered;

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
    this.requestTimeout = b.requestTimeout;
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
    private Duration requestTimeout = DEFAULT_REQUEST_TIMEOUT;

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
     *     end_session_endpoint} or {@code device_authorization_endpoint}
     * @param url the endpoint URL
     * @return this builder
     * @throws IllegalArgumentException for another name
     */
    public Builder endpoint(String name, String url) {
      if (!METADATA_ENDPOINTS.contains(name) || name.equals("jwks_uri")) {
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
     * A discovery cache shared with other clients. Defaults to a cache of this client's own.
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
     * The client.
     *
     * @return the client
     * @throws IllegalArgumentException when the configuration is unsafe or incomplete: an empty
     *     client id, no issuer and no endpoint, an endpoint that is not HTTPS, an issuer with a
     *     query, a secret with {@link ClientAuthMethod#NONE} or a secret method without one
     */
    public DirectClient build() {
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
      if (requestedCache != null) {
        discoveryCache = requestedCache;
      }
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

  /** Validates a successful token response (RFC 6749 section 5.1). */
  ClientToken issuedToken(Map<String, @Nullable Object> fields) {
    if (fields.containsKey("error")) {
      throw serverError("the token response reports an error alongside success", null);
    }
    if (!(fields.get("access_token") instanceof String access) || access.isEmpty()) {
      throw serverError("the token response has no access_token", null);
    }
    if (!(fields.get("token_type") instanceof String type) || !type.equalsIgnoreCase("Bearer")) {
      throw serverError("the token response has an unexpected token_type", null);
    }
    if (fields.containsKey("id_token")) {
      // ID token validation lands with the code flow; until then an ID token is refused unread.
      throw serverError("the token response carries an ID token this client cannot validate", null);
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
    return new ClientToken(secret(access), type, refresh, null, scope, expiresAt);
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
    URI uri;
    try {
      uri = new URI(target);
    } catch (URISyntaxException e) {
      throw serverError("an endpoint URL is not valid", e);
    }
    HttpRequest.Builder builder =
        HttpRequest.builder(form == null ? "GET" : "POST", uri)
            .header("Accept", "application/json");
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
    HttpResponse response;
    try {
      response = transport.send(builder.build(), new HttpLimits(requestTimeout, limit));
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
    int status = response.status();
    Map<String, @Nullable Object> fields;
    try {
      fields = Json.parseObject(response.body());
    } catch (IllegalArgumentException e) {
      fields = null;
    }
    if (status >= 200 && status < 300) {
      if (fields == null) {
        throw serverError("the response is not a JSON object", null);
      }
      return fields;
    }
    UpstreamOAuth2Exception reported =
        status >= 400 && status < 500 && fields != null ? reportedError(fields) : null;
    if (reported != null) {
      throw reported;
    }
    if (status >= 500) {
      throw new UpstreamOAuth2Exception(
          ErrorCode.Standard.TEMPORARILY_UNAVAILABLE, "HTTP " + status, null, null);
    }
    throw serverError(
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
