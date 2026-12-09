package com.udibo.oauth2;

import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.internal.Json;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * An OAuth 2.0 authorization server: the token endpoint and the authorization server metadata (RFC
 * 8414). Each request resolves an {@link AuthorizationServerContext} holding the services the
 * server and its grants use; a grant's services type is checked against the server's when the grant
 * is registered, so a server cannot be built with a grant its services do not serve.
 *
 * {@snippet :
 * AuthorizationServer<App, Person, MyServices> server =
 *     AuthorizationServer.<App, Person, MyServices>builder(
 *             AuthorizationServerContext.builder(services).issuer("https://auth.example.com").build())
 *         .grant(ClientCredentialsGrant.builder().build())
 *         .grant(RefreshTokenGrant.builder().build())
 *         .build();
 * HttpResponse response = server.handleTokenRequest(request);
 * }
 *
 * <p>Endpoints answer every failure as an RFC 6749 error response and never throw one, except that
 * an {@link InterruptedException} propagates as cancellation.
 *
 * @param <C> the application's client type
 * @param <U> the application's user type
 * @param <S> the services the server and its grants use
 */
public final class AuthorizationServer<
    C extends Client, U extends User, S extends GrantServices<C, U>> {
  /** The default {@code maxBodyBytes}: {@code max_request_body_bytes} in spec/defaults.yaml. */
  public static final int DEFAULT_MAX_BODY_BYTES = 65536;

  /** The default {@code prompt_values_supported}. */
  public static final List<String> DEFAULT_PROMPT_VALUES_SUPPORTED =
      List.of("none", "login", "consent");

  /** The default {@code Cache-Control} of the discovery documents. */
  public static final String DEFAULT_DISCOVERY_CACHE_CONTROL = "no-store";

  private static final String JSON_MEDIA_TYPE = "application/json;charset=UTF-8";
  private static final String FORM_MEDIA_TYPE = "application/x-www-form-urlencoded";
  private static final List<String> CLIENT_AUTH_METHODS =
      List.of("client_secret_basic", "client_secret_post", "none");
  private static final System.Logger LOG = System.getLogger("com.udibo.oauth2");

  private final ContextResolver<S> resolver;
  private final Map<String, Grant<C, U, ? super S>> grants;
  private final Clock clock;
  private final String realm;
  private final @Nullable List<String> scopesSupported;
  private final @Nullable List<String> claimsSupported;
  private final String discoveryCacheControl;
  private final int maxBodyBytes;
  private final List<String> promptValuesSupported;

  private AuthorizationServer(Builder<C, U, S> b) {
    this.resolver = b.resolver;
    List<Grant<C, U, ? super S>> ordered = new ArrayList<>(b.grants);
    ordered.sort(Comparator.comparingInt(g -> grantTypeOrder(g.grantType())));
    Map<String, Grant<C, U, ? super S>> byType = new LinkedHashMap<>();
    ordered.forEach(g -> byType.put(g.grantType(), g));
    this.grants = Collections.unmodifiableMap(byType);
    this.clock = b.clock;
    this.realm = b.realm.replace("\\", "\\\\").replace("\"", "\\\"");
    this.scopesSupported = b.scopesSupported;
    this.claimsSupported = b.claimsSupported;
    this.discoveryCacheControl = b.discoveryCacheControl;
    this.maxBodyBytes = b.maxBodyBytes;
    this.promptValuesSupported = b.promptValuesSupported;
  }

  /**
   * Starts a server whose every request uses one context.
   *
   * @param context the context
   * @param <C> the application's client type
   * @param <U> the application's user type
   * @param <S> the services type
   * @return the builder
   */
  public static <C extends Client, U extends User, S extends GrantServices<C, U>>
      Builder<C, U, S> builder(AuthorizationServerContext<S> context) {
    Objects.requireNonNull(context, "context");
    return new Builder<>(request -> context);
  }

  /**
   * Starts a server that resolves a context for each request.
   *
   * @param resolver resolves the request's context
   * @param <C> the application's client type
   * @param <U> the application's user type
   * @param <S> the services type
   * @return the builder
   */
  public static <C extends Client, U extends User, S extends GrantServices<C, U>>
      Builder<C, U, S> builder(ContextResolver<S> resolver) {
    return new Builder<>(Objects.requireNonNull(resolver, "resolver"));
  }

  private static final List<GrantType.Standard> GRANT_TYPE_ORDER =
      List.of(GrantType.Standard.values());

  private static int grantTypeOrder(String grantType) {
    return GrantType.parse(grantType) instanceof GrantType.Standard standard
        ? GRANT_TYPE_ORDER.indexOf(standard)
        : GRANT_TYPE_ORDER.size();
  }

  /**
   * The grants the server serves, in the order the metadata lists them: the standard grant types
   * first, in {@link GrantType.Standard} order, then extension grants in registration order.
   *
   * @return the grants
   */
  public List<Grant<C, U, ? super S>> grants() {
    return List.copyOf(grants.values());
  }

  /**
   * The grant registered for a grant type.
   *
   * @param grantType the grant type
   * @return the grant, or empty
   */
  public Optional<Grant<C, U, ? super S>> grant(String grantType) {
    return Optional.ofNullable(grants.get(grantType));
  }

  /**
   * The server-wide size limit on request bodies.
   *
   * @return the limit in bytes
   */
  public int maxBodyBytes() {
    return maxBodyBytes;
  }

  /**
   * Resolves the request's context, for code outside a server endpoint that needs the services,
   * such as a device verification page.
   *
   * @param request the request
   * @return the context
   * @throws Exception when resolving fails
   */
  public AuthorizationServerContext<S> authorizationContext(HttpRequest request) throws Exception {
    return Objects.requireNonNull(resolver.resolve(request), "the resolver returned null");
  }

  /**
   * The advertised endpoints' URLs for the request: each context override, else the issuer followed
   * by the endpoint's path. An endpoint with neither is left out.
   *
   * @param request the request
   * @return the URLs by endpoint
   * @throws Exception when resolving the context fails
   */
  public Map<AuthorizationServerEndpoint, String> resolveEndpoints(HttpRequest request)
      throws Exception {
    return resolvedEndpoints(authorizationContext(request));
  }

  private static Map<AuthorizationServerEndpoint, String> resolvedEndpoints(
      AuthorizationServerContext<?> context) {
    Map<AuthorizationServerEndpoint, String> out = new EnumMap<>(AuthorizationServerEndpoint.class);
    for (AuthorizationServerEndpoint endpoint : AuthorizationServerEndpoint.values()) {
      String url = endpoint.advertised() ? context.endpoint(endpoint) : null;
      if (url != null) {
        out.put(endpoint, url);
      }
    }
    return out;
  }

  /**
   * The token response body for an issued token: {@code token_type}, {@code access_token}, {@code
   * expires_in} (seconds left until the stored expiry, left out without one), {@code
   * refresh_token}, {@code scope} and the grant's {@code issued_token_type}.
   *
   * @param issued the issued token
   * @param issuedTokenType the grant's issued token type, or {@code null}
   * @return the response members, in order
   */
  public Map<String, Object> tokenResponse(
      IssuedToken<C, U> issued, @Nullable String issuedTokenType) {
    Token<C, U> token = issued.token();
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("token_type", token.confirmation() != null ? "DPoP" : "Bearer");
    body.put("access_token", token.accessToken().expose());
    Instant expiresAt = token.accessTokenExpiresAt();
    if (expiresAt != null) {
      long millis = Duration.between(clock.instant(), expiresAt).toMillis();
      body.put("expires_in", Math.round(millis / 1000.0));
    }
    if (issued instanceof IssuedToken.WithRefresh<C, U> withRefresh
        && !withRefresh.refresh().refreshToken().isEmpty()) {
      body.put("refresh_token", withRefresh.refresh().refreshToken().expose());
    }
    Scope scope = token.scope();
    if (scope != null) {
      body.put("scope", scope.toString());
    }
    if (issuedTokenType != null) {
      body.put("issued_token_type", issuedTokenType);
    }
    return body;
  }

  /**
   * Handles a token request ({@code POST /token}).
   *
   * <p>A wrong method, a content type other than {@code application/x-www-form-urlencoded}, no
   * {@code grant_type}, or a repeated {@code client_id}, {@code client_secret}, {@code grant_type}
   * or grant singleton parameter is {@code invalid_request}. A body over {@link #maxBodyBytes()} is
   * a 413 {@code invalid_request}, refused before the context is resolved. A {@code grant_type}
   * with no registered grant is {@code unsupported_grant_type}, checked before client
   * authentication; a client not registered for the grant is {@code unauthorized_client}; a scope
   * outside the supported scopes is {@code invalid_scope}.
   *
   * @param request the request
   * @return the token response, or the error response
   * @throws InterruptedException when the thread is interrupted
   */
  public HttpResponse handleTokenRequest(HttpRequest request) throws InterruptedException {
    try {
      if (!request.method().equals("POST")) {
        throw invalidRequest("method must be POST");
      }
      String contentType = request.headers().first("content-type").orElse("");
      if (!contentType.contains(FORM_MEDIA_TYPE)) {
        throw invalidRequest("content-type header must be " + FORM_MEDIA_TYPE);
      }
      if (request.bodyLength() > maxBodyBytes) {
        return clientAuthErrorResponse(
            request, invalidRequest("request body exceeds " + maxBodyBytes + " bytes"), 413);
      }
      Form body = Form.parse(request.body());
      assertSingletonParameters(body, List.of("client_id", "client_secret", "grant_type"));
      String grantType = body.first("grant_type");
      Grant<C, U, ? super S> grant = grantType == null ? null : grants.get(grantType);
      if (grant != null) {
        assertSingletonParameters(body, grant.singletonParameters());
      }

      AuthorizationServerContext<S> context = authorizationContext(request);
      if (grantType == null) {
        throw invalidRequest("grant_type parameter required");
      }
      if (grant == null) {
        throw OAuth2Exception.of(ErrorCode.Standard.UNSUPPORTED_GRANT_TYPE, "invalid grant_type");
      }
      S services = context.services();
      TokenRequest tokenRequest = new TokenRequest(request, body, null);
      AuthenticatedClient<C> client = grant.authenticateClient(tokenRequest, services);
      if (!client.client().grants().contains(GrantType.parse(grant.grantType()))) {
        throw OAuth2Exception.of(
            ErrorCode.Standard.UNAUTHORIZED_CLIENT,
            "client is not authorized to use the " + grant.grantType() + " grant type");
      }
      assertScopeSupported(Grants.parseScope(body.first("scope")), context);
      if (client.client().dpopBoundAccessTokens()) {
        throw OAuth2Exception.of(
            ErrorCode.Standard.SERVER_ERROR,
            "client requires DPoP but the server has no dpop option");
      }
      IssuedToken<C, U> issued =
          grant.token(tokenRequest, services, client, TokenRequestBinding.NONE);
      if (issued.token().confirmation() != null) {
        revokeUnbound(issued.token(), services);
        throw OAuth2Exception.of(
            ErrorCode.Standard.SERVER_ERROR, "token storage did not preserve the DPoP binding");
      }
      byte[] json =
          Json.write(tokenResponse(issued, grant.issuedTokenType()))
              .getBytes(StandardCharsets.UTF_8);
      return HttpResponse.of(
          200,
          HttpHeaders.of(
              "Content-Type", JSON_MEDIA_TYPE, "Cache-Control", "no-store", "Pragma", "no-cache"),
          json);
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      return clientAuthErrorResponse(request, OAuth2Exception.from(e), null);
    }
  }

  private void revokeUnbound(Token<C, U> token, S services) throws InterruptedException {
    try {
      services.tokenService().revoke(token.accessToken().expose(), TokenTypeHint.ACCESS_TOKEN);
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      LOG.log(
          System.Logger.Level.ERROR,
          "[udibo-oauth2] could not revoke a token refused for its DPoP binding: "
              + e.getClass().getName());
    }
  }

  private void assertScopeSupported(@Nullable Scope scope, AuthorizationServerContext<S> context) {
    List<String> supported =
        context.scopesSupported() != null ? context.scopesSupported() : scopesSupported;
    if (scope == null || supported == null) {
      return;
    }
    Set<String> vocabulary = new HashSet<>(supported);
    for (String token : scope) {
      if (!vocabulary.contains(token)) {
        throw OAuth2Exception.of(ErrorCode.Standard.INVALID_SCOPE, "unsupported scope: " + token);
      }
    }
  }

  private static void assertSingletonParameters(Form body, List<String> parameters) {
    for (String parameter : parameters) {
      if (body.all(parameter).size() > 1) {
        throw invalidRequest(parameter + " parameter must not be repeated");
      }
    }
  }

  private static OAuth2Exception invalidRequest(String description) {
    return OAuth2Exception.of(ErrorCode.Standard.INVALID_REQUEST, description);
  }

  /**
   * The authorization server metadata (RFC 8414) for a context: the issuer, the non-OpenID
   * endpoints, the grant types, the client authentication methods, the PKCE methods, and with an
   * authorization code grant the response type {@code code} and its parameters.
   *
   * @param context the request's context
   * @return the metadata members, in order
   * @throws OAuth2Exception {@code server_error} when the context has no issuer
   */
  public Map<String, Object> metadata(AuthorizationServerContext<S> context) {
    String issuer = context.issuer();
    if (issuer == null) {
      throw OAuth2Exception.of(
          ErrorCode.Standard.SERVER_ERROR,
          "issuer must be configured to serve authorization server metadata (RFC 8414)");
    }
    Map<AuthorizationServerEndpoint, String> endpoints = resolvedEndpoints(context);
    if (!context.endpoints().containsKey(AuthorizationServerEndpoint.DEVICE_AUTHORIZATION)
        && !grants.containsKey(GrantType.Standard.DEVICE_CODE.value())) {
      endpoints.remove(AuthorizationServerEndpoint.DEVICE_AUTHORIZATION);
    }
    Map<String, Object> metadata = new LinkedHashMap<>();
    metadata.put("issuer", issuer);
    endpoints.forEach((endpoint, url) -> {
      String name = endpoint.metadataName();
      if (!endpoint.oidc() && name != null) {
        metadata.put(name, url);
      }
    });
    metadata.put("grant_types_supported", List.copyOf(grants.keySet()));
    metadata.put("token_endpoint_auth_methods_supported", CLIENT_AUTH_METHODS);
    AuthorizationCodeGrant<?, ?> codeGrant = authorizationCodeGrant();
    if (codeGrant != null && !codeGrant.challengeMethods().isEmpty()) {
      metadata.put("code_challenge_methods_supported", codeGrant.challengeMethods());
    }
    boolean hasCodeGrant = grants.containsKey(GrantType.Standard.AUTHORIZATION_CODE.value());
    metadata.put("response_types_supported", hasCodeGrant ? List.of("code") : List.of());
    if (hasCodeGrant) {
      metadata.put("authorization_response_iss_parameter_supported", true);
      metadata.put("prompt_values_supported", promptValuesSupported);
      metadata.put("request_parameter_supported", false);
      metadata.put("request_uri_parameter_supported", false);
    }
    List<String> scopes =
        context.scopesSupported() != null ? context.scopesSupported() : scopesSupported;
    if (scopes != null) {
      metadata.put("scopes_supported", scopes);
    }
    List<String> claims =
        context.claimsSupported() != null ? context.claimsSupported() : claimsSupported;
    if (claims != null) {
      metadata.put("claims_supported", claims);
    }
    return metadata;
  }

  private @Nullable AuthorizationCodeGrant<?, ?> authorizationCodeGrant() {
    return grants.get(GrantType.Standard.AUTHORIZATION_CODE.value())
            instanceof AuthorizationCodeGrant<?, ?> grant
        ? grant
        : null;
  }

  /**
   * Handles a metadata request ({@code GET /.well-known/oauth-authorization-server}): the {@link
   * #metadata} as JSON, with the configured discovery {@code Cache-Control}.
   *
   * @param request the request
   * @return the metadata response, or the error response
   * @throws InterruptedException when the thread is interrupted
   */
  public HttpResponse handleMetadataRequest(HttpRequest request) throws InterruptedException {
    try {
      Map<String, Object> metadata = metadata(authorizationContext(request));
      return HttpResponse.of(
          200,
          HttpHeaders.of("Content-Type", JSON_MEDIA_TYPE, "Cache-Control", discoveryCacheControl),
          Json.write(metadata).getBytes(StandardCharsets.UTF_8));
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      return errorResponse(OAuth2Exception.from(e), null, HttpHeaders.EMPTY);
    }
  }

  // An error response from a client-authenticated endpoint: no-store cache headers, and the
  // RFC 6749 section 5.2 Basic challenge on a 401 when the request sent an Authorization header.
  private HttpResponse clientAuthErrorResponse(
      HttpRequest request, OAuth2Exception error, @Nullable Integer status) {
    int answered = status != null ? status : error.status();
    HttpHeaders.Builder extra =
        HttpHeaders.builder().set("Cache-Control", "no-store").set("Pragma", "no-cache");
    if (answered == 401 && request.headers().first("authorization").isPresent()) {
      extra.set("WWW-Authenticate", "Basic realm=\"" + realm + "\"");
    }
    return errorResponse(error, status, extra.build());
  }

  private static HttpResponse errorResponse(
      OAuth2Exception error, @Nullable Integer status, HttpHeaders extra) {
    HttpHeaders.Builder headers = HttpHeaders.builder();
    error
        .headers()
        .map()
        .forEach((name, values) -> {
          if (!name.equalsIgnoreCase("content-type") && !extra.contains(name)) {
            values.forEach(value -> headers.add(name, value));
          }
        });
    extra.fields().forEach(field -> headers.add(field.name(), field.value()));
    headers.set("Content-Type", OAuth2Exception.OAUTH2_MEDIA_TYPE);
    return HttpResponse.of(
        status != null ? status : error.status(), headers.build(), error.toOAuth2JsonBytes());
  }

  @Override
  public String toString() {
    return "AuthorizationServer[grants=" + grants.keySet() + "]";
  }

  /**
   * Resolves the context of each request.
   *
   * @param <S> the services type
   */
  @FunctionalInterface
  public interface ContextResolver<S> {
    /**
     * Resolves the request's context.
     *
     * @param request the request
     * @return the context
     * @throws Exception when resolving fails; the endpoint answers {@code server_error} unless it
     *     is an {@link OAuth2Exception}
     */
    AuthorizationServerContext<S> resolve(HttpRequest request) throws Exception;
  }

  /**
   * Builds an {@link AuthorizationServer}. A builder is not thread-safe.
   *
   * @param <C> the application's client type
   * @param <U> the application's user type
   * @param <S> the services type
   */
  public static final class Builder<
      C extends Client, U extends User, S extends GrantServices<C, U>> {
    private final ContextResolver<S> resolver;
    private final List<Grant<C, U, ? super S>> grants = new ArrayList<>();
    private Clock clock = Clock.systemUTC();
    private String realm = ResourceServer.DEFAULT_REALM;
    private @Nullable List<String> scopesSupported;
    private @Nullable List<String> claimsSupported;
    private String discoveryCacheControl = DEFAULT_DISCOVERY_CACHE_CONTROL;
    private int maxBodyBytes = DEFAULT_MAX_BODY_BYTES;
    private List<String> promptValuesSupported = DEFAULT_PROMPT_VALUES_SUPPORTED;

    private Builder(ContextResolver<S> resolver) {
      this.resolver = resolver;
    }

    /**
     * Registers a grant. Its services type must be one the server's services implement.
     *
     * @param grant the grant
     * @return this builder
     * @throws IllegalArgumentException when the grant type is not visible ASCII or another
     *     registered grant uses it
     */
    public Builder<C, U, S> grant(Grant<C, U, ? super S> grant) {
      Objects.requireNonNull(grant, "grant");
      String grantType = grant.grantType();
      if (!GrantType.isValid(grantType)) {
        throw new IllegalArgumentException(
            "the grant type "
                + Json.write(grantType)
                + " is not a non-empty string of visible ASCII");
      }
      for (Grant<C, U, ? super S> other : grants) {
        if (other.grantType().equals(grantType)) {
          throw new IllegalArgumentException("two grants use the grant type " + grantType);
        }
      }
      grants.add(grant);
      return this;
    }

    /**
     * Sets the clock {@code expires_in} is counted from.
     *
     * @param value the clock
     * @return this builder
     */
    public Builder<C, U, S> clock(Clock value) {
      this.clock = Objects.requireNonNull(value, "clock");
      return this;
    }

    /**
     * Sets the realm of the {@code WWW-Authenticate: Basic} challenge.
     *
     * @param value printable ASCII
     * @return this builder
     */
    public Builder<C, U, S> realm(String value) {
      this.realm = Objects.requireNonNull(value, "realm");
      return this;
    }

    /**
     * Sets the scopes advertised and the vocabulary requested scopes are held to; a context's own
     * list overrides it.
     *
     * @param value the scopes
     * @return this builder
     */
    public Builder<C, U, S> scopesSupported(List<String> value) {
      this.scopesSupported = List.copyOf(value);
      return this;
    }

    /**
     * Sets the claim names advertised as {@code claims_supported}; a context's own list overrides
     * it.
     *
     * @param value the claim names
     * @return this builder
     */
    public Builder<C, U, S> claimsSupported(List<String> value) {
      this.claimsSupported = List.copyOf(value);
      return this;
    }

    /**
     * Sets the {@code Cache-Control} of the discovery documents, {@value
     * #DEFAULT_DISCOVERY_CACHE_CONTROL} by default.
     *
     * @param value the header value
     * @return this builder
     */
    public Builder<C, U, S> discoveryCacheControl(String value) {
      this.discoveryCacheControl = Objects.requireNonNull(value, "discoveryCacheControl");
      return this;
    }

    /**
     * Sets the largest form body an endpoint reads, {@value #DEFAULT_MAX_BODY_BYTES} by default.
     *
     * @param value the limit in bytes
     * @return this builder
     */
    public Builder<C, U, S> maxBodyBytes(int value) {
      this.maxBodyBytes = value;
      return this;
    }

    /**
     * Sets the {@code prompt_values_supported} the metadata advertises with an authorization code
     * grant.
     *
     * @param value the prompt values
     * @return this builder
     */
    public Builder<C, U, S> promptValuesSupported(List<String> value) {
      this.promptValuesSupported = List.copyOf(value);
      return this;
    }

    /**
     * Builds the server.
     *
     * @return the server
     * @throws IllegalArgumentException when the realm is not printable ASCII, {@code maxBodyBytes}
     *     is not positive, or a prompt value is empty or has a character outside visible ASCII
     */
    public AuthorizationServer<C, U, S> build() {
      if (realm.chars().anyMatch(c -> c < 0x20 || c > 0x7e)) {
        throw new IllegalArgumentException("the realm must be printable ASCII");
      }
      if (maxBodyBytes <= 0) {
        throw new IllegalArgumentException("maxBodyBytes must be positive");
      }
      for (String value : promptValuesSupported) {
        if (!GrantType.isValid(value)) {
          throw new IllegalArgumentException(
              "promptValuesSupported entries must be non-empty visible ASCII");
        }
      }
      return new AuthorizationServer<>(this);
    }
  }
}
