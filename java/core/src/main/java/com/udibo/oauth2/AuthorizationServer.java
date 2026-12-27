package com.udibo.oauth2;

import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.internal.Json;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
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
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Pattern;
import org.jspecify.annotations.Nullable;

/**
 * An OAuth 2.0 authorization server: the token endpoint and the authorization server metadata (RFC
 * 8414). Each request resolves an {@link AuthorizationServerContext} holding the services the
 * server and its grants use; a grant's services type is checked against the server's when the grant
 * is registered, so a server cannot be built with a grant its services do not serve.
 *
 * {@snippet class="com.udibo.oauth2.snippets.AuthorizationServerSnippets" region="build"}
 *
 * <p>Endpoints answer every failure as an RFC 6749 error response and never throw one, except that
 * an {@link InterruptedException} propagates as cancellation.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 * @param <TServices> the services the server and its grants use
 */
public final class AuthorizationServer<
    TClient extends Client, TUser extends User, TServices extends GrantServices<TClient, TUser>> {
  /** The default {@code maxBodyBytes}: {@code max_request_body_bytes} in spec/defaults.yaml. */
  public static final int DEFAULT_MAX_BODY_BYTES = 65536;

  /** The default {@code prompt_values_supported}. */
  public static final List<String> DEFAULT_PROMPT_VALUES_SUPPORTED =
      List.of("none", "login", "consent");

  /** The default {@code Cache-Control} of the discovery documents. */
  public static final String DEFAULT_DISCOVERY_CACHE_CONTROL = "no-store";

  /**
   * The default largest ID token, in bytes. A browser only guarantees 4,096 bytes per cookie, name
   * and attributes included (RFC 6265 §6.1), so this leaves room for both. With typical claims,
   * ES256, RS256 and ML-DSA-44 ID tokens fit; ML-DSA-65 and ML-DSA-87 do not.
   */
  public static final int DEFAULT_MAX_ID_TOKEN_BYTES = 3900;

  private static final String JSON_MEDIA_TYPE = "application/json;charset=UTF-8";
  private static final String FORM_MEDIA_TYPE = "application/x-www-form-urlencoded";
  private static final List<String> CLIENT_AUTH_METHODS =
      List.of("client_secret_basic", "client_secret_post", "none");
  private static final Pattern FORM_CONTENT_TYPE =
      Pattern.compile("^\\s*application/x-www-form-urlencoded\\s*(;|$)", Pattern.CASE_INSENSITIVE);
  private static final List<String> BODY_FRAMING_HEADERS =
      List.of("content-type", "content-length", "transfer-encoding", "content-encoding");
  private static final List<String> SINGLE_VALUED_AUTHORIZE_PARAMETERS =
      List.of(
          "response_type",
          "client_id",
          "redirect_uri",
          "state",
          "scope",
          "code_challenge",
          "code_challenge_method",
          "nonce");
  private static final System.Logger LOG = System.getLogger("com.udibo.oauth2");

  private final ContextResolver<TServices> resolver;
  private final Map<String, Grant<TClient, TUser, ? super TServices>> grants;
  private final Clock clock;
  private final String realm;
  private final String rawRealm;
  private final @Nullable List<String> scopesSupported;
  private final @Nullable List<String> claimsSupported;
  private final String discoveryCacheControl;
  private final int maxBodyBytes;
  private final List<String> promptValuesSupported;
  private final RedirectUris.@Nullable IsPublicSuffix isPublicSuffix;
  private final @Nullable RotatedOutRevocationHook<TClient, TUser> onRotatedOutRevocation;
  private final @Nullable IntrospectionPolicy<TClient, TUser> canIntrospectToken;
  private final @Nullable IntrospectionClaims<TClient, TUser> introspectionClaims;
  private final @Nullable SigningKeyProvider signingKeys;
  private final int maxIdTokenBytes;
  private final @Nullable UserClaims<TClient, TUser> userClaims;
  private final @Nullable List<String> acrValuesSupported;
  private final @Nullable EndSessionHandler<TClient> endSession;
  private final @Nullable DpopVerifier dpop;

  private AuthorizationServer(Builder<TClient, TUser, TServices> b) {
    this.resolver = b.resolver;
    List<Grant<TClient, TUser, ? super TServices>> ordered = new ArrayList<>(b.grants);
    ordered.sort(Comparator.comparingInt(g -> grantTypeOrder(g.grantType())));
    Map<String, Grant<TClient, TUser, ? super TServices>> byType = new LinkedHashMap<>();
    ordered.forEach(g -> byType.put(g.grantType(), g));
    this.grants = Collections.unmodifiableMap(byType);
    this.clock = b.clock;
    this.realm = b.realm.replace("\\", "\\\\").replace("\"", "\\\"");
    this.rawRealm = b.realm;
    this.scopesSupported = b.scopesSupported;
    this.claimsSupported = b.claimsSupported;
    this.discoveryCacheControl = b.discoveryCacheControl;
    this.maxBodyBytes = b.maxBodyBytes;
    this.promptValuesSupported = b.promptValuesSupported;
    this.isPublicSuffix = b.isPublicSuffix;
    this.onRotatedOutRevocation = b.onRotatedOutRevocation;
    this.canIntrospectToken = b.canIntrospectToken;
    this.introspectionClaims = b.introspectionClaims;
    this.signingKeys = b.signingKeys;
    this.maxIdTokenBytes = b.maxIdTokenBytes;
    this.userClaims = b.userClaims;
    this.acrValuesSupported = b.acrValuesSupported;
    this.endSession = b.endSession;
    this.dpop = b.dpop;
  }

  /**
   * Starts a server whose every request uses one context.
   *
   * @param context the context
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @param <TServices> the services type
   * @return the builder
   */
  public static <
          TClient extends Client,
          TUser extends User,
          TServices extends GrantServices<TClient, TUser>>
      Builder<TClient, TUser, TServices> builder(AuthorizationServerContext<TServices> context) {
    Objects.requireNonNull(context, "context");
    Builder<TClient, TUser, TServices> builder = new Builder<>(request -> context);
    builder.fixedServices = context.services();
    return builder;
  }

  /**
   * Starts a server that resolves a context for each request.
   *
   * @param resolver resolves the request's context
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @param <TServices> the services type
   * @return the builder
   */
  public static <
          TClient extends Client,
          TUser extends User,
          TServices extends GrantServices<TClient, TUser>>
      Builder<TClient, TUser, TServices> builder(ContextResolver<TServices> resolver) {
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
  public List<Grant<TClient, TUser, ? super TServices>> grants() {
    return List.copyOf(grants.values());
  }

  /**
   * The grant registered for a grant type.
   *
   * @param grantType the grant type
   * @return the grant, or empty
   */
  public Optional<Grant<TClient, TUser, ? super TServices>> grant(String grantType) {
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
   * @throws OAuth2Exception {@code server_error} naming the grant when the services do not
   *     implement a grant's {@link Grant#servicesType()}
   * @throws Exception when resolving fails
   */
  public AuthorizationServerContext<TServices> authorizationContext(HttpRequest request)
      throws Exception {
    AuthorizationServerContext<TServices> context =
        Objects.requireNonNull(resolver.resolve(request), "the resolver returned null");
    String missing = missingGrantService(grants.values(), context.services());
    if (missing != null) {
      throw OAuth2Exception.of(ErrorCode.Standard.SERVER_ERROR, missing);
    }
    return context;
  }

  private static @Nullable String missingGrantService(
      Iterable<? extends Grant<?, ?, ?>> grants, Object services) {
    for (Grant<?, ?, ?> grant : grants) {
      Class<?> type = grant.servicesType();
      if (!type.isInstance(services)) {
        return "the "
            + grant.grantType()
            + " grant needs services implementing "
            + type.getName()
            + ", which "
            + services.getClass().getName()
            + " does not";
      }
    }
    return null;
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

  /**
   * An {@link HttpTransport} that dispatches requests to this server's handlers in-process, for a
   * {@code DirectClient} pointed at a co-located authorization server: token refresh and every
   * other client call become method calls.
   *
   * <p>Routing is by path against the endpoints the server resolves for each request: {@code POST}
   * token, revocation, introspection and device authorization, {@code GET} JWKS, {@code GET} or
   * {@code POST} UserInfo, and {@code GET} on the two discovery paths, which match literally. A
   * request to an origin none of the resolved endpoints is on fails, so a client calling the wrong
   * host does not reach the server. The authorization and end-session endpoints are not routed:
   * both are browser navigations and need callbacks this transport has no access to. Any other path
   * fails too, since a call landing here unexpectedly is a wiring bug.
   *
   * @return the transport
   */
  public HttpTransport localTransport() {
    return new LocalTransport(this);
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
      IssuedToken<TClient, TUser> issued, @Nullable String issuedTokenType) {
    return tokenResponse(issued, issuedTokenType, null);
  }

  /**
   * The token response body for an issued token, as {@link #tokenResponse(IssuedToken, String)}
   * builds it, with an {@code id_token} last when one is given.
   *
   * @param issued the issued token
   * @param issuedTokenType the grant's issued token type, or {@code null}
   * @param idToken the ID token, or {@code null}
   * @return the response members, in order
   */
  public Map<String, Object> tokenResponse(
      IssuedToken<TClient, TUser> issued,
      @Nullable String issuedTokenType,
      @Nullable String idToken) {
    Token<TClient, TUser> token = issued.token();
    Map<String, Object> body = new LinkedHashMap<>();
    body.put("token_type", token.confirmation() != null ? "DPoP" : "Bearer");
    body.put("access_token", token.accessToken().expose());
    Instant expiresAt = token.accessTokenExpiresAt();
    if (expiresAt != null) {
      long millis = Duration.between(clock.instant(), expiresAt).toMillis();
      body.put("expires_in", Math.round(millis / 1000.0));
    }
    if (issued instanceof IssuedToken.WithRefresh<TClient, TUser> withRefresh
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
    if (idToken != null) {
      body.put("id_token", idToken);
    }
    return body;
  }

  /**
   * Whether the OpenID Connect surface is on: a {@link Builder#signingKeys} provider is set, which
   * is what gates ID token issuance, the JWKS endpoint and the OpenID configuration.
   *
   * @return whether OIDC is enabled
   */
  public boolean isOidcEnabled() {
    return signingKeys != null;
  }

  /**
   * Mints an OpenID Connect ID token for a user-bound token whose scope includes {@code openid}, or
   * returns {@code null} when OIDC is off, the token has no user, the scope lacks {@code openid},
   * or the context has no issuer. Its {@code aud} is the client id and it expires one hour after
   * issue. Its {@code auth_time} and {@code acr} are the token's recorded authentication context,
   * present exactly when the context has them, whatever the user claims return; {@code nonce} and
   * {@code act} come from the token alone too.
   *
   * @param token the issued token
   * @param context the request's context
   * @return the ID token, or {@code null}
   * @throws OAuth2Exception {@code server_error} when the token is over {@link
   *     Builder#maxIdTokenBytes}, or the client's algorithm has no current key
   * @throws Exception any failure of the signing keys or the user claims
   */
  public @Nullable String idToken(
      Token<TClient, TUser> token, AuthorizationServerContext<TServices> context) throws Exception {
    SignedIdToken signed = signIdToken(token, context);
    if (signed == null) {
      return null;
    }
    TokenBudget.assertWithin(
        signed.idToken(),
        maxIdTokenBytes,
        signed.alg(),
        "ID token",
        token.client().id(),
        "maxIdTokenBytes",
        "raise maxIdTokenBytes for clients that keep ID tokens out of cookies");
    return signed.idToken();
  }

  private @Nullable String refreshedIdToken(
      Token<TClient, TUser> token, AuthorizationServerContext<TServices> context) throws Exception {
    SignedIdToken signed = signIdToken(token, context);
    if (signed == null) {
      return null;
    }
    if (maxIdTokenBytes == 0 || signed.idToken().length() <= maxIdTokenBytes) {
      return signed.idToken();
    }
    LOG.log(
        System.Logger.Level.ERROR,
        "[@udibo/oauth2] left the "
            + signed.alg()
            + " ID token for client "
            + token.client().id()
            + " out of a refresh response: it is "
            + signed.idToken().length()
            + " bytes, over the "
            + maxIdTokenBytes
            + "-byte maxIdTokenBytes budget");
    return null;
  }

  private record SignedIdToken(String idToken, SigningAlgorithm alg) {}

  private @Nullable SignedIdToken signIdToken(
      Token<TClient, TUser> token, AuthorizationServerContext<TServices> context) throws Exception {
    SigningKeyProvider keys = signingKeys;
    TUser user = token.user();
    String issuer = context.issuer();
    Scope scope = token.scope();
    if (keys == null || user == null || issuer == null || scope == null) {
      return null;
    }
    if (!scope.contains("openid")) {
      return null;
    }
    TClient client = token.client();
    SigningKey key =
        SigningKeyProvider.clientSigningKey(
            keys, client.id(), client.idTokenSignedResponseAlg(), "ID tokens");
    long now = Expiry.epochSeconds(clock);
    Map<String, @Nullable Object> claims = new LinkedHashMap<>();
    AuthenticationContext event = token.authenticationContext();
    UserClaims<TClient, TUser> extra = userClaims;
    if (extra != null) {
      extra
          .claims(user, scope, client, event)
          .forEach((name, value) -> {
            if (value != null) {
              claims.put(name, value);
            }
          });
    }
    claims.put("sub", Client.subject(client, user));
    claims.put("iss", issuer);
    claims.put("aud", client.id());
    claims.put("iat", now);
    claims.put("exp", now + 3600);
    claims.remove("nonce");
    claims.remove("auth_time");
    claims.remove("acr");
    claims.remove("act");
    String nonce = token.nonce();
    if (nonce != null) {
      claims.put("nonce", nonce);
    }
    if (event != null && event.authTime() != null) {
      claims.put("auth_time", Math.floorDiv(event.authTime().toEpochMilli(), 1000L));
    }
    if (event != null && event.acr() != null) {
      claims.put("acr", event.acr());
    }
    ActorClaim actor = token.actor();
    if (actor != null) {
      claims.put("act", Claims.actorJson(actor));
    }
    return new SignedIdToken(key.signJwt(claims, Map.of()), key.alg());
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
      Form body = readForm(request);
      assertSingletonParameters(body, List.of("client_id", "client_secret", "grant_type"));
      String grantType = body.first("grant_type");
      Grant<TClient, TUser, ? super TServices> grant =
          grantType == null ? null : grants.get(grantType);
      if (grant != null) {
        assertSingletonParameters(body, grant.singletonParameters());
      }

      AuthorizationServerContext<TServices> context = authorizationContext(request);
      if (grantType == null) {
        throw invalidRequest("grant_type parameter required");
      }
      if (grant == null) {
        throw OAuth2Exception.of(ErrorCode.Standard.UNSUPPORTED_GRANT_TYPE, "invalid grant_type");
      }
      TServices services = context.services();
      // The grant prepares the ID token before it saves anything, so a failure there leaves the
      // code, device code or refresh token usable; the prepared token is used only when the saved
      // token still has the same basis.
      AtomicReference<@Nullable PreparedIdToken> prepared = new AtomicReference<>();
      Grant<TClient, TUser, ? super TServices> issuing = grant;
      boolean needsIdToken =
          grant.grantType().equals(AuthorizationCodeGrant.GRANT_TYPE)
              && body.first("code_verifier") == null;
      TokenRequest tokenRequest =
          new TokenRequest(
              request,
              body,
              grant.issuesIdToken()
                  ? token -> {
                    prepared.set(null);
                    @SuppressWarnings("unchecked")
                    Token<TClient, TUser> typed = (Token<TClient, TUser>) token;
                    if (issuing.grantType().equals(GrantType.Standard.REFRESH_TOKEN.value())) {
                      assertScopeSupported(typed.scope(), context);
                    }
                    String signed = responseIdToken(issuing, typed, context);
                    if (needsIdToken && signed == null) {
                      throw OAuth2Exception.of(
                          ErrorCode.Standard.INVALID_GRANT, "ID token required without PKCE");
                    }
                    prepared.set(new PreparedIdToken(idTokenBasis(typed), signed));
                  }
                  : null);
      AuthenticatedClient<TClient> client = grant.authenticateClient(tokenRequest, services);
      if (!client.client().grants().contains(GrantType.parse(grant.grantType()))) {
        throw OAuth2Exception.of(
            ErrorCode.Standard.UNAUTHORIZED_CLIENT,
            "client is not authorized to use the " + grant.grantType() + " grant type");
      }
      assertScopeSupported(Grants.parseScope(body.first("scope")), context);
      TokenRequestBinding binding = tokenRequestBinding(request, client.client(), context);
      IssuedToken<TClient, TUser> issued = grant.token(tokenRequest, services, client, binding);
      assertBound(issued, client.client(), binding, services, grant.grantType());
      String idToken = null;
      if (grant.issuesIdToken()) {
        PreparedIdToken ready = prepared.get();
        idToken =
            ready != null && ready.basis().equals(idTokenBasis(issued.token()))
                ? ready.idToken()
                : responseIdToken(grant, issued.token(), context);
      }
      if (needsIdToken && idToken == null) {
        throw OAuth2Exception.of(
            ErrorCode.Standard.INVALID_GRANT, "ID token required without PKCE");
      }
      return noStoreJson(tokenResponse(issued, grant.issuedTokenType(), idToken));
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      return clientAuthErrorResponse(request, OAuth2Exception.from(e));
    }
  }

  private static HttpResponse noStoreJson(Map<String, ?> body) {
    return HttpResponse.of(
        200,
        HttpHeaders.of(
            "Content-Type", JSON_MEDIA_TYPE, "Cache-Control", "no-store", "Pragma", "no-cache"),
        Json.write(body).getBytes(StandardCharsets.UTF_8));
  }

  /** An ID token built before the grant saved its token, and what it was built from. */
  private record PreparedIdToken(List<@Nullable Object> basis, @Nullable String idToken) {}

  /** What an ID token is built from: a token with the same basis gets the same ID token. */
  private static List<@Nullable Object> idTokenBasis(Token<?, ?> token) {
    Scope scope = token.scope();
    return Arrays.asList(
        token.client().id(),
        token.user() == null ? null : token.user().id(),
        scope == null ? null : scope.tokens().stream().sorted().toList(),
        token.nonce(),
        token.authenticationContext(),
        token.actor());
  }

  private @Nullable String responseIdToken(
      Grant<TClient, TUser, ? super TServices> grant,
      Token<TClient, TUser> token,
      AuthorizationServerContext<TServices> context)
      throws Exception {
    return grant.grantType().equals(GrantType.Standard.REFRESH_TOKEN.value())
        ? refreshedIdToken(token, context)
        : idToken(token, context);
  }

  /**
   * The GET form of an authorization request. A {@code POST} whose URL names no {@code client_id}
   * carries its parameters as a form body (OpenID Connect Core §3.1.2.1): they are appended to the
   * query, the body and its framing headers are dropped, and the method becomes {@code GET}. Any
   * other request is returned as it is.
   *
   * @param request the request
   * @return the GET form
   * @throws OAuth2Exception {@code invalid_request} when the body is not form-encoded, a 413 {@code
   *     invalid_request} when it is larger than {@link #maxBodyBytes()}
   */
  public HttpRequest authorizeRequestAsGet(HttpRequest request) {
    Form query = queryOf(request.uri());
    if (!request.method().equals("POST") || query.has("client_id")) {
      return request;
    }
    if (!FORM_CONTENT_TYPE.matcher(request.headers().first("content-type").orElse("")).find()) {
      throw invalidRequest("content-type header must be " + FORM_MEDIA_TYPE);
    }
    assertBodySize(request);
    List<Map.Entry<String, String>> pairs = new ArrayList<>(query.pairs());
    pairs.addAll(Form.parse(request.body()).pairs());
    String uri = request.uri().toString();
    int cut = firstIndex(uri, '?', '#');
    HttpHeaders.Builder headers = request.headers().toBuilder();
    BODY_FRAMING_HEADERS.forEach(headers::remove);
    return HttpRequest.builder("GET", URI.create(withQuery(uri.substring(0, cut), pairs, "")))
        .headers(headers.build())
        .build();
  }

  private static Form queryOf(URI uri) {
    String raw = uri.getRawQuery();
    return raw == null ? Form.EMPTY : Form.parse(raw);
  }

  private static int firstIndex(String text, char a, char b) {
    for (int i = 0; i < text.length(); i++) {
      char c = text.charAt(i);
      if (c == a || c == b) {
        return i;
      }
    }
    return text.length();
  }

  private static String withQuery(
      String base, List<Map.Entry<String, String>> pairs, String fragment) {
    if (pairs.isEmpty()) {
      return base + fragment;
    }
    StringBuilder out = new StringBuilder(base).append('?');
    for (int i = 0; i < pairs.size(); i++) {
      if (i > 0) {
        out.append('&');
      }
      out.append(FormUrl.encode(pairs.get(i).getKey()))
          .append('=')
          .append(FormUrl.encode(pairs.get(i).getValue()));
    }
    return out.append(fragment).toString();
  }

  /**
   * Handles an authorization request ({@code GET} or {@code POST /authorize}) for the authorization
   * code flow.
   *
   * <p>A {@code POST} is handled as its {@link #authorizeRequestAsGet GET form}, which the
   * authenticator receives. Request objects are not supported: {@code request} is {@code
   * request_not_supported} and {@code request_uri} is {@code request_uri_not_supported}. Once a
   * redirect target is verified (the requested {@code redirect_uri} matched a registration, or the
   * request omitted it and the client registers exactly one literal redirect URI), failures are
   * sent to it as an RFC 6749 §4.1.2.1 error redirect; before that they are error responses from
   * this endpoint. Every redirect to the client carries {@code iss} set to the resolved issuer (RFC
   * 9207) when there is one, and {@code Cache-Control: no-store}.
   *
   * <p>With resource indicators on the code grant, the request may name one {@code resource} (RFC
   * 8707); the grant's resource policy decides it after consent, and a refusal is {@code
   * invalid_target}. Without an authorization code grant the endpoint answers {@code server_error}.
   *
   * @param request the request
   * @param authenticateUser authenticates the user
   * @param handleConsent asks for consent, or {@code null} to treat every request as consented
   * @return the redirect to the client, the authenticator's or consent handler's response, or the
   *     error response
   * @throws InterruptedException when the thread is interrupted
   */
  public HttpResponse handleAuthorizeRequest(
      HttpRequest request,
      UserAuthenticator<TClient, TUser> authenticateUser,
      @Nullable ConsentHandler<TClient, TUser> handleConsent)
      throws InterruptedException {
    RedirectTarget target = new RedirectTarget();
    try {
      return authorize(authorizeRequestAsGet(request), target, authenticateUser, handleConsent);
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      return authorizeErrorResponse(e, target);
    }
  }

  /** Where an authorization failure is reported once the redirect URI is verified. */
  private static final class RedirectTarget {
    private @Nullable String base;
    private final List<Map.Entry<String, String>> params = new ArrayList<>();
    private String fragment = "";
    private @Nullable String issuer;

    void set(String name, String value) {
      boolean replaced = false;
      for (int i = 0; i < params.size(); i++) {
        if (params.get(i).getKey().equals(name)) {
          if (replaced) {
            params.remove(i--);
          } else {
            params.set(i, Map.entry(name, value));
            replaced = true;
          }
        }
      }
      if (!replaced) {
        params.add(Map.entry(name, value));
      }
    }

    void parse(String uri) {
      int cut = firstIndex(uri, '?', '#');
      int hash = uri.indexOf('#');
      base = uri.substring(0, cut);
      if (cut < uri.length() && uri.charAt(cut) == '?') {
        params.addAll(Form.parse(uri.substring(cut + 1, hash < 0 ? uri.length() : hash)).pairs());
      }
      fragment = hash < 0 ? "" : uri.substring(hash);
    }

    String location() {
      return withQuery(Objects.requireNonNull(base, "base"), params, fragment);
    }

    HttpResponse redirect() {
      String iss = issuer;
      if (iss != null) {
        set("iss", iss);
      }
      return HttpResponse.of(
          302, HttpHeaders.of("Location", location(), "Cache-Control", "no-store"), new byte[0]);
    }
  }

  @SuppressWarnings("unchecked") // the code grant's services type was checked at registration
  private HttpResponse authorize(
      HttpRequest request,
      RedirectTarget target,
      UserAuthenticator<TClient, TUser> authenticateUser,
      @Nullable ConsentHandler<TClient, TUser> handleConsent)
      throws Exception {
    Form params = queryOf(request.uri());
    for (String parameter : SINGLE_VALUED_AUTHORIZE_PARAMETERS) {
      if (params.all(parameter).size() > 1) {
        throw invalidRequest(parameter + " parameter must not be repeated");
      }
    }
    AuthorizationCodeGrant<TClient, TUser> grant =
        (AuthorizationCodeGrant<TClient, TUser>) authorizationCodeGrant();
    if (grant == null) {
      throw OAuth2Exception.of(ErrorCode.Standard.SERVER_ERROR, "missing authorization code grant");
    }
    AuthorizationServerContext<TServices> context = authorizationContext(request);
    AuthorizationCodeGrantServices<TClient, TUser> services =
        (AuthorizationCodeGrantServices<TClient, TUser>) context.services();

    String clientId = params.first("client_id");
    if (clientId == null || clientId.isEmpty()) {
      throw invalidRequest("client_id parameter required");
    }
    TClient client = grant.getClient(clientId, services.clientService());
    if (!client.grants().contains(GrantType.Standard.AUTHORIZATION_CODE)) {
      throw OAuth2Exception.of(
          ErrorCode.Standard.UNAUTHORIZED_CLIENT,
          "client is not authorized to use the authorization_code grant type");
    }
    String requestedRedirectUri = emptyToNull(params.first("redirect_uri"));
    String redirectUri = resolveRedirectUri(client, requestedRedirectUri);
    target.parse(redirectUri);
    target.issuer = context.issuer();

    String state = emptyToNull(params.first("state"));
    if (state != null) {
      target.set("state", state);
    }
    if (params.has("request")) {
      throw OAuth2Exception.of(
          ErrorCode.Standard.REQUEST_NOT_SUPPORTED, "request objects are not supported");
    }
    if (params.has("request_uri")) {
      throw OAuth2Exception.of(
          ErrorCode.Standard.REQUEST_URI_NOT_SUPPORTED, "request_uri is not supported");
    }
    if (state == null) {
      throw invalidRequest("state required");
    }
    String responseType = emptyToNull(params.first("response_type"));
    if (responseType == null) {
      throw invalidRequest("response_type required");
    }
    if (!responseType.equals("code")) {
      throw OAuth2Exception.of(
          ErrorCode.Standard.UNSUPPORTED_RESPONSE_TYPE, "response_type not supported");
    }
    Scope requestedScope = Grants.parseScope(params.first("scope"));
    assertScopeSupported(requestedScope, context);
    String challenge = emptyToNull(params.first("code_challenge"));
    String challengeMethod = emptyToNull(params.first("code_challenge_method"));
    String nonce = emptyToNull(params.first("nonce"));
    grant.validateCodeRequest(
        services.clientService(), clientId, requestedScope, challenge, challengeMethod, nonce);
    if (challenge == null && (!isOidcEnabled() || context.issuer() == null)) {
      throw invalidRequest("OpenID Connect signing and issuer required without PKCE");
    }
    String dpopJkt = dpop == null ? null : params.first("dpop_jkt");
    if (dpopJkt != null
        && (params.all("dpop_jkt").size() != 1
            || !dpopJkt.matches("[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]"))) {
      throw invalidRequest("invalid dpop_jkt");
    }
    ResourcePolicy<TClient, TUser> resourcePolicy = grant.resourcePolicy();
    String resource = resourcePolicy == null ? null : Grants.resourceIndicatorOf(params);
    AuthenticationRequest requested =
        AuthenticationRequest.parse(params, promptValuesSupported).withResource(resource);
    AuthorizeAuthenticationRequest<TClient> authentication =
        new AuthorizeAuthenticationRequest<>(requested, client, requestedScope, redirectUri);
    boolean silent = requested.prompts("none");

    UserAuthentication<TUser> outcome = authenticateUser.authenticate(request, authentication);
    UserAuthentication.SignedIn<TUser> signedIn;
    switch (outcome) {
      case UserAuthentication.Reply<TUser> reply -> {
        if (!silent) {
          return reply.response();
        }
        throw OAuth2Exception.of(ErrorCode.Standard.LOGIN_REQUIRED, "the user must sign in");
      }
      case UserAuthentication.Denied<TUser> denied ->
          throw OAuth2Exception.of(ErrorCode.Standard.ACCESS_DENIED, "authentication required");
      case UserAuthentication.SignedIn<TUser> user -> signedIn = user;
    }
    String shortfall =
        requested.shortfall(
            signedIn.authenticationContext(), signedIn.reauthenticated(), clock.instant());
    if (shortfall != null) {
      throw OAuth2Exception.of(ErrorCode.Standard.LOGIN_REQUIRED, shortfall);
    }
    TUser user = signedIn.user();
    ActorClaim actor = signedIn.actor();

    Scope scope = Grants.acceptScope(client, user, requestedScope, services.tokenPolicy());
    boolean forceConsent = requested.prompts("consent");
    if (forceConsent && handleConsent == null) {
      throw OAuth2Exception.of(
          ErrorCode.Standard.CONSENT_REQUIRED, "prompt=consent requires a consent handler");
    }
    Scope authorizedScope = signedIn.authorizedScope();
    boolean needsConsent =
        forceConsent
            || authorizedScope == null
            || (scope != null && !authorizedScope.containsAll(scope));
    if (needsConsent && handleConsent != null) {
      ConsentDecision decision =
          handleConsent.handle(client, scope, user, requested.withActor(actor));
      switch (decision) {
        case ConsentDecision.Reply reply -> {
          if (!silent) {
            return reply.response();
          }
          throw OAuth2Exception.of(ErrorCode.Standard.CONSENT_REQUIRED, "the user must consent");
        }
        case ConsentDecision.Declined declined ->
            throw OAuth2Exception.of(ErrorCode.Standard.ACCESS_DENIED, "user denied consent");
        case ConsentDecision.Approved approved -> {
          if (approved.scope() != null) {
            scope = approved.scope();
          }
        }
      }
    }
    if (challenge == null && (scope == null || !scope.contains("openid"))) {
      throw invalidRequest("openid scope required without PKCE");
    }
    if (resourcePolicy != null
        && !resourcePolicy.acceptedResource(
            client,
            user,
            resource,
            scope,
            new ResourcePolicyContext(AuthorizationCodeGrant.GRANT_TYPE))) {
      throw OAuth2Exception.of(ErrorCode.Standard.INVALID_TARGET, "invalid resource");
    }

    AuthorizationCode<TClient, TUser> code =
        grant.generateAuthorizationCode(
            GenerateAuthorizationCodeRequest.builder(client, user)
                .scope(scope)
                .redirectUri(requestedRedirectUri)
                .challenge(challenge, challengeMethod)
                .dpopJkt(dpopJkt)
                .nonce(nonce)
                .resource(resource)
                .authenticationContext(signedIn.authenticationContext())
                .actor(actor)
                .build(),
            services);
    if (resourcePolicy != null && !Objects.equals(code.resource(), resource)) {
      throw OAuth2Exception.of(
          ErrorCode.Standard.SERVER_ERROR, "authorization code did not keep its resource");
    }
    target.set("code", code.code().expose());
    return target.redirect();
  }

  private static @Nullable String emptyToNull(@Nullable String value) {
    return value == null || value.isEmpty() ? null : value;
  }

  private String resolveRedirectUri(TClient client, @Nullable String redirectUri) {
    List<String> registered = client.redirectUris();
    if (registered.isEmpty()) {
      throw OAuth2Exception.of(
          ErrorCode.Standard.UNAUTHORIZED_CLIENT, "no authorized redirect_uri");
    }
    if (redirectUri != null) {
      if (RedirectUris.match(registered, redirectUri, isPublicSuffix) == null) {
        throw OAuth2Exception.of(
            ErrorCode.Standard.UNAUTHORIZED_CLIENT, "redirect_uri not authorized");
      }
      return redirectUri;
    }
    if (registered.size() > 1) {
      throw invalidRequest("redirect_uri required when more than one redirect_uri is registered");
    }
    String only = registered.get(0);
    if (RedirectUris.isPattern(only)) {
      throw invalidRequest("redirect_uri required when every registered redirect_uri is a pattern");
    }
    return only;
  }

  private HttpResponse authorizeErrorResponse(Exception error, RedirectTarget target) {
    if (target.base == null || !(error instanceof OAuth2Exception)) {
      return errorResponse(OAuth2Exception.from(error), HttpHeaders.EMPTY);
    }
    OAuth2Exception local = OAuth2Exception.from(error);
    target.set("error", local.code().value());
    target.set("error_description", local.description());
    local.uri().ifPresent(uri -> target.set("error_uri", uri));
    return target.redirect();
  }

  /**
   * Handles a token revocation request ({@code POST /revoke}, RFC 7009).
   *
   * <p>A client revokes only its own tokens: a token issued to another client is left alone. A
   * refresh token that rotation already replaced revokes its family, when it was issued to the
   * authenticated client, and the server reports it to the {@code onRotatedOutRevocation} hook; the
   * same check runs when a live refresh token's revocation loses a race with its rotation. The
   * answer is always 200 for the token, so the endpoint is no oracle; a malformed request (wrong
   * method or content type, no {@code token}, or a repeated {@code token}, {@code token_type_hint},
   * {@code client_id} or {@code client_secret}) is {@code invalid_request}. {@code token_type_hint}
   * orders the lookup rather than restricting it.
   *
   * @param request the request
   * @return an empty 200, or the error response
   * @throws InterruptedException when the thread is interrupted
   */
  public HttpResponse handleRevocationRequest(HttpRequest request) throws InterruptedException {
    try {
      ClientRequest<TClient, TServices> begun = beginClientRequest(request);
      TClient client = begun.client().client();
      String token = begun.body().first("token");
      if (token == null) {
        throw invalidRequest("token parameter required");
      }
      String hint = begun.body().first("token_type_hint");
      TokenStore<TClient, TUser> tokenService = begun.context().services().tokenService();
      FixedAnswer.run(() -> {
        ResolvedToken<TClient, TUser> resolved = resolveToken(tokenService, token, hint);
        if (resolved == null) {
          revokeRotatedOutFamily(tokenService, token, client);
        } else if (resolved.token().client().id().equals(client.id())) {
          boolean revoked = tokenService.revoke(token, resolved.type());
          if (!revoked && resolved.type() == TokenTypeHint.REFRESH_TOKEN) {
            revokeRotatedOutFamily(tokenService, token, client);
          }
        }
        return null;
      });
      return HttpResponse.of(200, HttpHeaders.EMPTY, new byte[0]);
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      return clientAuthErrorResponse(request, OAuth2Exception.from(e));
    }
  }

  /**
   * Handles a token introspection request ({@code POST /introspect}, RFC 7662).
   *
   * <p>A public client is refused with {@code invalid_client}. The {@code canIntrospectToken}
   * policy decides which tokens a confidential client may inspect; without one, every confidential
   * client may inspect any token. An unknown, expired or refused token answers only {@code
   * {"active":false}}. Access and refresh tokens both introspect, and {@code token_type_hint}
   * orders the lookup. An active access token carries {@code token_type}; a refresh token carries
   * none, and its {@code exp} is its own expiry. A token with a user carries {@code sub} (the
   * user's id) and {@code username} when the user has one; a token with no user carries neither,
   * even when {@code introspectionClaims} returns them.
   *
   * @param request the request
   * @return the introspection response, or the error response
   * @throws InterruptedException when the thread is interrupted
   */
  public HttpResponse handleIntrospectionRequest(HttpRequest request) throws InterruptedException {
    try {
      ClientRequest<TClient, TServices> begun = beginClientRequest(request);
      if (!begun.client().method().authenticated()) {
        throw OAuth2Exception.of(
            ErrorCode.Standard.INVALID_CLIENT, "a public client cannot introspect tokens");
      }
      String token = begun.body().first("token");
      if (token == null) {
        throw invalidRequest("token parameter required");
      }
      String hint = begun.body().first("token_type_hint");
      FixedAnswer.Answer<Map<String, Object>> answered =
          FixedAnswer.run(() -> introspect(begun.client().client(), token, hint, begun.context()));
      Map<String, Object> response =
          answered == null || answered.value() == null ? Map.of("active", false) : answered.value();
      return noStoreJson(response);
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      return clientAuthErrorResponse(request, OAuth2Exception.from(e));
    }
  }

  private Map<String, Object> introspect(
      TClient client,
      String value,
      @Nullable String hint,
      AuthorizationServerContext<TServices> context)
      throws Exception {
    ResolvedToken<TClient, TUser> resolved =
        resolveToken(context.services().tokenService(), value, hint);
    if (resolved == null) {
      return Map.of("active", false);
    }
    Token<TClient, TUser> token = resolved.token();
    if (resolved.refresh() != null && resolved.refresh().refreshScope() != null) {
      token = token.toBuilder().scope(resolved.refresh().refreshScope()).build();
    }
    Instant expiresAt =
        resolved.refresh() != null
            ? resolved.refresh().refreshTokenExpiresAt()
            : token.accessTokenExpiresAt();
    IntrospectionPolicy<TClient, TUser> policy = canIntrospectToken;
    if (Expiry.isStoredExpired(expiresAt, clock.instant(), Duration.ZERO)
        || (policy != null && !policy.canIntrospect(client, token, resolved.type()))) {
      return Map.of("active", false);
    }
    Map<String, Object> response = new LinkedHashMap<>();
    response.put("active", true);
    response.put("client_id", token.client().id());
    if (resolved.type() == TokenTypeHint.ACCESS_TOKEN) {
      response.put("token_type", token.confirmation() != null ? "DPoP" : "Bearer");
    }
    if (token.resource() != null) {
      response.put("aud", token.resource());
    }
    ActorClaim actor = token.actor();
    if (actor != null) {
      response.put("act", Claims.actorJson(actor));
    }
    TokenConfirmation confirmation = token.confirmation();
    if (confirmation != null) {
      response.put("cnf", Map.of("jkt", confirmation.jkt()));
    }
    if (token.scope() != null) {
      response.put("scope", String.valueOf(token.scope()));
    }
    if (expiresAt != null) {
      response.put("exp", Math.floorDiv(expiresAt.toEpochMilli(), 1000L));
    }
    if (context.issuer() != null) {
      response.put("iss", context.issuer());
    }
    TUser user = token.user();
    if (user != null) {
      response.put("sub", user.id());
      user.username()
          .filter(name -> !name.isEmpty())
          .ifPresent(name -> response.put("username", name));
    }
    IntrospectionClaims<TClient, TUser> claims = introspectionClaims;
    if (claims == null) {
      return response;
    }
    Map<String, Object> out = new LinkedHashMap<>();
    claims
        .claims(token)
        .forEach((name, claim) -> {
          boolean reserved =
              name.equals("act")
                  || name.equals("cnf")
                  || (user == null && (name.equals("sub") || name.equals("username")));
          if (!reserved && claim != null) {
            out.put(name, claim);
          }
        });
    out.putAll(response);
    return out;
  }

  /**
   * A token the revocation and introspection endpoints found.
   *
   * @param token the access token, or the refresh token's record
   * @param refresh the refresh token, when the value was one
   * @param type which kind it was
   */
  private record ResolvedToken<TClient extends Client, TUser extends User>(
      Token<TClient, TUser> token,
      @Nullable RefreshToken<TClient, TUser> refresh,
      TokenTypeHint type) {}

  private static <TClient extends Client, TUser extends User>
      @Nullable ResolvedToken<TClient, TUser> resolveToken(
          TokenStore<TClient, TUser> tokenService, String value, @Nullable String hint)
          throws Exception {
    if (Secret.isPlaceholder(value)) {
      return null;
    }
    boolean refreshFirst = "refresh_token".equals(hint);
    if (refreshFirst) {
      RefreshToken<TClient, TUser> refresh = tokenService.getRefreshToken(value);
      if (refresh != null) {
        return new ResolvedToken<>(refresh.token(), refresh, TokenTypeHint.REFRESH_TOKEN);
      }
    }
    Token<TClient, TUser> token = tokenService.getToken(value);
    if (token != null) {
      return new ResolvedToken<>(token, null, TokenTypeHint.ACCESS_TOKEN);
    }
    if (refreshFirst) {
      return null;
    }
    RefreshToken<TClient, TUser> refresh = tokenService.getRefreshToken(value);
    return refresh == null
        ? null
        : new ResolvedToken<>(refresh.token(), refresh, TokenTypeHint.REFRESH_TOKEN);
  }

  private void revokeRotatedOutFamily(
      TokenStore<TClient, TUser> tokenService, String value, TClient client) throws Exception {
    if (Secret.isPlaceholder(value)) {
      return;
    }
    RefreshToken<TClient, TUser> rotatedOut = tokenService.getRevokedRefreshToken(value);
    if (rotatedOut == null
        || rotatedOut.rotatedAt() == null
        || rotatedOut.familyId() == null
        || !rotatedOut.token().client().id().equals(client.id())) {
      return;
    }
    String familyId = Objects.requireNonNull(rotatedOut.familyId());
    boolean familyRevoked = tokenService.revokeFamily(familyId);
    RotatedOutRevocationHook<TClient, TUser> hook = onRotatedOutRevocation;
    if (hook == null) {
      return;
    }
    try {
      hook.onRevocation(
          new RotatedOutRevocationEvent<>(
              familyId, rotatedOut.token().client(), rotatedOut.token().user(), familyRevoked));
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      LOG.log(
          System.Logger.Level.WARNING,
          "[udibo-oauth2] onRotatedOutRevocation hook failed: " + e.getClass().getName());
    }
  }

  /**
   * Handles a device authorization request ({@code POST /device_authorization}, RFC 8628 section
   * 3.1): authenticates the client, starts a device authorization with the registered {@link
   * DeviceAuthorizationGrant}, and answers its device code, user code, verification URI, lifetime
   * and polling interval.
   *
   * <p>Without a device authorization grant registered under {@code
   * urn:ietf:params:oauth:grant-type:device_code}, or without a {@code verificationUri} on the
   * resolved context, the endpoint answers 500 {@code server_error}. A wrong method or content
   * type, or a repeated {@code scope}, {@code client_id} or {@code client_secret}, is {@code
   * invalid_request}, refused before the context is resolved; a client not registered for the
   * device code grant is {@code unauthorized_client}; a scope outside the supported scopes is
   * {@code invalid_scope}.
   *
   * @param request the request
   * @return the device authorization response, or the error response
   * @throws InterruptedException when the thread is interrupted
   */
  @SuppressWarnings("unchecked") // the device grant's services type was checked at registration
  public HttpResponse handleDeviceAuthorizationRequest(HttpRequest request)
      throws InterruptedException {
    try {
      ClientRequest<TClient, TServices> begun =
          beginClientRequest(request, List.of("scope"), GrantType.Standard.DEVICE_CODE.value());
      if (!(grants.get(GrantType.Standard.DEVICE_CODE.value())
          instanceof DeviceAuthorizationGrant<?, ?> registered)) {
        throw OAuth2Exception.of(
            ErrorCode.Standard.SERVER_ERROR, "device authorization grant not configured");
      }
      DeviceAuthorizationGrant<TClient, TUser> grant =
          (DeviceAuthorizationGrant<TClient, TUser>) registered;
      AuthorizationServerContext<TServices> context = begun.context();
      Scope scope = Grants.parseScope(begun.body().first("scope"));
      assertScopeSupported(scope, context);
      String verificationUri = context.verificationUri();
      if (verificationUri == null) {
        throw OAuth2Exception.of(
            ErrorCode.Standard.SERVER_ERROR,
            "verificationUri must be configured for the device authorization endpoint (RFC 8628)");
      }
      DeviceAuthorizationGrantServices<TClient, TUser> services =
          (DeviceAuthorizationGrantServices<TClient, TUser>) context.services();
      DeviceAuthorization<TClient, TUser> authorization =
          grant.initiateDeviceAuthorization(
              begun.client().client(), services.deviceAuthorizationService(), scope);
      Map<String, Object> response = new LinkedHashMap<>();
      response.put("device_code", authorization.deviceCode().expose());
      response.put("user_code", authorization.userCode().expose());
      response.put("verification_uri", verificationUri);
      response.put(
          "expires_in",
          Math.floorDiv(
              authorization.expiresAt().toEpochMilli() - clock.instant().toEpochMilli(), 1000L));
      response.put("interval", authorization.interval().toSeconds());
      return noStoreJson(response);
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      return clientAuthErrorResponse(request, OAuth2Exception.from(e));
    }
  }

  /**
   * A client-authenticated request's parts.
   *
   * @param context the request's context
   * @param body the form body
   * @param client the authenticated client
   */
  private record ClientRequest<TClient extends Client, TServices>(
      AuthorizationServerContext<TServices> context,
      Form body,
      AuthenticatedClient<TClient> client) {}

  private Form readForm(HttpRequest request) {
    if (!request.method().equals("POST")) {
      throw invalidRequest("method must be POST");
    }
    if (!request.headers().first("content-type").orElse("").contains(FORM_MEDIA_TYPE)) {
      throw invalidRequest("content-type header must be " + FORM_MEDIA_TYPE);
    }
    assertBodySize(request);
    return Form.parse(request.body());
  }

  private ClientRequest<TClient, TServices> beginClientRequest(HttpRequest request)
      throws Exception {
    return beginClientRequest(request, List.of("token", "token_type_hint"), null);
  }

  private ClientRequest<TClient, TServices> beginClientRequest(
      HttpRequest request, List<String> singletons, @Nullable String requiredGrantType)
      throws Exception {
    Form body = readForm(request);
    assertSingletonParameters(body, List.of("client_id", "client_secret"));
    assertSingletonParameters(body, singletons);
    AuthorizationServerContext<TServices> context = authorizationContext(request);
    AuthenticatedClient<TClient> client =
        ClientAuthentication.authenticateRequest(request, body, context.services().clientService());
    if (requiredGrantType != null
        && !client.client().grants().contains(GrantType.parse(requiredGrantType))) {
      throw OAuth2Exception.of(
          ErrorCode.Standard.UNAUTHORIZED_CLIENT,
          "client is not authorized to use the " + requiredGrantType + " grant type");
    }
    return new ClientRequest<>(context, body, client);
  }

  private TokenRequestBinding tokenRequestBinding(
      HttpRequest request, TClient client, AuthorizationServerContext<TServices> context)
      throws Exception {
    DpopVerifier verifier = dpop;
    if (verifier == null) {
      if (client.dpopBoundAccessTokens()) {
        throw OAuth2Exception.of(
            ErrorCode.Standard.SERVER_ERROR,
            "client requires DPoP but the server has no dpop option");
      }
      return TokenRequestBinding.NONE;
    }
    String url = resolvedEndpoints(context).get(AuthorizationServerEndpoint.TOKEN);
    if (url == null) {
      throw OAuth2Exception.of(
          ErrorCode.Standard.SERVER_ERROR, "DPoP needs a resolved token endpoint URL");
    }
    List<String> proofs = request.headers().all("DPoP");
    if (proofs.isEmpty()) {
      if (client.dpopBoundAccessTokens()) {
        throw OAuth2Exception.of(ErrorCode.Standard.INVALID_DPOP_PROOF, "DPoP proof required");
      }
      return TokenRequestBinding.NONE;
    }
    if (proofs.size() > 1) {
      throw OAuth2Exception.of(
          ErrorCode.Standard.INVALID_DPOP_PROOF, "only one DPoP proof is allowed");
    }
    DpopProof proof =
        verifier.verify(proofs.get(0), new DpopVerifier.Target("POST", url, null, null));
    return new TokenRequestBinding(new TokenConfirmation(proof.thumbprint()));
  }

  private void assertBound(
      IssuedToken<TClient, TUser> issued,
      TClient client,
      TokenRequestBinding binding,
      TServices services,
      String grantType)
      throws Exception {
    Token<TClient, TUser> token = issued.token();
    TokenConfirmation requested = binding.confirmation();
    String jkt = requested == null ? null : requested.jkt();
    TokenConfirmation confirmation = token.confirmation();
    if (confirmation == null) {
      if (jkt == null || !client.dpopBoundAccessTokens()) {
        return;
      }
      revokeUnbound(token, services);
      throw OAuth2Exception.of(
          ErrorCode.Standard.SERVER_ERROR, "grant did not bind the token to the DPoP key");
    }
    Token<TClient, TUser> stored = services.tokenService().getToken(token.accessToken().expose());
    boolean missing = stored == null;
    boolean refreshChanged = false;
    if (issued instanceof IssuedToken.WithRefresh<TClient, TUser> withRefresh
        && !withRefresh.refresh().refreshToken().isEmpty()) {
      RefreshToken<TClient, TUser> storedRefresh =
          services.tokenService().getRefreshToken(withRefresh.refresh().refreshToken().expose());
      TokenConfirmation refreshConfirmation =
          storedRefresh == null ? null : storedRefresh.token().confirmation();
      missing |= storedRefresh == null;
      refreshChanged =
          storedRefresh != null
              && (refreshConfirmation == null || !refreshConfirmation.jkt().equals(jkt));
    }
    TokenConfirmation storedConfirmation = stored == null ? null : stored.confirmation();
    boolean changed =
        !confirmation.jkt().equals(jkt)
            || (stored != null
                && (storedConfirmation == null || !storedConfirmation.jkt().equals(jkt)))
            || refreshChanged;
    if (missing || changed) {
      revokeUnbound(token, services);
      // Replay can revoke the committed pair while we are checking its DPoP binding.
      if (!changed
          && (grantType.equals(GrantType.Standard.AUTHORIZATION_CODE.value())
              || grantType.equals(GrantType.Standard.REFRESH_TOKEN.value())
              || grantType.equals(GrantType.Standard.TOKEN_EXCHANGE.value()))) {
        LOG.log(
            System.Logger.Level.WARNING,
            "[udibo-oauth2] a new DPoP-bound token was gone when read back: it was revoked, as a"
                + " replay does, or the token store lost it");
        throw OAuth2Exception.of(ErrorCode.Standard.INVALID_GRANT, "grant was revoked");
      }
      throw OAuth2Exception.of(
          ErrorCode.Standard.SERVER_ERROR, "token storage did not preserve the DPoP binding");
    }
  }

  private void revokeUnbound(Token<TClient, TUser> token, TServices services)
      throws InterruptedException {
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

  private void assertScopeSupported(
      @Nullable Scope scope, AuthorizationServerContext<TServices> context) {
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

  private void assertBodySize(HttpRequest request) {
    if (request.bodyLength() > maxBodyBytes) {
      throw OAuth2Exception.builder(ErrorCode.Standard.INVALID_REQUEST)
          .description("request body exceeds " + maxBodyBytes + " bytes")
          .status(413)
          .build();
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
  public Map<String, Object> metadata(AuthorizationServerContext<TServices> context) {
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
    if (dpop != null) {
      metadata.put(
          "dpop_signing_alg_values_supported", List.copyOf(DpopVerifier.SIGNING_ALGORITHMS));
    }
    SigningKeyProvider keys = signingKeys;
    if (keys != null) {
      String jwks = endpoints.get(AuthorizationServerEndpoint.JWKS);
      if (jwks != null) {
        metadata.put("jwks_uri", jwks);
      }
      String userinfo = endpoints.get(AuthorizationServerEndpoint.USERINFO);
      if (userinfo != null) {
        metadata.put("userinfo_endpoint", userinfo);
      }
      String endSessionUrl = endpoints.get(AuthorizationServerEndpoint.END_SESSION);
      if (endSessionUrl != null && endSession != null) {
        metadata.put("end_session_endpoint", endSessionUrl);
      }
      metadata.put(
          "id_token_signing_alg_values_supported",
          keys.signingAlgorithms().stream().map(SigningAlgorithm::value).toList());
      metadata.put("subject_types_supported", List.of("public"));
      List<String> acr = acrValuesSupported;
      if (hasCodeGrant && acr != null && !acr.isEmpty()) {
        metadata.put("acr_values_supported", acr);
      }
    }
    metadata
        .entrySet()
        .removeIf(entry ->
            !entry.getKey().equals("response_types_supported")
                && entry.getValue() instanceof List<?> values
                && values.isEmpty());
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
      return errorResponse(OAuth2Exception.from(e), HttpHeaders.EMPTY);
    }
  }

  /**
   * Handles an OpenID Connect discovery request ({@code GET /.well-known/openid-configuration}):
   * the {@link #metadata} with its OpenID members. 404 {@code not_found} when OIDC is off, so
   * relying parties fail fast instead of reading a document missing its required OIDC members.
   *
   * @param request the request
   * @return the metadata response, or the error response
   * @throws InterruptedException when the thread is interrupted
   */
  public HttpResponse handleOidcMetadataRequest(HttpRequest request) throws InterruptedException {
    if (signingKeys == null) {
      return oidcNotEnabled();
    }
    return handleMetadataRequest(request);
  }

  /**
   * Handles a JWKS request ({@code GET /jwks}): {@code {"keys": [...]}}, the public keys ID tokens
   * and JWT access tokens verify against, cacheable for five minutes. 404 {@code not_found} when
   * OIDC is off.
   *
   * @param request the request
   * @return the JWKS response, or the error response
   * @throws InterruptedException when the thread is interrupted
   */
  public HttpResponse handleJwksRequest(HttpRequest request) throws InterruptedException {
    SigningKeyProvider keys = signingKeys;
    if (keys == null) {
      return oidcNotEnabled();
    }
    try {
      return HttpResponse.of(
          200,
          HttpHeaders.of("Content-Type", JSON_MEDIA_TYPE, "Cache-Control", "public, max-age=300"),
          Json.write(Map.of("keys", keys.publicJwks())).getBytes(StandardCharsets.UTF_8));
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      return errorResponse(OAuth2Exception.from(e), HttpHeaders.EMPTY);
    }
  }

  /**
   * Handles an OpenID Connect UserInfo request ({@code GET} or {@code POST /userinfo}): validates
   * the bearer token, which must carry the {@code openid} scope and a user, and answers {@code sub}
   * plus the configured {@link Builder#userClaims}, with {@code act} for a delegated token.
   *
   * <p>Failures follow RFC 6750 §3.1, which OpenID Connect Core §5.3.3 defers to: a missing,
   * malformed or expired token is a 401 ({@code invalid_token}, left out of the challenge when no
   * credential was presented), while a valid token without the {@code openid} scope is a 403 {@code
   * insufficient_scope} whose challenge names {@code scope="openid"}.
   *
   * @param request the request
   * @return the claims response, or the error response
   * @throws InterruptedException when the thread is interrupted
   */
  public HttpResponse handleUserInfoRequest(HttpRequest request) throws InterruptedException {
    try {
      AuthorizationServerContext<TServices> context = authorizationContext(request);
      TServices services = context.services();
      ResourceServer.Builder<TClient, TUser> rsBuilder =
          ResourceServer.<TClient, TUser>builder(token -> services.tokenService().getToken(token))
              .realm(rawRealm)
              .clock(clock);
      DpopVerifier verifier = dpop;
      if (verifier != null) {
        String userinfoUrl = resolvedEndpoints(context).get(AuthorizationServerEndpoint.USERINFO);
        rsBuilder
            .dpop(verifier)
            .dpopUrl(ignored -> {
              if (userinfoUrl == null) {
                throw new IllegalStateException("DPoP needs a resolved UserInfo URL");
              }
              return userinfoUrl;
            });
      }
      ResourceServer<TClient, TUser> resourceServer = rsBuilder.build();
      Token<TClient, TUser> token = resourceServer.authenticate(request, Scope.of("openid"));
      TUser user = token.user();
      if (user == null) {
        throw OAuth2Exception.builder(ErrorCode.Standard.INVALID_TOKEN)
            .description("access token has no resource owner")
            .header(
                "WWW-Authenticate",
                resourceServer.challenge(
                    ErrorCode.Standard.INVALID_TOKEN, "access token has no resource owner", ""))
            .build();
      }
      Map<String, @Nullable Object> claims = new LinkedHashMap<>();
      UserClaims<TClient, TUser> extra = userClaims;
      if (extra != null) {
        extra
            .claims(user, token.scope(), token.client(), token.authenticationContext())
            .forEach((name, value) -> {
              if (value != null) {
                claims.put(name, value);
              }
            });
      }
      claims.put("sub", Client.subject(token.client(), user));
      claims.remove("act");
      ActorClaim actor = token.actor();
      if (actor != null) {
        claims.put("act", Claims.actorJson(actor));
      }
      return HttpResponse.of(
          200,
          HttpHeaders.of("Content-Type", JSON_MEDIA_TYPE, "Cache-Control", "no-store"),
          Json.write(claims).getBytes(StandardCharsets.UTF_8));
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      return errorResponse(OAuth2Exception.from(e), HttpHeaders.EMPTY);
    }
  }

  /**
   * Handles an OpenID Connect RP-Initiated Logout request ({@code GET} or {@code POST
   * /end_session}). The application's {@link Builder#endSession} handler ends the session; this
   * method identifies the relying party, authorizes the return trip and shapes the response. It
   * answers a bare 404 without a handler, and the metadata then leaves out {@code
   * end_session_endpoint}.
   *
   * <p>{@code post_logout_redirect_uri} is matched by exact string against the resolved client's
   * {@link Client#postLogoutRedirectUris()}: no patterns, no prefixes. When no client resolves or
   * the URI is not registered, the browser goes to the handler's fallback, or gets a 204. {@code
   * state} rides along only to an authorized URI.
   *
   * <p>{@code id_token_hint} is verified against the published key its header's {@code kid} names
   * (the current default key without one), its expiry ignored; its {@code iss} must be the
   * request's issuer and its {@code typ}, when present, {@code JWT}. When both {@code client_id}
   * and a verified hint are sent, {@code client_id} must be one of the hint's audiences, else the
   * request is a 400 {@code invalid_request} and the handler does not run. A {@code POST} body over
   * {@link #maxBodyBytes()} is a 413 {@code invalid_request}. The redirect and the 204 carry {@code
   * Cache-Control: no-store}.
   *
   * @param request the request
   * @return the redirect, the 204 or 404, or the error response
   * @throws InterruptedException when the thread is interrupted
   */
  public HttpResponse handleEndSessionRequest(HttpRequest request) throws InterruptedException {
    EndSessionHandler<TClient> handler = endSession;
    if (handler == null) {
      return HttpResponse.of(404, HttpHeaders.EMPTY, new byte[0]);
    }
    try {
      Form params;
      if (request.method().equals("POST")) {
        assertBodySize(request);
        params = Form.parse(request.body());
      } else {
        params = queryOf(request.uri());
      }
      java.util.concurrent.atomic.AtomicReference<AuthorizationServerContext<TServices>> context =
          new java.util.concurrent.atomic.AtomicReference<>();
      ContextSupplier<TServices> resolveContext =
          () -> {
            AuthorizationServerContext<TServices> resolved = context.get();
            if (resolved == null) {
              resolved = authorizationContext(request);
              context.set(resolved);
            }
            return resolved;
          };
      String idTokenHint = params.first("id_token_hint");
      IdTokenHint hint =
          idTokenHint == null || idTokenHint.isEmpty()
              ? null
              : readIdTokenHint(idTokenHint, resolveContext);
      String clientId = params.first("client_id");
      if (clientId != null
          && !clientId.isEmpty()
          && hint != null
          && !hint.audiences().isEmpty()
          && !hint.audiences().contains(clientId)) {
        throw invalidRequest("client_id does not match the audience of id_token_hint");
      }
      if (clientId == null && hint != null && !hint.audiences().isEmpty()) {
        clientId = hint.audiences().get(0);
      }
      TClient client = null;
      if (clientId != null && !clientId.isEmpty()) {
        TServices services = resolveContext.get().services();
        try {
          client = services.clientService().get(clientId);
        } catch (InterruptedException e) {
          throw e;
        } catch (Exception e) {
          client = null;
        }
      }
      EndSessionResult result =
          handler.endSession(
              new EndSessionContext<>(
                  request,
                  client,
                  hint == null ? null : hint.subject(),
                  params.first("logout_hint")));
      if (result == null) {
        result = EndSessionResult.NONE;
      }
      HttpHeaders.Builder headers =
          result.refused() ? HttpHeaders.builder() : result.headers().toBuilder();
      headers.remove("Location");
      headers.set("Cache-Control", "no-store");
      String target =
          result.refused()
              ? null
              : postLogoutRedirect(
                  client, params.first("post_logout_redirect_uri"), params.first("state"));
      if (target == null) {
        target = result.fallback();
      }
      if (target == null) {
        return HttpResponse.of(204, headers.build(), new byte[0]);
      }
      headers.set("Location", target);
      return HttpResponse.of(302, headers.build(), new byte[0]);
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      return errorResponse(OAuth2Exception.from(e), HttpHeaders.EMPTY);
    }
  }

  @FunctionalInterface
  private interface ContextSupplier<TServices> {
    AuthorizationServerContext<TServices> get() throws Exception;
  }

  private record IdTokenHint(@Nullable String subject, List<String> audiences) {}

  private @Nullable IdTokenHint readIdTokenHint(
      String idTokenHint, ContextSupplier<TServices> context) throws Exception {
    SigningKeyProvider keys = signingKeys;
    if (keys == null) {
      return null;
    }
    Map<String, @Nullable Object> header;
    try {
      int dot = idTokenHint.indexOf('.');
      header =
          Json.parseObject(
              com.udibo.oauth2.crypto.Crypto.base64urlDecode(
                  dot < 0 ? idTokenHint : idTokenHint.substring(0, dot)));
    } catch (IllegalArgumentException e) {
      return null;
    }
    Object typ = header.get("typ");
    if (header.containsKey("typ")
        && !(typ instanceof String text && text.toLowerCase(java.util.Locale.ROOT).equals("jwt"))) {
      return null;
    }
    Map<String, ? extends @Nullable Object> publicJwk = null;
    if (header.get("kid") instanceof String kid) {
      for (Map<String, Object> key : keys.publicJwks()) {
        if (kid.equals(key.get("kid"))) {
          publicJwk = key;
          break;
        }
      }
    } else {
      publicJwk = keys.signingKey(null).publicJwk();
    }
    if (publicJwk == null) {
      return null;
    }
    Map<String, @Nullable Object> payload =
        SigningKey.verifyJwt(idTokenHint, publicJwk, clock, true).orElse(null);
    if (payload == null) {
      return null;
    }
    String issuer;
    try {
      issuer = context.get().issuer();
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      issuer = null;
    }
    if (issuer == null || !issuer.equals(payload.get("iss"))) {
      return null;
    }
    Object aud = payload.get("aud");
    List<String> audiences = new ArrayList<>();
    if (aud instanceof String single) {
      audiences.add(single);
    } else if (aud instanceof List<?> list) {
      for (Object value : list) {
        if (value instanceof String text) {
          audiences.add(text);
        }
      }
    }
    return new IdTokenHint(
        payload.get("sub") instanceof String sub ? sub : null, List.copyOf(audiences));
  }

  private static @Nullable String postLogoutRedirect(
      @Nullable Client client, @Nullable String requested, @Nullable String state) {
    if (requested == null || requested.isEmpty() || client == null) {
      return null;
    }
    if (!client.postLogoutRedirectUris().contains(requested)) {
      return null;
    }
    if (state == null || state.isEmpty()) {
      return requested;
    }
    RedirectTarget target = new RedirectTarget();
    target.parse(requested);
    target.set("state", state);
    return target.location();
  }

  private static HttpResponse oidcNotEnabled() {
    return errorResponse(
        OAuth2Exception.of(ErrorCode.Standard.NOT_FOUND, "OIDC issuance is not enabled"),
        HttpHeaders.EMPTY);
  }

  // An error response from a client-authenticated endpoint: no-store cache headers, and the
  // RFC 6749 section 5.2 Basic challenge on a 401 when the request sent an Authorization header.
  private HttpResponse clientAuthErrorResponse(HttpRequest request, OAuth2Exception error) {
    HttpHeaders.Builder extra =
        HttpHeaders.builder().set("Cache-Control", "no-store").set("Pragma", "no-cache");
    if (error.status() == 401 && request.headers().first("authorization").isPresent()) {
      extra.set("WWW-Authenticate", "Basic realm=\"" + realm + "\"");
    }
    return errorResponse(error, extra.build());
  }

  private static HttpResponse errorResponse(OAuth2Exception error, HttpHeaders extra) {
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
    return HttpResponse.of(error.status(), headers.build(), error.toOAuth2JsonBytes());
  }

  @Override
  public String toString() {
    return "AuthorizationServer[grants=" + grants.keySet() + "]";
  }

  /**
   * Told when revoking a rotated-out refresh token revokes its family.
   *
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  @FunctionalInterface
  public interface RotatedOutRevocationHook<TClient extends Client, TUser extends User> {
    /**
     * Receives the event.
     *
     * @param event what was revoked
     * @throws Exception on failure; it is logged and never changes the answer
     */
    void onRevocation(RotatedOutRevocationEvent<TClient, TUser> event) throws Exception;
  }

  /**
   * Decides whether a client may introspect a token.
   *
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  @FunctionalInterface
  public interface IntrospectionPolicy<TClient extends Client, TUser extends User> {
    /**
     * Whether {@code client} may introspect {@code token}.
     *
     * @param client the authenticated, confidential client
     * @param token the access token, or a refresh token's record
     * @param tokenType the resolved kind, whatever the request's hint
     * @return whether it may
     * @throws Exception on failure, which fails the request closed
     */
    boolean canIntrospect(TClient client, Token<TClient, TUser> token, TokenTypeHint tokenType)
        throws Exception;
  }

  /**
   * Adds members to an active introspection response.
   *
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  @FunctionalInterface
  public interface IntrospectionClaims<TClient extends Client, TUser extends User> {
    /**
     * The extra members for {@code token}; {@code null} values are left out.
     *
     * @param token the token
     * @return the members
     * @throws Exception on failure
     */
    Map<String, ? extends @Nullable Object> claims(Token<TClient, TUser> token) throws Exception;
  }

  /**
   * Resolves the context of each request.
   *
   * @param <TServices> the services type
   */
  @FunctionalInterface
  public interface ContextResolver<TServices> {
    /**
     * Resolves the request's context.
     *
     * @param request the request
     * @return the context
     * @throws Exception when resolving fails; the endpoint answers {@code server_error} unless it
     *     is an {@link OAuth2Exception}
     */
    AuthorizationServerContext<TServices> resolve(HttpRequest request) throws Exception;
  }

  /**
   * Builds an {@link AuthorizationServer}. A builder is not thread-safe.
   *
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @param <TServices> the services type
   */
  public static final class Builder<
      TClient extends Client, TUser extends User, TServices extends GrantServices<TClient, TUser>> {
    private final ContextResolver<TServices> resolver;
    private final List<Grant<TClient, TUser, ? super TServices>> grants = new ArrayList<>();
    private @Nullable Object fixedServices;
    private Clock clock = Clock.systemUTC();
    private String realm = ResourceServer.DEFAULT_REALM;
    private @Nullable List<String> scopesSupported;
    private @Nullable List<String> claimsSupported;
    private String discoveryCacheControl = DEFAULT_DISCOVERY_CACHE_CONTROL;
    private int maxBodyBytes = DEFAULT_MAX_BODY_BYTES;
    private List<String> promptValuesSupported = DEFAULT_PROMPT_VALUES_SUPPORTED;
    private RedirectUris.@Nullable IsPublicSuffix isPublicSuffix;
    private @Nullable RotatedOutRevocationHook<TClient, TUser> onRotatedOutRevocation;
    private @Nullable IntrospectionPolicy<TClient, TUser> canIntrospectToken;
    private @Nullable IntrospectionClaims<TClient, TUser> introspectionClaims;
    private @Nullable SigningKeyProvider signingKeys;
    private int maxIdTokenBytes = DEFAULT_MAX_ID_TOKEN_BYTES;
    private boolean requireOidc;
    private @Nullable UserClaims<TClient, TUser> userClaims;
    private @Nullable List<String> acrValuesSupported;
    private @Nullable EndSessionHandler<TClient> endSession;
    private @Nullable DpopVerifier dpop;

    private Builder(ContextResolver<TServices> resolver) {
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
    public Builder<TClient, TUser, TServices> grant(
        Grant<TClient, TUser, ? super TServices> grant) {
      Objects.requireNonNull(grant, "grant");
      String grantType = grant.grantType();
      if (!GrantType.isValid(grantType)) {
        throw new IllegalArgumentException(
            "the grant type "
                + Json.write(grantType)
                + " is not a non-empty string of visible ASCII");
      }
      for (Grant<TClient, TUser, ? super TServices> other : grants) {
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
    public Builder<TClient, TUser, TServices> clock(Clock value) {
      this.clock = Objects.requireNonNull(value, "clock");
      return this;
    }

    /**
     * Sets the realm of the {@code WWW-Authenticate: Basic} challenge.
     *
     * @param value printable ASCII
     * @return this builder
     */
    public Builder<TClient, TUser, TServices> realm(String value) {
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
    public Builder<TClient, TUser, TServices> scopesSupported(List<String> value) {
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
    public Builder<TClient, TUser, TServices> claimsSupported(List<String> value) {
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
    public Builder<TClient, TUser, TServices> discoveryCacheControl(String value) {
      this.discoveryCacheControl = Objects.requireNonNull(value, "discoveryCacheControl");
      return this;
    }

    /**
     * Sets the largest form body an endpoint reads, {@value #DEFAULT_MAX_BODY_BYTES} by default.
     *
     * @param value the limit in bytes
     * @return this builder
     */
    public Builder<TClient, TUser, TServices> maxBodyBytes(int value) {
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
    public Builder<TClient, TUser, TServices> promptValuesSupported(List<String> value) {
      this.promptValuesSupported = List.copyOf(value);
      return this;
    }

    /**
     * Sets the Public Suffix List check that lets redirect URI patterns match; without one every
     * pattern registration is inert. Pass {@code PublicSuffixList::isPublicSuffix}.
     *
     * @param value the check
     * @return this builder
     */
    public Builder<TClient, TUser, TServices> isPublicSuffix(RedirectUris.IsPublicSuffix value) {
      this.isPublicSuffix = Objects.requireNonNull(value, "isPublicSuffix");
      return this;
    }

    /**
     * Sets the hook told when revoking a rotated-out refresh token revokes its family. A hook that
     * throws is logged by class name and never changes the answer.
     *
     * @param value the hook
     * @return this builder
     */
    public Builder<TClient, TUser, TServices> onRotatedOutRevocation(
        RotatedOutRevocationHook<TClient, TUser> value) {
      this.onRotatedOutRevocation = Objects.requireNonNull(value, "onRotatedOutRevocation");
      return this;
    }

    /**
     * Sets the policy deciding which resolved, unexpired tokens a client may introspect. A refusal
     * answers only {@code {"active":false}}; a failure fails the request closed. Without one, every
     * confidential client may introspect any token.
     *
     * @param value the policy
     * @return this builder
     */
    public Builder<TClient, TUser, TServices> canIntrospectToken(
        IntrospectionPolicy<TClient, TUser> value) {
      this.canIntrospectToken = Objects.requireNonNull(value, "canIntrospectToken");
      return this;
    }

    /**
     * Sets the extra members an active introspection response carries. The response's own members
     * win, {@code act} and {@code cnf} are never taken from it, and a token with no user never gets
     * {@code sub} or {@code username} from it.
     *
     * @param value the claims source
     * @return this builder
     */
    public Builder<TClient, TUser, TServices> introspectionClaims(
        IntrospectionClaims<TClient, TUser> value) {
      this.introspectionClaims = Objects.requireNonNull(value, "introspectionClaims");
      return this;
    }

    /**
     * Sets the OpenID Connect signing keys, which turns the OIDC surface on: the token endpoint
     * mints an {@code id_token} for user-bound grants with the {@code openid} scope, and the JWKS
     * endpoint and OpenID configuration go live. In multi-instance deployments load one persisted
     * key on every instance (see {@link SigningKey#fromJwk(Secret)}).
     *
     * @param value the signing keys
     * @return this builder
     */
    public Builder<TClient, TUser, TServices> signingKeys(SigningKeyProvider value) {
      this.signingKeys = Objects.requireNonNull(value, "signingKeys");
      return this;
    }

    /**
     * Sets the largest ID token, in bytes, the server issues. A larger token fails the token
     * request with {@code server_error} naming its size and algorithm; a refresh token response
     * leaves it out instead, so the client still receives its rotated refresh token. Defaults to
     * {@link #DEFAULT_MAX_ID_TOKEN_BYTES}.
     *
     * @param value the budget
     * @return this builder
     * @throws IllegalArgumentException when it is not positive
     */
    public Builder<TClient, TUser, TServices> maxIdTokenBytes(int value) {
      this.maxIdTokenBytes = TokenBudget.check(value, "maxIdTokenBytes");
      return this;
    }

    /**
     * Issues ID tokens of any size.
     *
     * @return this builder
     */
    public Builder<TClient, TUser, TServices> noMaxIdTokenBytes() {
      this.maxIdTokenBytes = 0;
      return this;
    }

    /**
     * Refuses to build a server that would run with OIDC off. Set it on any deployment that issues
     * ID tokens, so a rollout that dropped the key fails to start instead of answering 404 from the
     * OIDC surface. It asserts that a provider is set, not that it can produce a key.
     *
     * @param value whether OIDC is required
     * @return this builder
     */
    public Builder<TClient, TUser, TServices> requireOidc(boolean value) {
      this.requireOidc = value;
      return this;
    }

    /**
     * Sets the extra claims of a user's ID tokens, such as {@code name} or {@code email} when the
     * scope allows. The protocol claims ({@code sub}, {@code iss}, {@code aud}, {@code iat}, {@code
     * exp}, {@code nonce}, {@code auth_time}, {@code acr}, {@code act}) always come from the token.
     *
     * @param value the claims source
     * @return this builder
     */
    public Builder<TClient, TUser, TServices> userClaims(UserClaims<TClient, TUser> value) {
      this.userClaims = Objects.requireNonNull(value, "userClaims");
      return this;
    }

    /**
     * Sets the {@code acr_values_supported} the OpenID metadata advertises with an authorization
     * code grant.
     *
     * @param value the ACR values
     * @return this builder
     */
    public Builder<TClient, TUser, TServices> acrValuesSupported(List<String> value) {
      this.acrValuesSupported = List.copyOf(value);
      return this;
    }

    /**
     * Sets the handler that ends the application's session for an RP-Initiated Logout, which turns
     * the end-session endpoint on; without it the endpoint answers 404 and the OpenID metadata
     * leaves out {@code end_session_endpoint}.
     *
     * @param value the handler
     * @return this builder
     */
    public Builder<TClient, TUser, TServices> endSession(EndSessionHandler<TClient> value) {
      this.endSession = Objects.requireNonNull(value, "endSession");
      return this;
    }

    /**
     * Accepts DPoP proofs at the token endpoint (RFC 9449). A token request with a valid proof gets
     * tokens bound to the proof key: {@code token_type} is {@code DPoP}, the token's confirmation
     * is the key's thumbprint, and a public client's refresh token works only with a proof from the
     * same key. A client with {@link Client#dpopBoundAccessTokens()} is refused any request without
     * a proof. The proof's {@code htu} must name the context's token endpoint URL, never one built
     * from the request's {@code Host}. The UserInfo endpoint then accepts DPoP-bound tokens, with
     * proofs naming the context's UserInfo URL. Without it a {@code DPoP} header is ignored.
     *
     * @param value the verifier, with its replay store and nonce policy
     * @return this builder
     */
    public Builder<TClient, TUser, TServices> dpop(DpopVerifier value) {
      this.dpop = Objects.requireNonNull(value, "dpop");
      return this;
    }

    /**
     * Builds the server.
     *
     * @return the server
     * @throws IllegalArgumentException when the realm is not printable ASCII, {@code maxBodyBytes}
     *     is not positive, a prompt or ACR value is empty or has a character outside visible ASCII,
     *     {@code requireOidc} is set without signing keys, or the fixed context's services do not
     *     implement a grant's {@link Grant#servicesType()}
     */
    public AuthorizationServer<TClient, TUser, TServices> build() {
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
      List<String> acr = acrValuesSupported;
      if (acr != null) {
        for (String value : acr) {
          if (!GrantType.isValid(value)) {
            throw new IllegalArgumentException(
                "acrValuesSupported entries must be non-empty visible ASCII");
          }
        }
      }
      if (requireOidc && signingKeys == null) {
        throw new IllegalArgumentException(
            "requireOidc is set but no signingKeys provider was configured, so this server would"
                + " not issue ID tokens or serve /jwks: load the signing key (SigningKey.fromJwk)"
                + " and pass it as signingKeys, or unset requireOidc if this server is not an"
                + " OpenID provider");
      }
      Object services = fixedServices;
      if (services != null) {
        String missing = missingGrantService(grants, services);
        if (missing != null) {
          throw new IllegalArgumentException(missing);
        }
      }
      return new AuthorizationServer<>(this);
    }
  }
}
