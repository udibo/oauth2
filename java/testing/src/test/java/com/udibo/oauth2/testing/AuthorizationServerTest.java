package com.udibo.oauth2.testing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.AuthenticatedClient;
import com.udibo.oauth2.AuthorizationCodeGrant;
import com.udibo.oauth2.AuthorizationCodeGrantServices;
import com.udibo.oauth2.AuthorizationServer;
import com.udibo.oauth2.AuthorizationServerContext;
import com.udibo.oauth2.AuthorizationServerEndpoint;
import com.udibo.oauth2.BasicAuth;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.ClientAuthentication;
import com.udibo.oauth2.ClientCredentialsGrant;
import com.udibo.oauth2.DefaultTokenPolicy;
import com.udibo.oauth2.ErrorCode;
import com.udibo.oauth2.Grant;
import com.udibo.oauth2.GrantServices;
import com.udibo.oauth2.GrantType;
import com.udibo.oauth2.IssuedToken;
import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.Pkce;
import com.udibo.oauth2.RefreshToken;
import com.udibo.oauth2.RefreshTokenGrant;
import com.udibo.oauth2.RefreshTokenGrantServices;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.TokenConfirmation;
import com.udibo.oauth2.TokenGenerator;
import com.udibo.oauth2.TokenPolicy;
import com.udibo.oauth2.TokenRequest;
import com.udibo.oauth2.TokenRequestBinding;
import com.udibo.oauth2.User;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.internal.Json;
import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

class AuthorizationServerTest {
  record App(String id, Set<GrantType> grants, boolean dpopBoundAccessTokens) implements Client {
    App(String id, GrantType... grants) {
      this(id, Set.of(grants), false);
    }
  }

  record Person(String id) implements User {}

  /** Services for every grant the tests register. */
  record Services(
      MemoryClientService<App, Person> clientService,
      MemoryTokenStore<App, Person> tokenService,
      TokenPolicy<App, Person> tokenPolicy,
      TokenGenerator<App, Person> tokenGenerator,
      MemoryAuthorizationCodeService<App, Person> authorizationCodeService)
      implements AuthorizationCodeGrantServices<App, Person>,
          RefreshTokenGrantServices<App, Person> {}

  private static final String ISSUER = "https://as.test";
  private static final String EXTENSION = "urn:example:grant";
  private static final App CLIENT =
      new App(
          "client-1",
          GrantType.Standard.CLIENT_CREDENTIALS,
          GrantType.Standard.REFRESH_TOKEN,
          GrantType.parse(EXTENSION));
  private static final App LIMITED = new App("limited", GrantType.Standard.REFRESH_TOKEN);
  private static final App BOUND =
      new App("bound", Set.of(GrantType.Standard.CLIENT_CREDENTIALS), true);
  private static final Person USER = new Person("u1");

  private final ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));
  private final MemoryUserService<Person> users = MemoryUserService.create();
  private final MemoryClientService<App, Person> clients = MemoryClientService.create(users);
  private final MemoryAuthorizationCodeService<App, Person> codes =
      MemoryAuthorizationCodeService.create(clock, Duration.ofMinutes(10));
  private final MemoryTokenStore<App, Person> store = MemoryTokenStore.create(codes, clock);
  private final Services services =
      new Services(
          clients,
          store,
          DefaultTokenPolicy.<App, Person>builder().clock(clock).build(),
          TokenGenerator.opaque(),
          codes);
  private final AuthorizationServerContext<Services> context =
      AuthorizationServerContext.builder(services).issuer(ISSUER).build();

  AuthorizationServerTest() throws Exception {
    users.register(USER, "user1", Secret.of("pw"));
    clients.register(CLIENT, Secret.of("s3cret"), null);
    clients.register(LIMITED, Secret.of("s3cret"), null);
    clients.register(BOUND, Secret.of("s3cret"), null);
  }

  /** An extension grant answering a fixed token, optionally bound to a key it was not given. */
  static final class FixedGrant implements Grant<App, Person, GrantServices<App, Person>> {
    private final String grantType;
    private final @Nullable TokenConfirmation confirmation;
    private final @Nullable String issuedTokenType;
    private @Nullable String lastToken;

    FixedGrant(
        String grantType,
        @Nullable TokenConfirmation confirmation,
        @Nullable String issuedTokenType) {
      this.grantType = grantType;
      this.confirmation = confirmation;
      this.issuedTokenType = issuedTokenType;
    }

    @Override
    public String grantType() {
      return grantType;
    }

    @Override
    public boolean issuesIdToken() {
      return false;
    }

    @Override
    public @Nullable String issuedTokenType() {
      return issuedTokenType;
    }

    @Override
    public AuthenticatedClient<App> authenticateClient(
        TokenRequest request, GrantServices<App, Person> services) throws Exception {
      return ClientAuthentication.authenticateRequest(
          request.request(), request.body(), services.clientService());
    }

    @Override
    public IssuedToken<App, Person> token(
        TokenRequest request,
        GrantServices<App, Person> services,
        AuthenticatedClient<App> client,
        TokenRequestBinding binding)
        throws Exception {
      Token<App, Person> token =
          Token.<App, Person>builder(Secret.of("fixed-" + System.nanoTime()), client.client())
              .confirmation(confirmation)
              .build();
      lastToken = token.accessToken().expose();
      return new IssuedToken.Access<>(services.tokenService().save(token));
    }
  }

  private AuthorizationServer.Builder<App, Person, Services> builder() {
    return AuthorizationServer.<App, Person, Services>builder(context).clock(clock);
  }

  private AuthorizationServer<App, Person, Services> server() {
    return builder()
        .grant(new FixedGrant(EXTENSION, null, "urn:ietf:params:oauth:token-type:access_token"))
        .grant(RefreshTokenGrant.<App, Person>builder().clock(clock).build())
        .grant(ClientCredentialsGrant.<App, Person>builder().clock(clock).build())
        .build();
  }

  private static HttpRequest.Builder post(String body) {
    return HttpRequest.builder("POST", URI.create(ISSUER + "/token"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body);
  }

  private static HttpRequest basic(String clientId, String body) {
    return post(body).header("authorization", BasicAuth.encode(clientId, "s3cret")).build();
  }

  private static Map<String, @Nullable Object> json(HttpResponse response) {
    return Json.parseObject(response.body());
  }

  private static void assertError(
      HttpResponse response, int status, ErrorCode.Standard code, @Nullable String description) {
    assertEquals(status, response.status(), response.bodyText());
    Map<String, @Nullable Object> body = json(response);
    assertEquals(code.value(), body.get("error"));
    if (description != null) {
      assertEquals(description, body.get("error_description"));
    }
    assertEquals(
        OAuth2Exception.OAUTH2_MEDIA_TYPE, response.headers().first("content-type").orElseThrow());
  }

  private static void assertNoStore(HttpResponse response) {
    assertEquals("no-store", response.headers().first("cache-control").orElseThrow());
    assertEquals("no-cache", response.headers().first("pragma").orElseThrow());
  }

  @Test
  void issuesAClientCredentialsToken() throws Exception {
    HttpResponse response =
        server().handleTokenRequest(basic("client-1", "grant_type=client_credentials&scope=read"));
    assertEquals(200, response.status(), response.bodyText());
    assertNoStore(response);
    assertEquals(
        "application/json;charset=UTF-8", response.headers().first("content-type").orElseThrow());
    Map<String, @Nullable Object> body = json(response);
    assertEquals("Bearer", body.get("token_type"));
    assertEquals(3600L, ((Number) body.get("expires_in")).longValue());
    assertEquals("read", body.get("scope"));
    assertFalse(body.containsKey("refresh_token"));
    assertFalse(body.containsKey("issued_token_type"));
    String accessToken = (String) body.get("access_token");
    assertEquals(CLIENT, store.getToken(accessToken).client());
  }

  @Test
  void refreshesAndAnswersTheNewRefreshToken() throws Exception {
    RefreshToken<App, Person> saved =
        store.saveRefreshToken(
            RefreshToken.of(
                    Token.<App, Person>builder(Secret.of("at-1"), CLIENT)
                        .user(USER)
                        .scope(Scope.of("read"))
                        .accessTokenExpiresAt(clock.instant().plusSeconds(60))
                        .build(),
                    Secret.of("rt-1"))
                .withRefreshTokenExpiresAt(clock.instant().plus(Duration.ofDays(1)))
                .withFamily("family-1", clock.instant()));
    HttpResponse response =
        server()
            .handleTokenRequest(
                basic(
                    "client-1",
                    "grant_type=refresh_token&refresh_token=" + saved.refreshToken().expose()));
    assertEquals(200, response.status(), response.bodyText());
    Map<String, @Nullable Object> body = json(response);
    assertTrue(body.containsKey("refresh_token"));
    assertEquals("read", body.get("scope"));
  }

  @Test
  void answersTheExtensionGrantsIssuedTokenType() throws Exception {
    HttpResponse response =
        server().handleTokenRequest(basic("client-1", "grant_type=" + EXTENSION));
    assertEquals(200, response.status(), response.bodyText());
    Map<String, @Nullable Object> body = json(response);
    assertEquals("urn:ietf:params:oauth:token-type:access_token", body.get("issued_token_type"));
    assertFalse(body.containsKey("expires_in"));
    assertFalse(body.containsKey("scope"));
  }

  @Test
  void tokenResponseLeavesOutAnEmptyRefreshToken() {
    Token<App, Person> token =
        Token.<App, Person>builder(Secret.of("at"), CLIENT)
            .confirmation(new TokenConfirmation("jkt"))
            .build();
    Map<String, Object> body =
        server()
            .tokenResponse(
                new IssuedToken.WithRefresh<>(RefreshToken.of(token, Secret.of(""))), null);
    assertEquals("DPoP", body.get("token_type"));
    assertFalse(body.containsKey("refresh_token"));
  }

  @Test
  void refusesMalformedRequests() throws Exception {
    AuthorizationServer<App, Person, Services> server = server();
    HttpResponse get =
        server.handleTokenRequest(
            HttpRequest.builder("GET", URI.create(ISSUER + "/token")).build());
    assertError(get, 400, ErrorCode.Standard.INVALID_REQUEST, "method must be POST");
    assertNoStore(get);

    HttpRequest json =
        HttpRequest.builder("POST", URI.create(ISSUER + "/token"))
            .header("content-type", "application/json")
            .body("{}")
            .build();
    assertError(
        server.handleTokenRequest(json),
        400,
        ErrorCode.Standard.INVALID_REQUEST,
        "content-type header must be application/x-www-form-urlencoded");
    assertError(
        server.handleTokenRequest(
            HttpRequest.builder("POST", URI.create(ISSUER + "/token")).body("a=b").build()),
        400,
        ErrorCode.Standard.INVALID_REQUEST,
        null);

    assertError(
        server.handleTokenRequest(basic("client-1", "scope=read")),
        400,
        ErrorCode.Standard.INVALID_REQUEST,
        "grant_type parameter required");
    assertError(
        server.handleTokenRequest(basic("client-1", "grant_type=password")),
        400,
        ErrorCode.Standard.UNSUPPORTED_GRANT_TYPE,
        "invalid grant_type");
    assertError(
        server.handleTokenRequest(
            basic("client-1", "grant_type=client_credentials&client_id=a&client_id=b")),
        400,
        ErrorCode.Standard.INVALID_REQUEST,
        "client_id parameter must not be repeated");
    assertError(
        server.handleTokenRequest(
            basic("client-1", "grant_type=client_credentials&grant_type=client_credentials")),
        400,
        ErrorCode.Standard.INVALID_REQUEST,
        "grant_type parameter must not be repeated");
    assertError(
        server.handleTokenRequest(
            basic("client-1", "grant_type=client_credentials&scope=a&scope=b")),
        400,
        ErrorCode.Standard.INVALID_REQUEST,
        "scope parameter must not be repeated");
    // An unregistered grant's parameters are not singletons.
    assertError(
        server.handleTokenRequest(basic("client-1", "grant_type=password&scope=a&scope=b")),
        400,
        ErrorCode.Standard.UNSUPPORTED_GRANT_TYPE,
        null);
  }

  @Test
  void refusesAnOversizedBodyWith413BeforeResolving() throws Exception {
    AtomicInteger resolved = new AtomicInteger();
    AuthorizationServer<App, Person, Services> server =
        AuthorizationServer.<App, Person, Services>builder(
                request -> {
                  resolved.incrementAndGet();
                  return context;
                })
            .grant(ClientCredentialsGrant.<App, Person>builder().build())
            .maxBodyBytes(10)
            .build();
    assertEquals(10, server.maxBodyBytes());
    HttpResponse response =
        server.handleTokenRequest(basic("client-1", "grant_type=client_credentials"));
    assertError(response, 413, ErrorCode.Standard.INVALID_REQUEST, "request body exceeds 10 bytes");
    assertNoStore(response);
    assertEquals(0, resolved.get());
  }

  @Test
  void refusesClientsOutsideTheirGrantsAndBadCredentials() throws Exception {
    AuthorizationServer<App, Person, Services> server = server();
    assertError(
        server.handleTokenRequest(basic("limited", "grant_type=client_credentials")),
        400,
        ErrorCode.Standard.UNAUTHORIZED_CLIENT,
        "client is not authorized to use the client_credentials grant type");

    HttpResponse wrongBasic =
        server.handleTokenRequest(
            post("grant_type=client_credentials")
                .header("authorization", BasicAuth.encode("client-1", "nope"))
                .build());
    assertError(wrongBasic, 401, ErrorCode.Standard.INVALID_CLIENT, null);
    assertEquals(
        "Basic realm=\"Service\"", wrongBasic.headers().first("www-authenticate").orElseThrow());
    assertNoStore(wrongBasic);

    HttpResponse wrongPost =
        server.handleTokenRequest(
            post("grant_type=client_credentials&client_id=client-1&client_secret=nope").build());
    assertError(wrongPost, 401, ErrorCode.Standard.INVALID_CLIENT, null);
    assertTrue(wrongPost.headers().first("www-authenticate").isEmpty());

    HttpResponse realm =
        builder()
            .grant(ClientCredentialsGrant.<App, Person>builder().build())
            .realm("a \"b\" \\c")
            .build()
            .handleTokenRequest(
                post("grant_type=client_credentials")
                    .header("authorization", BasicAuth.encode("client-1", "nope"))
                    .build());
    assertEquals(
        "Basic realm=\"a \\\"b\\\" \\\\c\"",
        realm.headers().first("www-authenticate").orElseThrow());
  }

  @Test
  void holdsScopesToTheSupportedVocabulary() throws Exception {
    AuthorizationServer<App, Person, Services> server =
        builder()
            .grant(ClientCredentialsGrant.<App, Person>builder().clock(clock).build())
            .scopesSupported(List.of("read"))
            .build();
    assertEquals(
        200,
        server
            .handleTokenRequest(basic("client-1", "grant_type=client_credentials&scope=read"))
            .status());
    assertEquals(
        200,
        server.handleTokenRequest(basic("client-1", "grant_type=client_credentials")).status());
    assertError(
        server.handleTokenRequest(basic("client-1", "grant_type=client_credentials&scope=write")),
        400,
        ErrorCode.Standard.INVALID_SCOPE,
        "unsupported scope: write");

    AuthorizationServerContext<Services> narrow =
        AuthorizationServerContext.builder(services).scopesSupported(List.of()).build();
    AuthorizationServer<App, Person, Services> perRequest =
        AuthorizationServer.<App, Person, Services>builder(narrow)
            .grant(ClientCredentialsGrant.<App, Person>builder().build())
            .scopesSupported(List.of("read"))
            .build();
    assertError(
        perRequest.handleTokenRequest(
            basic("client-1", "grant_type=client_credentials&scope=read")),
        400,
        ErrorCode.Standard.INVALID_SCOPE,
        null);
  }

  @Test
  void refusesDpopUntilTheServerVerifiesProofs() throws Exception {
    HttpResponse response =
        server().handleTokenRequest(basic("bound", "grant_type=client_credentials"));
    assertError(response, 500, ErrorCode.Standard.SERVER_ERROR, null);
    assertNoStore(response);
  }

  @Test
  void revokesATokenBoundToAKeyTheRequestDidNotProve() throws Exception {
    FixedGrant grant = new FixedGrant(EXTENSION, new TokenConfirmation("jkt"), null);
    AuthorizationServer<App, Person, Services> server = builder().grant(grant).build();
    HttpResponse response = server.handleTokenRequest(basic("client-1", "grant_type=" + EXTENSION));
    assertError(response, 500, ErrorCode.Standard.SERVER_ERROR, null);
    String issued = grant.lastToken;
    assertTrue(issued != null);
    assertNull(store.getToken(issued));
  }

  @Test
  void answersAResolverFailureAsServerErrorAndPropagatesInterrupts() throws Exception {
    AuthorizationServer<App, Person, Services> failing =
        AuthorizationServer.<App, Person, Services>builder(
                request -> {
                  throw new IllegalStateException("database down");
                })
            .grant(ClientCredentialsGrant.<App, Person>builder().build())
            .build();
    assertError(
        failing.handleTokenRequest(basic("client-1", "grant_type=client_credentials")),
        500,
        ErrorCode.Standard.SERVER_ERROR,
        null);
    assertError(
        failing.handleMetadataRequest(HttpRequest.get(URI.create(ISSUER))),
        500,
        ErrorCode.Standard.SERVER_ERROR,
        null);

    AuthorizationServer<App, Person, Services> interrupted =
        AuthorizationServer.<App, Person, Services>builder(
                request -> {
                  throw new InterruptedException();
                })
            .build();
    assertThrows(
        InterruptedException.class,
        () -> interrupted.handleTokenRequest(basic("client-1", "grant_type=client_credentials")));
    assertThrows(
        InterruptedException.class,
        () -> interrupted.handleMetadataRequest(HttpRequest.get(URI.create(ISSUER))));
    AuthorizationServer<App, Person, Services> nullResolver =
        AuthorizationServer.<App, Person, Services>builder(request -> null).build();
    assertThrows(
        NullPointerException.class,
        () -> nullResolver.authorizationContext(HttpRequest.get(URI.create(ISSUER))));
  }

  @Test
  void ordersGrantsAndRefusesBadRegistrations() {
    AuthorizationServer<App, Person, Services> server = server();
    assertEquals(
        List.of("refresh_token", "client_credentials", EXTENSION),
        server.grants().stream().map(Grant::grantType).toList());
    assertTrue(server.grant("client_credentials").isPresent());
    assertTrue(server.grant("password").isEmpty());
    assertTrue(server.toString().contains("client_credentials"));

    assertThrows(
        IllegalArgumentException.class,
        () ->
            builder()
                .grant(ClientCredentialsGrant.<App, Person>builder().build())
                .grant(ClientCredentialsGrant.<App, Person>builder().build()));
    assertThrows(
        IllegalArgumentException.class,
        () -> builder().grant(new FixedGrant("bad type", null, null)));
    assertThrows(IllegalArgumentException.class, () -> builder().realm("é").build());
    assertThrows(IllegalArgumentException.class, () -> builder().maxBodyBytes(0).build());
    assertThrows(
        IllegalArgumentException.class,
        () -> builder().promptValuesSupported(List.of("select account")).build());
  }

  private AuthorizationCodeGrant<App, Person> codeGrant() {
    return AuthorizationCodeGrant.<App, Person>builder().clock(clock).build();
  }

  @Test
  void servesMetadataWithTheAuthorizationCodeGrant() throws Exception {
    AuthorizationServer<App, Person, Services> server =
        builder()
            .grant(ClientCredentialsGrant.<App, Person>builder().build())
            .grant(codeGrant())
            .scopesSupported(List.of("read", "write"))
            .claimsSupported(List.of("sub"))
            .discoveryCacheControl("public, max-age=60")
            .build();
    HttpResponse response =
        server.handleMetadataRequest(
            HttpRequest.get(URI.create(ISSUER + "/.well-known/oauth-authorization-server")));
    assertEquals(200, response.status(), response.bodyText());
    assertEquals("public, max-age=60", response.headers().first("cache-control").orElseThrow());
    Map<String, Object> expected = new java.util.LinkedHashMap<>();
    expected.put("issuer", ISSUER);
    expected.put("authorization_endpoint", ISSUER + "/authorize");
    expected.put("token_endpoint", ISSUER + "/token");
    expected.put("revocation_endpoint", ISSUER + "/revoke");
    expected.put("introspection_endpoint", ISSUER + "/introspect");
    expected.put("grant_types_supported", List.of("authorization_code", "client_credentials"));
    expected.put(
        "token_endpoint_auth_methods_supported",
        List.of("client_secret_basic", "client_secret_post", "none"));
    expected.put("code_challenge_methods_supported", List.of(Pkce.S256));
    expected.put("response_types_supported", List.of("code"));
    expected.put("authorization_response_iss_parameter_supported", true);
    expected.put("prompt_values_supported", List.of("none", "login", "consent"));
    expected.put("request_parameter_supported", false);
    expected.put("request_uri_parameter_supported", false);
    expected.put("scopes_supported", List.of("read", "write"));
    expected.put("claims_supported", List.of("sub"));
    assertEquals(expected, json(response));
    assertEquals(
        List.copyOf(expected.keySet()), List.copyOf(json(response).keySet()), "member order");
  }

  @Test
  void servesMetadataWithoutTheCodeGrantAndWithOverrides() throws Exception {
    AuthorizationServerContext<Services> overridden =
        AuthorizationServerContext.builder(services)
            .issuer(ISSUER)
            .endpoint(AuthorizationServerEndpoint.TOKEN, "https://tokens.test/t")
            .endpoint(AuthorizationServerEndpoint.DEVICE_AUTHORIZATION, "https://as.test/device")
            .scopesSupported(List.of())
            .claimsSupported(List.of())
            .verificationUri("https://as.test/verify")
            .build();
    AuthorizationServer<App, Person, Services> server =
        AuthorizationServer.<App, Person, Services>builder(overridden)
            .grant(ClientCredentialsGrant.<App, Person>builder().build())
            .scopesSupported(List.of("read"))
            .claimsSupported(List.of("sub"))
            .build();
    Map<String, Object> metadata = server.metadata(overridden);
    assertEquals("https://tokens.test/t", metadata.get("token_endpoint"));
    assertEquals("https://as.test/device", metadata.get("device_authorization_endpoint"));
    assertEquals(List.of(), metadata.get("response_types_supported"));
    assertEquals(List.of(), metadata.get("scopes_supported"));
    assertEquals(List.of(), metadata.get("claims_supported"));
    assertFalse(metadata.containsKey("code_challenge_methods_supported"));
    assertFalse(metadata.containsKey("prompt_values_supported"));
    assertFalse(metadata.containsKey("jwks_uri"));
    assertEquals("https://as.test/verify", overridden.verificationUri());

    Map<AuthorizationServerEndpoint, String> endpoints =
        server.resolveEndpoints(HttpRequest.get(URI.create(ISSUER)));
    assertEquals(ISSUER + "/jwks", endpoints.get(AuthorizationServerEndpoint.JWKS));
    assertFalse(endpoints.containsKey(AuthorizationServerEndpoint.METADATA));

    // Without the device grant or an override, the device endpoint is not advertised.
    Map<String, Object> plain = server().metadata(context);
    assertFalse(plain.containsKey("device_authorization_endpoint"));
    assertFalse(plain.containsKey("scopes_supported"));
    assertFalse(plain.containsKey("claims_supported"));
  }

  @Test
  void refusesMetadataWithoutAnIssuer() throws Exception {
    AuthorizationServerContext<Services> noIssuer =
        AuthorizationServerContext.builder(services).build();
    AuthorizationServer<App, Person, Services> server =
        AuthorizationServer.<App, Person, Services>builder(noIssuer).build();
    HttpResponse response = server.handleMetadataRequest(HttpRequest.get(URI.create(ISSUER)));
    assertError(response, 500, ErrorCode.Standard.SERVER_ERROR, null);
    assertTrue(response.headers().first("cache-control").isEmpty());
    assertNull(noIssuer.endpoint(AuthorizationServerEndpoint.TOKEN));
    assertTrue(server.resolveEndpoints(HttpRequest.get(URI.create(ISSUER))).isEmpty());
  }

  @Test
  void describesItsEndpoints() {
    assertEquals("/token", AuthorizationServerEndpoint.TOKEN.path());
    assertEquals(List.of("POST"), AuthorizationServerEndpoint.TOKEN.methods());
    assertEquals("token_endpoint", AuthorizationServerEndpoint.TOKEN.metadataName());
    assertFalse(AuthorizationServerEndpoint.TOKEN.oidc());
    assertTrue(AuthorizationServerEndpoint.USERINFO.oidc());
    assertNull(AuthorizationServerEndpoint.OIDC_METADATA.metadataName());
    assertFalse(AuthorizationServerEndpoint.METADATA.advertised());
    assertEquals(
        "/.well-known/oauth-authorization-server", AuthorizationServerEndpoint.METADATA.path());
    assertSame(services, context.services());
  }

  @Test
  @SuppressWarnings({"unchecked", "rawtypes"})
  void checksEachGrantsServicesWhereTheCompilerCannot() throws Exception {
    GrantServices<App, Person> plain =
        GrantServices.of(clients, store, services.tokenPolicy(), services.tokenGenerator());
    AuthorizationServer.Builder raw =
        AuthorizationServer.builder(
            AuthorizationServerContext.builder(plain).issuer(ISSUER).build());
    raw.grant(RefreshTokenGrant.<App, Person>builder().build());
    IllegalArgumentException refused = assertThrows(IllegalArgumentException.class, raw::build);
    assertTrue(refused.getMessage().contains("refresh_token"), refused.getMessage());

    AuthorizationServer.Builder resolved =
        AuthorizationServer.builder(
            (AuthorizationServer.ContextResolver)
                request -> AuthorizationServerContext.builder(plain).issuer(ISSUER).build());
    resolved.grant(AuthorizationCodeGrant.<App, Person>builder().build());
    AuthorizationServer server = resolved.build();
    HttpResponse response = server.handleMetadataRequest(HttpRequest.get(URI.create(ISSUER)));
    assertError(response, 500, ErrorCode.Standard.SERVER_ERROR, null);
    OAuth2Exception error =
        assertThrows(
            OAuth2Exception.class,
            () -> server.authorizationContext(HttpRequest.get(URI.create(ISSUER))));
    assertTrue(error.getMessage().contains("AuthorizationCodeGrantServices"), error.getMessage());
    assertEquals(GrantServices.class, new FixedGrant(EXTENSION, null, null).servicesType());
  }
}
