package com.udibo.oauth2.testing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.ActorClaim;
import com.udibo.oauth2.AuthenticationContext;
import com.udibo.oauth2.AuthenticationRequest;
import com.udibo.oauth2.AuthorizationCode;
import com.udibo.oauth2.AuthorizationCodeGrant;
import com.udibo.oauth2.AuthorizationCodeGrantServices;
import com.udibo.oauth2.AuthorizationServer;
import com.udibo.oauth2.AuthorizationServerContext;
import com.udibo.oauth2.AuthorizeAuthenticationRequest;
import com.udibo.oauth2.BasicAuth;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.ClientCredentialsGrant;
import com.udibo.oauth2.ConsentDecision;
import com.udibo.oauth2.ConsentHandler;
import com.udibo.oauth2.DefaultTokenPolicy;
import com.udibo.oauth2.ErrorCode;
import com.udibo.oauth2.Form;
import com.udibo.oauth2.GrantType;
import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.Pkce;
import com.udibo.oauth2.PublicSuffixList;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.TokenGenerator;
import com.udibo.oauth2.TokenPolicy;
import com.udibo.oauth2.User;
import com.udibo.oauth2.UserAuthentication;
import com.udibo.oauth2.UserAuthenticator;
import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.internal.Json;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

class AuthorizeEndpointTest {
  record App(String id, Set<GrantType> grants, List<String> redirectUris) implements Client {}

  record Person(String id) implements User {}

  record Services(
      MemoryClientService<App, Person> clientService,
      MemoryTokenStore<App, Person> tokenService,
      TokenPolicy<App, Person> tokenPolicy,
      TokenGenerator<App, Person> tokenGenerator,
      MemoryAuthorizationCodeService<App, Person> authorizationCodeService)
      implements AuthorizationCodeGrantServices<App, Person> {}

  private static final String ISSUER = "https://as.test";
  private static final String CALLBACK = "https://app.test/cb";
  private static final Set<GrantType> CODE = Set.of(GrantType.Standard.AUTHORIZATION_CODE);
  private static final App CLIENT = new App("client-1", CODE, List.of(CALLBACK));
  private static final App MULTI =
      new App("multi", CODE, List.of(CALLBACK, "https://app.test/other"));
  private static final App QUERY = new App("query", CODE, List.of("https://app.test/cb?x=1#f"));
  private static final App DUPLICATE =
      new App("duplicate", CODE, List.of("https://app.test/cb?state=a&x=1&state=b"));
  private static final App PATTERN = new App("pattern", CODE, List.of("https://*.app.test/cb"));
  private static final App NO_REDIRECTS = new App("none", CODE, List.of());
  private static final App NO_GRANT =
      new App("cc", Set.of(GrantType.Standard.CLIENT_CREDENTIALS), List.of(CALLBACK));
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
  private final Secret verifier = Pkce.generateCodeVerifier();
  private final String challenge = Pkce.codeChallenge(verifier);
  private final List<AuthenticationRequest> consents = new ArrayList<>();
  private final AtomicReference<@Nullable AuthorizeAuthenticationRequest<App>> seen =
      new AtomicReference<>();

  AuthorizeEndpointTest() throws Exception {
    users.register(USER, "user1", Secret.of("pw"));
    for (App app : List.of(CLIENT, MULTI, QUERY, DUPLICATE, PATTERN, NO_REDIRECTS, NO_GRANT)) {
      clients.register(app, Secret.of("s3cret"), null);
    }
  }

  private AuthorizationServer.Builder<App, Person, Services> builder(
      AuthorizationCodeGrant<App, Person> grant) {
    return AuthorizationServer.<App, Person, Services>builder(context).clock(clock).grant(grant);
  }

  private AuthorizationServer<App, Person, Services> server() {
    return builder(AuthorizationCodeGrant.<App, Person>builder().clock(clock).build()).build();
  }

  private UserAuthenticator<App, Person> signedIn(UserAuthentication<Person> outcome) {
    return (request, authentication) -> {
      seen.set(authentication);
      return outcome;
    };
  }

  private final UserAuthenticator<App, Person> alice =
      signedIn(UserAuthentication.SignedIn.of(USER));

  private ConsentHandler<App, Person> consent(ConsentDecision decision) {
    return (client, scope, user, authentication) -> {
      consents.add(authentication);
      return decision;
    };
  }

  private String query(String... pairs) {
    StringBuilder out = new StringBuilder();
    for (int i = 0; i < pairs.length; i += 2) {
      if (!out.isEmpty()) {
        out.append('&');
      }
      out.append(pairs[i])
          .append('=')
          .append(URLEncoder.encode(pairs[i + 1], StandardCharsets.UTF_8));
    }
    return out.toString();
  }

  private String valid(String... more) {
    List<String> pairs =
        new ArrayList<>(
            List.of(
                "response_type", "code",
                "client_id", "client-1",
                "state", "st",
                "scope", "read",
                "code_challenge", challenge,
                "code_challenge_method", "S256"));
    for (int i = 0; i < more.length; i += 2) {
      int at = more[i].equals("scope") ? pairs.indexOf("scope") : -1;
      if (at >= 0) {
        pairs.set(at + 1, more[i + 1]);
      } else {
        pairs.add(more[i]);
        pairs.add(more[i + 1]);
      }
    }
    return query(pairs.toArray(String[]::new));
  }

  private static HttpRequest get(String query) {
    return HttpRequest.get(URI.create(ISSUER + "/authorize?" + query));
  }

  private static Map<String, String> redirectParams(HttpResponse response) {
    assertEquals(302, response.status(), response.bodyText());
    assertEquals("no-store", response.headers().first("cache-control").orElseThrow());
    String location = response.headers().first("location").orElseThrow();
    Map<String, String> out = new java.util.LinkedHashMap<>();
    Form.parse(URI.create(location).getRawQuery())
        .pairs()
        .forEach(e -> out.put(e.getKey(), e.getValue()));
    return out;
  }

  private static void assertRedirectError(HttpResponse response, ErrorCode.Standard code) {
    Map<String, String> params = redirectParams(response);
    assertEquals(code.value(), params.get("error"), params.toString());
    assertNotNull(params.get("error_description"));
    assertEquals(ISSUER, params.get("iss"));
  }

  private static void assertJsonError(HttpResponse response, int status, ErrorCode.Standard code) {
    assertEquals(status, response.status(), response.bodyText());
    assertEquals(code.value(), Json.parseObject(response.body()).get("error"));
  }

  @Test
  void issuesACodeTheTokenEndpointExchanges() throws Exception {
    AuthorizationServer<App, Person, Services> server = server();
    HttpResponse response =
        server.handleAuthorizeRequest(
            get(valid("redirect_uri", CALLBACK, "nonce", "n")), alice, null);
    Map<String, String> params = redirectParams(response);
    assertTrue(response.headers().first("location").orElseThrow().startsWith(CALLBACK + "?"));
    assertEquals("st", params.get("state"));
    assertEquals(ISSUER, params.get("iss"));
    String code = params.get("code");
    AuthorizationCode<App, Person> saved = codes.get(code);
    assertNotNull(saved);
    assertEquals(Scope.of("read"), saved.scope());
    assertEquals("n", saved.nonce());
    AuthorizeAuthenticationRequest<App> authentication = seen.get();
    assertNotNull(authentication);
    assertEquals(CLIENT, authentication.client());
    assertEquals(CALLBACK, authentication.redirectUri());
    assertEquals(Scope.of("read"), authentication.requestedScope());

    HttpResponse token =
        server.handleTokenRequest(
            HttpRequest.builder("POST", URI.create(ISSUER + "/token"))
                .header("content-type", "application/x-www-form-urlencoded")
                .header("authorization", BasicAuth.encode("client-1", "s3cret"))
                .body(
                    query(
                        "grant_type",
                        "authorization_code",
                        "code",
                        code,
                        "redirect_uri",
                        CALLBACK,
                        "code_verifier",
                        verifier.expose()))
                .build());
    assertEquals(200, token.status(), token.bodyText());
    assertEquals("read", Json.parseObject(token.body()).get("scope"));
  }

  @Test
  void handlesAPostAsItsGetForm() throws Exception {
    AuthorizationServer<App, Person, Services> server = server();
    HttpRequest post =
        HttpRequest.builder("POST", URI.create(ISSUER + "/authorize"))
            .header("content-type", "application/x-www-form-urlencoded; charset=UTF-8")
            .header("x-kept", "1")
            .body(valid())
            .build();
    HttpRequest asGet = server.authorizeRequestAsGet(post);
    assertEquals("GET", asGet.method());
    assertEquals(0, asGet.bodyLength());
    assertTrue(asGet.headers().first("content-type").isEmpty());
    assertEquals("1", asGet.headers().first("x-kept").orElseThrow());
    assertEquals("client-1", Form.parse(asGet.uri().getRawQuery()).first("client_id"));
    assertTrue(
        redirectParams(server.handleAuthorizeRequest(post, alice, null)).containsKey("code"));

    HttpRequest withQuery =
        HttpRequest.builder("POST", URI.create(ISSUER + "/authorize?" + valid())).build();
    assertSame(withQuery, server.authorizeRequestAsGet(withQuery));
    HttpRequest plainGet = get(valid());
    assertSame(plainGet, server.authorizeRequestAsGet(plainGet));

    HttpRequest json =
        HttpRequest.builder("POST", URI.create(ISSUER + "/authorize"))
            .header("content-type", "application/json")
            .body("{}")
            .build();
    assertJsonError(
        server.handleAuthorizeRequest(json, alice, null), 400, ErrorCode.Standard.INVALID_REQUEST);
    HttpRequest big =
        HttpRequest.builder("POST", URI.create(ISSUER + "/authorize"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body("x=" + "a".repeat(70000))
            .build();
    assertJsonError(
        server.handleAuthorizeRequest(big, alice, null), 413, ErrorCode.Standard.INVALID_REQUEST);
    OAuth2Exception tooLarge =
        assertThrows(OAuth2Exception.class, () -> server.authorizeRequestAsGet(big));
    assertEquals(413, tooLarge.status());
  }

  @Test
  void answersFailuresBeforeTheRedirectIsVerifiedFromTheEndpoint() throws Exception {
    AuthorizationServer<App, Person, Services> server = server();
    assertJsonError(
        server.handleAuthorizeRequest(get(query("response_type", "code")), alice, null),
        400,
        ErrorCode.Standard.INVALID_REQUEST);
    assertJsonError(
        server.handleAuthorizeRequest(get(query("client_id", "ghost", "state", "s")), alice, null),
        401,
        ErrorCode.Standard.INVALID_CLIENT);
    assertJsonError(
        server.handleAuthorizeRequest(get(query("client_id", "cc", "state", "s")), alice, null),
        400,
        ErrorCode.Standard.UNAUTHORIZED_CLIENT);
    assertJsonError(
        server.handleAuthorizeRequest(get(query("client_id", "none", "state", "s")), alice, null),
        400,
        ErrorCode.Standard.UNAUTHORIZED_CLIENT);
    assertJsonError(
        server.handleAuthorizeRequest(
            get(query("client_id", "client-1", "redirect_uri", "https://evil.test/cb")),
            alice,
            null),
        400,
        ErrorCode.Standard.UNAUTHORIZED_CLIENT);
    assertJsonError(
        server.handleAuthorizeRequest(get(query("client_id", "multi")), alice, null),
        400,
        ErrorCode.Standard.INVALID_REQUEST);
    assertJsonError(
        server.handleAuthorizeRequest(get(query("client_id", "pattern")), alice, null),
        400,
        ErrorCode.Standard.INVALID_REQUEST);
    assertJsonError(
        server.handleAuthorizeRequest(get(valid("state", "again")), alice, null),
        400,
        ErrorCode.Standard.INVALID_REQUEST);

    AuthorizationServer<App, Person, Services> noCodeGrant =
        AuthorizationServer.<App, Person, Services>builder(context)
            .grant(ClientCredentialsGrant.<App, Person>builder().build())
            .build();
    assertJsonError(
        noCodeGrant.handleAuthorizeRequest(get(valid()), alice, null),
        500,
        ErrorCode.Standard.SERVER_ERROR);
  }

  @Test
  void redirectsFailuresOnceTheRedirectIsVerified() throws Exception {
    AuthorizationServer<App, Person, Services> server = server();
    Map<String, String> noState =
        redirectParams(
            server.handleAuthorizeRequest(get(query("client_id", "client-1")), alice, null));
    assertEquals("invalid_request", noState.get("error"));
    assertFalse(noState.containsKey("state"));

    Map<String, String> request =
        redirectParams(server.handleAuthorizeRequest(get(valid("request", "jwt")), alice, null));
    assertEquals("request_not_supported", request.get("error"));
    assertEquals("st", request.get("state"));
    assertRedirectError(
        server.handleAuthorizeRequest(get(valid("request_uri", "urn:x")), alice, null),
        ErrorCode.Standard.REQUEST_URI_NOT_SUPPORTED);
    assertRedirectError(
        server.handleAuthorizeRequest(
            get(query("client_id", "client-1", "state", "s")), alice, null),
        ErrorCode.Standard.INVALID_REQUEST);
    assertRedirectError(
        server.handleAuthorizeRequest(
            get(query("client_id", "client-1", "state", "s", "response_type", "token")),
            alice,
            null),
        ErrorCode.Standard.UNSUPPORTED_RESPONSE_TYPE);
    assertRedirectError(
        server.handleAuthorizeRequest(get(valid("prompt", "bogus")), alice, null),
        ErrorCode.Standard.INVALID_REQUEST);
    assertRedirectError(
        server.handleAuthorizeRequest(get(valid("prompt", "none login")), alice, null),
        ErrorCode.Standard.INVALID_REQUEST);
    assertRedirectError(
        server.handleAuthorizeRequest(get(valid("max_age", "-1")), alice, null),
        ErrorCode.Standard.INVALID_REQUEST);
    assertRedirectError(
        server.handleAuthorizeRequest(get(valid("max_age", "99999999999999999")), alice, null),
        ErrorCode.Standard.INVALID_REQUEST);
    assertRedirectError(
        server.handleAuthorizeRequest(
            get(valid("prompt", "login", "prompt", "login")), alice, null),
        ErrorCode.Standard.INVALID_REQUEST);
  }

  @Test
  void checksPkceAndScopes() throws Exception {
    AuthorizationServer<App, Person, Services> server =
        builder(AuthorizationCodeGrant.<App, Person>builder().clock(clock).build())
            .scopesSupported(List.of("read"))
            .build();
    String base = query("response_type", "code", "client_id", "client-1", "state", "s");
    assertRedirectError(
        server.handleAuthorizeRequest(get(base), alice, null), ErrorCode.Standard.INVALID_REQUEST);
    assertRedirectError(
        server.handleAuthorizeRequest(get(valid("scope", "write")), alice, null),
        ErrorCode.Standard.INVALID_SCOPE);
    Map<String, String> unsupported =
        redirectParams(
            server.handleAuthorizeRequest(
                get(base + "&scope=write&code_challenge=" + challenge), alice, null));
    assertEquals("invalid_scope", unsupported.get("error"));
    assertRedirectError(
        server.handleAuthorizeRequest(get(base + "&code_challenge_method=S256"), alice, null),
        ErrorCode.Standard.INVALID_REQUEST);
    assertRedirectError(
        server.handleAuthorizeRequest(
            get(base + "&code_challenge=" + challenge + "&code_challenge_method=plain"),
            alice,
            null),
        ErrorCode.Standard.INVALID_REQUEST);
    assertRedirectError(
        server.handleAuthorizeRequest(get(base + "&code_challenge=short"), alice, null),
        ErrorCode.Standard.INVALID_REQUEST);

    AuthorizationServer<App, Person, Services> optional =
        builder(
                AuthorizationCodeGrant.<App, Person>builder()
                    .clock(clock)
                    .requirePkce(false)
                    .build())
            .build();
    assertTrue(
        redirectParams(optional.handleAuthorizeRequest(get(base), alice, null))
            .containsKey("code"));
  }

  @Test
  void followsTheUserAuthenticator() throws Exception {
    AuthorizationServer<App, Person, Services> server = server();
    HttpResponse page = HttpResponse.of(200, HttpHeaders.EMPTY, "sign in");
    assertSame(
        page,
        server.handleAuthorizeRequest(
            get(valid()), signedIn(new UserAuthentication.Reply<>(page)), null));
    assertRedirectError(
        server.handleAuthorizeRequest(
            get(valid("prompt", "none")), signedIn(new UserAuthentication.Reply<>(page)), null),
        ErrorCode.Standard.LOGIN_REQUIRED);
    assertRedirectError(
        server.handleAuthorizeRequest(
            get(valid()), signedIn(new UserAuthentication.Denied<>()), null),
        ErrorCode.Standard.ACCESS_DENIED);
    assertRedirectError(
        server.handleAuthorizeRequest(get(valid("prompt", "login")), alice, null),
        ErrorCode.Standard.LOGIN_REQUIRED);

    AuthenticationContext event =
        new AuthenticationContext(clock.instant(), "urn:acr:1", List.of("pwd"));
    ActorClaim actor = new ActorClaim("support-1", "console", null);
    UserAuthenticator<App, Person> fresh =
        signedIn(
            UserAuthentication.SignedIn.of(USER)
                .withAuthentication(event, true)
                .withActor(actor)
                .withAuthorizedScope(Scope.of("read")));
    Map<String, String> params =
        redirectParams(
            server.handleAuthorizeRequest(
                get(valid("prompt", "login", "max_age", "0", "acr_values", "a b a")), fresh, null));
    AuthorizationCode<App, Person> saved = codes.get(params.get("code"));
    assertNotNull(saved);
    assertEquals(event, saved.authenticationContext());
    assertEquals(actor, saved.actor());
    AuthorizeAuthenticationRequest<App> authentication = seen.get();
    assertNotNull(authentication);
    assertEquals(List.of("login"), authentication.authentication().prompt());
    assertEquals(0L, authentication.authentication().maxAge());
    assertEquals(List.of("a", "b"), authentication.authentication().acrValues());

    UserAuthenticator<App, Person> broken =
        (request, a) -> {
          throw new IllegalStateException("session store down");
        };
    assertJsonError(
        server.handleAuthorizeRequest(get(valid()), broken, null),
        500,
        ErrorCode.Standard.SERVER_ERROR);
    UserAuthenticator<App, Person> documented =
        (request, a) -> {
          throw OAuth2Exception.builder(ErrorCode.Standard.ACCESS_DENIED)
              .description("blocked")
              .uri("https://as.test/help")
              .build();
        };
    Map<String, String> withUri =
        redirectParams(server.handleAuthorizeRequest(get(valid()), documented, null));
    assertEquals("https://as.test/help", withUri.get("error_uri"));
    assertEquals("blocked", withUri.get("error_description"));
    UserAuthenticator<App, Person> interrupted =
        (request, a) -> {
          throw new InterruptedException();
        };
    assertThrows(
        InterruptedException.class,
        () -> server.handleAuthorizeRequest(get(valid()), interrupted, null));
  }

  @Test
  void asksForConsentWhenTheScopeIsNotAuthorized() throws Exception {
    AuthorizationServer<App, Person, Services> server = server();
    HttpResponse page = HttpResponse.of(200, HttpHeaders.EMPTY, "consent?");
    assertSame(
        page,
        server.handleAuthorizeRequest(
            get(valid()), alice, consent(new ConsentDecision.Reply(page))));
    assertRedirectError(
        server.handleAuthorizeRequest(
            get(valid("prompt", "none")), alice, consent(new ConsentDecision.Reply(page))),
        ErrorCode.Standard.CONSENT_REQUIRED);
    assertRedirectError(
        server.handleAuthorizeRequest(get(valid()), alice, consent(new ConsentDecision.Declined())),
        ErrorCode.Standard.ACCESS_DENIED);
    assertRedirectError(
        server.handleAuthorizeRequest(get(valid("prompt", "consent")), alice, null),
        ErrorCode.Standard.CONSENT_REQUIRED);

    Map<String, String> narrowed =
        redirectParams(
            server.handleAuthorizeRequest(
                get(valid("scope", "read write")),
                alice,
                consent(new ConsentDecision.Approved(Scope.of("read")))));
    assertEquals(Scope.of("read"), codes.get(narrowed.get("code")).scope());
    Map<String, String> kept =
        redirectParams(
            server.handleAuthorizeRequest(
                get(valid()), alice, consent(new ConsentDecision.Approved(null))));
    assertEquals(Scope.of("read"), codes.get(kept.get("code")).scope());

    consents.clear();
    UserAuthenticator<App, Person> authorized =
        signedIn(
            UserAuthentication.SignedIn.of(USER).withAuthorizedScope(Scope.of("read", "write")));
    redirectParams(
        server.handleAuthorizeRequest(
            get(valid()), authorized, consent(new ConsentDecision.Declined())));
    assertTrue(consents.isEmpty());
    UserAuthenticator<App, Person> narrow =
        signedIn(UserAuthentication.SignedIn.of(USER).withAuthorizedScope(Scope.of("other")));
    redirectParams(
        server.handleAuthorizeRequest(
            get(valid()), narrow, consent(new ConsentDecision.Approved(null))));
    assertEquals(1, consents.size());
    redirectParams(
        server.handleAuthorizeRequest(
            get(valid("prompt", "consent")),
            authorized,
            consent(new ConsentDecision.Approved(null))));
    assertEquals(2, consents.size());
    UserAuthenticator<App, Person> noScope =
        signedIn(UserAuthentication.SignedIn.of(USER).withAuthorizedScope(Scope.of("other")));
    String scopeless =
        query(
            "response_type", "code",
            "client_id", "client-1",
            "state", "s",
            "code_challenge", challenge);
    redirectParams(
        server.handleAuthorizeRequest(
            get(scopeless), noScope, consent(new ConsentDecision.Declined())));
    assertEquals(2, consents.size());
  }

  @Test
  void decidesResourcesAfterConsent() throws Exception {
    AuthorizationServer<App, Person, Services> server =
        builder(
                AuthorizationCodeGrant.<App, Person>builder()
                    .clock(clock)
                    .resourceIndicators((client, user, resource, scope, ctx) ->
                        resource == null || resource.equals("https://api.test/"))
                    .build())
            .build();
    Map<String, String> params =
        redirectParams(
            server.handleAuthorizeRequest(
                get(valid("resource", "https://api.test/")),
                alice,
                consent(new ConsentDecision.Approved(null))));
    assertEquals("https://api.test/", codes.get(params.get("code")).resource());
    assertEquals("https://api.test/", consents.get(0).resource());
    assertRedirectError(
        server.handleAuthorizeRequest(get(valid("resource", "https://other.test/")), alice, null),
        ErrorCode.Standard.INVALID_TARGET);
    assertRedirectError(
        server.handleAuthorizeRequest(
            get(valid("resource", "https://api.test/", "resource", "https://api.test/")),
            alice,
            null),
        ErrorCode.Standard.INVALID_TARGET);
    assertNull(
        codes
            .get(
                redirectParams(server.handleAuthorizeRequest(get(valid()), alice, null))
                    .get("code"))
            .resource());
  }

  @Test
  void keepsTheRegisteredQueryAndMatchesPatterns() throws Exception {
    AuthorizationServer<App, Person, Services> server =
        builder(AuthorizationCodeGrant.<App, Person>builder().clock(clock).build())
            .isPublicSuffix(PublicSuffixList::isPublicSuffix)
            .build();
    HttpResponse query =
        server.handleAuthorizeRequest(
            get(valid("client_id", "query").replace("client_id=client-1&", "")), alice, null);
    String location = query.headers().first("location").orElseThrow();
    assertTrue(location.startsWith("https://app.test/cb?x=1&state=st&code="), location);
    assertTrue(location.endsWith("#f"), location);

    HttpResponse pattern =
        server.handleAuthorizeRequest(
            get(
                valid("redirect_uri", "https://a.app.test/cb")
                    .replace("client_id=client-1", "client_id=pattern")),
            alice,
            null);
    assertTrue(
        pattern.headers().first("location").orElseThrow().startsWith("https://a.app.test/cb?"));

    AuthorizationServerContext<Services> noIssuer =
        AuthorizationServerContext.builder(services).build();
    HttpResponse silent =
        AuthorizationServer.<App, Person, Services>builder(noIssuer)
            .grant(AuthorizationCodeGrant.<App, Person>builder().clock(clock).build())
            .build()
            .handleAuthorizeRequest(get(valid()), alice, null);
    assertFalse(redirectParams(silent).containsKey("iss"));
  }

  @Test
  void checksAuthenticationAgainstTheRequest() {
    Instant now = clock.instant();
    AuthenticationRequest none = new AuthenticationRequest(List.of(), null, List.of(), null, null);
    assertTrue(none.satisfiedBy(null, false, now));
    AuthenticationRequest maxAge = new AuthenticationRequest(List.of(), 60L, List.of(), null, null);
    assertEquals(
        "max_age requires the time the user authenticated", maxAge.shortfall(null, false, now));
    AuthenticationContext withoutTime = new AuthenticationContext(null, null, List.of());
    assertEquals(
        "max_age requires the time the user authenticated",
        maxAge.shortfall(withoutTime, true, now));
    assertTrue(
        maxAge.satisfiedBy(
            new AuthenticationContext(now.minusSeconds(60), null, List.of()), false, now));
    assertEquals(
        "the user's last authentication is older than max_age",
        maxAge.shortfall(
            new AuthenticationContext(now.minusSeconds(61), null, List.of()), false, now));
    assertEquals(
        "the user's authentication time is in the future",
        maxAge.shortfall(
            new AuthenticationContext(now.plusSeconds(61), null, List.of()), false, now));
    AuthenticationRequest zero = new AuthenticationRequest(List.of(), 0L, List.of(), null, null);
    assertEquals(
        "max_age=0 requires the user to authenticate again",
        zero.shortfall(new AuthenticationContext(now, null, List.of()), false, now));
    assertTrue(
        zero.satisfiedBy(
            new AuthenticationContext(now.minusSeconds(3600), null, List.of()), true, now));
    assertFalse(zero.prompts("login"));
    assertEquals("r", zero.withResource("r").resource());
  }

  @Test
  void readsEdgeCasesOfTheQuery() throws Exception {
    AuthorizationServer<App, Person, Services> server = server();
    HttpResponse duplicate =
        server.handleAuthorizeRequest(
            get(valid().replace("client_id=client-1", "client_id=duplicate")), alice, null);
    assertTrue(
        duplicate
            .headers()
            .first("location")
            .orElseThrow()
            .startsWith("https://app.test/cb?state=st&x=1&code="));

    assertTrue(
        redirectParams(server.handleAuthorizeRequest(get(valid("max_age", "")), alice, null))
            .containsKey("code"));
    assertRedirectError(
        server.handleAuthorizeRequest(get(valid("max_age", "12a")), alice, null),
        ErrorCode.Standard.INVALID_REQUEST);
    assertRedirectError(
        server.handleAuthorizeRequest(get(valid("max_age", "9999999999999999")), alice, null),
        ErrorCode.Standard.INVALID_REQUEST);
    assertRedirectError(
        server.handleAuthorizeRequest(get(valid("prompt", "login  login")), alice, null),
        ErrorCode.Standard.LOGIN_REQUIRED);

    HttpRequest empty =
        HttpRequest.builder("POST", URI.create(ISSUER + "/authorize"))
            .header("content-type", "application/x-www-form-urlencoded")
            .build();
    assertEquals(ISSUER + "/authorize", server.authorizeRequestAsGet(empty).uri().toString());

    AuthorizationServer<App, Person, Services> unavailable =
        AuthorizationServer.<App, Person, Services>builder(
                request -> {
                  throw OAuth2Exception.builder(ErrorCode.Standard.TEMPORARILY_UNAVAILABLE)
                      .header("Cache-Control", "no-cache")
                      .build();
                })
            .build();
    HttpResponse metadata = unavailable.handleMetadataRequest(get(""));
    assertEquals("no-cache", metadata.headers().first("cache-control").orElseThrow());
    HttpResponse token =
        unavailable.handleTokenRequest(
            HttpRequest.builder("POST", URI.create(ISSUER + "/token"))
                .header("content-type", "application/x-www-form-urlencoded")
                .body("grant_type=x")
                .build());
    assertEquals(List.of("no-store"), token.headers().all("cache-control"));
  }
}
