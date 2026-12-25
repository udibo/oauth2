package com.udibo.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.http.HttpTransportException;
import com.udibo.oauth2.internal.Json;
import com.udibo.oauth2.internal.Jwk;
import com.udibo.oauth2.internal.Jws;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.junit.jupiter.api.Test;

class CodeFlowTest {
  private static final String ISSUER = "https://as.example";
  private static final String REDIRECT = "https://app.example/callback";
  private static final Instant NOW = Instant.parse("2026-01-01T00:00:00Z");
  private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
  private static final Secret BINDING = Secret.of("browser-binding-1");

  /** A transport that answers by URL and records what it was sent. */
  private static final class Stub implements HttpTransport {
    final Map<String, HttpResponse> routes = new LinkedHashMap<>();
    final List<HttpRequest> sent = new ArrayList<>();
    HttpTransportException failure;

    Stub route(String url, int status, String body) {
      routes.put(
          url, HttpResponse.of(status, HttpHeaders.of("Content-Type", "application/json"), body));
      return this;
    }

    @Override
    public HttpResponse send(HttpRequest request, com.udibo.oauth2.http.HttpLimits limits)
        throws HttpTransportException {
      sent.add(request);
      if (failure != null) {
        throw failure;
      }
      HttpResponse response = routes.get(request.uri().toString());
      return response != null ? response : HttpResponse.of(404, HttpHeaders.EMPTY, "");
    }

    String body(int index) {
      return new String(sent.get(index).body(), StandardCharsets.UTF_8);
    }
  }

  private static String metadata(String extra) {
    return "{\"issuer\":\"https://as.example\",\"token_endpoint\":\"https://as.example/token\","
        + "\"authorization_endpoint\":\"https://as.example/authorize?prompt=login&state=x\","
        + "\"jwks_uri\":\"https://as.example/jwks\""
        + extra
        + "}";
  }

  private static Stub discovery(String extra) {
    return new Stub()
        .route(ISSUER + "/.well-known/oauth-authorization-server", 200, metadata(extra))
        .route(ISSUER + "/jwks", 200, jwks());
  }

  private static String jwks() {
    return Json.write(Map.of("keys", List.of(publicKey())));
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Object> privateKey() {
    return (Map<String, Object>)
        ((Map<String, Object>) Fixtures.vector("jws.json").get("keys")).get("es256-a");
  }

  private static Map<String, Object> publicKey() {
    Map<String, Object> jwk = new LinkedHashMap<>(privateKey());
    jwk.remove("d");
    return jwk;
  }

  private static DirectClient client(Stub stub) {
    return clientFor(ISSUER, stub);
  }

  private static Map<String, List<String>> query(String url) {
    Map<String, List<String>> values = new LinkedHashMap<>();
    for (Map.Entry<String, String> pair : FormUrl.parse(URI.create(url).getRawQuery())) {
      values.computeIfAbsent(pair.getKey(), k -> new ArrayList<>()).add(pair.getValue());
    }
    return values;
  }

  /**
   * An ES256 ID token signed by the issuer's key, with {@code sub} and {@code iat} added when the
   * claims leave them out; a payload that is not an object stays unsigned.
   */
  private static String jwt(String claims) {
    Object parsed = Json.parse(claims);
    if (!(parsed instanceof Map<?, ?> object)) {
      Base64.Encoder b64 = Base64.getUrlEncoder().withoutPadding();
      return b64.encodeToString("{\"alg\":\"ES256\"}".getBytes(StandardCharsets.UTF_8))
          + "."
          + b64.encodeToString(claims.getBytes(StandardCharsets.UTF_8))
          + ".sig";
    }
    Map<String, Object> payload = new LinkedHashMap<>();
    payload.put("sub", "u1");
    payload.put("iat", NOW.getEpochSecond());
    object.forEach((k, v) -> payload.put((String) k, v));
    return Jws.sign(
        Map.of("alg", "ES256", "kid", Objects.requireNonNull(privateKey().get("kid"))),
        payload,
        Jwk.importPrivate(privateKey()));
  }

  private static UpstreamOAuth2Exception upstream(org.junit.jupiter.api.function.Executable call) {
    return assertThrows(UpstreamOAuth2Exception.class, call);
  }

  private final MemoryAuthRequestStorage storage =
      MemoryAuthRequestStorage.builder().clock(CLOCK).build();

  @Test
  void authorizeStoresTheRequestAndBuildsTheUrl() throws Exception {
    Stub stub = discovery("");
    DirectClient client = client(stub);
    String url =
        client.authorize(
            storage,
            BINDING,
            AuthorizeOptions.builder(REDIRECT)
                .scope(Scope.of("openid", "profile"))
                .param("login_hint", "a b")
                .returnTo("/dashboard")
                .replacesSession(Secret.of("old-session"))
                .scopeForwarded(true)
                .build());
    assertTrue(url.startsWith(ISSUER + "/authorize?"), url);
    Map<String, List<String>> q = query(url);
    assertEquals(List.of("login"), q.get("prompt"), "the endpoint's own parameters are kept");
    assertEquals(List.of("a b"), q.get("login_hint"));
    assertEquals(List.of("code"), q.get("response_type"));
    assertEquals(List.of("app"), q.get("client_id"));
    assertEquals(List.of(REDIRECT), q.get("redirect_uri"));
    assertEquals(List.of("S256"), q.get("code_challenge_method"));
    assertEquals(List.of("openid profile"), q.get("scope"));
    assertEquals(1, q.get("state").size(), "the endpoint's own state is dropped");
    assertFalse(q.get("state").get(0).equals("x"));
    assertFalse(q.containsKey("max_age"));

    String state = q.get("state").get(0);
    String token = jwt("{\"iss\":\"https://as.example\",\"aud\":\"app\",\"exp\":1767229200}");
    stub.route(
        ISSUER + "/token",
        200,
        "{\"access_token\":\"at\",\"token_type\":\"Bearer\",\"id_token\":\"" + token + "\"}");
    CodeExchange result =
        client.callback(storage, BINDING, REDIRECT, REDIRECT + "?code=c1&state=" + state);
    assertEquals("at", result.token().accessToken().expose());
    assertEquals(token, result.token().idToken().expose());
    assertEquals("/dashboard", result.returnTo());
    assertEquals("old-session", result.replacesSession().expose());
    assertTrue(result.scopeForwarded());
    assertEquals(Presence.ofNull(), result.maxAge(), "no max_age was requested");

    HttpRequest exchange =
        stub.sent.stream()
            .filter(r -> r.uri().toString().equals(ISSUER + "/token"))
            .findFirst()
            .orElseThrow();
    Map<String, List<String>> form = new LinkedHashMap<>();
    for (Map.Entry<String, String> pair : FormUrl.parse(stub.body(stub.sent.indexOf(exchange)))) {
      form.computeIfAbsent(pair.getKey(), k -> new ArrayList<>()).add(pair.getValue());
    }
    assertEquals(List.of("authorization_code"), form.get("grant_type"));
    assertEquals(List.of("c1"), form.get("code"));
    assertEquals(List.of(REDIRECT), form.get("redirect_uri"));
    assertEquals(
        q.get("code_challenge").get(0),
        Pkce.codeChallenge(Secret.of(form.get("code_verifier").get(0))),
        "the verifier matches the challenge sent");

    assertEquals(
        ErrorCode.Standard.INVALID_GRANT,
        upstream(() ->
                client.callback(storage, BINDING, REDIRECT, REDIRECT + "?code=c1&state=" + state))
            .code(),
        "a request is redeemed once");
  }

  private String start(DirectClient client) throws Exception {
    return query(client.authorize(storage, BINDING, AuthorizeOptions.builder(REDIRECT).build()))
        .get("state")
        .get(0);
  }

  @Test
  void callbackRefusesAnotherBrowserOrAnUnknownState() throws Exception {
    DirectClient client = client(discovery(""));
    String state = start(client);
    assertEquals(
        ErrorCode.Standard.INVALID_GRANT,
        upstream(() ->
                client.callback(
                    storage,
                    Secret.of("other-browser"),
                    REDIRECT,
                    REDIRECT + "?code=c&state=" + state))
            .code());
    assertEquals(
        ErrorCode.Standard.INVALID_GRANT,
        upstream(() -> client.callback(storage, BINDING, REDIRECT, REDIRECT + "?code=c&state=nope"))
            .code());
  }

  @Test
  void callbackRefusesAnExpiredRequest() throws Exception {
    DirectClient client = client(discovery(""));
    String state = start(client);
    DirectClient later =
        DirectClient.builder("app")
            .issuer(ISSUER)
            .clock(Clock.offset(CLOCK, Duration.ofMinutes(11)))
            .transport(discovery(""))
            .build();
    assertEquals(
        ErrorCode.Standard.INVALID_GRANT,
        upstream(() ->
                later.callback(storage, BINDING, REDIRECT, REDIRECT + "?code=c&state=" + state))
            .code());
  }

  @Test
  void callbackRefusesMalformedResponses() throws Exception {
    DirectClient client = client(discovery(""));
    for (String suffix :
        new String[] {
          "https://evil.example/callback?code=c&state=S",
          "https://app.example/other?code=c&state=S",
          "http://app.example/callback?code=c&state=S",
          "https://user@app.example/callback?code=c&state=S",
          "https://app.example/callback?code=c&state=S#frag",
          "https://app.example/callback?code=c&state=S&state=S",
          "https://app.example/callback?code=c",
          "https://app.example/callback?code=c&state=",
          "not a url ^"
        }) {
      String state = start(client);
      String url = suffix.replace("S", state);
      assertEquals(
          ErrorCode.Standard.INVALID_REQUEST,
          upstream(() -> client.callback(storage, BINDING, REDIRECT, url)).code(),
          url);
    }
  }

  @Test
  void callbackChecksTheRedirectUrisOwnQuery() throws Exception {
    DirectClient client = client(discovery(""));
    String redirect = REDIRECT + "?tenant=a";
    String state =
        query(client.authorize(storage, BINDING, AuthorizeOptions.builder(redirect).build()))
            .get("state")
            .get(0);
    assertEquals(
        ErrorCode.Standard.INVALID_REQUEST,
        upstream(() ->
                client.callback(
                    storage, BINDING, redirect, REDIRECT + "?tenant=b&code=c&state=" + state))
            .code());
  }

  @Test
  void callbackReportsAnAuthorizationError() throws Exception {
    DirectClient client = client(discovery(""));
    String state = start(client);
    UpstreamOAuth2Exception denied =
        upstream(() ->
            client.callback(
                storage,
                BINDING,
                REDIRECT,
                REDIRECT + "?error=access_denied&error_description=no%0Athanks&state=" + state));
    assertEquals(ErrorCode.Standard.ACCESS_DENIED, denied.code());
    assertFalse(denied.getMessage().contains("\n"));
    String unknown = start(client);
    assertEquals(
        ErrorCode.Standard.INVALID_REQUEST,
        upstream(() ->
                client.callback(
                    storage, BINDING, REDIRECT, REDIRECT + "?error=%22bad%22&state=" + unknown))
            .code());
    String both = start(client);
    assertEquals(
        ErrorCode.Standard.INVALID_REQUEST,
        upstream(() ->
                client.callback(
                    storage,
                    BINDING,
                    REDIRECT,
                    REDIRECT + "?error=access_denied&code=c&state=" + both))
            .code());
  }

  @Test
  void callbackChecksTheResponseIssuer() throws Exception {
    DirectClient required =
        client(discovery(",\"authorization_response_iss_parameter_supported\":true"));
    String missing = start(required);
    assertEquals(
        ErrorCode.Standard.INVALID_REQUEST,
        upstream(() ->
                required.callback(
                    storage, BINDING, REDIRECT, REDIRECT + "?code=c&state=" + missing))
            .code());
    DirectClient optional = client(discovery(""));
    String wrong = start(optional);
    assertEquals(
        ErrorCode.Standard.INVALID_REQUEST,
        upstream(() ->
                optional.callback(
                    storage,
                    BINDING,
                    REDIRECT,
                    REDIRECT + "?code=c&iss=https%3A%2F%2Fevil.example&state=" + wrong))
            .code(),
        "an iss that is present must name the issuer even when not required");
    DirectClient invalid =
        client(discovery(",\"authorization_response_iss_parameter_supported\":\"yes\""));
    String state = start(invalid);
    assertEquals(
        ErrorCode.Standard.SERVER_ERROR,
        upstream(() ->
                invalid.callback(storage, BINDING, REDIRECT, REDIRECT + "?code=c&state=" + state))
            .code());
  }

  @Test
  void anIssuerThatEndsInASlashIsAcceptedAsItsMetadataSpellsIt() throws Exception {
    Stub stub =
        discovery("")
            .route(
                ISSUER + "/.well-known/oauth-authorization-server",
                200,
                metadata("").replace("\"https://as.example\"", "\"https://as.example/\""));
    for (String configured : List.of(ISSUER, ISSUER + "/")) {
      stub.route(ISSUER + "/token", 200, issued(ISSUER + "/"));
      DirectClient client = clientFor(configured, stub);
      String state = start(client);
      DirectClient otherInstance = clientFor(configured, stub);
      ClientToken token =
          otherInstance
              .callback(
                  storage,
                  BINDING,
                  REDIRECT,
                  REDIRECT + "?code=c&iss=https%3A%2F%2Fas.example%2F&state=" + state)
              .token();
      assertEquals(
          ISSUER + "/",
          otherInstance
              .verifyIdToken(
                  token, null, IdTokenAudiencePolicy.AUDIENCE_ONLY, VerifyIssuerOptions.DEFAULTS)
              .get("iss"));
      String unslashed = start(client);
      assertEquals(
          ErrorCode.Standard.INVALID_REQUEST,
          upstream(() ->
                  client.callback(
                      storage,
                      BINDING,
                      REDIRECT,
                      REDIRECT + "?code=c&iss=https%3A%2F%2Fas.example&state=" + unslashed))
              .code());
      stub.route(ISSUER + "/token", 200, issued(ISSUER));
      assertEquals(
          ErrorCode.Standard.SERVER_ERROR,
          upstream(() ->
                  client.exchangeAuthorizationCode("c", REDIRECT, Pkce.generateCodeVerifier()))
              .code());
    }
  }

  @Test
  void aFixedAuthorizationEndpointAcceptsEitherSpellingOfAnIssuerThatEndsInASlash()
      throws Exception {
    for (String configured : List.of(ISSUER, ISSUER + "/")) {
      for (String iss : List.of(ISSUER, ISSUER + "/")) {
        Stub stub =
            new Stub()
                .route(ISSUER + "/jwks", 200, jwks())
                .route(ISSUER + "/token", 200, issued(iss));
        DirectClient client =
            DirectClient.builder("app")
                .issuer(configured)
                .endpoint("authorization_endpoint", ISSUER + "/authorize")
                .endpoint("token_endpoint", ISSUER + "/token")
                .endpoint("jwks_uri", ISSUER + "/jwks")
                .clock(CLOCK)
                .transport(stub)
                .build();
        String state = start(client);
        assertNotNull(
            client
                .callback(
                    storage,
                    BINDING,
                    REDIRECT,
                    REDIRECT + "?code=c&iss=" + FormUrl.encode(iss) + "&state=" + state)
                .token()
                .idToken());
      }
    }
  }

  private static DirectClient clientFor(String issuer, Stub stub) {
    return DirectClient.builder("app").issuer(issuer).clock(CLOCK).transport(stub).build();
  }

  private static String issued(String iss) {
    return "{\"access_token\":\"at\",\"token_type\":\"Bearer\",\"id_token\":\""
        + jwt("{\"iss\":\"" + iss + "\",\"aud\":\"app\",\"exp\":1767229200}")
        + "\"}";
  }

  @Test
  void aConfiguredAuthorizationEndpointRequiresIssByDefault() throws Exception {
    Stub stub =
        new Stub()
            .route(ISSUER + "/token", 200, "{\"access_token\":\"at\",\"token_type\":\"Bearer\"}");
    DirectClient strict =
        DirectClient.builder("app")
            .issuer(ISSUER)
            .endpoint("authorization_endpoint", ISSUER + "/authorize")
            .endpoint("token_endpoint", ISSUER + "/token")
            .clock(CLOCK)
            .transport(stub)
            .build();
    String state = start(strict);
    upstream(
        () -> strict.callback(storage, BINDING, REDIRECT, REDIRECT + "?code=c&state=" + state));
    DirectClient lenient =
        DirectClient.builder("app")
            .issuer(ISSUER)
            .endpoint("authorization_endpoint", ISSUER + "/authorize")
            .endpoint("token_endpoint", ISSUER + "/token")
            .requireAuthorizationResponseIssuer(false)
            .clock(CLOCK)
            .transport(stub)
            .build();
    String next = start(lenient);
    assertNotNull(
        lenient.callback(storage, BINDING, REDIRECT, REDIRECT + "?code=c&state=" + next).token());
    String withIss = start(strict);
    assertNotNull(
        strict
            .callback(
                storage,
                BINDING,
                REDIRECT,
                REDIRECT + "?code=c&iss=https%3A%2F%2Fas.example&state=" + withIss)
            .token());
  }

  @Test
  void refusesInvalidIssuedIdTokens() throws Exception {
    String[] tokens = {
      jwt("{\"iss\":\"https://evil.example\",\"aud\":\"app\",\"exp\":1767229200}"),
      jwt("{\"iss\":\"https://as.example\",\"aud\":\"other\",\"exp\":1767229200}"),
      jwt("{\"iss\":\"https://as.example\",\"aud\":[\"other\"],\"exp\":1767229200}"),
      jwt("{\"iss\":\"https://as.example\",\"aud\":\"app\",\"exp\":1767225479}"),
      jwt("{\"iss\":\"https://as.example\",\"aud\":\"app\",\"exp\":1767229200,\"iat\":1767225721}"),
      jwt("{\"iss\":\"https://as.example\",\"aud\":\"app\",\"exp\":1767229200,\"nbf\":1767225721}"),
      jwt("{\"iss\":\"https://as.example\",\"aud\":\"app\",\"exp\":1767229200,\"iat\":null}"),
      jwt("{\"iss\":\"https://as.example\",\"aud\":[\"x\",\"app\"],\"exp\":1767229200}"),
      jwt("{\"iss\":\"https://as.example\",\"aud\":\"app\",\"azp\":\"x\",\"exp\":1767229200}"),
      jwt("{\"iss\":\"https://as.example\",\"aud\":\"app\"}"),
      jwt("{\"iss\":\"https://as.example\",\"aud\":\"app\",\"exp\":null}"),
      jwt("[1]"),
      "a.b",
      "a.b.c.d",
      jwt("{\"iss\":\"https://as.example\",\"aud\":\"app\",\"exp\":1767229200}") + "\\n",
    };
    for (String token : tokens) {
      Stub stub =
          discovery("")
              .route(
                  ISSUER + "/token",
                  200,
                  "{\"access_token\":\"at\",\"token_type\":\"Bearer\",\"id_token\":\""
                      + token
                      + "\"}");
      DirectClient client = client(stub);
      String state = start(client);
      assertEquals(
          ErrorCode.Standard.SERVER_ERROR,
          upstream(() ->
                  client.callback(storage, BINDING, REDIRECT, REDIRECT + "?code=c&state=" + state))
              .code(),
          token);
    }
    Stub stub =
        discovery("")
            .route(
                ISSUER + "/token",
                200,
                "{\"access_token\":\"at\",\"token_type\":\"Bearer\",\"id_token\":\""
                    + jwt(
                        "{\"iss\":\"https://as.example\",\"aud\":[\"x\",\"app\"],\"azp\":\"app\","
                            + "\"exp\":1767225481,\"iat\":1767225719}")
                    + "\"}");
    DirectClient client = client(stub);
    String state = start(client);
    assertNotNull(
        client
            .callback(storage, BINDING, REDIRECT, REDIRECT + "?code=c&state=" + state)
            .token()
            .idToken());
    DirectClient noIssuer =
        DirectClient.builder("app")
            .endpoint("token_endpoint", ISSUER + "/token")
            .clock(CLOCK)
            .transport(stub)
            .build();
    upstream(() -> noIssuer.exchangeAuthorizationCode("c", REDIRECT, Pkce.generateCodeVerifier()));
  }

  @Test
  void aRefreshedIdTokenKeepsTheOriginalIssuerAndSubject() throws Exception {
    String original = jwt("{\"iss\":\"https://as.example\",\"aud\":\"app\",\"exp\":1767229200}");
    String[] refused = {
      jwt("{\"sub\":\"u2\",\"iss\":\"https://as.example\",\"aud\":\"app\",\"exp\":1767229200}"),
      jwt("{\"iss\":\"https://as.example\",\"aud\":\"app\",\"exp\":1767229200,\"sub\":null}"),
    };
    for (String token : refused) {
      DirectClient client = client(refreshAnswering(token));
      assertEquals(
          ErrorCode.Standard.SERVER_ERROR,
          upstream(() ->
                  client.refresh(
                      Secret.of("rt"), null, VerifyIssuerOptions.DEFAULTS, Secret.of(original)))
              .code(),
          token);
      assertNotNull(
          client.refresh(Secret.of("rt"), null).idToken(),
          "without the original the subject is not compared");
    }
    String same = jwt("{\"iss\":\"https://as.example\",\"aud\":\"app\",\"exp\":1767229300}");
    assertEquals(
        same,
        Objects.requireNonNull(
                client(refreshAnswering(same))
                    .refresh(
                        Secret.of("rt"), null, VerifyIssuerOptions.DEFAULTS, Secret.of(original))
                    .idToken())
            .expose());
  }

  private static Stub refreshAnswering(String idToken) {
    return discovery("")
        .route(
            ISSUER + "/token",
            200,
            "{\"access_token\":\"at\",\"token_type\":\"Bearer\",\"refresh_token\":\"rt\","
                + "\"id_token\":\""
                + idToken
                + "\"}");
  }

  @Test
  void anOriginMovesTheAuthorizeUrlAndTheAcceptedIssuer() throws Exception {
    String atOrigin = "https://preview.example";
    String movedRedirect = atOrigin + "/callback";
    String idToken =
        jwt("{\"iss\":\"https://preview.example\",\"aud\":\"app\",\"exp\":1767229200}");
    Stub stub =
        discovery(",\"authorization_response_iss_parameter_supported\":true")
            .route(
                ISSUER + "/token",
                200,
                "{\"access_token\":\"at\",\"token_type\":\"Bearer\",\"refresh_token\":\"rt\","
                    + "\"id_token\":\""
                    + idToken
                    + "\"}");
    DirectClient client = client(stub);
    String url =
        client.authorize(
            storage,
            BINDING,
            AuthorizeOptions.builder(movedRedirect).origin("HTTPS://Preview.Example:443/").build());
    assertTrue(url.startsWith(atOrigin + "/authorize?prompt=login&"), url);
    String state = query(url).get("state").get(0);
    String callback = movedRedirect + "?code=c&iss=https%3A%2F%2Fpreview.example&state=" + state;
    assertEquals(
        ErrorCode.Standard.INVALID_REQUEST,
        upstream(() -> client.callback(storage, BINDING, movedRedirect, callback)).code(),
        "the moved issuer needs the origin");
    String again =
        query(
                client.authorize(
                    storage,
                    BINDING,
                    AuthorizeOptions.builder(movedRedirect).origin(atOrigin).build()))
            .get("state")
            .get(0);
    CodeExchange exchange =
        client.callback(
            storage,
            BINDING,
            movedRedirect,
            movedRedirect + "?code=c&iss=https%3A%2F%2Fpreview.example&state=" + again,
            VerifyIssuerOptions.atOrigin(atOrigin));
    assertEquals("at", exchange.token().accessToken().expose());

    assertEquals(
        ErrorCode.Standard.SERVER_ERROR,
        upstream(() -> client.refresh(Secret.of("rt"), null)).code(),
        "a refreshed ID token at the origin needs the origin");
    assertEquals(
        "rt",
        Objects.requireNonNull(
                client
                    .refresh(Secret.of("rt"), null, VerifyIssuerOptions.atOrigin(atOrigin))
                    .refreshToken())
            .expose());
    assertEquals(
        ErrorCode.Standard.SERVER_ERROR,
        upstream(() -> client.exchangeAuthorizationCode("c", REDIRECT, Pkce.generateCodeVerifier()))
            .code());
    assertNotNull(
        client.exchangeAuthorizationCode(
            "c", REDIRECT, Pkce.generateCodeVerifier(), VerifyIssuerOptions.atOrigin(atOrigin)));

    for (String bad :
        List.of(
            "http://preview.example",
            "https://preview.example/path",
            "https://user@preview.example",
            "https://preview.example?x",
            "https://preview.example#x",
            "preview.example",
            "https://[bad")) {
      assertThrows(
          IllegalArgumentException.class,
          () ->
              client.authorize(
                  storage, BINDING, AuthorizeOptions.builder(movedRedirect).origin(bad).build()),
          bad);
    }
    assertThrows(
        IllegalArgumentException.class,
        () -> client.refresh(Secret.of("rt"), null, VerifyIssuerOptions.atOrigin("ftp://x")));
    assertEquals(
        "https://preview.example/tenant",
        DirectClient.issuerAtOrigin("https://as.example/tenant", "https://preview.example"));
    assertEquals(
        "https://preview.example:8443/a?b#c",
        DirectClient.withOrigin("https://as.example/a?b#c", "https://preview.example:8443"));
  }

  @Test
  void aCallerVerifiedIdTokenIsOnlyCheckedToBeAString() throws Exception {
    String expired = jwt("{\"iss\":\"https://evil.example\",\"aud\":\"app\",\"exp\":1}");
    Stub stub =
        discovery("")
            .route(
                ISSUER + "/token",
                200,
                "{\"access_token\":\"at\",\"token_type\":\"Bearer\",\"id_token\":\""
                    + expired
                    + "\"}");
    DirectClient client =
        com.udibo.oauth2.internal.ClientAccess.idTokenVerifiedByCaller(DirectClient.builder("app"))
            .issuer(ISSUER)
            .clock(CLOCK)
            .transport(stub)
            .build();
    assertEquals(
        expired,
        client
            .exchangeAuthorizationCode("c", REDIRECT, Pkce.generateCodeVerifier())
            .idToken()
            .expose());
  }

  @Test
  void authorizeRefusesUnsafeRequests() throws Exception {
    DirectClient client = client(discovery(""));
    for (String redirect :
        new String[] {"http://app.example/cb", "https://app.example/cb#x", REDIRECT + "?code=1"}) {
      assertThrows(
          IllegalArgumentException.class,
          () -> client.authorize(storage, BINDING, AuthorizeOptions.builder(redirect).build()),
          redirect);
    }
    assertThrows(
        IllegalArgumentException.class,
        () -> client.authorize(storage, Secret.of(""), AuthorizeOptions.builder(REDIRECT).build()));
    assertThrows(
        IllegalArgumentException.class,
        () ->
            client.authorize(
                storage, BINDING, AuthorizeOptions.builder(REDIRECT).maxAge(60).build()),
        "max_age needs the openid scope");
    for (String name : new String[] {"state", "STATE", "max_age", "Nonce", "bad name", ""}) {
      assertThrows(
          IllegalArgumentException.class,
          () -> AuthorizeOptions.builder(REDIRECT).param(name, "v").build(),
          name);
    }
    assertThrows(
        IllegalArgumentException.class,
        () ->
            new AuthorizeOptions(
                REDIRECT, null, Map.of(), Presence.of(-1L), null, null, null, null));
    assertThrows(
        IllegalArgumentException.class,
        () -> client.callback(storage, Secret.of(""), REDIRECT, REDIRECT));
    assertThrows(
        IllegalArgumentException.class,
        () -> client.exchangeAuthorizationCode("", REDIRECT, Pkce.generateCodeVerifier()));
    assertThrows(
        IllegalArgumentException.class,
        () -> client.exchangeAuthorizationCode("c", REDIRECT, Secret.of("short")));
  }

  @Test
  void anEndpointPinnedMaxAgeNeedsTheOpenidScope() {
    Stub stub =
        new Stub()
            .route(
                ISSUER + "/.well-known/oauth-authorization-server",
                200,
                "{\"issuer\":\"https://as.example\",\"token_endpoint\":\"https://as.example/token\","
                    + "\"authorization_endpoint\":\"https://as.example/authorize?max_age=0\"}");
    assertThrows(
        IllegalArgumentException.class,
        () -> client(stub).authorize(storage, BINDING, AuthorizeOptions.builder(REDIRECT).build()));
  }

  @Test
  void callbackChecksARecordedMaxAgeAndTheVerifier() throws Exception {
    DirectClient client = client(discovery(""));
    // A custom store could hold a record this client did not write.
    AuthRequestStorage lying =
        new AuthRequestStorage() {
          AuthRequestRecord next;

          @Override
          public AuthRequestRecord get(String state) {
            return next;
          }

          @Override
          public void set(String state, AuthRequestRecord record) {
            next = record;
          }

          @Override
          public AuthRequestRecord take(String state) {
            return next;
          }

          @Override
          public void delete(String state) {}

          @Override
          public void clear() {}
        };
    lying.set(
        "k",
        new AuthRequestRecord(
            Pkce.generateCodeVerifier(), null, null, Presence.of(5L), null, null, NOW));
    assertEquals(
        ErrorCode.Standard.SERVER_ERROR,
        upstream(() -> client.callback(lying, BINDING, REDIRECT, REDIRECT + "?code=c&state=s"))
            .code());
    lying.set("k", AuthRequestRecord.of(Secret.of("short"), NOW));
    assertEquals(
        ErrorCode.Standard.INVALID_REQUEST,
        upstream(() -> client.callback(lying, BINDING, REDIRECT, REDIRECT + "?code=c&state=s"))
            .code());
    assertNull(storage.get("anything"));
  }
}
