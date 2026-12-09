package com.udibo.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.http.HttpTransportException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class DirectClientTest {
  private static final String ISSUER = "https://as.example";
  private static final Clock CLOCK =
      Clock.fixed(Instant.parse("2026-01-01T00:00:00Z"), ZoneOffset.UTC);
  private static final String METADATA =
      "{\"issuer\":\"https://as.example\",\"token_endpoint\":\"https://as.example/token\","
          + "\"introspection_endpoint\":\"https://as.example/introspect\"}";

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

  private static Stub discovery() {
    return new Stub().route(ISSUER + "/.well-known/oauth-authorization-server", 200, METADATA);
  }

  private static DirectClient confidential(Stub stub) {
    return DirectClient.builder("app")
        .issuer(ISSUER + "/")
        .clientSecret(Secret.of("s3cret value"))
        .clock(CLOCK)
        .transport(stub)
        .build();
  }

  private static UpstreamOAuth2Exception upstream(org.junit.jupiter.api.function.Executable call) {
    return assertThrows(UpstreamOAuth2Exception.class, call);
  }

  @Test
  void buildRefusesUnsafeOrIncompleteConfiguration() {
    assertThrows(
        IllegalArgumentException.class, () -> DirectClient.builder("").issuer(ISSUER).build());
    assertThrows(IllegalArgumentException.class, () -> DirectClient.builder("app").build());
    for (String bad :
        new String[] {
          "http://as.example", "https://user@as.example", "https://as.example/#x", "https:///x",
          "https://as.example\\x", "http://127.0.0.1", "not a url", "mailto:a@b"
        }) {
      assertThrows(
          IllegalArgumentException.class,
          () -> DirectClient.builder("app").issuer(bad).build(),
          bad);
    }
    assertThrows(
        IllegalArgumentException.class,
        () -> DirectClient.builder("app").issuer(ISSUER + "?a=b").build());
    assertThrows(
        IllegalArgumentException.class,
        () ->
            DirectClient.builder("app").endpoint("authorization_endpoint", ISSUER + "/a").build());
    assertThrows(
        IllegalArgumentException.class,
        () -> DirectClient.builder("app").endpoint("registration_endpoint", ISSUER + "/r"));
    assertThrows(
        IllegalArgumentException.class,
        () ->
            DirectClient.builder("app")
                .issuer(ISSUER)
                .tokenEndpointAuthMethod(ClientAuthMethod.CLIENT_SECRET_POST)
                .build());
    assertThrows(
        IllegalArgumentException.class,
        () ->
            DirectClient.builder("app")
                .issuer(ISSUER)
                .clientSecret(Secret.of("x"))
                .tokenEndpointAuthMethod(ClientAuthMethod.NONE)
                .build());
    assertThrows(
        IllegalArgumentException.class,
        () ->
            DirectClient.builder("app")
                .issuer(ISSUER)
                .requestTimeout(java.time.Duration.ZERO)
                .build());
    DirectClient loopback =
        DirectClient.builder("app").issuer("http://127.0.0.1:8080").allowLoopbackHttp(true).build();
    assertEquals("http://127.0.0.1:8080", loopback.issuer());
    assertThrows(
        IllegalArgumentException.class,
        () ->
            DirectClient.builder("app")
                .issuer("http://localhost:8080")
                .allowLoopbackHttp(true)
                .build());
    loopback.checkRedirectUri("http://127.0.0.1:3000/callback");
    loopback.checkRedirectUri("http://LocalHost:3000/callback");
    assertThrows(
        IllegalArgumentException.class,
        () -> loopback.checkRedirectUri("http://localhost:3000/callback#x"));
    assertThrows(
        IllegalArgumentException.class,
        () -> loopback.checkRedirectUri("http://app.example/callback"));
    assertThrows(
        IllegalArgumentException.class,
        () ->
            DirectClient.builder("app")
                .issuer(ISSUER)
                .build()
                .checkRedirectUri("http://localhost:3000/callback"));
    assertEquals(
        "DirectClient[clientId=app, authMethod=client_secret_basic]",
        confidential(new Stub()).toString());
    assertNull(
        DirectClient.builder("app").endpoint("token_endpoint", ISSUER + "/token").build().issuer());
  }

  @Test
  void discoversAndChecksTheIssuer() throws Exception {
    Stub stub = discovery();
    DirectClient client = confidential(stub);
    Map<String, Object> metadata = client.discover();
    assertEquals(ISSUER + "/token", metadata.get("token_endpoint"));
    client.discover();
    assertEquals(1, stub.sent.size());
    assertEquals("GET", stub.sent.get(0).method());
    assertEquals("application/json", stub.sent.get(0).headers().first("accept").orElseThrow());
    assertThrows(UnsupportedOperationException.class, () -> metadata.put("x", "y"));
  }

  @Test
  void knowsItsAuthorizationEndpointWithoutARequest() throws Exception {
    Stub stub = discovery();
    DirectClient client = confidential(stub);
    assertNull(client.authorizationEndpoint());
    client.discover();
    // This issuer's metadata names no authorization endpoint.
    assertNull(client.authorizationEndpoint());
    assertEquals(1, stub.sent.size());
    DirectClient fixed =
        DirectClient.builder("app")
            .issuer(ISSUER)
            .endpoint("authorization_endpoint", ISSUER + "/authorize")
            .transport(stub)
            .build();
    assertEquals(ISSUER + "/authorize", fixed.authorizationEndpoint());
    assertFalse(fixed.usesDpop());
  }

  @Test
  void ownDiscoveryCacheExpiresOnTheClientClock() throws Exception {
    Stub stub = discovery();
    Instant[] now = {Instant.parse("2026-01-01T00:00:00Z")};
    Clock clock =
        new Clock() {
          @Override
          public ZoneOffset getZone() {
            return ZoneOffset.UTC;
          }

          @Override
          public Clock withZone(java.time.ZoneId zone) {
            return this;
          }

          @Override
          public Instant instant() {
            return now[0];
          }
        };
    DirectClient client =
        DirectClient.builder("app")
            .issuer(ISSUER)
            .clientSecret(Secret.of("s3cret value"))
            .clock(clock)
            .transport(stub)
            .build();
    client.discover();
    now[0] = now[0].plus(MemoryDiscoveryCache.DEFAULT_TTL).minusMillis(1);
    client.discover();
    assertEquals(1, stub.sent.size());
    now[0] = now[0].plusMillis(1);
    client.discover();
    assertEquals(2, stub.sent.size());
  }

  @Test
  void fallsBackToOpenIdConfiguration() throws Exception {
    Stub stub = new Stub().route(ISSUER + "/.well-known/openid-configuration", 200, METADATA);
    assertEquals(ISSUER, confidential(stub).discover().get("issuer"));
    assertEquals(2, stub.sent.size());
  }

  @Test
  void refusesMetadataForAnotherIssuerOrWithUnsafeEndpoints() {
    for (String body :
        new String[] {
          "{\"issuer\":\"https://evil.example\"}",
          "{\"token_endpoint\":\"https://as.example/token\"}",
          "{\"issuer\":\"https://as.example\",\"token_endpoint\":\"http://as.example/token\"}",
          "{\"issuer\":\"https://as.example\",\"jwks_uri\":7}",
          "[]"
        }) {
      Stub stub = new Stub().route(ISSUER + "/.well-known/oauth-authorization-server", 200, body);
      UpstreamOAuth2Exception e = upstream(() -> confidential(stub).discover());
      assertEquals(ErrorCode.Standard.SERVER_ERROR, e.code(), body);
    }
    Stub empty =
        new Stub()
            .route(
                ISSUER + "/.well-known/oauth-authorization-server",
                200,
                "{\"issuer\":\"https://as.example/\",\"userinfo_endpoint\":\"\",\"revocation_endpoint\":null}");
    assertTrue(
        upstream(() -> confidential(empty).clientCredentialsToken(null))
            .description()
            .orElseThrow()
            .contains("token_endpoint"));
  }

  @Test
  void rechecksWhatASharedCacheReturns() {
    DiscoveryCache poisoned =
        (issuer, load) -> new DiscoveryEntry("{\"issuer\":\"https://evil.example\"}", Instant.MAX);
    DirectClient client =
        DirectClient.builder("app")
            .issuer(ISSUER)
            .discoveryCache(poisoned)
            .transport(new Stub())
            .build();
    assertEquals(ErrorCode.Standard.SERVER_ERROR, upstream(client::discover).code());
    DiscoveryCache broken = (issuer, load) -> new DiscoveryEntry("not json", Instant.MAX);
    DirectClient other =
        DirectClient.builder("app")
            .issuer(ISSUER)
            .discoveryCache(broken)
            .transport(new Stub())
            .build();
    assertEquals(ErrorCode.Standard.SERVER_ERROR, upstream(other::discover).code());
    DiscoveryCache failing =
        (issuer, load) -> {
          throw new java.io.IOException("cache down");
        };
    DirectClient third =
        DirectClient.builder("app")
            .issuer(ISSUER)
            .discoveryCache(failing)
            .transport(new Stub())
            .build();
    assertEquals(ErrorCode.Standard.SERVER_ERROR, upstream(third::discover).code());
    DirectClient none =
        DirectClient.builder("app")
            .endpoint("token_endpoint", ISSUER + "/token")
            .transport(new Stub())
            .build();
    assertEquals(ErrorCode.Standard.SERVER_ERROR, upstream(none::discover).code());
  }

  @Test
  void clientCredentialsWithBasicAuthentication() throws Exception {
    Stub stub =
        discovery()
            .route(
                ISSUER + "/token",
                200,
                "{\"access_token\":\"at\",\"token_type\":\"bearer\",\"expires_in\":60,"
                    + "\"scope\":\"read write\",\"refresh_token\":\"rt\"}");
    ClientToken token = confidential(stub).clientCredentialsToken(Scope.of("read", "write"));
    assertEquals("at", token.accessToken().expose());
    assertEquals("rt", token.refreshToken().expose());
    assertEquals(Scope.of("read", "write"), token.scope());
    assertEquals(CLOCK.instant().plusSeconds(60), token.expiresAt());
    assertFalse(token.toString().contains("at,"));
    HttpRequest sent = stub.sent.get(1);
    assertEquals("POST", sent.method());
    assertEquals(
        BasicAuth.encode("app", "s3cret value"),
        sent.headers().first("authorization").orElseThrow());
    assertEquals(
        "application/x-www-form-urlencoded", sent.headers().first("content-type").orElseThrow());
    assertEquals("grant_type=client_credentials&scope=read+write", stub.body(1));
  }

  @Test
  void clientCredentialsWithPostAuthentication() throws Exception {
    Stub stub =
        new Stub()
            .route(ISSUER + "/token", 200, "{\"access_token\":\"at\",\"token_type\":\"Bearer\"}");
    DirectClient client =
        DirectClient.builder("app")
            .endpoint("token_endpoint", ISSUER + "/token")
            .clientSecret(Secret.of("pw&="))
            .tokenEndpointAuthMethod(ClientAuthMethod.CLIENT_SECRET_POST)
            .transport(stub)
            .build();
    ClientToken token = client.clientCredentialsToken(null);
    assertNull(token.scope());
    assertNull(token.expiresAt());
    assertEquals(
        "grant_type=client_credentials&client_id=app&client_secret=pw%26%3D", stub.body(0));
    assertFalse(stub.sent.get(0).headers().contains("authorization"));
  }

  @Test
  void publicClientsCannotUseClientCredentialsOrIntrospect() {
    DirectClient client = DirectClient.builder("app").issuer(ISSUER).transport(new Stub()).build();
    assertEquals(
        ErrorCode.Standard.INVALID_CLIENT,
        upstream(() -> client.clientCredentialsToken(null)).code());
    assertEquals(
        ErrorCode.Standard.INVALID_CLIENT,
        upstream(() -> client.introspect(Secret.of("t"))).code());
  }

  @Test
  void refusesInvalidTokenResponses() {
    String[] bodies = {
      "{\"token_type\":\"Bearer\"}",
      "{\"access_token\":\"\",\"token_type\":\"Bearer\"}",
      "{\"access_token\":\"at\"}",
      "{\"access_token\":\"at\",\"token_type\":\"mac\"}",
      "{\"access_token\":\"at\",\"token_type\":\"Bearer\",\"error\":\"x\"}",
      "{\"access_token\":\"at\",\"token_type\":\"Bearer\",\"id_token\":\"a.b.c\"}",
      "{\"access_token\":\"at\",\"token_type\":\"Bearer\",\"refresh_token\":\"\"}",
      "{\"access_token\":\"at\",\"token_type\":\"Bearer\",\"refresh_token\":5}",
      "{\"access_token\":\"at\",\"token_type\":\"Bearer\",\"scope\":[\"a\"]}",
      "{\"access_token\":\"at\",\"token_type\":\"Bearer\",\"expires_in\":-1}",
      "{\"access_token\":\"at\",\"token_type\":\"Bearer\",\"expires_in\":1.5}",
      "{\"access_token\":\"at\",\"token_type\":\"Bearer\",\"expires_in\":\"60\"}",
      "{\"access_token\":\"at\",\"token_type\":\"Bearer\",\"expires_in\":9223372036854775807}",
      "{\"access_token\":\"[REDACTED]\",\"token_type\":\"Bearer\"}",
      "not json"
    };
    for (String body : bodies) {
      Stub stub = discovery().route(ISSUER + "/token", 200, body);
      assertEquals(
          ErrorCode.Standard.SERVER_ERROR,
          upstream(() -> confidential(stub).clientCredentialsToken(null)).code(),
          body);
    }
    Stub badScope =
        discovery()
            .route(
                ISSUER + "/token",
                200,
                "{\"access_token\":\"at\",\"token_type\":\"Bearer\",\"scope\":\"a\\\"b\"}");
    assertEquals(
        ErrorCode.Standard.INVALID_SCOPE,
        upstream(() -> confidential(badScope).clientCredentialsToken(null)).code());
  }

  @Test
  void mapsErrorResponses() {
    Stub stub =
        discovery()
            .route(
                ISSUER + "/token",
                401,
                "{\"error\":\"invalid_client\",\"error_description\":\"bad\\u0007 secret\",\"error_uri\":\"https://as.example/e\"}");
    UpstreamOAuth2Exception e = upstream(() -> confidential(stub).clientCredentialsToken(null));
    assertEquals(ErrorCode.Standard.INVALID_CLIENT, e.code());
    assertEquals("bad secret", e.description().orElseThrow());
    assertEquals("https://as.example/e", e.uri().orElseThrow());

    Stub custom = discovery().route(ISSUER + "/token", 400, "{\"error\":\"custom_code\"}");
    assertEquals(
        "custom_code",
        upstream(() -> confidential(custom).clientCredentialsToken(null)).code().value());

    String[][] cases = {
      {"500", "{\"error\":\"invalid_client\"}", "temporarily_unavailable"},
      {"503", "down", "temporarily_unavailable"},
      {"302", "", "server_error"},
      {"400", "not json", "server_error"},
      {"400", "{\"error\":\"bad\\\"quote\"}", "server_error"},
      {"400", "{\"error\":7}", "server_error"},
      {"404", "{}", "server_error"}
    };
    for (String[] c : cases) {
      Stub s = discovery().route(ISSUER + "/token", Integer.parseInt(c[0]), c[1]);
      assertEquals(
          c[2],
          upstream(() -> confidential(s).clientCredentialsToken(null)).code().value(),
          c[0] + c[1]);
    }
  }

  @Test
  void mapsTransportFailures() {
    Object[][] cases = {
      {HttpTransportException.Kind.TIMEOUT, "temporarily_unavailable"},
      {HttpTransportException.Kind.FAILED, "temporarily_unavailable"},
      {HttpTransportException.Kind.REFUSED, "server_error"},
      {HttpTransportException.Kind.RESPONSE_TOO_LARGE, "server_error"}
    };
    for (Object[] c : cases) {
      Stub stub = new Stub();
      stub.failure = new HttpTransportException((HttpTransportException.Kind) c[0], "x");
      assertEquals(c[1], upstream(() -> confidential(stub).discover()).code().value());
    }
    HttpTransport broken =
        (request, limits) -> {
          throw new IllegalStateException("boom");
        };
    DirectClient client = DirectClient.builder("app").issuer(ISSUER).transport(broken).build();
    assertEquals(ErrorCode.Standard.TEMPORARILY_UNAVAILABLE, upstream(client::discover).code());
  }

  @Test
  void theDefaultTransportRefusesPrivateNetworksUnlessAllowed() {
    DirectClient refusing =
        DirectClient.builder("app").issuer("http://127.0.0.1:1").allowLoopbackHttp(true).build();
    UpstreamOAuth2Exception e = upstream(refusing::discover);
    assertEquals(ErrorCode.Standard.SERVER_ERROR, e.code());
    DirectClient allowing =
        DirectClient.builder("app")
            .issuer("http://127.0.0.1:1")
            .allowLoopbackHttp(true)
            .allowPrivateNetwork(true)
            .build();
    assertEquals(ErrorCode.Standard.TEMPORARILY_UNAVAILABLE, upstream(allowing::discover).code());
  }

  @Test
  void introspectsWithClientAuthentication() throws Exception {
    Stub stub = discovery().route(ISSUER + "/introspect", 200, "{\"active\":true,\"sub\":\"u\"}");
    Map<String, Object> result = confidential(stub).introspect(Secret.of("tok en"));
    assertEquals(true, result.get("active"));
    assertEquals("token=tok+en", stub.body(1));
  }

  @Test
  void interruptionPropagates() {
    HttpTransport interrupted =
        (request, limits) -> {
          throw new InterruptedException();
        };
    DirectClient client = DirectClient.builder("app").issuer(ISSUER).transport(interrupted).build();
    assertThrows(InterruptedException.class, client::discover);
  }

  @Test
  void providerTextIsCleanedAndCapped() {
    assertEquals("ab", DirectClient.providerText("a\u0000" + (char) 0x202e + "b"));
    assertEquals(512, DirectClient.providerText("x".repeat(600)).length());
  }
}
