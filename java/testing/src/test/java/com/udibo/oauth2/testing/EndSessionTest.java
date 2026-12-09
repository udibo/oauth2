package com.udibo.oauth2.testing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.AuthorizationServer;
import com.udibo.oauth2.AuthorizationServerContext;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.ClientCredentialsGrant;
import com.udibo.oauth2.DefaultTokenPolicy;
import com.udibo.oauth2.EndSessionContext;
import com.udibo.oauth2.EndSessionResult;
import com.udibo.oauth2.GrantServices;
import com.udibo.oauth2.GrantType;
import com.udibo.oauth2.RotatingSigningKeyProvider;
import com.udibo.oauth2.SigningAlgorithm;
import com.udibo.oauth2.SigningKey;
import com.udibo.oauth2.StaticSigningKeyProvider;
import com.udibo.oauth2.TokenGenerator;
import com.udibo.oauth2.User;
import com.udibo.oauth2.crypto.Crypto;
import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.internal.Json;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

class EndSessionTest {
  record App(String id, Set<GrantType> grants, List<String> postLogoutRedirectUris)
      implements Client {}

  record Person(String id) implements User {}

  private static final String ISSUER = "https://as.test";
  private static final App RP =
      new App(
          "rp",
          Set.of(GrantType.Standard.CLIENT_CREDENTIALS),
          List.of("https://rp.test/signed-out?x=1", "https://rp.test/bye"));
  private static final App OTHER = new App("other", Set.of(), List.of());
  private static final SigningKey ES = SigningKey.generate(SigningAlgorithm.ES256);
  private static final SigningKey RS = SigningKey.generate(SigningAlgorithm.RS256);

  private final ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));
  private final MemoryUserService<Person> users = MemoryUserService.create();
  private final MemoryClientService<App, Person> clients = MemoryClientService.create(users);
  private final GrantServices<App, Person> services =
      GrantServices.of(
          clients,
          MemoryTokenStore.create(MemoryAuthorizationCodeService.create(), clock),
          DefaultTokenPolicy.<App, Person>builder().clock(clock).build(),
          TokenGenerator.opaque());
  private final List<EndSessionContext<App>> calls = new ArrayList<>();
  private EndSessionResult result =
      EndSessionResult.of(
          HttpHeaders.of("Set-Cookie", "session=; Max-Age=0", "Cache-Control", "max-age=60"),
          "https://as.test/signed-out");

  EndSessionTest() throws Exception {
    clients.register(RP);
    clients.register(OTHER);
  }

  private AuthorizationServer.Builder<App, Person, GrantServices<App, Person>> builder() {
    return AuthorizationServer.<App, Person, GrantServices<App, Person>>builder(
            AuthorizationServerContext.builder(services).issuer(ISSUER).build())
        .clock(clock)
        .grant(ClientCredentialsGrant.<App, Person>builder().build());
  }

  private AuthorizationServer<App, Person, GrantServices<App, Person>> server() {
    return builder()
        .signingKeys(new RotatingSigningKeyProvider(List.of(ES, RS), List.of()))
        .endSession(context -> {
          calls.add(context);
          return result;
        })
        .build();
  }

  private static HttpRequest get(String query) {
    return HttpRequest.builder("GET", URI.create(ISSUER + "/end_session?" + query)).build();
  }

  private String hint(SigningKey key, Map<String, Object> claims, Map<String, Object> header) {
    Map<String, Object> payload = new LinkedHashMap<>();
    payload.put("iss", ISSUER);
    payload.put("sub", "u1");
    payload.put("aud", "rp");
    payload.put("exp", clock.instant().getEpochSecond() - 10);
    payload.putAll(claims);
    return key.signJwt(payload, header);
  }

  @Test
  void endsTheSessionAndRedirectsToARegisteredUriWithState() throws Exception {
    HttpResponse response =
        server()
            .handleEndSessionRequest(
                get(
                    "client_id=rp&post_logout_redirect_uri=https%3A%2F%2Frp.test%2Fsigned-out%3Fx%3D1"
                        + "&state=a%20b&logout_hint=alice"));
    assertEquals(302, response.status());
    assertEquals(
        "https://rp.test/signed-out?x=1&state=a+b",
        response.headers().first("location").orElse(null));
    assertEquals("no-store", response.headers().first("cache-control").orElse(null));
    assertEquals("session=; Max-Age=0", response.headers().first("set-cookie").orElse(null));
    assertEquals(1, calls.size());
    assertEquals(RP, calls.get(0).client());
    assertNull(calls.get(0).subject());
    assertEquals("alice", calls.get(0).logoutHint());
  }

  @Test
  void stillEndsTheSessionWhenTheRedirectIsUnauthorized() throws Exception {
    HttpResponse unregistered =
        server()
            .handleEndSessionRequest(
                get("client_id=rp&post_logout_redirect_uri=https%3A%2F%2Fevil.test%2F&state=s"));
    assertEquals(302, unregistered.status());
    assertEquals(
        "https://as.test/signed-out", unregistered.headers().first("location").orElse(null));
    HttpResponse unknownClient =
        server()
            .handleEndSessionRequest(
                get("client_id=nobody&post_logout_redirect_uri=https%3A%2F%2Frp.test%2Fbye"));
    assertEquals(
        "https://as.test/signed-out", unknownClient.headers().first("location").orElse(null));
    assertEquals(2, calls.size());
    assertNull(calls.get(1).client());

    result = EndSessionResult.of(HttpHeaders.of("Location", "https://evil.test/"), null);
    HttpResponse bare = server().handleEndSessionRequest(get("client_id=rp"));
    assertEquals(204, bare.status());
    assertFalse(bare.headers().contains("location"));
    assertEquals("no-store", bare.headers().first("cache-control").orElse(null));

    HttpResponse plain =
        server()
            .handleEndSessionRequest(
                get("client_id=rp&post_logout_redirect_uri=https%3A%2F%2Frp.test%2Fbye&state="));
    assertEquals("https://rp.test/bye", plain.headers().first("location").orElse(null));
  }

  @Test
  void usesTheFallbackWithoutClearingASessionWhenRefused() throws Exception {
    result = EndSessionResult.refused("https://as.test/still-signed-in");
    HttpResponse refused =
        server()
            .handleEndSessionRequest(
                get("client_id=rp&post_logout_redirect_uri=https%3A%2F%2Frp.test%2Fbye"));
    assertEquals(302, refused.status());
    assertEquals(
        "https://as.test/still-signed-in", refused.headers().first("location").orElse(null));
    assertFalse(refused.headers().contains("set-cookie"));

    result = EndSessionResult.refused(null);
    HttpResponse bare = server().handleEndSessionRequest(get("client_id=rp"));
    assertEquals(204, bare.status());

    AuthorizationServer<App, Person, GrantServices<App, Person>> nullResult =
        builder().endSession(context -> null).build();
    assertEquals(204, nullResult.handleEndSessionRequest(get("")).status());
  }

  @Test
  void readsTheSubjectAndClientFromAnExpiredHint() throws Exception {
    HttpResponse response =
        server().handleEndSessionRequest(get("id_token_hint=" + hint(ES, Map.of(), Map.of())));
    assertEquals(302, response.status());
    assertEquals("u1", calls.get(0).subject());
    assertEquals(RP, calls.get(0).client());

    server()
        .handleEndSessionRequest(
            get("id_token_hint=" + hint(RS, Map.of("aud", List.of("rp", "x")), Map.of())));
    assertEquals("u1", calls.get(1).subject());
    assertEquals(RP, calls.get(1).client());
  }

  @Test
  void refusesAClientIdThatDisagreesWithTheHintsAudience() throws Exception {
    HttpResponse response =
        server()
            .handleEndSessionRequest(
                get("client_id=other&id_token_hint=" + hint(ES, Map.of(), Map.of())));
    assertEquals(400, response.status());
    assertEquals("invalid_request", Json.parseObject(response.body()).get("error"));
    assertTrue(calls.isEmpty());

    HttpResponse matching =
        server()
            .handleEndSessionRequest(
                get("client_id=rp&id_token_hint=" + hint(ES, Map.of(), Map.of())));
    assertEquals(302, matching.status());
    assertEquals("u1", calls.get(0).subject());
  }

  @Test
  void ignoresHintsItCannotTrust() throws Exception {
    AuthorizationServer<App, Person, GrantServices<App, Person>> server = server();
    List<String> hints =
        List.of(
            hint(ES, Map.of("iss", "https://other.test"), Map.of()),
            hint(ES, Map.of(), Map.of("typ", "at+jwt")),
            hint(SigningKey.generate(SigningAlgorithm.ES256), Map.of(), Map.of()),
            Crypto.base64urlEncode("[1]".getBytes(StandardCharsets.UTF_8)) + ".e30.sig",
            "%%%",
            hint(ES, Map.of("sub", 5, "aud", 7), Map.of()));
    for (String bad : hints) {
      server.handleEndSessionRequest(
          get("id_token_hint=" + java.net.URLEncoder.encode(bad, StandardCharsets.UTF_8)));
    }
    assertEquals(hints.size(), calls.size());
    for (int i = 0; i < 5; i++) {
      assertNull(calls.get(i).subject(), "hint " + i);
      assertNull(calls.get(i).client(), "hint " + i);
    }
    assertNull(calls.get(5).subject());
  }

  @Test
  void verifiesAHintWithNoKidWithTheCurrentKeyAndARotatedOutKeyByKid() throws Exception {
    Map<String, Object> payload = new LinkedHashMap<>();
    payload.put("iss", ISSUER);
    payload.put("sub", "u1");
    payload.put("aud", "rp");
    String kidless =
        com.udibo.oauth2.internal.Jws.sign(
            Map.of("alg", "ES256"),
            payload,
            com.udibo.oauth2.internal.Jwk.importPrivate(
                Json.parseObject(ES.exportJwk().expose().getBytes(StandardCharsets.UTF_8))));
    server().handleEndSessionRequest(get("id_token_hint=" + kidless));
    assertEquals("u1", calls.get(0).subject());
    server()
        .handleEndSessionRequest(get("id_token_hint=" + hint(ES, Map.of(), Map.of("kid", "gone"))));
    assertNull(calls.get(1).subject());

    SigningKey old = SigningKey.generate(SigningAlgorithm.ES256);
    AuthorizationServer<App, Person, GrantServices<App, Person>> rotated =
        builder()
            .signingKeys(new RotatingSigningKeyProvider(List.of(ES), List.of(old)))
            .endSession(context -> {
              calls.add(context);
              return null;
            })
            .build();
    rotated.handleEndSessionRequest(get("id_token_hint=" + hint(old, Map.of(), Map.of())));
    assertEquals("u1", calls.get(2).subject());
  }

  @Test
  void resolvesTheContextOnceAndSurvivesAFailingResolver() throws Exception {
    AtomicInteger resolutions = new AtomicInteger();
    AuthorizationServer<App, Person, GrantServices<App, Person>> counted =
        AuthorizationServer.<App, Person, GrantServices<App, Person>>builder(
                request -> {
                  resolutions.incrementAndGet();
                  return AuthorizationServerContext.builder(services).issuer(ISSUER).build();
                })
            .clock(clock)
            .signingKeys(new StaticSigningKeyProvider(List.of(ES)))
            .endSession(context -> {
              calls.add(context);
              return null;
            })
            .build();
    counted.handleEndSessionRequest(get("id_token_hint=" + hint(ES, Map.of(), Map.of())));
    assertEquals(1, resolutions.get());
    assertEquals(RP, calls.get(0).client());

    AuthorizationServer<App, Person, GrantServices<App, Person>> failing =
        AuthorizationServer.<App, Person, GrantServices<App, Person>>builder(
                request -> {
                  throw new IllegalStateException("tenant lookup down");
                })
            .clock(clock)
            .signingKeys(new StaticSigningKeyProvider(List.of(ES)))
            .endSession(context -> {
              calls.add(context);
              return null;
            })
            .build();
    HttpResponse response =
        failing.handleEndSessionRequest(get("id_token_hint=" + hint(ES, Map.of(), Map.of())));
    assertEquals(204, response.status());
    assertNull(calls.get(1).subject());
  }

  @Test
  void ignoresTheHintWithoutSigningKeys() throws Exception {
    AuthorizationServer<App, Person, GrantServices<App, Person>> server =
        builder()
            .endSession(context -> {
              calls.add(context);
              return null;
            })
            .build();
    server.handleEndSessionRequest(get("id_token_hint=" + hint(ES, Map.of(), Map.of())));
    assertNull(calls.get(0).subject());
    assertNull(calls.get(0).client());
  }

  @Test
  void readsAPostBodyAndRefusesAnOversizedOne() throws Exception {
    AuthorizationServer<App, Person, GrantServices<App, Person>> server =
        builder()
            .maxBodyBytes(80)
            .endSession(context -> {
              calls.add(context);
              return null;
            })
            .build();
    HttpResponse ok =
        server.handleEndSessionRequest(
            HttpRequest.builder("POST", URI.create(ISSUER + "/end_session"))
                .header("content-type", "application/x-www-form-urlencoded")
                .body("client_id=rp&post_logout_redirect_uri=https%3A%2F%2Frp.test%2Fbye")
                .build());
    assertEquals("https://rp.test/bye", ok.headers().first("location").orElse(null));
    HttpResponse big =
        server.handleEndSessionRequest(
            HttpRequest.builder("POST", URI.create(ISSUER + "/end_session"))
                .header("content-type", "application/x-www-form-urlencoded")
                .body("client_id=" + "x".repeat(100))
                .build());
    assertEquals(413, big.status());
    assertEquals(1, calls.size());
  }

  @Test
  void is404AndUnadvertisedUntilTheAppWiresEndSession() throws Exception {
    AuthorizationServer<App, Person, GrantServices<App, Person>> without =
        builder().signingKeys(new StaticSigningKeyProvider(List.of(ES))).build();
    HttpResponse response = without.handleEndSessionRequest(get(""));
    assertEquals(404, response.status());
    assertEquals(0, response.body().length);
    HttpRequest discovery =
        HttpRequest.builder("GET", URI.create(ISSUER + "/.well-known/openid-configuration"))
            .build();
    assertFalse(
        Json.parseObject(without.handleOidcMetadataRequest(discovery).body())
            .containsKey("end_session_endpoint"));
    assertEquals(
        ISSUER + "/end_session",
        Json.parseObject(server().handleOidcMetadataRequest(discovery).body())
            .get("end_session_endpoint"));
  }

  @Test
  void answersServerErrorWhenTheHandlerFails() throws Exception {
    AuthorizationServer<App, Person, GrantServices<App, Person>> server =
        builder()
            .endSession(context -> {
              throw new IllegalStateException("store down");
            })
            .build();
    HttpResponse response = server.handleEndSessionRequest(get("client_id=rp"));
    assertEquals(500, response.status());
    assertFalse(response.bodyText().contains("store down"));
  }
}
