package com.udibo.oauth2.testing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.ActorClaim;
import com.udibo.oauth2.AuthorizationServer;
import com.udibo.oauth2.AuthorizationServerContext;
import com.udibo.oauth2.BasicAuth;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.DefaultTokenPolicy;
import com.udibo.oauth2.ErrorCode;
import com.udibo.oauth2.GrantServices;
import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.RefreshToken;
import com.udibo.oauth2.RotatedOutRevocationEvent;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.TokenConfirmation;
import com.udibo.oauth2.TokenGenerator;
import com.udibo.oauth2.TokenStore;
import com.udibo.oauth2.TokenTypeHint;
import com.udibo.oauth2.User;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.internal.Json;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

class RevocationIntrospectionTest {
  record App(String id) implements Client {}

  record Person(String id, String name) implements User {
    @Override
    public Optional<String> username() {
      return Optional.of(name);
    }
  }

  /** A store that can fail or lose a revocation race on demand. */
  static final class SwitchableStore implements TokenStore<App, Person> {
    final MemoryTokenStore<App, Person> backing;
    boolean failReads;
    boolean loseRevokeRace;

    SwitchableStore(MemoryTokenStore<App, Person> backing) {
      this.backing = backing;
    }

    @Override
    public @Nullable Token<App, Person> getToken(String accessToken) {
      if (failReads) {
        throw new IllegalStateException("database down");
      }
      return backing.getToken(accessToken);
    }

    @Override
    public @Nullable RefreshToken<App, Person> getRefreshToken(String refreshToken) {
      return backing.getRefreshToken(refreshToken);
    }

    @Override
    public Token<App, Person> save(Token<App, Person> token) {
      return backing.save(token);
    }

    @Override
    public RefreshToken<App, Person> saveRefreshToken(RefreshToken<App, Person> token) {
      return backing.saveRefreshToken(token);
    }

    @Override
    public boolean revoke(String value, TokenTypeHint tokenType) {
      if (loseRevokeRace) {
        RefreshToken<App, Person> current = backing.getRefreshToken(value);
        if (current != null) {
          backing.rotate(
              current,
              RefreshToken.of(
                      current.token().toBuilder().accessToken(Secret.of("next-at")).build(),
                      Secret.of("next-rt"))
                  .withFamily(current.familyId(), current.familyCreatedAt()));
        }
        return false;
      }
      return backing.revoke(value, tokenType);
    }

    @Override
    public @Nullable RefreshToken<App, Person> getRevokedRefreshToken(String refreshToken) {
      return backing.getRevokedRefreshToken(refreshToken);
    }

    @Override
    public boolean revokeFamily(String familyId) {
      return backing.revokeFamily(familyId);
    }

    @Override
    public boolean revokeByUser(String userId) {
      return backing.revokeByUser(userId);
    }
  }

  private static final String ISSUER = "https://as.test";
  private static final App CLIENT = new App("client-1");
  private static final App OTHER = new App("client-2");
  private static final Person USER = new Person("u1", "alice");

  private final ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));
  private final MemoryUserService<Person> users = MemoryUserService.create();
  private final MemoryClientService<App, Person> clients = MemoryClientService.create(users);
  private final MemoryTokenStore<App, Person> memory =
      MemoryTokenStore.create(
          MemoryAuthorizationCodeService.create(clock, Duration.ofMinutes(10)), clock);
  private final SwitchableStore store = new SwitchableStore(memory);
  private final GrantServices<App, Person> services =
      GrantServices.of(
          clients,
          store,
          DefaultTokenPolicy.<App, Person>builder().clock(clock).build(),
          TokenGenerator.opaque());
  private final List<RotatedOutRevocationEvent<App, Person>> events = new ArrayList<>();

  RevocationIntrospectionTest() throws Exception {
    users.register(USER, "alice", Secret.of("pw"));
    clients.register(CLIENT, Secret.of("s3cret"), null);
    clients.register(OTHER, Secret.of("s3cret"), null);
    clients.register(new App("public-1"));
  }

  private AuthorizationServer.Builder<App, Person, GrantServices<App, Person>> builder() {
    return AuthorizationServer.<App, Person, GrantServices<App, Person>>builder(
            AuthorizationServerContext.builder(services).issuer(ISSUER).build())
        .clock(clock)
        .onRotatedOutRevocation(events::add);
  }

  private static HttpRequest post(String path, String clientId, String... pairs) {
    StringBuilder body = new StringBuilder();
    for (int i = 0; i < pairs.length; i += 2) {
      if (!body.isEmpty()) {
        body.append('&');
      }
      body.append(pairs[i])
          .append('=')
          .append(URLEncoder.encode(pairs[i + 1], StandardCharsets.UTF_8));
    }
    return HttpRequest.builder("POST", URI.create(ISSUER + path))
        .header("content-type", "application/x-www-form-urlencoded")
        .header("authorization", BasicAuth.encode(clientId, "s3cret"))
        .body(body.toString())
        .build();
  }

  private Token<App, Person> access(String value, App client) {
    return memory.save(
        Token.<App, Person>builder(Secret.of(value), client)
            .user(USER)
            .scope(Scope.of("read"))
            .accessTokenExpiresAt(clock.instant().plusSeconds(600))
            .build());
  }

  private RefreshToken<App, Person> refresh(String value, App client, String family) {
    return memory.saveRefreshToken(
        RefreshToken.of(
                Token.<App, Person>builder(Secret.of("at-" + value), client).user(USER).build(),
                Secret.of(value))
            .withRefreshTokenExpiresAt(clock.instant().plus(Duration.ofDays(1)))
            .withFamily(family, clock.instant()));
  }

  private static Map<String, @Nullable Object> json(HttpResponse response) {
    return Json.parseObject(response.body());
  }

  private static void assertError(HttpResponse response, int status, ErrorCode.Standard code) {
    assertEquals(status, response.status(), response.bodyText());
    assertEquals(code.value(), json(response).get("error"));
  }

  @Test
  void revokesOnlyTheClientsOwnTokens() throws Exception {
    AuthorizationServer<App, Person, GrantServices<App, Person>> server = builder().build();
    access("mine", CLIENT);
    access("theirs", OTHER);
    refresh("rt-mine", CLIENT, "f1");

    HttpResponse response =
        server.handleRevocationRequest(post("/revoke", "client-1", "token", "mine"));
    assertEquals(200, response.status());
    assertEquals(0, response.bodyLength());
    assertNull(memory.getToken("mine"));

    assertEquals(
        200,
        server.handleRevocationRequest(post("/revoke", "client-1", "token", "theirs")).status());
    assertNotNull(memory.getToken("theirs"));
    assertEquals(
        200,
        server
            .handleRevocationRequest(
                post("/revoke", "client-1", "token", "rt-mine", "token_type_hint", "refresh_token"))
            .status());
    assertNull(memory.getRefreshToken("rt-mine"));
    assertEquals(
        200,
        server.handleRevocationRequest(post("/revoke", "client-1", "token", "unknown")).status());
    assertEquals(
        200,
        server
            .handleRevocationRequest(
                post("/revoke", "client-1", "token", Secret.of("x").toString()))
            .status());
    assertTrue(events.isEmpty());
  }

  @Test
  void revokesTheFamilyOfARotatedOutRefreshToken() throws Exception {
    AuthorizationServer<App, Person, GrantServices<App, Person>> server = builder().build();
    RefreshToken<App, Person> first = refresh("rt-1", CLIENT, "fam");
    RefreshToken<App, Person> second =
        RefreshToken.of(
                Token.<App, Person>builder(Secret.of("at-2"), CLIENT).user(USER).build(),
                Secret.of("rt-2"))
            .withFamily("fam", clock.instant());
    assertNotNull(memory.rotate(first, second));

    assertEquals(
        200, server.handleRevocationRequest(post("/revoke", "client-2", "token", "rt-1")).status());
    assertNotNull(memory.getRefreshToken("rt-2"));
    assertTrue(events.isEmpty());

    assertEquals(
        200, server.handleRevocationRequest(post("/revoke", "client-1", "token", "rt-1")).status());
    assertNull(memory.getRefreshToken("rt-2"));
    assertEquals(1, events.size());
    assertEquals("fam", events.get(0).familyId());
    assertEquals(CLIENT, events.get(0).client());
    assertEquals(USER, events.get(0).user());
    assertTrue(events.get(0).familyRevoked());
    // A plain revoked token, with no rotation, revokes nothing more.
    refresh("rt-plain", CLIENT, "fam2");
    memory.revoke("rt-plain", TokenTypeHint.REFRESH_TOKEN);
    server.handleRevocationRequest(post("/revoke", "client-1", "token", "rt-plain"));
    assertEquals(1, events.size());
  }

  @Test
  void revokesTheFamilyWhenARotationWinsTheRace() throws Exception {
    AuthorizationServer<App, Person, GrantServices<App, Person>> server =
        builder()
            .onRotatedOutRevocation(event -> {
              throw new IllegalStateException("hook down");
            })
            .build();
    refresh("rt-race", CLIENT, "race");
    store.loseRevokeRace = true;
    assertEquals(
        200,
        server.handleRevocationRequest(post("/revoke", "client-1", "token", "rt-race")).status());
    assertNull(memory.getRefreshToken("next-rt"));
    access("at-race", CLIENT);
    assertEquals(
        200,
        server.handleRevocationRequest(post("/revoke", "client-1", "token", "at-race")).status());
  }

  @Test
  void refusesMalformedRevocationRequests() throws Exception {
    AuthorizationServer<App, Person, GrantServices<App, Person>> server = builder().build();
    assertError(
        server.handleRevocationRequest(post("/revoke", "client-1")),
        400,
        ErrorCode.Standard.INVALID_REQUEST);
    assertError(
        server.handleRevocationRequest(post("/revoke", "client-1", "token", "a", "token", "b")),
        400,
        ErrorCode.Standard.INVALID_REQUEST);
    assertError(
        server.handleRevocationRequest(HttpRequest.get(URI.create(ISSUER + "/revoke"))),
        400,
        ErrorCode.Standard.INVALID_REQUEST);
    assertError(
        server.handleRevocationRequest(
            HttpRequest.builder("POST", URI.create(ISSUER + "/revoke")).body("token=a").build()),
        400,
        ErrorCode.Standard.INVALID_REQUEST);
    HttpResponse unauthenticated =
        server.handleRevocationRequest(
            HttpRequest.builder("POST", URI.create(ISSUER + "/revoke"))
                .header("content-type", "application/x-www-form-urlencoded")
                .header("authorization", BasicAuth.encode("client-1", "wrong"))
                .body("token=a")
                .build());
    assertError(unauthenticated, 401, ErrorCode.Standard.INVALID_CLIENT);
    assertTrue(unauthenticated.headers().first("www-authenticate").isPresent());
    store.failReads = true;
    assertError(
        server.handleRevocationRequest(post("/revoke", "client-1", "token", "a")),
        500,
        ErrorCode.Standard.SERVER_ERROR);
  }

  @Test
  void introspectsActiveTokens() throws Exception {
    Map<String, @Nullable Object> extra = new HashMap<>();
    extra.put("tenant", "acme");
    extra.put("sub", "spoofed");
    extra.put("username", "spoofed");
    extra.put("act", "spoofed");
    extra.put("cnf", "spoofed");
    extra.put("iss", "spoofed");
    extra.put("nothing", null);
    AuthorizationServer<App, Person, GrantServices<App, Person>> server =
        builder().introspectionClaims(token -> extra).build();
    memory.save(
        Token.<App, Person>builder(Secret.of("bound"), CLIENT)
            .user(USER)
            .scope(Scope.of("read"))
            .resource("https://api.test/")
            .actor(new ActorClaim("support", "console", new ActorClaim("root", "cli", null)))
            .confirmation(new TokenConfirmation("jkt-1"))
            .accessTokenExpiresAt(clock.instant().plusMillis(600_500))
            .build());

    HttpResponse response =
        server.handleIntrospectionRequest(post("/introspect", "client-2", "token", "bound"));
    assertEquals(200, response.status(), response.bodyText());
    assertEquals("no-store", response.headers().first("cache-control").orElseThrow());
    Map<String, @Nullable Object> body = json(response);
    assertEquals(true, body.get("active"));
    assertEquals("client-1", body.get("client_id"));
    assertEquals("DPoP", body.get("token_type"));
    assertEquals("https://api.test/", body.get("aud"));
    assertEquals(
        Map.of(
            "sub",
            "support",
            "client_id",
            "console",
            "act",
            Map.of("sub", "root", "client_id", "cli")),
        body.get("act"));
    assertEquals(Map.of("jkt", "jkt-1"), body.get("cnf"));
    assertEquals("read", body.get("scope"));
    assertEquals(clock.instant().getEpochSecond() + 600, ((Number) body.get("exp")).longValue());
    assertEquals(ISSUER, body.get("iss"));
    assertEquals("u1", body.get("sub"));
    assertEquals("alice", body.get("username"));
    assertEquals("acme", body.get("tenant"));
    assertFalse(body.containsKey("nothing"));

    memory.save(Token.<App, Person>builder(Secret.of("machine"), CLIENT).build());
    Map<String, @Nullable Object> machine =
        json(
            server.handleIntrospectionRequest(post("/introspect", "client-1", "token", "machine")));
    assertEquals("Bearer", machine.get("token_type"));
    assertFalse(machine.containsKey("sub"));
    assertFalse(machine.containsKey("username"));
    assertFalse(machine.containsKey("act"));
    assertFalse(machine.containsKey("exp"));
    assertFalse(machine.containsKey("scope"));
    assertEquals("acme", machine.get("tenant"));

    refresh("rt-1", CLIENT, "fam");
    Map<String, @Nullable Object> refreshBody =
        json(
            builder()
                .build()
                .handleIntrospectionRequest(
                    post(
                        "/introspect",
                        "client-1",
                        "token",
                        "rt-1",
                        "token_type_hint",
                        "refresh_token")));
    assertEquals(true, refreshBody.get("active"));
    assertFalse(refreshBody.containsKey("token_type"));
    assertEquals(
        clock.instant().plus(Duration.ofDays(1)).getEpochSecond(),
        ((Number) refreshBody.get("exp")).longValue());
    assertEquals(
        true,
        json(builder()
                .build()
                .handleIntrospectionRequest(post("/introspect", "client-1", "token", "rt-1")))
            .get("active"));
  }

  @Test
  void answersInactiveForUnknownExpiredOrRefusedTokens() throws Exception {
    List<TokenTypeHint> asked = new ArrayList<>();
    AuthorizationServer<App, Person, GrantServices<App, Person>> server =
        builder()
            .canIntrospectToken((client, token, type) -> {
              asked.add(type);
              return client.id().equals(token.client().id());
            })
            .build();
    access("mine", CLIENT);
    assertEquals(
        Map.of("active", false),
        json(server.handleIntrospectionRequest(post("/introspect", "client-2", "token", "mine"))));
    assertEquals(
        true,
        json(server.handleIntrospectionRequest(post("/introspect", "client-1", "token", "mine")))
            .get("active"));
    assertEquals(List.of(TokenTypeHint.ACCESS_TOKEN, TokenTypeHint.ACCESS_TOKEN), asked);
    assertEquals(
        Map.of("active", false),
        json(
            server.handleIntrospectionRequest(
                post(
                    "/introspect",
                    "client-1",
                    "token",
                    "unknown",
                    "token_type_hint",
                    "refresh_token"))));
    clock.advance(Duration.ofMinutes(10));
    assertEquals(
        Map.of("active", false),
        json(server.handleIntrospectionRequest(post("/introspect", "client-1", "token", "mine"))));
    assertEquals(2, asked.size());

    AuthorizationServer<App, Person, GrantServices<App, Person>> refusing =
        builder()
            .canIntrospectToken((client, token, type) -> {
              throw OAuth2Exception.of(ErrorCode.Standard.ACCESS_DENIED, "no");
            })
            .build();
    access("other", CLIENT);
    assertEquals(
        Map.of("active", false),
        json(
            refusing.handleIntrospectionRequest(
                post("/introspect", "client-1", "token", "other"))));
  }

  @Test
  void refusesPublicClientsAndMalformedIntrospection() throws Exception {
    AuthorizationServer<App, Person, GrantServices<App, Person>> server = builder().build();
    HttpRequest publicClient =
        HttpRequest.builder("POST", URI.create(ISSUER + "/introspect"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body("token=a&client_id=public-1")
            .build();
    assertError(
        server.handleIntrospectionRequest(publicClient), 401, ErrorCode.Standard.INVALID_CLIENT);
    assertError(
        server.handleIntrospectionRequest(post("/introspect", "client-1")),
        400,
        ErrorCode.Standard.INVALID_REQUEST);
    assertError(
        server.handleIntrospectionRequest(
            post(
                "/introspect",
                "client-1",
                "token",
                "a",
                "token_type_hint",
                "x",
                "token_type_hint",
                "y")),
        400,
        ErrorCode.Standard.INVALID_REQUEST);
    store.failReads = true;
    assertError(
        server.handleIntrospectionRequest(post("/introspect", "client-1", "token", "a")),
        500,
        ErrorCode.Standard.SERVER_ERROR);
    AuthorizationServer<App, Person, GrantServices<App, Person>> interrupted =
        AuthorizationServer.<App, Person, GrantServices<App, Person>>builder(
                request -> {
                  throw new InterruptedException();
                })
            .build();
    assertThrows(
        InterruptedException.class,
        () ->
            interrupted.handleIntrospectionRequest(post("/introspect", "client-1", "token", "a")));
    assertThrows(
        InterruptedException.class,
        () -> interrupted.handleRevocationRequest(post("/revoke", "client-1", "token", "a")));
  }
}
