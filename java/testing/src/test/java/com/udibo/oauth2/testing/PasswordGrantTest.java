package com.udibo.oauth2.testing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.AuthorizationServer;
import com.udibo.oauth2.AuthorizationServerContext;
import com.udibo.oauth2.BasicAuth;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.DefaultTokenPolicy;
import com.udibo.oauth2.ErrorCode;
import com.udibo.oauth2.GrantType;
import com.udibo.oauth2.PasswordGrant;
import com.udibo.oauth2.PasswordGrantServices;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.TokenGenerator;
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
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

class PasswordGrantTest {
  record App(String id, Set<GrantType> grants) implements Client {}

  record Person(String id) implements User {}

  private static final App CLIENT = new App("client-1", Set.of(GrantType.Standard.PASSWORD));
  private static final Person USER = new Person("u1");

  private final ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));
  private final MemoryUserService<Person> users = MemoryUserService.create();
  private final MemoryClientService<App, Person> clients = MemoryClientService.create(users);
  private final MemoryTokenStore<App, Person> store =
      MemoryTokenStore.create(
          MemoryAuthorizationCodeService.create(clock, Duration.ofMinutes(10)), clock);
  private final PasswordGrantServices<App, Person> services =
      PasswordGrantServices.of(
          clients,
          store,
          DefaultTokenPolicy.<App, Person>builder().clock(clock).build(),
          TokenGenerator.opaque(),
          users);

  PasswordGrantTest() throws Exception {
    users.register(USER, "alice", Secret.of("pw"));
    clients.register(CLIENT, Secret.of("s3cret"), null);
  }

  private AuthorizationServer<App, Person, PasswordGrantServices<App, Person>> server(
      PasswordGrant<App, Person> grant) {
    return AuthorizationServer.<App, Person, PasswordGrantServices<App, Person>>builder(
            AuthorizationServerContext.builder(services).issuer("https://as.test").build())
        .clock(clock)
        .grant(grant)
        .build();
  }

  private static HttpRequest post(String body) {
    return HttpRequest.builder("POST", URI.create("https://as.test/token"))
        .header("content-type", "application/x-www-form-urlencoded")
        .header("authorization", BasicAuth.encode("client-1", "s3cret"))
        .body(body)
        .build();
  }

  private static Map<String, @Nullable Object> json(HttpResponse response) {
    return Json.parseObject(response.body());
  }

  @Test
  void issuesATokenForTheUsersCredentials() throws Exception {
    PasswordGrant<App, Person> grant = PasswordGrant.<App, Person>builder().clock(clock).build();
    assertEquals("password", grant.grantType());
    assertTrue(grant.issuesIdToken());
    assertEquals(List.of("username", "password", "scope"), grant.singletonParameters());
    assertTrue(grant.settings().allowRefreshToken());
    HttpResponse response =
        server(grant)
            .handleTokenRequest(post("grant_type=password&username=alice&password=pw&scope=read"));
    assertEquals(200, response.status(), response.bodyText());
    Map<String, @Nullable Object> body = json(response);
    assertEquals("read", body.get("scope"));
    assertTrue(body.containsKey("refresh_token"));
    assertEquals(USER, store.getToken((String) body.get("access_token")).user());

    HttpResponse noRefresh =
        server(PasswordGrant.<App, Person>builder().allowRefreshToken(false).build())
            .handleTokenRequest(post("grant_type=password&username=alice&password=pw"));
    assertFalse(json(noRefresh).containsKey("refresh_token"));
  }

  @Test
  void refusesMissingOrWrongCredentials() throws Exception {
    AuthorizationServer<App, Person, PasswordGrantServices<App, Person>> server =
        server(PasswordGrant.<App, Person>builder().build());
    for (String[] c :
        new String[][] {
          {"grant_type=password&password=pw", "invalid_request", "username parameter required"},
          {
            "grant_type=password&username=&password=pw",
            "invalid_request",
            "username parameter required"
          },
          {"grant_type=password&username=alice", "invalid_request", "password parameter required"},
          {
            "grant_type=password&username=alice&password=",
            "invalid_request",
            "password parameter required"
          },
          {
            "grant_type=password&username=alice&password=nope",
            "invalid_grant",
            "user authentication failed"
          },
          {"grant_type=password&username=alice&password=pw&password=x", "invalid_request", null},
        }) {
      HttpResponse response = server.handleTokenRequest(post(c[0]));
      assertEquals(400, response.status(), c[0]);
      assertEquals(c[1], json(response).get("error"), c[0]);
      if (c[2] != null) {
        assertEquals(c[2], json(response).get("error_description"), c[0]);
      }
    }
    assertEquals(
        ErrorCode.Standard.INVALID_CLIENT.value(),
        json(server.handleTokenRequest(
                HttpRequest.builder("POST", URI.create("https://as.test/token"))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .header("authorization", BasicAuth.encode("client-1", "wrong"))
                    .body("grant_type=password&username=alice&password=pw")
                    .build()))
            .get("error"));
  }
}
