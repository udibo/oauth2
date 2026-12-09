package com.udibo.oauth2.testing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.AuthorizationServer;
import com.udibo.oauth2.AuthorizationServerContext;
import com.udibo.oauth2.BasicAuth;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.ClientCredentialsGrant;
import com.udibo.oauth2.DefaultTokenPolicy;
import com.udibo.oauth2.DeviceAuthorization;
import com.udibo.oauth2.DeviceAuthorizationGrant;
import com.udibo.oauth2.DeviceAuthorizationGrantServices;
import com.udibo.oauth2.DeviceAuthorizationKey;
import com.udibo.oauth2.GrantType;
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

class DeviceAuthorizationEndpointTest {
  record App(String id, Set<GrantType> grants) implements Client {}

  record Person(String id) implements User {}

  private static final App DEVICE = new App("tv", Set.of(GrantType.Standard.DEVICE_CODE));
  private static final App OTHER = new App("svc", Set.of(GrantType.Standard.CLIENT_CREDENTIALS));
  private static final Person USER = new Person("u1");

  private final ManualClock clock = ManualClock.at(Instant.parse("2026-01-01T00:00:00Z"));
  private final MemoryUserService<Person> users = MemoryUserService.create();
  private final MemoryClientService<App, Person> clients = MemoryClientService.create(users);
  private final MemoryDeviceAuthorizationService<App, Person> devices =
      MemoryDeviceAuthorizationService.create(clock, Duration.ofMinutes(15), Duration.ofSeconds(5));
  private final MemoryTokenStore<App, Person> store =
      MemoryTokenStore.create(MemoryAuthorizationCodeService.create(), devices, clock);
  private final DeviceAuthorizationGrantServices<App, Person> services =
      DeviceAuthorizationGrantServices.of(
          clients,
          store,
          DefaultTokenPolicy.<App, Person>builder().clock(clock).build(),
          TokenGenerator.opaque(),
          devices);

  DeviceAuthorizationEndpointTest() throws Exception {
    users.register(USER, "alice", Secret.of("pw"));
    clients.register(DEVICE);
    clients.register(OTHER, Secret.of("s3cret"), null);
  }

  private AuthorizationServer<App, Person, DeviceAuthorizationGrantServices<App, Person>> server(
      @Nullable String verificationUri, boolean withDeviceGrant) {
    AuthorizationServerContext.Builder<DeviceAuthorizationGrantServices<App, Person>> context =
        AuthorizationServerContext.builder(services).issuer("https://as.test");
    if (verificationUri != null) {
      context.verificationUri(verificationUri);
    }
    AuthorizationServer.Builder<App, Person, DeviceAuthorizationGrantServices<App, Person>> b =
        AuthorizationServer.<App, Person, DeviceAuthorizationGrantServices<App, Person>>builder(
                context.build())
            .clock(clock)
            .scopesSupported(List.of("read", "write"));
    if (withDeviceGrant) {
      b.grant(DeviceAuthorizationGrant.<App, Person>builder().clock(clock).build());
    } else {
      b.grant(ClientCredentialsGrant.<App, Person>builder().build());
    }
    return b.build();
  }

  private static HttpRequest post(String path, String body) {
    return HttpRequest.builder("POST", URI.create("https://as.test" + path))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(body)
        .build();
  }

  private static Map<String, @Nullable Object> json(HttpResponse response) {
    return Json.parseObject(response.body());
  }

  @Test
  void startsAuthorizationThatTheDeviceRedeemsOnceApproved() throws Exception {
    AuthorizationServer<App, Person, DeviceAuthorizationGrantServices<App, Person>> server =
        server("https://as.test/device", true);
    HttpResponse started =
        server.handleDeviceAuthorizationRequest(
            post("/device_authorization", "client_id=tv&scope=read"));
    assertEquals(200, started.status(), started.bodyText());
    assertEquals("no-store", started.headers().first("cache-control").orElse(null));
    assertEquals("no-cache", started.headers().first("pragma").orElse(null));
    Map<String, @Nullable Object> body = json(started);
    String deviceCode = (String) body.get("device_code");
    String userCode = (String) body.get("user_code");
    assertNotNull(deviceCode);
    assertTrue(userCode != null && userCode.matches("[B-Z2-9]{4}-[B-Z2-9]{4}"));
    assertEquals("https://as.test/device", body.get("verification_uri"));
    assertEquals(900L, ((Number) body.get("expires_in")).longValue());
    assertEquals(5L, ((Number) body.get("interval")).longValue());
    assertFalse(body.containsKey("verification_uri_complete"));

    String poll =
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&client_id=tv"
            + "&device_code="
            + deviceCode;
    HttpResponse pending = server.handleTokenRequest(post("/token", poll));
    assertEquals(400, pending.status());
    assertEquals("authorization_pending", json(pending).get("error"));

    DeviceAuthorization<App, Person> byUserCode = devices.getByUserCode(userCode);
    assertNotNull(byUserCode);
    assertEquals(DEVICE, byUserCode.client());
    devices.approve(DeviceAuthorizationKey.of(byUserCode), USER, null);
    clock.advance(Duration.ofSeconds(5));
    HttpResponse issued = server.handleTokenRequest(post("/token", poll));
    assertEquals(200, issued.status(), issued.bodyText());
    Map<String, @Nullable Object> token = json(issued);
    assertEquals("read", token.get("scope"));
    assertTrue(token.containsKey("refresh_token"));

    clock.advance(Duration.ofSeconds(5));
    HttpResponse again = server.handleTokenRequest(post("/token", poll));
    assertEquals("invalid_grant", json(again).get("error"));

    assertEquals(
        "https://as.test/device_authorization",
        server
            .metadata(server.authorizationContext(post("/", "")))
            .get("device_authorization_endpoint"));
  }

  @Test
  void aDeniedRequestAnswersAccessDeniedWith400() throws Exception {
    AuthorizationServer<App, Person, DeviceAuthorizationGrantServices<App, Person>> server =
        server("https://as.test/device", true);
    Map<String, @Nullable Object> body =
        json(
            server.handleDeviceAuthorizationRequest(post("/device_authorization", "client_id=tv")));
    DeviceAuthorization<App, Person> byUserCode =
        devices.getByUserCode((String) body.get("user_code"));
    assertNotNull(byUserCode);
    devices.deny(DeviceAuthorizationKey.of(byUserCode));
    HttpResponse denied =
        server.handleTokenRequest(
            post(
                "/token",
                "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&client_id=tv"
                    + "&device_code="
                    + body.get("device_code")));
    assertEquals(400, denied.status());
    assertEquals("access_denied", json(denied).get("error"));
  }

  @Test
  void refusesBadRequestsAndMisconfiguredServers() throws Exception {
    AuthorizationServer<App, Person, DeviceAuthorizationGrantServices<App, Person>> server =
        server("https://as.test/device", true);
    HttpResponse repeated =
        server.handleDeviceAuthorizationRequest(
            post("/device_authorization", "client_id=tv&scope=read&scope=write"));
    assertEquals("invalid_request", json(repeated).get("error"));
    HttpResponse get =
        server.handleDeviceAuthorizationRequest(
            HttpRequest.builder("GET", URI.create("https://as.test/device_authorization")).build());
    assertEquals("invalid_request", json(get).get("error"));
    HttpResponse unsupported =
        server.handleDeviceAuthorizationRequest(
            post("/device_authorization", "client_id=tv&scope=admin"));
    assertEquals("invalid_scope", json(unsupported).get("error"));
    HttpResponse unauthorized =
        server.handleDeviceAuthorizationRequest(
            HttpRequest.builder("POST", URI.create("https://as.test/device_authorization"))
                .header("content-type", "application/x-www-form-urlencoded")
                .header("authorization", BasicAuth.encode("svc", "s3cret"))
                .body("")
                .build());
    assertEquals("unauthorized_client", json(unauthorized).get("error"));
    HttpResponse unknown =
        server.handleDeviceAuthorizationRequest(post("/device_authorization", "client_id=nope"));
    assertEquals("invalid_client", json(unknown).get("error"));

    HttpResponse noUri =
        server(null, true)
            .handleDeviceAuthorizationRequest(post("/device_authorization", "client_id=tv"));
    assertEquals(500, noUri.status());
    assertEquals("server_error", json(noUri).get("error"));

    AuthorizationServer<App, Person, DeviceAuthorizationGrantServices<App, Person>> noGrant =
        server("https://as.test/device", false);
    clients.register(new App("both", Set.of(GrantType.Standard.DEVICE_CODE)));
    HttpResponse missing =
        noGrant.handleDeviceAuthorizationRequest(post("/device_authorization", "client_id=both"));
    assertEquals(500, missing.status());
    assertFalse(
        noGrant
            .metadata(noGrant.authorizationContext(post("/", "")))
            .containsKey("device_authorization_endpoint"));
  }
}
