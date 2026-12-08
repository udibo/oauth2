package com.udibo.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpLimits;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import org.junit.jupiter.api.Test;

/** Refresh, revocation and the device grant. */
class GrantsTest {
  private static final String ISSUER = "https://as.example";
  private static final String TOKEN = "{\"access_token\":\"at\",\"token_type\":\"Bearer\"}";

  private static final class MutableClock extends Clock {
    Instant now = Instant.parse("2026-01-01T00:00:00Z");

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return now;
    }
  }

  /** Answers each request with the next queued response. */
  private static final class Queue implements HttpTransport {
    final Deque<HttpResponse> responses = new ArrayDeque<>();
    final List<HttpRequest> sent = new ArrayList<>();

    Queue then(int status, String body) {
      responses.add(
          HttpResponse.of(status, HttpHeaders.of("Content-Type", "application/json"), body));
      return this;
    }

    @Override
    public HttpResponse send(HttpRequest request, HttpLimits limits) {
      sent.add(request);
      return responses.remove();
    }

    String body(int index) {
      return new String(sent.get(index).body(), StandardCharsets.UTF_8);
    }
  }

  private final MutableClock clock = new MutableClock();
  private final List<Duration> waits = new ArrayList<>();

  private DirectClient client(Queue queue) {
    return DirectClient.builder("app")
        .issuer(ISSUER)
        .endpoint("token_endpoint", ISSUER + "/token")
        .endpoint("revocation_endpoint", ISSUER + "/revoke")
        .endpoint("device_authorization_endpoint", ISSUER + "/device")
        .clock(clock)
        .sleeper(d -> {
          waits.add(d);
          clock.now = clock.now.plus(d);
        })
        .transport(queue)
        .build();
  }

  private static UpstreamOAuth2Exception upstream(org.junit.jupiter.api.function.Executable call) {
    return assertThrows(UpstreamOAuth2Exception.class, call);
  }

  @Test
  void refreshKeepsTheRefreshTokenUnlessRotated() throws Exception {
    Queue queue =
        new Queue()
            .then(200, TOKEN)
            .then(
                200,
                "{\"access_token\":\"at2\",\"token_type\":\"Bearer\",\"refresh_token\":\"r2\"}");
    DirectClient client = client(queue);
    ClientToken kept = client.refresh(Secret.of("r1"), Scope.of("read"));
    assertEquals("r1", kept.refreshToken().expose());
    assertEquals(
        "grant_type=refresh_token&refresh_token=r1&scope=read&client_id=app", queue.body(0));
    assertEquals("r2", client.refresh(Secret.of("r1"), null).refreshToken().expose());
    assertEquals("grant_type=refresh_token&refresh_token=r1&client_id=app", queue.body(1));
    assertThrows(IllegalArgumentException.class, () -> client.refresh(Secret.of(""), null));
    Queue refused = new Queue().then(400, "{\"error\":\"invalid_grant\"}");
    assertEquals(
        ErrorCode.Standard.INVALID_GRANT,
        upstream(() -> client(refused).refresh(Secret.of("r1"), null)).code());
  }

  @Test
  void revokeRequiresHttp200() throws Exception {
    Queue queue =
        new Queue()
            .then(200, "")
            .then(204, "")
            .then(400, "{\"error\":\"unsupported_token_type\"}")
            .then(503, "");
    DirectClient client = client(queue);
    client.revoke(Secret.of("t"), TokenTypeHint.REFRESH_TOKEN);
    assertEquals("token=t&token_type_hint=refresh_token&client_id=app", queue.body(0));
    assertEquals(
        ErrorCode.Standard.SERVER_ERROR,
        upstream(() -> client.revoke(Secret.of("t"), null)).code());
    assertEquals(
        ErrorCode.Standard.UNSUPPORTED_TOKEN_TYPE,
        upstream(() -> client.revoke(Secret.of("t"), null)).code());
    assertEquals(
        ErrorCode.Standard.TEMPORARILY_UNAVAILABLE,
        upstream(() -> client.revoke(Secret.of("t"), null)).code());
    assertThrows(IllegalArgumentException.class, () -> client.revoke(Secret.of(""), null));
  }

  @Test
  void startsDeviceAuthorization() throws Exception {
    Queue queue =
        new Queue()
            .then(
                200,
                "{\"device_code\":\"dc\",\"user_code\":\"ABCD\",\"verification_uri\":"
                    + "\"https://as.example/device\",\"verification_uri_complete\":"
                    + "\"https://as.example/device?c=ABCD\",\"expires_in\":600,\"interval\":7}")
            .then(
                200,
                "{\"device_code\":\"dc\",\"user_code\":\"ABCD\",\"verification_uri\":"
                    + "\"https://as.example/device\",\"expires_in\":600}");
    DirectClient client = client(queue);
    DeviceAuthorizationResponse grant = client.startDeviceAuthorization(Scope.of("read"));
    assertEquals("dc", grant.deviceCode().expose());
    assertEquals("ABCD", grant.userCode());
    assertEquals("https://as.example/device?c=ABCD", grant.verificationUriComplete());
    assertEquals(clock.now.plusSeconds(600), grant.expiresAt());
    assertEquals(Duration.ofSeconds(7), grant.interval());
    assertEquals("scope=read&client_id=app", queue.body(0));
    DeviceAuthorizationResponse defaults = client.startDeviceAuthorization(null);
    assertEquals(DirectClient.DEFAULT_DEVICE_INTERVAL, defaults.interval());
    assertNull(defaults.verificationUriComplete());
  }

  @Test
  void refusesInvalidDeviceAuthorizations() {
    String base =
        "\"device_code\":\"dc\",\"user_code\":\"U\",\"verification_uri\":\"https://as.example/d\"";
    String[] bodies = {
      "{" + base + "}",
      "{" + base + ",\"expires_in\":0}",
      "{" + base + ",\"expires_in\":\"600\"}",
      "{" + base + ",\"expires_in\":600,\"interval\":0}",
      "{" + base + ",\"expires_in\":600,\"verification_uri_complete\":\"http://evil.example\"}",
      "{" + base + ",\"expires_in\":600,\"verification_uri_complete\":5}",
      "{" + base + ",\"expires_in\":600,\"error\":\"x\"}",
      "{" + base + ",\"expires_in\":9223372036854775807}",
      "{\"device_code\":\"\",\"user_code\":\"U\",\"verification_uri\":\"https://as.example/d\",\"expires_in\":600}",
      "{\"device_code\":\"dc\",\"user_code\":\"\",\"verification_uri\":\"https://as.example/d\",\"expires_in\":600}",
      "{\"device_code\":\"dc\",\"user_code\":\"U\",\"verification_uri\":\"javascript:x\",\"expires_in\":600}",
    };
    for (String body : bodies) {
      Queue queue = new Queue().then(200, body);
      assertEquals(
          ErrorCode.Standard.SERVER_ERROR,
          upstream(() -> client(queue).startDeviceAuthorization(null)).code(),
          body);
    }
  }

  @Test
  void pollsThroughPendingAndSlowDown() throws Exception {
    Queue queue =
        new Queue()
            .then(400, "{\"error\":\"authorization_pending\"}")
            .then(400, "{\"error\":\"slow_down\"}")
            .then(400, "{\"error\":\"authorization_pending\"}")
            .then(200, TOKEN);
    ClientToken token = client(queue).pollDeviceToken(Secret.of("dc"), Duration.ofSeconds(2), null);
    assertEquals("at", token.accessToken().expose());
    assertEquals(
        List.of(Duration.ofSeconds(2), Duration.ofSeconds(7), Duration.ofSeconds(7)), waits);
    assertEquals(
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=dc&client_id=app",
        queue.body(0));
  }

  @Test
  void pollingStopsAtExpiryDenialOrInterrupt() throws Exception {
    Queue pending = new Queue();
    for (int i = 0; i < 10; i++) {
      pending.then(400, "{\"error\":\"authorization_pending\"}");
    }
    DirectClient client = client(pending);
    Instant expires = clock.now.plusSeconds(12);
    assertEquals(
        ErrorCode.Standard.INVALID_GRANT,
        upstream(() -> client.pollDeviceToken(Secret.of("dc"), Duration.ZERO, expires)).code());
    assertEquals(
        List.of(Duration.ofSeconds(5), Duration.ofSeconds(5), Duration.ofSeconds(2)), waits);

    Queue denied = new Queue().then(400, "{\"error\":\"access_denied\"}");
    assertEquals(
        ErrorCode.Standard.ACCESS_DENIED,
        upstream(() -> client(denied).pollDeviceToken(Secret.of("dc"), Duration.ofMillis(10), null))
            .code());

    Queue never = new Queue();
    Thread.currentThread().interrupt();
    assertThrows(
        InterruptedException.class,
        () -> client(never).pollDeviceToken(Secret.of("dc"), Duration.ofSeconds(1), null));
    assertTrue(never.sent.isEmpty());

    assertThrows(
        IllegalArgumentException.class,
        () -> client.pollDeviceToken(Secret.of(""), Duration.ZERO, null));
    assertThrows(
        IllegalArgumentException.class,
        () -> client.pollDeviceToken(Secret.of("dc"), Duration.ofSeconds(-1), null));
  }
}
