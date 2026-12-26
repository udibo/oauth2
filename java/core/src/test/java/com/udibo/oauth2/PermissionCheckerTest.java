package com.udibo.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransportException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

/** Permission checks (spec/check.yaml) and scope satisfaction (spec/scope.yaml). */
class PermissionCheckerTest {
  record App(String id) implements Client {}

  record Member(String id) implements User {}

  private static @Nullable CheckResource resource(@Nullable Object value) {
    return value instanceof Map<?, ?> r
        ? new CheckResource((String) r.get("type"), (String) r.get("id"))
        : null;
  }

  /** conformance/vectors/check-answer.json. */
  @TestFactory
  @SuppressWarnings("unchecked")
  Stream<DynamicTest> checkAnswerVectors() {
    return Fixtures.cases("check-answer.json", "cases").stream()
        .map(c ->
            DynamicTest.dynamicTest(
                (String) c.get("name"),
                () -> {
                  List<String> permissions = (List<String>) c.get("permissions");
                  CheckResource asked = resource(c.get("resource"));
                  Object answer =
                      com.udibo.oauth2.internal.Json.parse(
                          com.udibo.oauth2.internal.Json.write(c.get("answer")));
                  if (Boolean.TRUE.equals(c.get("accepted"))) {
                    Map<String, Object> expected = (Map<String, Object>) c.get("result");
                    CheckPermissionsResult result =
                        PermissionChecker.readAnswer(answer, permissions, asked);
                    assertEquals(expected.get("subject"), result.subject());
                    assertEquals(resource(expected.get("resource")), result.resource());
                    assertEquals(expected.get("results"), result.results());
                  } else {
                    UpstreamOAuth2Exception e =
                        assertThrows(
                            UpstreamOAuth2Exception.class,
                            () -> PermissionChecker.readAnswer(answer, permissions, asked));
                    assertEquals(ErrorCode.Standard.SERVER_ERROR, e.code());
                  }
                }));
  }

  /** spec/scope.yaml scope-satisfaction cases, through the resource server's scope policy. */
  @TestFactory
  @SuppressWarnings("unchecked")
  Stream<DynamicTest> scopeSatisfactionCases() {
    List<Map<String, Object>> cases =
        (List<Map<String, Object>>) Fixtures.spec("scope.yaml").get("cases");
    return cases.stream()
        .map(c ->
            DynamicTest.dynamicTest(
                c.get("granted") + " / " + c.get("required") + " / " + c.get("predicate"),
                () -> {
                  ResourceServer.Builder<App, Member> builder = ResourceServer.builder(a -> null);
                  if ("always".equals(c.get("predicate"))) {
                    builder.scopeSatisfies((granted, required) -> {
                      assertFalse(granted.isEmpty());
                      assertFalse(required.isEmpty());
                      return true;
                    });
                  }
                  Token<App, Member> token =
                      Token.<App, Member>builder(Secret.of("t"), new App("a"))
                          .scope(
                              c.containsKey("granted")
                                  ? Scope.parse((String) c.get("granted"))
                                  : null)
                          .build();
                  assertEquals(
                      c.get("satisfied"),
                      builder.build().hasScope(token, Scope.parse((String) c.get("required"))));
                }));
  }

  private final List<HttpRequest> sent = new ArrayList<>();
  private final AtomicReference<HttpResponse> answer =
      new AtomicReference<>(
          HttpResponse.of(
              200,
              HttpHeaders.of("Content-Type", "application/json"),
              "{\"subject\":\"u1\",\"resource\":{\"type\":\"org\",\"id\":\"o1\",\"name\":\"x\"},"
                  + "\"results\":{\"posts:write\":true,\"posts:delete\":false,\"other\":true}}"));

  private PermissionChecker checker() {
    return PermissionChecker.builder("https://authz.example/check")
        .transport((request, limits) -> {
          sent.add(request);
          return answer.get();
        })
        .build();
  }

  @Test
  void asksAndReadsADecision() throws Exception {
    CheckPermissionsResult result =
        checker()
            .check(
                Secret.of("at"),
                List.of("posts:write", "posts:delete"),
                new CheckResource("org", "o1"));
    assertEquals("u1", result.subject());
    assertTrue(result.allowed("posts:write"));
    assertFalse(result.allowed("posts:delete"));
    assertFalse(result.allowed("other"));
    assertEquals(List.of("posts:write", "posts:delete"), List.copyOf(result.results().keySet()));
    HttpRequest request = sent.get(0);
    assertEquals("POST", request.method());
    assertEquals("Bearer at", request.headers().first("Authorization").orElseThrow());
    assertEquals(
        "{\"permissions\":[\"posts:write\",\"posts:delete\"],\"resource\":{\"type\":\"org\",\"id\":\"o1\"}}"
            .length(),
        request.body().length);
    assertTrue(
        new String(request.body(), StandardCharsets.UTF_8)
            .startsWith("{\"permissions\":[\"posts:write\",\"posts:delete\"],\"resource\":{"));
    answer.set(
        HttpResponse.of(200, HttpHeaders.EMPTY, "{\"subject\":\"u1\",\"results\":{\"a\":true}}"));
    assertNull(checker().check(Secret.of("at"), List.of("a"), null).resource());
    assertEquals(
        "{\"permissions\":[\"a\"]}", new String(sent.get(1).body(), StandardCharsets.UTF_8));
  }

  @Test
  void preservesCheckRefusal() {
    answer.set(
        HttpResponse.of(429, HttpHeaders.of("Retry-After", "12"), "{\"error\":\"rate_limited\"}"));
    UpstreamOAuth2Exception error = failure();
    assertEquals(429, error.upstreamStatus().orElseThrow());
    assertEquals("rate_limited", error.upstreamCode().orElseThrow());
    assertEquals(12, error.retryAfterSeconds().orElseThrow());
  }

  @Test
  void mapsFailures() {
    answer.set(HttpResponse.of(503, HttpHeaders.EMPTY, ""));
    assertEquals(ErrorCode.Standard.TEMPORARILY_UNAVAILABLE, failure().code());
    answer.set(HttpResponse.of(403, HttpHeaders.EMPTY, ""));
    assertEquals(ErrorCode.Standard.SERVER_ERROR, failure().code());
    answer.set(HttpResponse.of(200, HttpHeaders.EMPTY, "not json"));
    assertEquals(ErrorCode.Standard.SERVER_ERROR, failure().code());
    for (HttpTransportException.Kind kind : HttpTransportException.Kind.values()) {
      PermissionChecker broken =
          PermissionChecker.builder("https://authz.example/check")
              .transport((request, limits) -> {
                throw new HttpTransportException(kind, "x");
              })
              .build();
      UpstreamOAuth2Exception e =
          assertThrows(
              UpstreamOAuth2Exception.class,
              () -> broken.check(Secret.of("at"), List.of("a"), null));
      assertEquals(
          kind == HttpTransportException.Kind.REFUSED
                  || kind == HttpTransportException.Kind.RESPONSE_TOO_LARGE
              ? ErrorCode.Standard.SERVER_ERROR
              : ErrorCode.Standard.TEMPORARILY_UNAVAILABLE,
          e.code());
    }
    PermissionChecker odd =
        PermissionChecker.builder("https://authz.example/check")
            .transport((request, limits) -> {
              throw new IllegalStateException("bug");
            })
            .build();
    assertThrows(
        UpstreamOAuth2Exception.class, () -> odd.check(Secret.of("at"), List.of("a"), null));
  }

  private UpstreamOAuth2Exception failure() {
    return assertThrows(
        UpstreamOAuth2Exception.class, () -> checker().check(Secret.of("at"), List.of("a"), null));
  }

  @Test
  void refusesBadArgumentsAndSettings() {
    assertThrows(
        IllegalArgumentException.class, () -> checker().check(Secret.of(""), List.of("a"), null));
    assertThrows(
        IllegalArgumentException.class, () -> checker().check(Secret.of("at"), List.of(), null));
    assertThrows(
        IllegalArgumentException.class, () -> checker().check(Secret.of("at"), List.of(""), null));
    assertThrows(IllegalArgumentException.class, () -> new CheckResource("", "x"));
    assertThrows(
        IllegalArgumentException.class,
        () -> PermissionChecker.builder("http://authz.example").build());
    assertThrows(
        IllegalArgumentException.class,
        () -> PermissionChecker.builder("https://authz.example").timeout(Duration.ZERO).build());
    PermissionChecker local =
        PermissionChecker.builder("http://127.0.0.1:9/check")
            .allowLoopbackHttp(true)
            .allowPrivateNetwork(true)
            .build();
    assertTrue(local.toString().contains("127.0.0.1"));
    PermissionChecker.builder("https://authz.example").build();
  }
}
