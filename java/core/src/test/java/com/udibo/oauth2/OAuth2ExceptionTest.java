package com.udibo.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.httperror.HttpException;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

class OAuth2ExceptionTest {
  /** Every code in spec/errors.yaml is a Standard constant with the same rules, and no more. */
  @Test
  @SuppressWarnings("unchecked")
  void standardCodesMatchSpecErrorsYaml() {
    List<Map<String, Object>> errors =
        (List<Map<String, Object>>) Fixtures.spec("errors.yaml").get("errors");
    Set<ErrorCode.Standard> seen = EnumSet.noneOf(ErrorCode.Standard.class);
    for (Map<String, Object> error : errors) {
      String value = (String) error.get("code");
      ErrorCode.Standard code = assertInstanceOf(ErrorCode.Standard.class, ErrorCode.of(value));
      seen.add(code);
      assertEquals(value, code.value());
      assertEquals(((Number) error.get("status")).intValue(), code.status(), value);
      assertEquals(error.get("title"), code.title(), value);
      assertEquals(error.get("default_description"), code.defaultDescription(), value);
      assertEquals(error.get("bearer_challenge"), code.bearerChallenge(), value);
      assertEquals(error.get("dpop_challenge"), code.dpopChallenge(), value);
      List<String> headers = (List<String>) error.getOrDefault("headers", List.of());
      assertEquals(
          Set.copyOf(headers.stream().map(s -> s.toLowerCase(java.util.Locale.ROOT)).toList()),
          code.headers(),
          value);
    }
    assertEquals(EnumSet.allOf(ErrorCode.Standard.class), seen);
  }

  /** The response headers spec/errors.yaml lets an endpoint set are exactly those allowed. */
  @Test
  @SuppressWarnings("unchecked")
  void allowedHeadersMatchSpecResponses() {
    Map<String, Map<String, Object>> responses =
        (Map<String, Map<String, Object>>) Fixtures.spec("errors.yaml").get("responses");
    Set<String> names = new java.util.TreeSet<>();
    responses
        .values()
        .forEach(r ->
            ((List<Map<String, Object>>) r.get("headers"))
                .forEach(
                    h -> names.add(((String) h.get("name")).toLowerCase(java.util.Locale.ROOT))));
    assertEquals(Set.of("cache-control", "pragma", "www-authenticate"), names);
    for (ErrorCode.Standard code : ErrorCode.Standard.values()) {
      for (String name : names) {
        assertTrue(code.allowsHeader(name.toUpperCase(java.util.Locale.ROOT)), code + " " + name);
      }
      assertTrue(code.allowsHeader("Content-Type"));
      assertFalse(code.allowsHeader("set-cookie"));
      assertFalse(code.allowsHeader("location"));
      assertEquals(
          code == ErrorCode.Standard.TEMPORARILY_UNAVAILABLE, code.allowsHeader("Retry-After"));
      assertEquals(code == ErrorCode.Standard.USE_DPOP_NONCE, code.allowsHeader("DPoP-Nonce"));
    }
  }

  @TestFactory
  @SuppressWarnings("unchecked")
  Stream<DynamicTest> errorResponseVectors() {
    List<DynamicTest> tests = new ArrayList<>();
    for (Map<String, Object> v : Fixtures.cases("error-responses.json", "cases")) {
      tests.add(
          DynamicTest.dynamicTest(
              (String) v.get("name"),
              () -> {
                ErrorCode.Standard code = (ErrorCode.Standard) ErrorCode.of((String) v.get("code"));
                OAuth2Exception.Builder builder = OAuth2Exception.builder(code);
                if (v.get("message") instanceof String message) {
                  builder.description(message);
                }
                if (v.get("error_uri") instanceof String uri) {
                  builder.uri(uri);
                }
                if (v.get("extensions") instanceof Map<?, ?> extensions) {
                  ((Map<String, Object>) extensions).forEach(builder::extension);
                }
                OAuth2Exception e = builder.build();
                assertEquals(((Number) v.get("status")).intValue(), e.status());
                Map<String, Object> oauth2 = (Map<String, Object>) v.get("oauth2");
                assertEquals(OAuth2Exception.OAUTH2_MEDIA_TYPE, oauth2.get("content_type"));
                assertEquals(oauth2.get("body"), Fixtures.json(e.toOAuth2Json()));
                Map<String, Object> problem = (Map<String, Object>) v.get("problem_details");
                assertEquals(
                    Optional.of(problem.get("content_type")),
                    e.headers().firstValue("content-type"));
                assertEquals(problem.get("body"), Fixtures.json(e.toJson()));
              }));
    }
    return tests.stream();
  }

  @Test
  void boundaryAnswersALocalErrorAsItselfWithOnlyAllowedHeaders() {
    OAuth2Exception plain = OAuth2Exception.of(ErrorCode.Standard.INVALID_GRANT, "code expired");
    assertSame(plain, OAuth2Exception.from(plain));

    IllegalStateException cause = new IllegalStateException("db");
    OAuth2Exception local =
        OAuth2Exception.builder(ErrorCode.Standard.TEMPORARILY_UNAVAILABLE)
            .description("held diagnostic")
            .uri("https://docs.example/busy")
            .expose(true)
            .cause(cause)
            .extension("retryIn", 30)
            .header("Retry-After", "30")
            .header("Cache-Control", "no-store")
            .header("Set-Cookie", "a=1")
            .header("Location", "https://evil.example/")
            .header("DPoP-Nonce", "n")
            .build();
    OAuth2Exception answered = OAuth2Exception.from(local);
    assertEquals(List.of("30"), answered.headers().allValues("retry-after"));
    assertEquals(List.of("no-store"), answered.headers().allValues("cache-control"));
    assertEquals(List.of(), answered.headers().allValues("set-cookie"));
    assertEquals(List.of(), answered.headers().allValues("location"));
    assertEquals(List.of(), answered.headers().allValues("dpop-nonce"));
    assertEquals(
        Optional.of(HttpException.MEDIA_TYPE), answered.headers().firstValue("content-type"));
    assertSame(cause, answered.getCause());
    assertEquals("held diagnostic", answered.message());
    assertFalse(answered.exposed());
    assertEquals(
        OAuth2Exception.of(ErrorCode.Standard.TEMPORARILY_UNAVAILABLE, "hidden").detail(),
        answered.description());
    assertFalse(answered.toOAuth2Json().contains("held diagnostic"));
    assertFalse(answered.toJson().contains("held diagnostic"));
    assertEquals(Optional.of("https://docs.example/busy"), answered.uri());
    assertEquals(30L, answered.extensions().get("retryIn"));
    assertEquals(local.toJson(), answered.toJson());
    assertEquals(local.toOAuth2Json(), answered.toOAuth2Json());

    OAuth2Exception nonce =
        OAuth2Exception.builder(ErrorCode.Standard.USE_DPOP_NONCE)
            .header("DPoP-Nonce", "n")
            .build();
    assertSame(nonce, OAuth2Exception.from(nonce));
  }

  @Test
  void boundaryAnswersEverythingElseAsAnUnexposedServerError() {
    UpstreamOAuth2Exception upstream =
        new UpstreamOAuth2Exception(
            ErrorCode.of("invalid_grant"), "refresh token revoked", "https://idp/x", null);
    HttpException http =
        HttpException.builder()
            .status(404)
            .message("No such tenant")
            .header("Set-Cookie", "a")
            .build();
    for (Throwable thrown :
        new Throwable[] {upstream, http, new IllegalStateException("password=hunter2"), null}) {
      OAuth2Exception answered = OAuth2Exception.from(thrown);
      assertEquals(ErrorCode.Standard.SERVER_ERROR, answered.code());
      assertEquals(500, answered.status());
      assertFalse(answered.exposed());
      assertSame(thrown, answered.getCause());
      assertEquals(
          "{\"error\":\"server_error\",\"error_description\":"
              + "\"The server encountered an unexpected condition.\"}",
          answered.toOAuth2Json());
      assertEquals(List.of(), answered.headers().allValues("set-cookie"));
    }
    assertEquals("upstream error", OAuth2Exception.from(upstream).message());
  }

  @Test
  void upstreamErrorKeepsTheUpstreamCodeAsData() {
    UpstreamOAuth2Exception known =
        new UpstreamOAuth2Exception(ErrorCode.of("invalid_grant"), null, null, null);
    assertSame(ErrorCode.Standard.INVALID_GRANT, known.code());
    assertEquals(Optional.empty(), known.description());
    assertEquals("upstream invalid_grant", known.getMessage());
    UpstreamOAuth2Exception other =
        new UpstreamOAuth2Exception(ErrorCode.of("custom_thing"), "d", "u", null);
    assertEquals(new ErrorCode.Other("custom_thing"), other.code());
    assertEquals(Optional.of("d"), other.description());
    assertEquals(Optional.of("u"), other.uri());
    assertFalse(HttpException.class.isAssignableFrom(UpstreamOAuth2Exception.class));
  }

  @Test
  void codesParseExactlyAndOtherRefusesKnownValues() {
    assertSame(ErrorCode.Standard.INVALID_SCOPE, ErrorCode.of("invalid_scope"));
    assertInstanceOf(ErrorCode.Other.class, ErrorCode.of("Invalid_Scope"));
    assertInstanceOf(ErrorCode.Other.class, ErrorCode.of(" invalid_scope"));
    assertThrows(IllegalArgumentException.class, () -> new ErrorCode.Other("invalid_scope"));
    assertEquals("invalid_scope", ErrorCode.Standard.INVALID_SCOPE.toString());
    assertEquals("x", new ErrorCode.Other("x").toString());
  }

  @Test
  void refusesReservedExtensionsAndEscapesJson() {
    OAuth2Exception.Builder builder = OAuth2Exception.builder(ErrorCode.Standard.INVALID_REQUEST);
    for (String reserved : List.of("error", "error_description", "error_uri")) {
      assertThrows(IllegalArgumentException.class, () -> builder.extension(reserved, "x"));
    }
    assertThrows(IllegalArgumentException.class, () -> builder.extension("x", new Object()));
    String nasty = "q\"b\\n\nr\rt\tb\bf\f\u0001 é 😀 \uD800";
    OAuth2Exception e = builder.description(nasty).uri("").build();
    assertEquals(Optional.empty(), e.uri());
    @SuppressWarnings("unchecked")
    Map<String, Object> body = (Map<String, Object>) Fixtures.json(e.toOAuth2Json());
    assertEquals(
        nasty.replace("\uD800", "�").length(), ((String) body.get("error_description")).length());
    assertEquals(
        new String(e.toOAuth2JsonBytes(), java.nio.charset.StandardCharsets.UTF_8),
        e.toOAuth2Json());
  }
}
