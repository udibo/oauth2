package com.udibo.oauth2.http;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class HttpValuesTest {
  @Test
  void headersCompareNamesWithoutCase() {
    HttpHeaders headers = HttpHeaders.of("Accept", "a", "accept", "b", "X-One", "1");
    assertEquals(Optional.of("a"), headers.first("ACCEPT"));
    assertEquals(List.of("a", "b"), headers.all("accept"));
    assertEquals(List.of(), headers.all("missing"));
    assertTrue(headers.contains("x-one"));
    assertFalse(headers.contains("x-two"));
    assertEquals(HttpHeaders.of("accept", "a", "ACCEPT", "b", "x-one", "1"), headers);
    assertEquals(
        HttpHeaders.of("accept", "a", "ACCEPT", "b", "x-one", "1").hashCode(), headers.hashCode());
    assertNotEquals(HttpHeaders.of("accept", "b", "accept", "a", "x-one", "1"), headers);
    assertNotEquals(headers, "headers");
  }

  @Test
  void headersBuilderSetsAndRemoves() {
    HttpHeaders headers =
        HttpHeaders.of("A", "1", "a", "2", "B", "3").toBuilder().set("a", "4").remove("b").build();
    assertEquals(List.of(new HttpHeaders.Field("a", "4")), headers.fields());
    assertEquals(HttpHeaders.EMPTY, HttpHeaders.builder().build());
    Map<String, List<String>> map = new LinkedHashMap<>();
    map.put("X", List.of("1", "2"));
    assertEquals(HttpHeaders.of("x", "1", "x", "2"), HttpHeaders.of(map));
  }

  @Test
  void headersRefuseLineBreaksAndBadNames() {
    for (String bad : new String[] {"", "a b", "a:b", "a\r\nb", "é"}) {
      assertThrows(IllegalArgumentException.class, () -> HttpHeaders.of(bad, "v"), bad);
    }
    for (String bad : new String[] {"a\rb", "a\nb", "a\0b", "\u007f", "Ā"}) {
      assertThrows(IllegalArgumentException.class, () -> HttpHeaders.of("n", bad), bad);
    }
    assertEquals("a\tb é", HttpHeaders.of("n", "a\tb é").first("n").orElseThrow());
    assertThrows(IllegalArgumentException.class, () -> HttpHeaders.of("odd"));
  }

  @Test
  void headersPrintNamesOnly() {
    assertEquals(
        "HttpHeaders[Authorization]",
        HttpHeaders.of("Authorization", "Bearer secret-token").toString());
  }

  @Test
  void requestsNeedAnAbsoluteHttpUriAndATokenMethod() {
    for (String bad :
        new String[] {
          "/relative",
          "ftp://example.com/",
          "mailto:a@example.com",
          "https://user:pw@example.com/",
          "https:///path"
        }) {
      assertThrows(IllegalArgumentException.class, () -> HttpRequest.get(URI.create(bad)), bad);
    }
    assertThrows(
        IllegalArgumentException.class,
        () -> HttpRequest.builder("GE T", URI.create("https://example.com/")));
    assertEquals("HTTPS", HttpRequest.get(URI.create("HTTPS://example.com")).uri().getScheme());
  }

  @Test
  void requestsAreImmutableAndPrintNoQuery() {
    byte[] body = {1, 2, 3};
    HttpRequest request =
        HttpRequest.builder("POST", URI.create("https://as.example:8443/token?code=secret"))
            .header("Authorization", "Basic secret")
            .body(body)
            .build();
    body[0] = 9;
    request.body()[1] = 9;
    assertArrayEquals(new byte[] {1, 2, 3}, request.body());
    assertEquals(3, request.bodyLength());
    assertEquals("POST https://as.example:8443/token", request.toString());
    assertEquals(request, request.toBuilder().build());
    assertEquals(request.hashCode(), request.toBuilder().build().hashCode());
    HttpRequest changed =
        request.toBuilder().headers(HttpHeaders.of("Accept", "x")).body("text").build();
    assertNotEquals(request, changed);
    assertEquals("text", new String(changed.body(), java.nio.charset.StandardCharsets.UTF_8));
    assertEquals(HttpHeaders.of("Accept", "x"), changed.headers());
    assertEquals("POST", changed.method());
    assertNotEquals(request, "request");
  }

  @Test
  void responsesAreImmutableAndPrintNoBody() {
    byte[] body = "{\"access_token\":\"secret\"}".getBytes(java.nio.charset.StandardCharsets.UTF_8);
    HttpResponse response = HttpResponse.of(200, HttpHeaders.of("Content-Type", "x"), body);
    body[0] = 'x';
    assertEquals('{', response.body()[0]);
    assertEquals("{\"access_token\":\"secret\"}", response.bodyText());
    assertEquals("HttpResponse[200, HttpHeaders[Content-Type], 25 bytes]", response.toString());
    assertEquals(25, response.bodyLength());
    assertEquals(
        response, HttpResponse.of(200, HttpHeaders.of("content-type", "x"), response.body()));
    assertEquals(
        response.hashCode(),
        HttpResponse.of(200, HttpHeaders.of("content-type", "x"), response.body()).hashCode());
    assertNotEquals(response, HttpResponse.of(201, response.headers(), response.body()));
    assertNotEquals(response, "response");
    assertThrows(IllegalArgumentException.class, () -> HttpResponse.of(99, HttpHeaders.EMPTY, ""));
    assertThrows(IllegalArgumentException.class, () -> HttpResponse.of(600, HttpHeaders.EMPTY, ""));
  }

  @Test
  void limitsArePositiveAndDefaultsMatchTheSpec() {
    assertThrows(IllegalArgumentException.class, () -> new HttpLimits(Duration.ZERO, 1));
    assertThrows(IllegalArgumentException.class, () -> new HttpLimits(Duration.ofSeconds(-1), 1));
    assertThrows(IllegalArgumentException.class, () -> new HttpLimits(Duration.ofSeconds(1), 0));
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> defaults =
        (List<Map<String, Object>>) com.udibo.oauth2.Fixtures.spec("defaults.yaml").get("defaults");
    Map<String, Object> values = new LinkedHashMap<>();
    defaults.forEach(d -> values.put((String) d.get("name"), d.get("value")));
    assertEquals(
        ((Number) values.get("max_response_bytes")).intValue(),
        HttpLimits.DEFAULT_MAX_RESPONSE_BYTES);
    assertEquals(
        ((Number) values.get("max_key_set_bytes")).intValue(),
        HttpLimits.DEFAULT_MAX_KEY_SET_BYTES);
  }

  @Test
  void transportHeadersAreRefused() throws Exception {
    for (String name : new String[] {"Host", "content-length", "Transfer-Encoding", "Connection"}) {
      HttpRequest request =
          HttpRequest.builder("GET", URI.create("https://example.com/")).header(name, "x").build();
      HttpTransportException e =
          assertThrows(
              HttpTransportException.class, () -> HttpTransport.checkTransportHeaders(request));
      assertEquals(HttpTransportException.Kind.REFUSED, e.kind());
    }
    HttpTransport.checkTransportHeaders(
        HttpRequest.builder("GET", URI.create("https://example.com/"))
            .header("Accept", "x")
            .build());
  }
}
