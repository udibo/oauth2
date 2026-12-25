package com.udibo.oauth2.bff;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.Fixtures;
import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.internal.UriComponent;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class CookiesTest {
  @Test
  void readsCookieHeadersAsTheVectorSays() {
    List<Map<String, Object>> cases = Fixtures.cases("bff-cookie-header.json", "cases");
    for (Map<String, Object> c : cases) {
      CookieJar jar = CookieJar.fromHeaders(HttpHeaders.of("cookie", (String) c.get("cookie")));
      assertEquals(c.get("value"), jar.get((String) c.get("cookie_name")), (String) c.get("name"));
    }
  }

  @Test
  void joinsSplitCookieHeaders() {
    CookieJar jar = CookieJar.fromHeaders(HttpHeaders.of("cookie", "a=1", "cookie", "b=2"));
    assertEquals("1", jar.get("a"));
    assertEquals("2", jar.get("b"));
    assertNull(CookieJar.fromHeaders(HttpHeaders.EMPTY).get("a"));
    assertNull(CookieJar.fromHeaders(HttpHeaders.of("cookie", "=x; a b=1")).get(""));
    assertNull(CookieJar.fromHeaders(HttpHeaders.of("cookie", "a\"b=1")).get("a\"b"));
    assertNull(CookieJar.fromHeaders(HttpHeaders.of("cookie", "q=\"")).get("q"));
  }

  @Test
  void writesSetCookieHeaders() {
    CookieJar jar = CookieJar.fromHeaders(HttpHeaders.EMPTY);
    CookieAttributes strict = new CookieAttributes(true, "/", null, SameSite.STRICT, true);
    jar.set("a", "x y/é", strict, Duration.ofMillis(1500));
    jar.set(
        "b", "v", new CookieAttributes(false, "/app", "example.com", SameSite.LAX, false), null);
    jar.set("c", "v", strict, Duration.ofDays(500));
    jar.delete("d", strict);
    assertEquals(
        List.of(
            "a=x%20y%2F%C3%A9; Max-Age=2; Path=/; HttpOnly; Secure; SameSite=Strict",
            "b=v; Domain=example.com; Path=/app; SameSite=Lax",
            "c=v; Max-Age=34560000; Path=/; HttpOnly; Secure; SameSite=Strict",
            "d=; Max-Age=0; Path=/; HttpOnly; Secure; SameSite=Strict"),
        jar.setCookieHeaders());
    assertEquals("CookieJar[set=4]", jar.toString());
    assertEquals("-_.!~*'()", UriComponent.encode("-_.!~*'()"));
  }

  private static String name(CookieOptions options) {
    return CookieAttributes.resolve(options, SameSite.LAX)
        .resolveName(options, "base", "it breaks");
  }

  @Test
  void resolvesPrefixAwareNames() {
    assertEquals("__Host-base", name(CookieOptions.DEFAULTS));
    assertEquals("base", name(CookieOptions.DEFAULTS.withSecure(false)));
    assertEquals("base", name(CookieOptions.DEFAULTS.withPath("/app")));
    assertEquals("base", name(CookieOptions.DEFAULTS.withDomain("example.com")));
    assertEquals("__Host-base", name(CookieOptions.DEFAULTS.withDomain("")));
    assertEquals("sid", name(CookieOptions.DEFAULTS.withName("sid")));
    assertEquals("__Secure-sid", name(CookieOptions.DEFAULTS.withName("__Secure-sid")));
    assertEquals(
        "__Host-sid",
        name(CookieOptions.DEFAULTS.withName("__Host-sid").withSameSite(SameSite.NONE)));
    CookieAttributes resolved =
        CookieAttributes.resolve(
            CookieOptions.DEFAULTS.withSameSite(SameSite.STRICT), SameSite.LAX);
    assertEquals(SameSite.STRICT, resolved.sameSite());
  }

  @Test
  void refusesCookiesNoBrowserKeeps() {
    for (CookieOptions bad :
        List.of(
            CookieOptions.DEFAULTS.withSecure(false).withSameSite(SameSite.NONE),
            CookieOptions.DEFAULTS.withPath("/a;b"),
            CookieOptions.DEFAULTS.withPath("/a\rb"),
            CookieOptions.DEFAULTS.withDomain("a\nb"),
            CookieOptions.DEFAULTS.withName(""),
            CookieOptions.DEFAULTS.withName("a b"),
            CookieOptions.DEFAULTS.withName("__Host-x").withSecure(false),
            CookieOptions.DEFAULTS.withName("__host-x").withDomain("example.com"),
            CookieOptions.DEFAULTS.withName("__Host-x").withPath("/app"),
            CookieOptions.DEFAULTS.withName("__secure-x").withSecure(false))) {
      IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> name(bad));
      assertTrue(e.getMessage().contains("cookie"), e.getMessage());
    }
    IllegalArgumentException all =
        assertThrows(
            IllegalArgumentException.class,
            () ->
                name(
                    CookieOptions.DEFAULTS
                        .withName("__Host-x")
                        .withSecure(false)
                        .withDomain("d.example")
                        .withPath("/p")));
    assertTrue(all.getMessage().contains("secure is false and cookie domain"), all.getMessage());
    assertEquals("Strict", SameSite.STRICT.value());
  }
}
