package com.udibo.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.RedirectUris.IsPublicSuffix;
import com.udibo.oauth2.RedirectUris.PatternRule;
import com.udibo.oauth2.RedirectUris.PatternViolation;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

class RedirectUrisTest {
  /**
   * A small stand-in for the Public Suffix List: the vector's suffixes, a wildcard rule ({@code
   * *.r.appspot.com}) and the implicit rule that any single label is a suffix.
   */
  private static final IsPublicSuffix PSL =
      domain -> {
        Set<String> listed = Set.of("com", "io", "github.io", "net", "deno.net", "appspot.com");
        if (listed.contains(domain) || !domain.contains(".")) {
          return true;
        }
        return domain.endsWith(".r.appspot.com")
            && domain.indexOf('.') == domain.length() - ".r.appspot.com".length();
      };

  /** conformance/vectors/redirect-uri.json. */
  @TestFactory
  @SuppressWarnings("unchecked")
  Stream<DynamicTest> redirectUriVectors() {
    return Fixtures.cases("redirect-uri.json", "cases").stream()
        .map(c ->
            DynamicTest.dynamicTest(
                (String) c.get("name"),
                () -> {
                  List<String> registered = (List<String>) c.get("registered");
                  IsPublicSuffix psl = (Boolean) c.get("public_suffix_list") ? PSL : null;
                  assertEquals(
                      c.get("match"),
                      RedirectUris.match(registered, (String) c.get("redirect_uri"), psl));
                }));
  }

  private static @Nullable PatternRule rule(String pattern, @Nullable IsPublicSuffix psl) {
    PatternViolation v = RedirectUris.checkPattern(pattern, psl);
    if (v != null) {
      assertTrue(v.message().contains(pattern), v.message());
    }
    return v == null ? null : v.rule();
  }

  @Test
  void checksEachPatternRule() {
    Map<String, @Nullable PatternRule> cases =
        Map.ofEntries(
            Map.entry("https://myapp-*.myorg.deno.net/cb", PatternRule.PARENT_DOMAIN),
            Map.entry("https://myapp.example.com/cb", PatternRule.PARENT_DOMAIN),
            Map.entry("*", PatternRule.SYNTAX),
            Map.entry("https:/*.a.example.com", PatternRule.SYNTAX),
            Map.entry("https://*.a..example.com/cb", PatternRule.SYNTAX),
            Map.entry("https://*.a.example.com:99999/cb", PatternRule.SYNTAX),
            Map.entry("https://*.a.example.com:x/cb", PatternRule.SYNTAX),
            Map.entry("http://*.a.example.com/cb", PatternRule.SCHEME),
            Map.entry("https://*.*.example.com/cb", PatternRule.WILDCARD_COUNT),
            Map.entry("https://a.*.example.com/cb", PatternRule.WILDCARD_PLACEMENT),
            Map.entry("https://a.example.com/*", PatternRule.WILDCARD_PLACEMENT),
            Map.entry("https://*.deno.net/cb", PatternRule.PARENT_DOMAIN),
            Map.entry("https://*.r.appspot.com/cb", PatternRule.PARENT_DOMAIN),
            Map.entry("https://*.com/cb", PatternRule.PARENT_DOMAIN));
    // Without a list, every pattern is refused on its parent domain; literals pass.
    assertEquals(PatternRule.PARENT_DOMAIN, rule("https://myapp-*.myorg.deno.net/cb", null));
    assertNull(rule("https://myapp.example.com/cb", null));
    for (Map.Entry<String, @Nullable PatternRule> c : cases.entrySet()) {
      if (c.getKey().equals("https://myapp-*.myorg.deno.net/cb")) {
        assertNull(rule(c.getKey(), PSL));
      } else if (c.getKey().equals("https://myapp.example.com/cb")) {
        assertNull(rule(c.getKey(), PSL));
      } else {
        assertEquals(c.getValue(), rule(c.getKey(), PSL), c.getKey());
      }
    }
    assertEquals("wildcard-placement", PatternRule.WILDCARD_PLACEMENT.value());
    assertThrows(NullPointerException.class, () -> new PatternViolation(null, "x"));
    assertThrows(NullPointerException.class, () -> new PatternViolation(PatternRule.SYNTAX, null));
  }

  @Test
  void matchesLoopbackLiteralsOnEveryPartButThePort() {
    assertEquals(
        "http://127.0.0.1/cb",
        RedirectUris.match(List.of("http://127.0.0.1/cb"), "http://127.0.0.1:4000/cb", null));
    assertEquals(
        "http://[::1]/cb",
        RedirectUris.match(List.of("http://[::1]/cb"), "http://[::1]:65535/cb", null));
    assertEquals(
        "http://127.0.0.1/cb?a=1#f",
        RedirectUris.match(
            List.of("http://127.0.0.1/cb?a=1#f"), "http://127.0.0.1:1/cb?a=1#f", null));
    for (String other :
        new String[] {
          "https://127.0.0.1:1/cb",
          "http://user@127.0.0.1:1/cb",
          "http://user:pw@127.0.0.1:1/cb",
          "http://127.0.0.1:1/cb?a=1",
          "http://127.0.0.1:1/cb#f",
          "http://127.0.0.2:1/cb",
          "http://127.0.0.1:1/other",
          "not a url",
          "http://127.0.0.1:1/cb*",
          "http://127.1:4000/cb",
          "http://@127.0.0.1:4000/cb",
          "http://127.0.0.1:080/cb",
          "http://127.0.0.1:0/cb",
          "http://127.0.0.1:/cb",
          "http://127.0.0.1:65536/cb"
        }) {
      assertNull(RedirectUris.match(List.of("http://127.0.0.1/cb"), other, null), other);
    }
    assertNull(RedirectUris.match(List.of("http://[::2]/cb"), "http://[::2]:1/cb", null));
    assertNull(
        RedirectUris.match(List.of("http://[::1]/cb"), "http://[0:0:0:0:0:0:0:1]:4000/cb", null));
    assertNull(RedirectUris.match(List.of("::"), "http://127.0.0.1:1/cb", null));
    assertNull(RedirectUris.match(List.of("http://[1::2::3]/cb"), "http://[::1]:1/cb", null));
  }

  @Test
  void matchesPatternsStrictly() {
    List<String> registered = List.of("https://a-*-z.myorg.example.com:8443/cb?x=1#f");
    assertEquals(
        registered.get(0),
        RedirectUris.match(registered, "https://A-1-Z.myorg.example.com:8443/cb?x=1#f", PSL));
    for (String other :
        new String[] {
          "https://a-1-z.myorg.example.com/cb?x=1#f",
          "https://u@a-1-z.myorg.example.com:8443/cb?x=1#f",
          "https://u:p@a-1-z.myorg.example.com:8443/cb?x=1#f",
          "https://a-1-z.myorg.example.com:8443/cb?x=2#f",
          "https://a-1-z.myorg.example.com:8443/cb?x=1#g",
          "https://a-1-z.myorg.example.com:8443/cb?x=1",
          "https://a-1-z.myorg.example.com.:8443/cb?x=1#f",
          "https://a-1-z.other.example.com:8443/cb?x=1#f",
          "https://a-%2a-z.myorg.example.com:8443/cb?x=1#f",
          "https://b-1-z.myorg.example.com:8443/cb?x=1#f",
          "https://a-1-y.myorg.example.com:8443/cb?x=1#f",
          "https://a--z.myorg.example.com:8443/cb?x=1#f",
          "https://%zz.myorg.example.com:8443/cb?x=1#f",
          "https://a-%ff-z.myorg.example.com:8443/cb?x=1#f",
          "https://a-1-z..example.com:8443/cb?x=1#f",
          "https://[::1]:8443/cb?x=1#f",
          "https://:8443/cb",
          "https://a b.example.com/cb"
        }) {
      assertNull(RedirectUris.match(registered, other, PSL), other);
    }
    // The default port is the same as none, and an IDN host compares in punycode.
    assertEquals(
        "https://*.myorg.example.com/cb",
        RedirectUris.match(
            List.of("https://*.myorg.example.com/cb"),
            "https://app.myorg.example.com:443/cb",
            PSL));
    assertEquals(
        "https://*.myorg.example.com/cb",
        RedirectUris.match(
            List.of("https://*.myorg.example.com/cb"), "https://bücher.myorg.example.com/cb", PSL));
    assertEquals(
        "https://*.myorg.example.com",
        RedirectUris.match(
            List.of("https://*.myorg.example.com"), "https://app.myorg.example.com/", PSL));
    assertNull(
        RedirectUris.match(
            List.of("https://*.myorg.example.com/cb"),
            "https://xn--a.myorg.example.com\u0000/cb",
            PSL));
    assertNull(
        RedirectUris.match(List.of("ftp://*.a.example.com/cb"), "ftp://x.a.example.com/cb", PSL));
    assertNull(
        RedirectUris.match(
            List.of("wss://*.a.example.com/cb", "ws://*.a.example.com/cb"),
            "wss://x.a.example.com/cb",
            PSL));
    assertNull(RedirectUris.match(List.of("x://*.a.example.com/cb"), "x://h/cb", PSL));
    assertNull(
        RedirectUris.match(
            List.of("https://*.myorg.example.com/cb"), "https://\u0080\u0000.example.com/cb", PSL));
  }

  @Test
  void isPatternLooksForAStar() {
    assertTrue(RedirectUris.isPattern("https://*.a.example.com/cb"));
    assertFalse(RedirectUris.isPattern("https://a.example.com/cb"));
  }
}
