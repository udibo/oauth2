package com.udibo.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.udibo.oauth2.internal.UriComponent;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

class ReturnToTest {
  private static final LoginContinuationOptions CONTINUATION =
      LoginContinuationOptions.DEFAULTS
          .withAuthorizeEndpoint("/api/oauth2/authorize")
          .withLoginPath("/auth/login")
          .withDefaultReturnTo("/home");

  @Test
  void acceptsSingleLeadingSlashSameOriginPaths() {
    assertEquals("/dashboard", ReturnTo.safe("/dashboard"));
    assertEquals("/a/b?c=d#e", ReturnTo.safe("/a/b?c=d#e"));
    assertEquals("/", ReturnTo.safe("/"));
  }

  @Test
  void rejectsAbsoluteProtocolRelativeAndBackslashUrls() {
    for (String value :
        List.of(
            "https://evil.com",
            "http://evil.com/path",
            "//evil.com",
            "/\\evil.com",
            "///evil.com",
            "//evil.com:80/x")) {
      assertEquals("/", ReturnTo.safe(value), value);
    }
  }

  @Test
  void rejectsMissingAndNonPathValues() {
    assertEquals("/", ReturnTo.safe(null));
    assertEquals("/", ReturnTo.safe(""));
    assertEquals("/", ReturnTo.safe("relative/path"));
  }

  @Test
  void fallsBackForAValueLongerThan2048ByDefault() {
    String atLimit = "/" + "a".repeat(2047);
    assertEquals(atLimit, ReturnTo.safe(atLimit));
    assertEquals("/home", ReturnTo.safe(atLimit + "a", "/home"));
  }

  @Test
  void honoursAConfiguredMaxLength() {
    assertEquals("/home", ReturnTo.safe("/abcdef", "/home", 6));
    assertEquals("/abcde", ReturnTo.safe("/abcde", "/home", 6));
    String longValue = "/" + "a".repeat(10_000);
    assertEquals(longValue, ReturnTo.safe(longValue, "/", Integer.MAX_VALUE));
    assertThrows(IllegalArgumentException.class, () -> ReturnTo.safe("/", "/", -1));
  }

  @Test
  void countsLengthInUtf16CodeUnits() {
    assertEquals("/é🔑", ReturnTo.safe("/é🔑", "/home", 4));
    assertEquals("/home", ReturnTo.safe("/é🔑", "/home", 3));
  }

  @Test
  void usesTheProvidedFallback() {
    assertEquals("/home", ReturnTo.safe("https://evil.com", "/home"));
    assertEquals("/home", ReturnTo.safe(null, "/home"));
    assertEquals("/ok", ReturnTo.safe("/ok", "/home"));
  }

  @Test
  void rejectsEmbeddedControlCharacters() {
    for (char c : new char[] {'\t', '\r', '\n', '\0', 0x7f, 0x0b, 0x0c, 0x1f}) {
      for (String value :
          Arrays.asList("/" + c + "/evil.example", "/" + c + "\\evil.example", "/dashboard" + c)) {
        assertEquals("/", ReturnTo.safe(value), value);
        assertEquals("/home", ReturnTo.safe(value, "/home"), value);
      }
    }
  }

  @Test
  void acceptsPercentEncodedControlCharacters() {
    for (String value :
        List.of(
            "/%09/evil.example", "/%0d/evil.example", "/%0a/evil.example", "/%2F/evil.example")) {
      assertEquals(value, ReturnTo.safe(value));
    }
  }

  @Test
  void returnsUnicodePathsUnchanged() {
    assertEquals("/café", ReturnTo.safe("/café"));
    assertEquals("/a/b?q=é#é", ReturnTo.safe("/a/b?q=é#é"));
  }

  @Test
  void rejectsAPathThatResolvesToAProtocolRelativePath() {
    for (String value : List.of("/..//evil.example", "/.//evil.example", "/%2e%2E/\\evil")) {
      assertEquals("/", ReturnTo.safe(value), value);
    }
    assertEquals("/a/..", ReturnTo.safe("/a/.."));
  }

  @Test
  void rejectsAValueTheUrlParserCannotResolve() {
    assertEquals("/", ReturnTo.safe("//["));
    assertEquals("/", ReturnTo.safe("//host:99999"));
  }

  @Test
  void acceptsAPathThatOnlyLooksHostLikeOnThisOrigin() {
    assertEquals("/@evil.example", ReturnTo.safe("/@evil.example"));
    assertEquals("/ /evil.example", ReturnTo.safe("/ /evil.example"));
  }

  @Test
  void refusesAProtocolRelativeValueEvenWhenItNamesTheResolutionOrigin() {
    assertEquals("/", ReturnTo.safe("//safe-return-to.invalid/x"));
    assertEquals("/", ReturnTo.safe("/\\safe-return-to.invalid/x"));
    assertEquals("/", ReturnTo.safe("//safe-return-to.invalid//x"));
  }

  @Test
  void resumesAnInFlightAuthorizeUrlUnchanged() {
    String url = "/api/oauth2/authorize?response_type=code&state=abc";
    assertEquals(url, ReturnTo.loginContinuation(url, CONTINUATION));
  }

  @Test
  void matchesTheAuthorizePathExactlyNotByPrefix() {
    assertEquals(
        "/auth/login?return_to=%2Fapi%2Foauth2%2Fauthorized-devices",
        ReturnTo.loginContinuation("/api/oauth2/authorized-devices", CONTINUATION));
  }

  @Test
  void startsAFreshLoginForANormalPath() {
    assertEquals(
        "/auth/login?return_to=%2Fdashboard",
        ReturnTo.loginContinuation("/dashboard", CONTINUATION));
  }

  @Test
  void guardsOpenRedirectsAndFallsBackToTheDefault() {
    for (String value : Arrays.asList("https://evil.example/x", null, "/\t/evil.example")) {
      assertEquals(
          "/auth/login?return_to=%2Fhome", ReturnTo.loginContinuation(value, CONTINUATION));
    }
  }

  @Test
  void worksWithAnAbsoluteAuthorizeEndpoint() {
    String url = "/oauth2/authorize?x=1";
    assertEquals(
        url,
        ReturnTo.loginContinuation(
            url,
            LoginContinuationOptions.DEFAULTS.withAuthorizeEndpoint(
                "https://idp.example/oauth2/authorize")));
    assertEquals(
        url,
        ReturnTo.loginContinuation(
            url, LoginContinuationOptions.DEFAULTS.withAuthorizeEndpoint("oauth2/./authorize")));
    assertEquals(
        url,
        ReturnTo.loginContinuation(
            url,
            LoginContinuationOptions.DEFAULTS.withAuthorizeEndpoint(
                "https://IDP.example:443/oauth2/authorize#x")));
  }

  @Test
  void fallsBackForAReturnToPastMaxReturnToLength() {
    assertEquals(
        "/auth/login?return_to=%2Fhome",
        ReturnTo.loginContinuation("/dashboard", CONTINUATION.withMaxReturnToLength(5)));
    assertEquals(
        "/auth/login?return_to=%2Fhome",
        ReturnTo.loginContinuation("/" + "a".repeat(2048), CONTINUATION));
    assertThrows(IllegalArgumentException.class, () -> CONTINUATION.withMaxReturnToLength(-1));
  }

  @Test
  void defaultsLoginPathAndStartsFreshWithoutAnAuthorizeEndpoint() {
    assertEquals(
        "/auth/login?return_to=%2Fapi%2Foauth2%2Fauthorize%3Fx%3D1",
        ReturnTo.loginContinuation("/api/oauth2/authorize?x=1"));
  }

  @Test
  void ignoresAnEmptyAuthorizeEndpoint() {
    assertEquals(
        "/auth/login?return_to=%2F",
        ReturnTo.loginContinuation(
            "/", LoginContinuationOptions.DEFAULTS.withAuthorizeEndpoint("")));
  }

  @Test
  void encodesLikeEncodeUriComponent() {
    assertEquals("%2Fa%20b%3F%C3%A9%3D~!*'()-_.%26%23", UriComponent.encode("/a b?é=~!*'()-_.&#"));
  }

  @Test
  void startsAFreshLoginWhenTheAuthorizeEndpointDoesNotParse() {
    for (String endpoint :
        List.of(
            "http://[",
            "https://256.0.0.1/authorize",
            "https://xn--a/authorize",
            "https://:443/authorize",
            "https://h:x/authorize",
            "mailto:/authorize")) {
      assertEquals(
          "/auth/login?return_to=%2Fauthorize",
          ReturnTo.loginContinuation(
              "/authorize", LoginContinuationOptions.DEFAULTS.withAuthorizeEndpoint(endpoint)),
          endpoint);
    }
  }

  @Test
  void comparesPathsPercentEncodedAndWithBackslashesAsSlashes() {
    LoginContinuationOptions options =
        LoginContinuationOptions.DEFAULTS.withAuthorizeEndpoint("https://idp.example/a b\\c");
    assertEquals("/a%20b/c?x", ReturnTo.loginContinuation("/a%20b/c?x", options));
    assertEquals("/a b/c?x", ReturnTo.loginContinuation("/a b/c?x", options));
    assertEquals(
        "/x?y",
        ReturnTo.loginContinuation(
            "/x?y", LoginContinuationOptions.DEFAULTS.withAuthorizeEndpoint("http:x")));
    assertEquals(
        "/?y",
        ReturnTo.loginContinuation(
            "/?y", LoginContinuationOptions.DEFAULTS.withAuthorizeEndpoint("https://h.example")));
    assertEquals(
        "/?y",
        ReturnTo.loginContinuation(
            "/?y", LoginContinuationOptions.DEFAULTS.withAuthorizeEndpoint("?q")));
  }
}
