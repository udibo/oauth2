package com.udibo.oauth2.identity.external;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.Secret;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;

class ExternalAuthFlowTest {
  private static final String REDIRECT_URI = "https://app.example/cb";

  /** A clock the test moves by hand. */
  static final class MovableClock extends Clock {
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

  /** A provider that records what the flow hands it. */
  static final class Recording implements ExternalProvider {
    boolean pkce;
    boolean nonce;
    List<String> scopes = List.of("openid", "email");
    final List<ExternalAuthorizationUrlInput> urls = new ArrayList<>();
    final List<ExternalProfileInput> inputs = new ArrayList<>();

    @Override
    public String id() {
      return "custom";
    }

    @Override
    public String displayName() {
      return "Custom";
    }

    @Override
    public List<String> defaultScopes() {
      return scopes;
    }

    @Override
    public boolean usesPkce() {
      return pkce;
    }

    @Override
    public boolean usesNonce() {
      return nonce;
    }

    @Override
    public String buildAuthorizationUrl(ExternalAuthorizationUrlInput input) {
      urls.add(input);
      return "https://custom.example/authorize?state=" + input.state();
    }

    @Override
    public ExternalProfile fetchProfile(ExternalProfileInput input) {
      inputs.add(input);
      return ExternalProfile.of("custom", "user-1");
    }
  }

  private final MovableClock clock = new MovableClock();
  private final Recording provider = new Recording();

  private ExternalAuthFlow flow() {
    return ExternalAuthFlow.builder(provider).clock(clock).build();
  }

  private static ExternalAuthException fails(ExternalAuthErrorCode code, Executable call) {
    ExternalAuthException error = assertThrows(ExternalAuthException.class, call);
    assertEquals(code, error.code());
    assertEquals("custom", error.provider());
    assertTrue(error.getMessage().startsWith("[custom] "), error.getMessage());
    return error;
  }

  @Test
  void recordsTheAttemptAndSendsPkceAndNonceOnlyWhenTheProviderUsesThem() throws Exception {
    ExternalAuthStartResult plain = flow().start(REDIRECT_URI);
    ExternalAuthTransient attempt = plain.transientState();
    assertNull(attempt.codeVerifier());
    assertNull(attempt.nonce());
    assertEquals("custom", attempt.provider());
    assertEquals(REDIRECT_URI, attempt.redirectUri());
    assertEquals(clock.now.toEpochMilli(), attempt.createdAt());
    assertEquals("https://custom.example/authorize?state=" + attempt.state(), plain.url());
    assertNull(provider.urls.get(0).codeVerifier());

    provider.pkce = true;
    provider.nonce = true;
    ExternalAuthTransient both = flow().start(REDIRECT_URI).transientState();
    assertNotNull(both.codeVerifier());
    assertNotNull(both.nonce());
    assertSame(both.codeVerifier(), provider.urls.get(1).codeVerifier());
    assertEquals(both.nonce(), provider.urls.get(1).nonce());
  }

  @Test
  void usesTheDefaultScopesUnlessTheCallerNamesSomeAndPassesThePrompt() throws Exception {
    flow().start(REDIRECT_URI);
    flow()
        .start(
            REDIRECT_URI,
            ExternalAuthStart.DEFAULTS.withScopes(List.of("profile")).withPrompt("login"));
    assertEquals(List.of("openid", "email"), provider.urls.get(0).scopes());
    assertNull(provider.urls.get(0).prompt());
    assertEquals(List.of("profile"), provider.urls.get(1).scopes());
    assertEquals("login", provider.urls.get(1).prompt());
  }

  @Test
  void refusesACallbackUriThatIsNotHttpsOrLoopbackHttp() throws Exception {
    for (String uri :
        List.of(
            "http://app.example/cb",
            "https://app.example/cb#done",
            "https://user@app.example/cb",
            "http://localhost.evil.example/cb",
            "http://127.1/cb",
            "not a url")) {
      ExternalAuthException error =
          assertThrows(ExternalAuthException.class, () -> flow().start(uri), uri);
      assertEquals(ExternalAuthErrorCode.CONFIGURATION, error.code());
    }
    for (String uri :
        List.of("http://localhost:3000/cb", "http://127.0.0.1/cb", "http://[::1]:8080/cb")) {
      assertTrue(flow().start(uri).url().contains("state="), uri);
    }
  }

  @Test
  void drawsAFreshStateEachAttempt() throws Exception {
    assertNotEquals(
        flow().start(REDIRECT_URI).transientState().state(),
        flow().start(REDIRECT_URI).transientState().state());
  }

  @Test
  void roundTripsTheTransientAsCamelCaseJson() throws Exception {
    provider.pkce = true;
    provider.nonce = true;
    ExternalAuthTransient attempt = flow().start(REDIRECT_URI).transientState();
    Secret json = attempt.toJson();
    assertEquals(
        "{\"state\":\""
            + attempt.state()
            + "\",\"codeVerifier\":\""
            + attempt.codeVerifier().expose()
            + "\",\"nonce\":\""
            + attempt.nonce()
            + "\",\"provider\":\"custom\",\"redirectUri\":\""
            + REDIRECT_URI
            + "\",\"createdAt\":"
            + attempt.createdAt()
            + "}",
        json.expose());
    ExternalAuthTransient back = ExternalAuthTransient.fromJson(json);
    assertEquals(attempt.state(), back.state());
    assertEquals(attempt.codeVerifier().expose(), back.codeVerifier().expose());
    assertEquals(attempt.nonce(), back.nonce());
    assertEquals(attempt.createdAt(), back.createdAt());

    ExternalAuthTransient bare =
        ExternalAuthTransient.fromJson(
            Secret.of(
                "{\"state\":\"s\",\"provider\":\"p\",\"redirectUri\":\"r\",\"createdAt\":5}"));
    assertNull(bare.codeVerifier());
    assertNull(bare.nonce());
    assertEquals(
        "{\"state\":\"s\",\"provider\":\"p\",\"redirectUri\":\"r\",\"createdAt\":5}",
        bare.toJson().expose());
    for (String bad :
        List.of(
            "[]",
            "{\"state\":\"s\",\"provider\":\"p\",\"redirectUri\":\"r\"}",
            "{\"state\":1,\"provider\":\"p\",\"redirectUri\":\"r\",\"createdAt\":5}",
            "{\"state\":\"s\",\"provider\":\"p\",\"redirectUri\":\"r\",\"createdAt\":5,"
                + "\"nonce\":7}",
            "{\"state\":\"s\",\"provider\":\"p\",\"redirectUri\":\"r\",\"createdAt\":5,"
                + "\"codeVerifier\":7}")) {
      assertThrows(
          IllegalArgumentException.class,
          () -> ExternalAuthTransient.fromJson(Secret.of(bad)),
          bad);
    }
  }

  @Test
  void handsTheProviderTheCodeAndTheAttemptsSecrets() throws Exception {
    provider.pkce = true;
    provider.nonce = true;
    ExternalAuthTransient attempt = flow().start(REDIRECT_URI).transientState();
    ExternalProfile profile =
        flow().finish(REDIRECT_URI + "?code=the%20code&state=" + attempt.state(), attempt);
    assertEquals("user-1", profile.subject());
    ExternalProfileInput seen = provider.inputs.get(0);
    assertEquals("the code", seen.code().expose());
    assertEquals(REDIRECT_URI, seen.redirectUri());
    assertSame(attempt.codeVerifier(), seen.codeVerifier());
    assertEquals(attempt.nonce(), seen.nonce());
    assertNull(seen.iss());
  }

  @Test
  void parsesAFullUrlAPathRelativeUrlABareQueryAndAFormBody() throws Exception {
    ExternalAuthTransient attempt = flow().start(REDIRECT_URI).transientState();
    String query = "code=c+1&state=" + attempt.state();
    for (String callback :
        List.of(
            REDIRECT_URI + "?" + query + "#frag", "/cb?" + query + "#frag", "?" + query, query)) {
      flow().finish(callback, attempt);
    }
    assertEquals(4, provider.inputs.size());
    for (ExternalProfileInput input : provider.inputs) {
      assertEquals("c 1", input.code().expose());
    }
  }

  @Test
  void rejectsACallbackWhoseStateDoesNotMatchOrIsMissing() throws Exception {
    ExternalAuthTransient attempt = flow().start(REDIRECT_URI).transientState();
    fails(
        ExternalAuthErrorCode.STATE_MISMATCH,
        () -> flow().finish("?code=c&state=" + attempt.state() + "x", attempt));
    fails(ExternalAuthErrorCode.INVALID_CALLBACK, () -> flow().finish("?code=c", attempt));
    fails(ExternalAuthErrorCode.INVALID_CALLBACK, () -> flow().finish("?code=c&state=", attempt));
    assertTrue(provider.inputs.isEmpty());
  }

  @Test
  void expiresAnAttemptAtItsLifetimeAndHonorsAConfiguredOne() throws Exception {
    ExternalAuthTransient attempt = flow().start(REDIRECT_URI).transientState();
    String callback = "?code=c&state=" + attempt.state();
    clock.now = clock.now.plus(Duration.ofMinutes(10)).minusMillis(1);
    flow().finish(callback, attempt);
    clock.now = clock.now.plusMillis(1);
    ExternalAuthException error =
        fails(ExternalAuthErrorCode.TRANSIENT_EXPIRED, () -> flow().finish(callback, attempt));
    assertTrue(error.getMessage().contains("600000ms"), error.getMessage());

    ExternalAuthFlow shortFlow =
        ExternalAuthFlow.builder(provider)
            .clock(clock)
            .maxTransientAge(Duration.ofSeconds(5))
            .build();
    ExternalAuthTransient quick = shortFlow.start(REDIRECT_URI).transientState();
    clock.now = clock.now.plusSeconds(5);
    fails(
        ExternalAuthErrorCode.TRANSIENT_EXPIRED,
        () -> shortFlow.finish("?code=c&state=" + quick.state(), quick));
    assertThrows(
        IllegalArgumentException.class,
        () -> ExternalAuthFlow.builder(provider).maxTransientAge(Duration.ZERO));
  }

  @Test
  void refusesATransientFromTheFuture() throws Exception {
    ExternalAuthTransient attempt = flow().start(REDIRECT_URI).transientState();
    clock.now = clock.now.minusMillis(1);
    fails(
        ExternalAuthErrorCode.TRANSIENT_EXPIRED,
        () -> flow().finish("?code=c&state=" + attempt.state(), attempt));
  }

  @Test
  void surfacesAProviderErrorCallbackFlattenedAndBounded() throws Exception {
    ExternalAuthTransient attempt = flow().start(REDIRECT_URI).transientState();
    ExternalAuthException denied =
        fails(
            ExternalAuthErrorCode.PROVIDER_ERROR,
            () ->
                flow()
                    .finish(
                        "?error=access_denied&error_description=User%20said%20no&state="
                            + attempt.state(),
                        attempt));
    assertTrue(
        denied
            .getMessage()
            .startsWith(
                "[custom] provider returned an error on the callback: \"access_denied\" (User"
                    + " said no)."),
        denied.getMessage());

    String longText = "x".repeat(500);
    ExternalAuthException bounded =
        fails(
            ExternalAuthErrorCode.PROVIDER_ERROR,
            () ->
                flow()
                    .finish(
                        "?error=bad%0D%0A%1B%5B31mforged&error_description="
                            + longText
                            + "&state="
                            + attempt.state(),
                        attempt));
    assertTrue(bounded.getMessage().contains("\"bad [31mforged\""), bounded.getMessage());
    assertTrue(bounded.getMessage().contains("(" + "x".repeat(200) + ")"));
    assertFalse(bounded.getMessage().contains("x".repeat(201)));

    fails(
        ExternalAuthErrorCode.PROVIDER_ERROR,
        () -> flow().finish("?error=%0A%0A&state=" + attempt.state(), attempt));
    fails(
        ExternalAuthErrorCode.STATE_MISMATCH,
        () -> flow().finish("?error=access_denied&state=forged", attempt));
    assertTrue(provider.inputs.isEmpty());
  }

  @Test
  void rejectsACallbackMissingTheCode() throws Exception {
    ExternalAuthTransient attempt = flow().start(REDIRECT_URI).transientState();
    fails(
        ExternalAuthErrorCode.INVALID_CALLBACK,
        () -> flow().finish("?state=" + attempt.state(), attempt));
    fails(
        ExternalAuthErrorCode.INVALID_CALLBACK,
        () -> flow().finish("?code=&state=" + attempt.state(), attempt));
  }

  @Test
  void rejectsATransientStartedForADifferentProvider() throws Exception {
    ExternalAuthTransient attempt = flow().start(REDIRECT_URI).transientState();
    ExternalAuthTransient other =
        new ExternalAuthTransient(
            attempt.state(), null, null, "google", REDIRECT_URI, attempt.createdAt());
    fails(
        ExternalAuthErrorCode.CONFIGURATION,
        () -> flow().finish("?code=c&state=" + attempt.state(), other));
  }

  @Test
  void passesTheCallbackIssAndRefusesRepeatedParameters() throws Exception {
    ExternalAuthTransient attempt = flow().start(REDIRECT_URI).transientState();
    String base = "?code=c&state=" + attempt.state();
    flow().finish(base + "&iss=https%3A%2F%2Fissuer.example", attempt);
    assertEquals("https://issuer.example", provider.inputs.get(0).iss());
    ExternalAuthException iss =
        fails(
            ExternalAuthErrorCode.INVALID_CALLBACK,
            () -> flow().finish(base + "&iss=a&iss=b", attempt));
    assertTrue(iss.getMessage().contains("more than one `iss`"), iss.getMessage());
    for (String repeat :
        List.of(
            "&state=" + attempt.state(),
            "&code=d",
            "&error=x&error=y",
            "&error_description=a&error_description=b")) {
      ExternalAuthException error =
          fails(
              ExternalAuthErrorCode.INVALID_CALLBACK, () -> flow().finish(base + repeat, attempt));
      assertTrue(error.getMessage().contains("repeats the"), error.getMessage());
    }
    assertEquals(1, provider.inputs.size());
  }

  @Test
  void profileToStringHidesRawValues() {
    ExternalProfile profile =
        new ExternalProfile(
            "custom",
            "user-1",
            "a@example.com",
            true,
            "Ada",
            null,
            null,
            null,
            Map.of("access_token", "secret-token"));
    assertTrue(profile.toString().contains("[access_token]"));
    assertFalse(profile.toString().contains("secret-token"));
  }

  @Test
  void sharedHelpersBoundTextAndCheckTheIssuer() throws Exception {
    assertEquals("a b", ExternalShared.sanitizeProviderText(" \u0000a\u0007\u0085\u009Fb\n "));
    String emoji = "😀".repeat(250);
    assertEquals("😀".repeat(200), ExternalShared.sanitizeProviderText(emoji));
    assertEquals("https://a.example", ExternalShared.stripTrailingSlash("https://a.example/"));
    assertEquals("https://a.example/", ExternalShared.stripTrailingSlash("https://a.example//"));
    assertEquals("undefined", ExternalShared.quoteProviderValue(null, false));
    assertEquals("null", ExternalShared.quoteProviderValue(null, true));
    assertEquals("[1,2]", ExternalShared.quoteProviderValue(List.of(1L, 2L), true));
    assertEquals("text", ExternalShared.quoteProviderValue("text", true));
    assertEquals("boom", ExternalShared.describe(new IllegalStateException("boom")));
    assertEquals("IllegalStateException", ExternalShared.describe(new IllegalStateException()));

    ExternalShared.assertAuthorizationResponseIssuer("p", "https://i", "https://i", true);
    ExternalShared.assertAuthorizationResponseIssuer("p", null, "https://i", false);
    for (@Nullable String iss : new String[] {null, "https://other"}) {
      ExternalAuthException error =
          assertThrows(
              ExternalAuthException.class,
              () -> ExternalShared.assertAuthorizationResponseIssuer("p", iss, "https://i", true));
      assertEquals(ExternalAuthErrorCode.INVALID_CALLBACK, error.code());
    }
    assertEquals(
        List.of(
            Map.entry("a", "b c"), Map.entry("a", "é"), Map.entry("x", ""), Map.entry("%zz", "%4")),
        ExternalShared.formDecode("a=b+c&a=%C3%A9&&x&%zz=%4"));
    assertEquals("�", ExternalShared.formDecode("v=%FF").get(0).getValue());
  }

  @Test
  void errorCodesUseTheSharedWireNames() {
    assertEquals(
        List.of(
            "configuration",
            "provider_error",
            "invalid_callback",
            "state_mismatch",
            "transient_expired",
            "nonce_mismatch"),
        java.util.Arrays.stream(ExternalAuthErrorCode.values())
            .map(ExternalAuthErrorCode::value)
            .toList());
  }
}
