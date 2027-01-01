package com.udibo.oauth2.identity.external;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.ClientAuthMethod;
import com.udibo.oauth2.Pkce;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpLimits;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.http.HttpTransportException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class ConnectorTest {
  private static final String REDIRECT_URI = "https://app.example/cb";
  private static final Secret SECRET = Secret.of("client-secret");

  /** Answers queued responses, or throws queued failures, and records the requests. */
  static final class FakeTransport implements HttpTransport {
    final Deque<Object> answers = new ArrayDeque<>();
    final List<HttpRequest> requests = new ArrayList<>();
    final List<HttpLimits> limits = new ArrayList<>();

    FakeTransport json(int status, String body) {
      answers.add(
          HttpResponse.of(status, HttpHeaders.of("content-type", "application/json"), body));
      return this;
    }

    FakeTransport answer(HttpResponse response) {
      answers.add(response);
      return this;
    }

    FakeTransport fail(Exception error) {
      answers.add(error);
      return this;
    }

    @Override
    public HttpResponse send(HttpRequest request, HttpLimits limits) throws Exception {
      requests.add(request);
      this.limits.add(limits);
      Object next = answers.remove();
      if (next instanceof Exception error) {
        throw error;
      }
      return (HttpResponse) next;
    }

    String body(int index) {
      return new String(requests.get(index).body(), StandardCharsets.UTF_8);
    }

    Map<String, String> form(int index) {
      Map<String, String> form = new java.util.LinkedHashMap<>();
      ExternalShared.formDecode(body(index)).forEach(e -> form.put(e.getKey(), e.getValue()));
      return form;
    }
  }

  private static ExternalProfileInput input(@org.jspecify.annotations.Nullable String verifier) {
    return new ExternalProfileInput(
        Secret.of("the-code"),
        REDIRECT_URI,
        verifier == null ? null : Secret.of(verifier),
        null,
        null);
  }

  private static OAuth2Provider.Builder generic(FakeTransport transport) {
    return OAuth2Provider.builder("acme", "Acme")
        .authorizationEndpoint("https://acme.example/authorize?tenant=t1")
        .tokenEndpoint("https://acme.example/token")
        .userInfoEndpoint("https://acme.example/me")
        .client("client-1", SECRET)
        .mapProfile((profile, tokens) ->
            OAuth2ProfileMapping.of(String.valueOf(profile.getOrDefault("sub", "")))
                .withEmail((String) profile.get("email"), true)
                .withNames("Ada", "Ada", "Lovelace")
                .withPicture("https://acme.example/p.png"))
        .transport(transport);
  }

  private static ExternalAuthException providerError(Exec call) {
    ExternalAuthException error = assertThrows(ExternalAuthException.class, call::run);
    assertEquals(ExternalAuthErrorCode.PROVIDER_ERROR, error.code());
    return error;
  }

  interface Exec {
    void run() throws Exception;
  }

  @Test
  void withQueryParamsSetsAsUrlSearchParamsDoes() {
    assertEquals(
        "https://x.example/a?a=9&b=2&c=a+b%26%2F#f",
        ExternalShared.withQueryParams(
            "https://x.example/a?a=1&b=2&a=3#f",
            List.of(Map.entry("a", "9"), Map.entry("c", "a b&/"))));
    assertEquals(
        "https://x.example/a", ExternalShared.withQueryParams("https://x.example/a", List.of()));
    assertThrows(
        IllegalArgumentException.class,
        () -> ExternalShared.withQueryParams("/relative", List.of()));
    assertThrows(
        IllegalArgumentException.class,
        () -> ExternalShared.withQueryParams("mailto:a@b", List.of()));
    assertEquals(
        "%C3%A9*-._%7E",
        ExternalShared.formEncode(List.of(Map.entry("é*-._~", ""))).replace("=", ""));
  }

  @Test
  void oauth2AuthorizationUrlLetsProtocolParamsWin() throws Exception {
    OAuth2Provider provider =
        generic(new FakeTransport())
            .authorizationParam("state", "forged")
            .authorizationParam("audience", "api")
            .scopes(List.of("read", "write"))
            .scopeSeparator(",")
            .usesPkce(true)
            .build();
    assertEquals("acme", provider.id());
    assertEquals("Acme", provider.displayName());
    assertEquals(List.of("read", "write"), provider.defaultScopes());
    assertTrue(provider.usesPkce());
    assertFalse(provider.usesNonce());
    Secret verifier = Pkce.generateCodeVerifier();
    String url =
        provider.buildAuthorizationUrl(
            new ExternalAuthorizationUrlInput(
                REDIRECT_URI, "st", verifier, null, List.of("read", "write"), "consent"));
    assertEquals(
        "https://acme.example/authorize?tenant=t1&state=st&audience=api&response_type=code"
            + "&client_id=client-1&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope=read%2Cwrite"
            + "&code_challenge="
            + Pkce.codeChallenge(verifier)
            + "&code_challenge_method=S256&prompt=consent",
        url);
    String plain =
        provider.buildAuthorizationUrl(
            new ExternalAuthorizationUrlInput(
                REDIRECT_URI, "st", Secret.of(""), null, List.of(), ""));
    assertFalse(plain.contains("code_challenge"));
    assertFalse(plain.contains("prompt"));
    assertTrue(provider.toString().contains("client-1"));
    assertFalse(provider.toString().contains("client-secret"));
  }

  @Test
  void oauth2RefusesUnsafeEndpointsAndReservedParamsAtBuild() {
    List<java.util.function.UnaryOperator<OAuth2Provider.Builder>> unsafe =
        List.of(
            b -> b.authorizationEndpoint("not a url"),
            b -> b.tokenEndpoint("http://idp.example/token"),
            b -> b.tokenEndpoint("https://user:pass@idp.example/token"),
            b -> b.userInfoEndpoint("https://idp.example/me#x"),
            b -> b.tokenEndpoint("http://localhost.evil.example/token"),
            b -> b.tokenEndpoint("http://127.1/token"),
            b -> b.issuer("http://idp.example", false),
            b -> b.tokenEndpointAuthMethod(ClientAuthMethod.NONE),
            b -> b.authorizationParam("client_secret", "x"),
            b -> b.authorizationParam("code_challenge_method", "plain"),
            b -> b.authorizationEndpoint("https://idp.example/authorize?nonce=n"));
    for (java.util.function.UnaryOperator<OAuth2Provider.Builder> change : unsafe) {
      ExternalAuthException error =
          assertThrows(
              ExternalAuthException.class,
              () -> change.apply(generic(new FakeTransport())).build());
      assertEquals(ExternalAuthErrorCode.CONFIGURATION, error.code());
    }
    List<java.util.function.UnaryOperator<OAuth2Provider.Builder>> safe =
        List.of(
            b -> b.tokenEndpoint("http://localhost:8080/token"),
            b -> b.tokenEndpoint("http://127.0.0.1/token"),
            b -> b.tokenEndpoint("HTTP://[::1]/token"),
            b -> b.authorizationParam("audience", "api"));
    for (java.util.function.UnaryOperator<OAuth2Provider.Builder> change : safe) {
      assertDoesNotThrow(() -> change.apply(generic(new FakeTransport())).build());
    }
  }

  @Test
  void oauth2BuilderNeedsEndpointsClientAndMapper() {
    assertThrows(IllegalStateException.class, () -> OAuth2Provider.builder("a", "A").build());
    assertThrows(
        IllegalStateException.class,
        () ->
            OAuth2Provider.builder("a", "A")
                .authorizationEndpoint("https://a/")
                .tokenEndpoint("https://a/t")
                .client("c", SECRET)
                .build());
  }

  @Test
  void oauth2RedeemsTheCodeAndReadsUserInfo() throws Exception {
    FakeTransport transport =
        new FakeTransport()
            .json(200, "{\"access_token\":\"at-1\",\"token_type\":\"Bearer\"}")
            .json(200, "{\"sub\":\"u-1\",\"email\":\"ada@acme.example\"}");
    ExternalProfile profile = generic(transport).build().fetchProfile(input("v".repeat(43)));
    assertEquals("acme", profile.provider());
    assertEquals("u-1", profile.subject());
    assertEquals("ada@acme.example", profile.email());
    assertTrue(profile.emailVerified());
    assertEquals("Lovelace", profile.familyName());
    assertEquals("https://acme.example/p.png", profile.picture());
    assertEquals("u-1", profile.raw().get("sub"));
    HttpRequest token = transport.requests.get(0);
    assertEquals("POST", token.method());
    assertEquals("https://acme.example/token", token.uri().toString());
    assertEquals("application/json", token.headers().first("accept").orElseThrow());
    assertEquals(
        Map.of(
            "grant_type", "authorization_code",
            "code", "the-code",
            "redirect_uri", REDIRECT_URI,
            "client_id", "client-1",
            "client_secret", "client-secret",
            "code_verifier", "v".repeat(43)),
        transport.form(0));
    HttpRequest me = transport.requests.get(1);
    assertEquals("GET", me.method());
    assertEquals("Bearer at-1", me.headers().first("authorization").orElseThrow());
    assertEquals(Duration.ofSeconds(10), transport.limits.get(0).timeout());
    assertEquals(64 * 1024, transport.limits.get(0).maxResponseBytes());
  }

  @Test
  void oauth2WithoutUserInfoMapsTheTokenResponse() throws Exception {
    FakeTransport transport =
        new FakeTransport().json(200, "{\"access_token\":\"at-1\",\"sub\":\"from-token\"}");
    List<OAuth2TokenResult> seen = new ArrayList<>();
    OAuth2Provider provider =
        OAuth2Provider.builder("acme", "Acme")
            .authorizationEndpoint("https://acme.example/authorize")
            .tokenEndpoint("https://acme.example/token")
            .client("client-1", SECRET)
            .mapProfile((profile, tokens) -> {
              seen.add(tokens);
              return OAuth2ProfileMapping.of((String) profile.get("sub"));
            })
            .transport(transport)
            .build();
    ExternalProfile profile = provider.fetchProfile(input(""));
    assertEquals("from-token", profile.subject());
    assertEquals(Map.of(), profile.raw());
    assertFalse(transport.form(0).containsKey("code_verifier"));
    assertEquals("at-1", seen.get(0).accessToken().expose());
    assertFalse(seen.get(0).toString().contains("at-1"));
    assertTrue(seen.get(0).toString().contains("sub"));
  }

  @Test
  void oauth2RefusesAnEmptySubject() {
    FakeTransport transport =
        new FakeTransport().json(200, "{\"access_token\":\"at\"}").json(200, "{}");
    ExternalAuthException error =
        providerError(() -> generic(transport).build().fetchProfile(input(null)));
    assertTrue(error.getMessage().contains("missing a stable subject id"));
  }

  @Test
  void oauth2ChecksTheCallbackIssuerBeforeRedeeming() throws Exception {
    FakeTransport transport = new FakeTransport();
    OAuth2Provider provider = generic(transport).issuer("https://acme.example", true).build();
    ExternalAuthException missing =
        assertThrows(ExternalAuthException.class, () -> provider.fetchProfile(input(null)));
    assertEquals(ExternalAuthErrorCode.INVALID_CALLBACK, missing.code());
    ExternalAuthException wrong =
        assertThrows(
            ExternalAuthException.class,
            () ->
                provider.fetchProfile(
                    new ExternalProfileInput(
                        Secret.of("c"), REDIRECT_URI, null, null, "https://evil.example")));
    assertEquals(ExternalAuthErrorCode.INVALID_CALLBACK, wrong.code());
    assertTrue(transport.requests.isEmpty());
    transport.json(200, "{\"access_token\":\"at\"}").json(200, "{\"sub\":\"s\"}");
    OAuth2Provider optional = generic(transport).issuer("https://acme.example", false).build();
    assertEquals("s", optional.fetchProfile(input(null)).subject());
  }

  @Test
  void oauth2UserInfoFailures() {
    providerError(() ->
        generic(new FakeTransport().json(200, "{\"access_token\":\"at\"}").json(401, "nope"))
            .build()
            .fetchProfile(input(null)));
    ExternalAuthException invalid =
        providerError(() ->
            generic(new FakeTransport().json(200, "{\"access_token\":\"at\"}").json(200, "{"))
                .build()
                .fetchProfile(input(null)));
    assertTrue(invalid.getMessage().contains("not valid JSON"));
    ExternalAuthException array =
        providerError(() ->
            generic(new FakeTransport().json(200, "{\"access_token\":\"at\"}").json(200, "[]"))
                .build()
                .fetchProfile(input(null)));
    assertTrue(array.getMessage().contains("not an object"));
    ExternalAuthException large =
        providerError(() ->
            generic(
                    new FakeTransport()
                        .json(200, "{\"access_token\":\"at\"}")
                        .fail(
                            new HttpTransportException(
                                HttpTransportException.Kind.RESPONSE_TOO_LARGE, "too big")))
                .build()
                .fetchProfile(input(null)));
    assertTrue(large.getMessage().contains("exceeded 65536 bytes"));
    ExternalAuthException down =
        providerError(() ->
            generic(
                    new FakeTransport()
                        .json(200, "{\"access_token\":\"at\"}")
                        .fail(new java.io.IOException("reset")))
                .build()
                .fetchProfile(input(null)));
    assertTrue(down.getMessage().contains("could not reach the Acme profile endpoint (reset)"));
  }

  @Test
  void anEchoedCredentialStaysOutOfAFailedProfileRequest() {
    for (String credential : List.of("acme-access-token", SECRET.expose())) {
      ExternalAuthException refused =
          providerError(() ->
              generic(
                      new FakeTransport()
                          .json(200, "{\"access_token\":\"acme-access-token\"}")
                          .json(403, "no access for " + credential))
                  .build()
                  .fetchProfile(input(null)));
      assertTrue(refused.getMessage().contains("no access for [REDACTED]"), refused.getMessage());
    }
  }

  @Test
  void aTransportFailureThatQuotesACredentialLosesItAndItsCause() {
    ExternalAuthException profile =
        providerError(() ->
            generic(
                    new FakeTransport()
                        .json(200, "{\"access_token\":\"acme-access-token\"}")
                        .fail(new java.io.IOException("bad status line acme-access-token")))
                .build()
                .fetchProfile(input(null)));
    assertTrue(profile.getMessage().contains("bad status line [REDACTED]"), profile.getMessage());
    assertNull(profile.getCause());
    ExternalAuthException token =
        providerError(() ->
            generic(
                    new FakeTransport()
                        .fail(
                            new java.io.IOException(
                                "bad reply", new java.io.IOException(SECRET.expose()))))
                .build()
                .fetchProfile(input(null)));
    assertTrue(token.getMessage().contains("(bad reply)"), token.getMessage());
    assertNull(token.getCause());
  }

  @Test
  void anInterruptionIsNotAProviderError() {
    assertThrows(
        InterruptedException.class,
        () ->
            generic(new FakeTransport().fail(new InterruptedException()))
                .build()
                .fetchProfile(input(null)));
    assertThrows(
        InterruptedException.class,
        () ->
            generic(
                    new FakeTransport()
                        .json(200, "{\"access_token\":\"at\"}")
                        .fail(new InterruptedException()))
                .build()
                .fetchProfile(input(null)));
  }

  private static String tokenFailure(FakeTransport transport) {
    return providerError(() -> generic(transport).build().fetchProfile(input(null))).getMessage();
  }

  @Test
  void tokenExchangeFailures() {
    assertTrue(
        tokenFailure(
                new FakeTransport()
                    .answer(
                        HttpResponse.of(
                            302, HttpHeaders.of("location", "https://evil.example"), "")))
            .contains("answered with a redirect (HTTP 302)"));
    String reported =
        tokenFailure(
            new FakeTransport()
                .json(
                    400,
                    "{\"error\":\"invalid_grant\",\"error_description\":\"bad\\ncode\","
                        + "\"error_uri\":\"https://docs\"}"));
    assertTrue(
        reported.contains(
            "token endpoint responded with HTTP 400: \"invalid_grant\" (bad code) [https://docs]."
                + " The provider rejected the code"),
        reported);
    assertTrue(reported.endsWith("Acme app registration, then try again."));
    assertTrue(
        tokenFailure(new FakeTransport().json(500, "oops"))
            .contains("responded with HTTP 500: oops. Check that clientId"));
    assertTrue(
        tokenFailure(new FakeTransport().json(503, " "))
            .contains("responded with HTTP 503. Check"));
    assertTrue(
        tokenFailure(
                new FakeTransport()
                    .answer(
                        HttpResponse.of(
                            200, HttpHeaders.of("content-type", "text/html; charset=utf-8"), "<")))
            .contains("returned a \"text/html\" response that was not valid JSON"));
    assertTrue(
        tokenFailure(new FakeTransport().answer(HttpResponse.of(200, HttpHeaders.EMPTY, "<")))
            .contains("returned a response that was not valid JSON"));
    assertTrue(
        tokenFailure(new FakeTransport().json(200, "[1]"))
            .contains("returned a JSON array where a JSON object was required"));
    assertTrue(tokenFailure(new FakeTransport().json(200, "null")).contains("returned JSON null"));
    assertTrue(tokenFailure(new FakeTransport().json(200, "true")).contains("a JSON boolean"));
    assertTrue(tokenFailure(new FakeTransport().json(200, "1")).contains("a JSON number"));
    assertTrue(tokenFailure(new FakeTransport().json(200, "\"s\"")).contains("a JSON string"));
    assertTrue(
        tokenFailure(new FakeTransport().json(200, "{\"error\":\"invalid_client\"}"))
            .contains(
                "token exchange failed: \"invalid_client\". The provider rejected the client"));
    assertTrue(
        tokenFailure(new FakeTransport().json(200, "{\"error\":\"invalid_scope\"}"))
            .contains("rejected the requested scopes"));
    assertTrue(
        tokenFailure(new FakeTransport().json(200, "{\"access_token\":\"\"}"))
            .contains(
                "token exchange failed: \"missing access_token\". The code may have expired"));
    assertTrue(
        tokenFailure(
                new FakeTransport()
                    .fail(
                        new HttpTransportException(
                            HttpTransportException.Kind.RESPONSE_TOO_LARGE, "big")))
            .contains("token endpoint response exceeded 65536 bytes"));
    assertTrue(
        tokenFailure(
                new FakeTransport()
                    .fail(new HttpTransportException(HttpTransportException.Kind.TIMEOUT, "slow")))
            .contains("could not reach the Acme token endpoint (slow). Try again."));
  }

  @Test
  void discordMapsItsProfile() throws Exception {
    FakeTransport transport =
        new FakeTransport()
            .json(200, "{\"access_token\":\"at\"}")
            .json(
                200,
                "{\"id\":\"42\",\"username\":\"ada\",\"global_name\":\"Ada L\","
                    + "\"email\":\"ada@d.example\",\"verified\":true,\"avatar\":\"a_0f1e\"}")
            .json(200, "{\"access_token\":\"at\"}")
            .json(200, "{\"id\":\"43\",\"username\":\"bob\",\"global_name\":\"\",\"avatar\":\"e\"}")
            .json(200, "{\"access_token\":\"at\"}")
            .json(200, "{\"id\":\"44\",\"username\":\"cy\",\"avatar\":\"\"}");
    OAuth2Provider discord = OAuth2Provider.discord("d-1", SECRET).transport(transport).build();
    assertEquals("discord", discord.id());
    assertEquals(List.of("identify", "email"), discord.defaultScopes());
    assertTrue(
        discord
            .buildAuthorizationUrl(
                new ExternalAuthorizationUrlInput(
                    REDIRECT_URI, "st", Secret.of("verifier"), null, discord.defaultScopes(), null))
            .startsWith(
                "https://discord.com/api/oauth2/authorize?response_type=code&client_id=d-1"));
    var callback =
        new ExternalProfileInput(
            Secret.of("the-code"),
            REDIRECT_URI,
            Secret.of("verifier"),
            null,
            "https://discord.com");
    ExternalProfile ada = discord.fetchProfile(callback);
    assertEquals("42", ada.subject());
    assertEquals("Ada L", ada.name());
    assertTrue(ada.emailVerified());
    assertEquals("https://cdn.discordapp.com/avatars/42/a_0f1e.gif", ada.picture());
    assertEquals("https://discord.com/api/users/@me", transport.requests.get(1).uri().toString());
    ExternalProfile bob = discord.fetchProfile(callback);
    assertEquals("bob", bob.name());
    assertFalse(bob.emailVerified());
    assertEquals("https://cdn.discordapp.com/avatars/43/e.png", bob.picture());
    ExternalProfile cy = discord.fetchProfile(callback);
    assertEquals("cy", cy.name());
    assertNull(cy.picture());
  }

  private static GithubProvider github(FakeTransport transport) {
    return GithubProvider.builder("gh-1", SECRET).transport(transport).build();
  }

  @Test
  void githubAuthorizationUrlAlwaysUsesPkce() {
    GithubProvider provider = GithubProvider.builder("gh-1", SECRET).scopes(List.of("x")).build();
    assertEquals("github", provider.id());
    assertEquals("GitHub", provider.displayName());
    assertEquals(List.of("x"), provider.defaultScopes());
    assertTrue(provider.usesPkce());
    assertFalse(provider.usesNonce());
    assertEquals(
        List.of("read:user", "user:email"),
        GithubProvider.builder("gh-1", SECRET).build().defaultScopes());
    Secret verifier = Pkce.generateCodeVerifier();
    assertEquals(
        "https://github.com/login/oauth/authorize?client_id=gh-1"
            + "&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&scope=read%3Auser+user%3Aemail"
            + "&state=st&code_challenge="
            + Pkce.codeChallenge(verifier)
            + "&code_challenge_method=S256&prompt=login",
        provider.buildAuthorizationUrl(
            new ExternalAuthorizationUrlInput(
                REDIRECT_URI, "st", verifier, null, List.of("read:user", "user:email"), "login")));
    assertFalse(
        provider
            .buildAuthorizationUrl(
                new ExternalAuthorizationUrlInput(REDIRECT_URI, "st", null, null, List.of(), null))
            .contains("code_challenge"));
    assertFalse(provider.toString().contains("client-secret"));
  }

  @Test
  void githubChoosesTheEmail() throws Exception {
    String user = "{\"id\":7,\"name\":\"Octo\",\"avatar_url\":\"https://a/7\",\"email\":\"pub@x\"}";
    FakeTransport transport =
        new FakeTransport()
            .json(200, "{\"access_token\":\"at\"}")
            .json(200, user)
            .json(
                200,
                "[{\"email\":\"\"},5,{\"email\":\"v@x\",\"verified\":true},"
                    + "{\"email\":\"p@x\",\"primary\":true}]");
    ExternalProfile primary = github(transport).fetchProfile(input("v".repeat(43)));
    assertEquals("7", primary.subject());
    assertEquals("p@x", primary.email());
    assertFalse(primary.emailVerified());
    assertEquals("Octo", primary.name());
    assertEquals("https://a/7", primary.picture());
    assertInstanceOf(List.class, primary.raw().get("emails"));
    assertEquals(
        Map.of(
            "client_id", "gh-1",
            "client_secret", "client-secret",
            "code", "the-code",
            "redirect_uri", REDIRECT_URI,
            "code_verifier", "v".repeat(43)),
        transport.form(0));
    assertEquals(
        "application/vnd.github+json",
        transport.requests.get(1).headers().first("accept").orElseThrow());
    assertEquals("https://api.github.com/user/emails", transport.requests.get(2).uri().toString());

    transport
        .json(200, "{\"access_token\":\"at\"}")
        .json(200, "{\"id\":\"8\"}")
        .json(200, "[{\"email\":\"a@x\"},{\"email\":\"v@x\",\"verified\":true}]");
    ExternalProfile verified = github(transport).fetchProfile(input(null));
    assertEquals("8", verified.subject());
    assertEquals("v@x", verified.email());
    assertTrue(verified.emailVerified());

    transport
        .json(200, "{\"access_token\":\"at\"}")
        .json(200, "{\"id\":9}")
        .json(200, "[{\"email\":\"first@x\"}]");
    assertEquals("first@x", github(transport).fetchProfile(input(null)).email());

    transport.json(200, "{\"access_token\":\"at\"}").json(200, user).json(403, "{}");
    ExternalProfile fallback = github(transport).fetchProfile(input(null));
    assertEquals("pub@x", fallback.email());
    assertFalse(fallback.emailVerified());
    assertFalse(fallback.raw().containsKey("emails"));
  }

  @Test
  void aCallbackIssWithoutAConfiguredIssuerIsRefusedBeforeRedeeming() throws Exception {
    ExternalProfileInput withIss =
        new ExternalProfileInput(
            Secret.of("the-code"), REDIRECT_URI, null, null, "https://acme.example");
    FakeTransport acme = new FakeTransport();
    ExternalAuthException error =
        assertThrows(
            ExternalAuthException.class, () -> generic(acme).build().fetchProfile(withIss));
    assertEquals(ExternalAuthErrorCode.INVALID_CALLBACK, error.code());
    assertEquals(0, acme.requests.size());
    FakeTransport gh = new FakeTransport();
    ExternalProfileInput other =
        new ExternalProfileInput(
            Secret.of("the-code"), REDIRECT_URI, null, null, "https://evil.example");
    error = assertThrows(ExternalAuthException.class, () -> github(gh).fetchProfile(other));
    assertEquals(ExternalAuthErrorCode.INVALID_CALLBACK, error.code());
    assertEquals(0, gh.requests.size());
  }

  @Test
  void githubRefusesAnIdThatIsNotAPositiveInteger() {
    for (String id :
        List.of(
            "\"s-8\"",
            "0",
            "-1",
            "1.5",
            "\"01\"",
            "9007199254740993",
            "\"18446744073709551616\"")) {
      FakeTransport transport =
          new FakeTransport()
              .json(200, "{\"access_token\":\"at\"}")
              .json(200, "{\"id\":" + id + "}");
      assertEquals(
          "[github] the GitHub profile's id is not a positive integer.",
          providerError(() -> github(transport).fetchProfile(input(null))).getMessage(),
          id);
      assertEquals(2, transport.requests.size(), "the emails are not read");
    }
  }

  @Test
  void githubFailures() {
    String noProfile =
        providerError(() ->
                github(
                        new FakeTransport()
                            .json(200, "{\"access_token\":\"at\"}")
                            .json(401, "{}")
                            .json(200, "[]"))
                    .fetchProfile(input(null)))
            .getMessage();
    assertTrue(noProfile.contains("\"read:user\" scope"));
    providerError(() ->
        github(
                new FakeTransport()
                    .json(200, "{\"access_token\":\"at\"}")
                    .json(200, "{\"id\":null}")
                    .json(200, "[]"))
            .fetchProfile(input(null)));
    providerError(() ->
        github(
                new FakeTransport()
                    .json(200, "{\"access_token\":\"at\"}")
                    .json(200, "[]")
                    .json(200, "[]"))
            .fetchProfile(input(null)));
    assertTrue(
        providerError(() ->
                github(new FakeTransport().json(200, "{\"access_token\":\"at\"}").json(200, "{"))
                    .fetchProfile(input(null)))
            .getMessage()
            .contains("https://api.github.com/user returned a response that was not valid JSON"));
    assertTrue(
        providerError(() ->
                github(
                        new FakeTransport()
                            .json(200, "{\"access_token\":\"at\"}")
                            .fail(new java.io.IOException("down")))
                    .fetchProfile(input(null)))
            .getMessage()
            .contains("could not reach https://api.github.com/user (down)"));
    for (String[] hint :
        new String[][] {
          {"incorrect_client_credentials", "GitHub OAuth App settings"},
          {"redirect_uri_mismatch", "Authorization callback URL"},
          {"bad_verification_code", "start signing in again"},
          {"other", "docs.github.com"}
        }) {
      assertTrue(
          providerError(() ->
                  github(new FakeTransport().json(200, "{\"error\":\"" + hint[0] + "\"}"))
                      .fetchProfile(input(null)))
              .getMessage()
              .contains(hint[1]));
    }
  }

  @Test
  void mappingAndTokenResultCopy() {
    OAuth2ProfileMapping mapping = OAuth2ProfileMapping.of("s");
    assertNull(mapping.email());
    assertFalse(mapping.emailVerified());
    java.util.HashMap<String, @org.jspecify.annotations.Nullable Object> raw =
        new java.util.HashMap<>();
    raw.put("a", null);
    OAuth2TokenResult result = new OAuth2TokenResult(Secret.of("t"), raw);
    raw.put("b", 1);
    assertEquals(1, result.raw().size());
    assertThrows(UnsupportedOperationException.class, () -> result.raw().put("c", 1));
  }
}
