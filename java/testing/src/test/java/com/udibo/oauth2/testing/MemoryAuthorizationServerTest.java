package com.udibo.oauth2.testing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.AuthorizationServerEndpoint;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.ClientToken;
import com.udibo.oauth2.ConsentDecision;
import com.udibo.oauth2.DeviceAuthorizationResponse;
import com.udibo.oauth2.DirectClient;
import com.udibo.oauth2.GrantType;
import com.udibo.oauth2.Pkce;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.UpstreamOAuth2Exception;
import com.udibo.oauth2.User;
import com.udibo.oauth2.UserAuthentication;
import com.udibo.oauth2.http.HttpLimits;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransportException;
import com.udibo.oauth2.internal.Json;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

class MemoryAuthorizationServerTest {
  record App(String id, Set<GrantType> grants, List<String> redirectUris) implements Client {}

  record Person(String id, @Nullable String name) implements User {
    @Override
    public Optional<String> username() {
      return Optional.ofNullable(name);
    }
  }

  private static final HttpLimits LIMITS =
      new HttpLimits(Duration.ofSeconds(5), HttpLimits.DEFAULT_MAX_RESPONSE_BYTES);
  private static final String REDIRECT = "https://app.test/callback";
  private static final App WEB =
      new App(
          "web",
          Set.of(GrantType.Standard.AUTHORIZATION_CODE, GrantType.Standard.REFRESH_TOKEN),
          List.of(REDIRECT));
  private static final App M2M =
      new App("m2m", Set.of(GrantType.Standard.CLIENT_CREDENTIALS), List.of());
  private static final Person ALICE = new Person("user-alice", "alice");

  private static MemoryAuthorizationServer<App, Person> server() {
    return MemoryAuthorizationServer.<App, Person>builder()
        .issuer("https://as.test")
        .user(ALICE, Secret.of("password"))
        .client(WEB, Secret.of("web-secret"), null)
        .client(M2M, Secret.of("m2m-secret"), ALICE.id())
        .build();
  }

  private static DirectClient client(
      MemoryAuthorizationServer<App, Person> oauth, String id, String secret) {
    return DirectClient.builder(id)
        .issuer("https://as.test")
        .clientSecret(Secret.of(secret))
        .transport(oauth.transport())
        .build();
  }

  private static String authorizeUrl(String challenge) {
    return "https://as.test/oauth2/authorize?response_type=code&client_id=web&state=st"
        + "&redirect_uri="
        + URLEncoder.encode(REDIRECT, StandardCharsets.UTF_8)
        + "&code_challenge="
        + challenge
        + "&code_challenge_method=S256";
  }

  private static String code(HttpResponse response) {
    String location = response.headers().first("location").orElseThrow();
    for (String pair : URI.create(location).getRawQuery().split("&", -1)) {
      if (pair.startsWith("code=")) {
        return pair.substring(5);
      }
    }
    throw new AssertionError(location);
  }

  @Test
  void issuesClientCredentialsTokensThroughTheTransport() throws Exception {
    MemoryAuthorizationServer<App, Person> oauth = server();
    DirectClient client = client(oauth, "m2m", "m2m-secret");
    ClientToken token = client.clientCredentialsToken(null);
    assertEquals("Bearer", token.tokenType());
    Map<String, @Nullable Object> introspected =
        client(oauth, "web", "web-secret").introspect(token.accessToken());
    assertEquals(true, introspected.get("active"));
    assertEquals("https://as.test/oauth2/token", client.discover().get("token_endpoint"));
  }

  @Test
  void drivesTheCodeFlowAndRefreshesAndRevokes() throws Exception {
    MemoryAuthorizationServer<App, Person> oauth = server();
    Secret verifier = Pkce.generateCodeVerifier();
    HttpResponse authorized = oauth.authorize(authorizeUrl(Pkce.codeChallenge(verifier)));
    assertEquals(302, authorized.status());
    DirectClient client = client(oauth, "web", "web-secret");
    ClientToken token = client.exchangeAuthorizationCode(code(authorized), REDIRECT, verifier);
    assertEquals(
        ALICE.id(),
        oauth.services().tokenService().getToken(token.accessToken().expose()).user().id());
    ClientToken refreshed = client.refresh(token.refreshToken(), null);
    assertNotNull(refreshed.accessToken());
    client.revoke(refreshed.accessToken(), null);
    assertNull(oauth.services().tokenService().getToken(refreshed.accessToken().expose()));
  }

  @Test
  void signsInAsTheChosenUserOrWithTheGivenCallbacks() throws Exception {
    MemoryAuthorizationServer<App, Person> oauth = server();
    Person bob = new Person("user-bob", "bob");
    oauth.addUser(bob, Secret.of("pw"));
    Secret verifier = Pkce.generateCodeVerifier();
    String url = authorizeUrl(Pkce.codeChallenge(verifier));
    HttpResponse asBob =
        oauth.authorize(
            url, MemoryAuthorizationServer.AuthorizeOptions.<App, Person>defaults().user(bob));
    ClientToken token =
        client(oauth, "web", "web-secret")
            .exchangeAuthorizationCode(code(asBob), REDIRECT, verifier);
    assertEquals(
        bob.id(),
        oauth.services().tokenService().getToken(token.accessToken().expose()).user().id());

    HttpResponse denied =
        oauth.authorize(
            url,
            MemoryAuthorizationServer.AuthorizeOptions.<App, Person>defaults()
                .authenticator((request, authentication) -> UserAuthentication.SignedIn.of(bob))
                .consent((client, scope, user, authentication) -> new ConsentDecision.Declined()));
    assertTrue(denied.headers().first("location").orElseThrow().contains("error=access_denied"));
  }

  @Test
  void needsAUserToAuthorizeAsAndAUsername() {
    MemoryAuthorizationServer<App, Person> empty =
        MemoryAuthorizationServer.<App, Person>builder().client(WEB, null, null).build();
    assertTrue(
        assertThrows(IllegalStateException.class, () -> empty.authorize(authorizeUrl("x")))
            .getMessage()
            .startsWith("authorize() has no user to authenticate as"));
    assertThrows(
        IllegalArgumentException.class,
        () ->
            MemoryAuthorizationServer.<App, Person>builder()
                .user(new Person("anonymous", null), Secret.of("pw")));
  }

  @Test
  void enablesThePasswordGrantAndDeviceFlowAsConfigured() throws Exception {
    App cli =
        new App(
            "cli", Set.of(GrantType.Standard.PASSWORD, GrantType.Standard.DEVICE_CODE), List.of());
    MemoryAuthorizationServer<App, Person> oauth =
        MemoryAuthorizationServer.<App, Person>builder()
            .issuer("https://idp.test")
            .clock(ManualClock.at(Instant.parse("2026-01-01T00:00:00Z")))
            .password(true)
            .refreshToken(false)
            .scopesSupported(List.of("read"))
            .realm("Tests")
            .verificationUri("https://idp.test/activate")
            .user(ALICE, Secret.of("password"))
            .client(cli, Secret.of("cli-secret"), null)
            .build();
    HttpResponse token =
        oauth
            .transport()
            .send(
                HttpRequest.builder("POST", URI.create("https://idp.test/oauth2/token"))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(
                        "grant_type=password&username=alice&password=password&client_id=cli"
                            + "&client_secret=cli-secret")
                    .build(),
                LIMITS);
    assertEquals(200, token.status(), token.bodyText());
    assertNull(Json.parseObject(token.body()).get("refresh_token"));
    DirectClient client =
        DirectClient.builder("cli")
            .issuer("https://idp.test")
            .clientSecret(Secret.of("cli-secret"))
            .transport(oauth.transport())
            .build();
    DeviceAuthorizationResponse device = client.startDeviceAuthorization(Scope.parse("read"));
    assertEquals("https://idp.test/activate", device.verificationUri());
    HttpResponse unauthorized =
        oauth.transport().send(HttpRequest.get(URI.create("https://idp.test/userinfo")), LIMITS);
    assertTrue(unauthorized.headers().first("www-authenticate").orElseThrow().contains("Tests"));
  }

  @Test
  void leavesOutDisabledGrantsAndHonorsEndpointOverrides() throws Exception {
    MemoryAuthorizationServer<App, Person> oauth =
        MemoryAuthorizationServer.<App, Person>builder()
            .authorizationCode(false)
            .clientCredentials(false)
            .refreshToken(false)
            .deviceCode(false)
            .endpoint(AuthorizationServerEndpoint.TOKEN, "http://localhost/token")
            .build();
    Map<String, Object> metadata =
        Json.parseObject(
            oauth
                .transport()
                .send(
                    HttpRequest.get(
                        URI.create("http://localhost/.well-known/oauth-authorization-server")),
                    LIMITS)
                .body());
    assertEquals("http://localhost/token", metadata.get("token_endpoint"));
    assertEquals(List.of(), metadata.getOrDefault("grant_types_supported", List.of()));
  }

  @Test
  void refusesWhatTheLocalTransportCannotDispatch() throws Exception {
    MemoryAuthorizationServer<App, Person> oauth = server();
    String other =
        assertThrows(
                IllegalStateException.class,
                () ->
                    oauth
                        .transport()
                        .send(HttpRequest.get(URI.create("http://elsewhere/oauth2/token")), LIMITS))
            .getMessage();
    assertTrue(other.startsWith("localTransport: http://elsewhere is not an origin"), other);
    assertTrue(
        assertThrows(
                IllegalStateException.class,
                () ->
                    oauth
                        .transport()
                        .send(
                            HttpRequest.get(URI.create("https://as.test/oauth2/authorize")),
                            LIMITS))
            .getMessage()
            .startsWith("localTransport cannot dispatch the authorization endpoint"));
    assertTrue(
        assertThrows(
                IllegalStateException.class,
                () ->
                    oauth
                        .transport()
                        .send(HttpRequest.get(URI.create("https://as.test/end_session")), LIMITS))
            .getMessage()
            .startsWith("localTransport cannot dispatch the end-session endpoint"));
    assertTrue(
        assertThrows(
                IllegalStateException.class,
                () ->
                    oauth
                        .transport()
                        .send(
                            HttpRequest.get(URI.create("https://as.test:443/oauth2/token")),
                            LIMITS))
            .getMessage()
            .startsWith("localTransport: no handler for GET /oauth2/token"));
    HttpTransportException tooLarge =
        assertThrows(
            HttpTransportException.class,
            () ->
                oauth
                    .transport()
                    .send(
                        HttpRequest.get(
                            URI.create("https://as.test/.well-known/openid-configuration")),
                        new HttpLimits(Duration.ofSeconds(1), 10)));
    assertEquals(HttpTransportException.Kind.RESPONSE_TOO_LARGE, tooLarge.kind());
  }

  @Test
  void surfacesTokenErrorsToTheClient() {
    MemoryAuthorizationServer<App, Person> oauth = server();
    assertThrows(
        UpstreamOAuth2Exception.class,
        () -> client(oauth, "m2m", "wrong").clientCredentialsToken(null));
  }
}
