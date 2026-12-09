package com.udibo.oauth2.servlet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.AuthorizationCodeGrant;
import com.udibo.oauth2.AuthorizationCodeGrantServices;
import com.udibo.oauth2.AuthorizationServer;
import com.udibo.oauth2.AuthorizationServerContext;
import com.udibo.oauth2.BasicAuth;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.ClientCredentialsGrant;
import com.udibo.oauth2.DefaultTokenPolicy;
import com.udibo.oauth2.GrantType;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.TokenGenerator;
import com.udibo.oauth2.TokenPolicy;
import com.udibo.oauth2.User;
import com.udibo.oauth2.UserAuthentication;
import com.udibo.oauth2.UserAuthenticator;
import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.testing.MemoryAuthorizationCodeService;
import com.udibo.oauth2.testing.MemoryClientService;
import com.udibo.oauth2.testing.MemoryTokenStore;
import com.udibo.oauth2.testing.MemoryUserService;
import java.io.InterruptedIOException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** The servlet in front of the authorization server. */
class AuthorizationServerServletTest {
  record App(String id, Set<GrantType> grants, List<String> redirectUris) implements Client {}

  record Person(String id) implements User {}

  record Services(
      MemoryClientService<App, Person> clientService,
      MemoryTokenStore<App, Person> tokenService,
      TokenPolicy<App, Person> tokenPolicy,
      TokenGenerator<App, Person> tokenGenerator,
      MemoryAuthorizationCodeService<App, Person> authorizationCodeService)
      implements AuthorizationCodeGrantServices<App, Person> {}

  private static final String ISSUER = "https://as.example";
  private static final Clock CLOCK =
      Clock.fixed(Instant.parse("2026-01-01T00:00:00Z"), ZoneOffset.UTC);

  private final AuthorizationServer<App, Person, Services> server;

  AuthorizationServerServletTest() {
    MemoryUserService<Person> users = MemoryUserService.create();
    MemoryClientService<App, Person> clients = MemoryClientService.create(users);
    clients.register(
        new App(
            "svc",
            Set.of(GrantType.Standard.CLIENT_CREDENTIALS, GrantType.Standard.AUTHORIZATION_CODE),
            List.of("https://rp.example/cb")),
        Secret.of("s3cret"),
        null);
    MemoryAuthorizationCodeService<App, Person> codes = MemoryAuthorizationCodeService.create();
    Services services =
        new Services(
            clients,
            MemoryTokenStore.create(codes, CLOCK),
            DefaultTokenPolicy.<App, Person>builder().clock(CLOCK).build(),
            TokenGenerator.opaque(),
            codes);
    server =
        AuthorizationServer.<App, Person, Services>builder(
                AuthorizationServerContext.builder(services).issuer(ISSUER).build())
            .clock(CLOCK)
            .maxBodyBytes(256)
            .grant(ClientCredentialsGrant.<App, Person>builder().clock(CLOCK).build())
            .grant(
                AuthorizationCodeGrant.<App, Person>builder()
                    .requirePkce(false)
                    .clock(CLOCK)
                    .build())
            .build();
  }

  private AuthorizationServerServlet<App, Person, Services> servlet(
      UserAuthenticator<App, Person> authenticator) {
    return new AuthorizationServerServlet<>(server, authenticator, null);
  }

  private AuthorizationServerServlet<App, Person, Services> servlet() {
    return servlet((request, authentication) ->
        new UserAuthentication.Reply<>(HttpResponse.of(401, HttpHeaders.EMPTY, "sign in")));
  }

  private static OAuth2FilterTest.FakeRequest at(String method, String path) {
    OAuth2FilterTest.FakeRequest request = new OAuth2FilterTest.FakeRequest();
    request.method = method;
    request.url = ISSUER + path;
    request.servletPath = "";
    request.pathInfo = path;
    return request;
  }

  private static OAuth2FilterTest.FakeResponse run(
      AuthorizationServerServlet<App, Person, Services> servlet,
      OAuth2FilterTest.FakeRequest request)
      throws Exception {
    OAuth2FilterTest.FakeResponse response = new OAuth2FilterTest.FakeResponse();
    servlet.service(request.proxy(), response.proxy());
    return response;
  }

  @Test
  void servesTheTokenEndpointBelowAPrefix() throws Exception {
    OAuth2FilterTest.FakeRequest request = at("POST", "/token");
    request.type("application/x-www-form-urlencoded");
    request.header("Authorization", BasicAuth.encode("svc", "s3cret"));
    request.body = "grant_type=client_credentials".getBytes(StandardCharsets.UTF_8);
    OAuth2FilterTest.FakeResponse response = run(servlet(), request);
    assertEquals(200, response.status, response.body());
    assertTrue(response.body().contains("\"access_token\""));
    assertEquals("no-store", response.header("Cache-Control"));
  }

  @Test
  void refusesABodyOverTheServersLimit() throws Exception {
    OAuth2FilterTest.FakeRequest request = at("POST", "/token");
    request.type("application/x-www-form-urlencoded");
    request.body =
        ("grant_type=client_credentials&x=" + "a".repeat(300)).getBytes(StandardCharsets.UTF_8);
    assertEquals(413, run(servlet(), request).status);
  }

  @Test
  void answers405WithTheAllowedMethods() throws Exception {
    OAuth2FilterTest.FakeResponse token = run(servlet(), at("GET", "/token"));
    assertEquals(405, token.status);
    assertEquals("POST", token.header("Allow"));
    OAuth2FilterTest.FakeResponse authorize = run(servlet(), at("DELETE", "/authorize"));
    assertEquals("GET, POST, HEAD", authorize.header("Allow"));
  }

  @Test
  void answersAnotherPathWithABare404() throws Exception {
    OAuth2FilterTest.FakeResponse response = run(servlet(), at("GET", "/elsewhere"));
    assertEquals(404, response.status);
    assertEquals("", response.body());
  }

  @Test
  void servesHeadAsGetWithoutABodyAtAnExactMapping() throws Exception {
    OAuth2FilterTest.FakeRequest request = at("HEAD", "/.well-known/oauth-authorization-server");
    request.servletPath = "/.well-known/oauth-authorization-server";
    request.pathInfo = null;
    OAuth2FilterTest.FakeResponse response = run(servlet(), request);
    assertEquals(200, response.status);
    assertEquals("", response.body());
    OAuth2FilterTest.FakeRequest get = at("GET", "/.well-known/oauth-authorization-server");
    assertTrue(run(servlet(), get).body().contains("\"token_endpoint\""));
  }

  @Test
  void passesTheAuthenticatorsReplyThrough() throws Exception {
    OAuth2FilterTest.FakeRequest request = at("GET", "/authorize");
    request.query =
        "response_type=code&client_id=svc&redirect_uri=https%3A%2F%2Frp.example%2Fcb&state=s";
    OAuth2FilterTest.FakeResponse response = run(servlet(), request);
    assertEquals(401, response.status, String.valueOf(response.header("Location")));
    assertEquals("sign in", response.body());
  }

  @Test
  void restoresTheInterruptFlagInsteadOfAnswering() throws Exception {
    OAuth2FilterTest.FakeRequest request = at("GET", "/authorize");
    request.query =
        "response_type=code&client_id=svc&redirect_uri=https%3A%2F%2Frp.example%2Fcb&state=s";
    AuthorizationServerServlet<App, Person, Services> interrupted =
        servlet((r, a) -> {
          throw new InterruptedException();
        });
    OAuth2FilterTest.FakeResponse response = new OAuth2FilterTest.FakeResponse();
    assertThrows(
        InterruptedIOException.class, () -> interrupted.service(request.proxy(), response.proxy()));
    assertTrue(Thread.interrupted());
  }

  @Test
  void refusesAMalformedUrl() throws Exception {
    OAuth2FilterTest.FakeRequest request = at("GET", "/jwks");
    request.url = "https://as.example/jwks";
    request.query = "a=%%";
    request.query = "bad query";
    OAuth2FilterTest.FakeResponse response = run(servlet(), request);
    assertEquals(400, response.status);
  }

  @Test
  void listsTheDefaultPaths() {
    assertTrue(AuthorizationServerServlet.urlPatterns().contains("/token"));
    assertTrue(
        AuthorizationServerServlet.urlPatterns().contains("/.well-known/openid-configuration"));
    assertNull(AuthorizationServerServlet.endpoint("/nope"));
  }
}
