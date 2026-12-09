package com.udibo.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.GrantsTest.App;
import com.udibo.oauth2.GrantsTest.Person;
import com.udibo.oauth2.http.HttpRequest;
import java.net.URI;
import java.util.List;
import org.junit.jupiter.api.Test;

class ClientCredentialsGrantTest {
  private final GrantsTest.Store store = new GrantsTest.Store();
  private final GrantServices<App, Person> services =
      GrantServices.of(
          new GrantsTest.Clients(), store, new GrantsTest.Policy(), new GrantsTest.Generator());
  private final ClientCredentialsGrant<App, Person> grant =
      ClientCredentialsGrant.<App, Person>builder().clock(GrantsTest.CLOCK).build();

  private static TokenRequest request(Form body, String... headers) {
    HttpRequest.Builder b =
        HttpRequest.builder("POST", URI.create("https://auth.example.com/token"));
    for (int i = 0; i < headers.length; i += 2) {
      b.header(headers[i], headers[i + 1]);
    }
    return TokenRequest.of(b.build(), body);
  }

  private IssuedToken<App, Person> issue(ClientCredentialsGrant<App, Person> g, TokenRequest r)
      throws Exception {
    return g.token(r, services, g.authenticateClient(r, services), TokenRequestBinding.NONE);
  }

  @Test
  void describesItself() {
    assertEquals("client_credentials", grant.grantType());
    assertFalse(grant.issuesIdToken());
    assertNull(grant.issuedTokenType());
    assertEquals(List.of("scope"), grant.singletonParameters());
    assertFalse(grant.settings().allowRefreshToken());
  }

  @Test
  void issuesAnAccessTokenWithNoUserAndNoRefreshToken() throws Exception {
    IssuedToken<App, Person> token =
        issue(
            grant,
            request(
                Form.of("grant_type", "client_credentials", "scope", "read"),
                "authorization",
                BasicAuth.encode("client-1", "s3cret")));
    assertInstanceOf(IssuedToken.Access.class, token);
    assertNull(token.token().user());
    assertEquals(Scope.of("read"), token.token().scope());
    assertNotNull(store.getToken(token.token().accessToken().expose()));
    assertTrue(store.revoke(token.token().accessToken().expose(), TokenTypeHint.ACCESS_TOKEN));
  }

  @Test
  void issuesForTheClientsOwnUserWithoutARefreshToken() throws Exception {
    IssuedToken<App, Person> token =
        issue(grant, request(Form.of("client_id", "machine-1", "client_secret", "s3cret")));
    assertInstanceOf(IssuedToken.Access.class, token);
    assertEquals(GrantsTest.USER, token.token().user());
    assertNull(token.token().scope());
  }

  @Test
  void refusesAClientThatPresentsNoSecret() {
    for (TokenRequest r :
        List.of(
            request(Form.of("client_id", "public-1")),
            request(Form.of("client_id", "public-1", "client_secret", "")),
            request(Form.EMPTY, "authorization", BasicAuth.encode("public-1", "")),
            request(Form.of("client_id", "client-1", "client_secret", "wrong")))) {
      assertEquals(
          ErrorCode.Standard.INVALID_CLIENT,
          assertThrows(OAuth2Exception.class, () -> grant.authenticateClient(r, services)).code());
    }
  }

  @Test
  void bindsAnAcceptedResourceAndRefusesOthers() throws Exception {
    ClientCredentialsGrant<App, Person> bound =
        ClientCredentialsGrant.<App, Person>builder()
            .resourceIndicators((client, user, resource, scope, context) ->
                context.grantType().equals("client_credentials")
                    && "https://api.example.com/".equals(resource))
            .build();
    Form ok =
        Form.of(
            "client_id",
            "client-1",
            "client_secret",
            "s3cret",
            "resource",
            "https://api.example.com/");
    assertEquals("https://api.example.com/", issue(bound, request(ok)).token().resource());
    Form other =
        Form.of(
            "client_id",
            "client-1",
            "client_secret",
            "s3cret",
            "resource",
            "https://other.example.com/");
    assertEquals(
        ErrorCode.Standard.INVALID_TARGET,
        assertThrows(OAuth2Exception.class, () -> issue(bound, request(other))).code());
    store.dropResource = true;
    assertEquals(
        ErrorCode.Standard.SERVER_ERROR,
        assertThrows(OAuth2Exception.class, () -> issue(bound, request(ok))).code());
  }

  @Test
  void bindsTheRequestsDpopKeyAndPreparesBeforeSaving() throws Exception {
    TokenConfirmation key = new TokenConfirmation("thumb");
    TokenRequest base = request(Form.of("client_id", "client-1", "client_secret", "s3cret"));
    TokenRequest r =
        new TokenRequest(
            base.request(),
            base.body(),
            token -> {
              throw OAuth2Exception.of(ErrorCode.Standard.SERVER_ERROR, "signing failed");
            });
    assertThrows(
        OAuth2Exception.class,
        () ->
            grant.token(
                r, services, grant.authenticateClient(r, services), new TokenRequestBinding(key)));
    assertTrue(store.access.isEmpty());
    IssuedToken<App, Person> token =
        grant.token(
            base, services, grant.authenticateClient(base, services), new TokenRequestBinding(key));
    assertEquals(key, token.token().confirmation());
  }
}
