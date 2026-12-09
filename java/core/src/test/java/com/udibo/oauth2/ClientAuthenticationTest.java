package com.udibo.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.http.HttpRequest;
import java.net.URI;
import java.util.List;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

class ClientAuthenticationTest {
  record App(String id) implements Client {}

  record Person(String id) implements User {}

  private static final URI TOKEN = URI.create("https://auth.example.com/token");

  private static HttpRequest request(String... headers) {
    HttpRequest.Builder b = HttpRequest.builder("POST", TOKEN);
    for (int i = 0; i < headers.length; i += 2) {
      b.header(headers[i], headers[i + 1]);
    }
    return b.build();
  }

  private static ErrorCode.Standard refusal(Runnable call) {
    return assertThrows(OAuth2Exception.class, call::run).code();
  }

  /** Knows client-1 with secret s3cret, and public-1 with no secret. */
  private static final ClientService<App, Person> SERVICE =
      new ClientService<>() {
        @Override
        public @Nullable App get(String id) {
          return null;
        }

        @Override
        public @Nullable App getAuthenticated(String id, @Nullable String secret) {
          if (id.equals("client-1") && "s3cret".equals(secret)) {
            return new App(id);
          }
          if (id.equals("public-1") && (secret == null || secret.isEmpty())) {
            return new App(id);
          }
          return null;
        }

        @Override
        public @Nullable Person getUser(App client) {
          return null;
        }
      };

  @Test
  void readsBasicCredentials() {
    PresentedClientCredentials c =
        ClientAuthentication.extract(
            request("authorization", BasicAuth.encode("client-1", "s3cret")), Form.EMPTY);
    assertEquals("client-1", c.clientId());
    assertEquals("s3cret", c.clientSecret().expose());
    assertEquals(ClientAuthenticationMethod.CLIENT_SECRET_BASIC, c.method());
    assertTrue(c.method().authenticated());
    assertFalse(c.toString().contains("s3cret"));
  }

  @Test
  void readsBasicWithAnEmptySecretAsNone() {
    PresentedClientCredentials c =
        ClientAuthentication.extract(
            request("authorization", BasicAuth.encode("public-1", "")),
            Form.of("client_id", "public-1"));
    assertEquals(ClientAuthenticationMethod.NONE, c.method());
    assertFalse(c.method().authenticated());
  }

  @Test
  void readsBodyCredentials() {
    PresentedClientCredentials post =
        ClientAuthentication.extract(
            request(), Form.of("client_id", "client-1", "client_secret", "s3cret"));
    assertEquals(ClientAuthenticationMethod.CLIENT_SECRET_POST, post.method());
    PresentedClientCredentials empty =
        ClientAuthentication.extract(
            request(), Form.of("client_id", "public-1", "client_secret", ""));
    assertEquals(ClientAuthenticationMethod.NONE, empty.method());
    PresentedClientCredentials bare =
        ClientAuthentication.extract(
            request("authorization", "Bearer abc"), Form.of("client_id", "public-1"));
    assertNull(bare.clientSecret());
    assertEquals(ClientAuthenticationMethod.NONE, bare.method());
  }

  @Test
  void refusesMoreThanOneMethod() {
    String basic = BasicAuth.encode("client-1", "s3cret");
    assertEquals(
        ErrorCode.Standard.INVALID_REQUEST,
        refusal(() ->
            ClientAuthentication.extract(
                request("authorization", basic), Form.of("client_secret", "s3cret"))));
    assertEquals(
        ErrorCode.Standard.INVALID_REQUEST,
        refusal(() ->
            ClientAuthentication.extract(
                request("authorization", basic), Form.of("client_assertion", "x"))));
    assertEquals(
        ErrorCode.Standard.INVALID_REQUEST,
        refusal(() ->
            ClientAuthentication.extract(
                request(),
                Form.of("client_id", "a", "client_secret", "b", "client_assertion_type", "x"))));
    assertEquals(
        ErrorCode.Standard.INVALID_REQUEST,
        refusal(() ->
            ClientAuthentication.extract(
                request("authorization", basic), Form.of("client_id", "other"))));
  }

  @Test
  void refusesMissingOrUnusableCredentials() {
    assertEquals(
        ErrorCode.Standard.INVALID_CLIENT,
        refusal(() -> ClientAuthentication.extract(request(), Form.EMPTY)));
    assertEquals(
        ErrorCode.Standard.INVALID_CLIENT,
        refusal(
            () -> ClientAuthentication.extract(request("authorization", "Bearer x"), Form.EMPTY)));
    assertEquals(
        ErrorCode.Standard.INVALID_CLIENT,
        refusal(
            () -> ClientAuthentication.extract(request("authorization", "Basic !!!"), Form.EMPTY)));
    assertEquals(
        ErrorCode.Standard.INVALID_CLIENT,
        refusal(() ->
            ClientAuthentication.extract(
                request(), Form.of("client_id", "a", "client_secret", Secret.PLACEHOLDER))));
  }

  @Test
  void authenticatesAgainstTheClientService() throws Exception {
    AuthenticatedClient<App> ok =
        ClientAuthentication.authenticateRequest(
            request("authorization", BasicAuth.encode("client-1", "s3cret")), Form.EMPTY, SERVICE);
    assertEquals(new App("client-1"), ok.client());
    assertEquals(ClientAuthenticationMethod.CLIENT_SECRET_BASIC, ok.method());
    AuthenticatedClient<App> pub =
        ClientAuthentication.authenticateRequest(
            request(), Form.of("client_id", "public-1"), SERVICE);
    assertEquals(ClientAuthenticationMethod.NONE, pub.method());
    OAuth2Exception wrong =
        assertThrows(
            OAuth2Exception.class,
            () ->
                ClientAuthentication.authenticateRequest(
                    request(), Form.of("client_id", "client-1", "client_secret", "nope"), SERVICE));
    assertEquals(ErrorCode.Standard.INVALID_CLIENT, wrong.code());
  }

  private static ClientService<App, Person> throwing(Exception failure) {
    return new ClientService<>() {
      @Override
      public @Nullable App get(String id) {
        return null;
      }

      @Override
      public @Nullable App getAuthenticated(String id, @Nullable String secret) throws Exception {
        throw failure;
      }

      @Override
      public @Nullable Person getUser(App client) {
        return null;
      }
    };
  }

  @Test
  void hidesHowTheClientServiceRefused() {
    PresentedClientCredentials c =
        new PresentedClientCredentials("x", null, ClientAuthenticationMethod.NONE);
    OAuth2Exception refused =
        OAuth2Exception.of(ErrorCode.Standard.UNAUTHORIZED_CLIENT, "client is disabled");
    assertEquals(
        ErrorCode.Standard.INVALID_CLIENT,
        assertThrows(
                OAuth2Exception.class,
                () -> ClientAuthentication.authenticate(c, throwing(refused)))
            .code());
    OAuth2Exception server = OAuth2Exception.of(ErrorCode.Standard.SERVER_ERROR, "db down");
    assertSame(
        server,
        assertThrows(
            OAuth2Exception.class, () -> ClientAuthentication.authenticate(c, throwing(server))));
    OAuth2Exception unavailable =
        OAuth2Exception.of(ErrorCode.Standard.TEMPORARILY_UNAVAILABLE, "busy");
    OAuth2Exception wrapped =
        assertThrows(
            OAuth2Exception.class,
            () -> ClientAuthentication.authenticate(c, throwing(unavailable)));
    assertEquals(ErrorCode.Standard.SERVER_ERROR, wrapped.code());
    assertSame(unavailable, wrapped.getCause());
    IllegalStateException bug = new IllegalStateException("bug");
    OAuth2Exception other =
        assertThrows(
            OAuth2Exception.class, () -> ClientAuthentication.authenticate(c, throwing(bug)));
    assertEquals(ErrorCode.Standard.SERVER_ERROR, other.code());
    assertSame(bug, other.getCause());
    assertThrows(
        InterruptedException.class,
        () -> ClientAuthentication.authenticate(c, throwing(new InterruptedException())));
  }

  @Test
  void formReadsPairsInOrder() {
    Form form = Form.parse("a=1&b=2&a=3&c=&d");
    assertEquals("1", form.first("a"));
    assertEquals(List.of("1", "3"), form.all("a"));
    assertEquals(List.of(), form.all("z"));
    assertTrue(form.has("c"));
    assertEquals("", form.first("d"));
    assertNull(form.first("z"));
    assertEquals(List.of("a", "b", "c", "d"), List.copyOf(form.names()));
    assertEquals(5, form.pairs().size());
    assertEquals("Form[a, b, c, d]", form.toString());
    assertEquals(
        "x y", Form.parse("q=x+y".getBytes(java.nio.charset.StandardCharsets.UTF_8)).first("q"));
    assertThrows(IllegalArgumentException.class, () -> Form.of("a"));
    assertThrows(IllegalArgumentException.class, () -> new ClientAuthenticationMethod(""));
  }
}
