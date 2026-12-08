package com.udibo.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpResponse;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

/** Opaque tokens checked at the issuer's introspection endpoint. */
class IntrospectionTokenReaderTest {
  record App(String id) implements Client {}

  record Member(String id) implements User {}

  private static final String AS = "https://as.example";
  private static final long NOW = 1_767_225_600L;
  private final AtomicReference<String> answer = new AtomicReference<>("{\"active\":false}");
  private final AtomicReference<Integer> status = new AtomicReference<>(200);

  private DirectClient client() {
    return DirectClient.builder("rs")
        .clientSecret(Secret.of("rs-secret"))
        .issuer(AS)
        .endpoint("token_endpoint", AS + "/token")
        .endpoint("introspection_endpoint", AS + "/introspect")
        .clock(Clock.fixed(Instant.ofEpochSecond(NOW), ZoneOffset.UTC))
        .transport((request, limits) ->
            HttpResponse.of(
                status.get(), HttpHeaders.of("Content-Type", "application/json"), answer.get()))
        .build();
  }

  private IntrospectionTokenReader.Builder<App, Member> builder() {
    return IntrospectionTokenReader.<App, Member>builder(client())
        .client(c -> new App((String) c.get("client_id")))
        .user(c -> new Member((String) c.get("sub")));
  }

  private static String active(String extra) {
    return "{\"active\":true,\"token_type\":\"Bearer\",\"client_id\":\"app\",\"sub\":\"u1\","
        + "\"scope\":\"read\",\"exp\":"
        + (NOW + 60)
        + extra
        + "}";
  }

  @Test
  void acceptsAnActiveToken() throws Exception {
    answer.set(active(",\"iss\":\"" + AS + "\",\"aud\":[\"api\",\"other\"],\"nbf\":" + NOW));
    Token<App, Member> token = builder().issuer(AS).audience("api").build().getToken("opaque-1");
    assertNotNull(token);
    assertEquals("opaque-1", token.accessToken().expose());
    assertEquals("app", token.client().id());
    assertEquals("u1", token.user().id());
    assertEquals(Scope.of("read"), token.scope());
    assertEquals(Instant.ofEpochSecond(NOW + 60), token.accessTokenExpiresAt());
    answer.set(
        "{\"active\":true,\"token_type\":\"dpop\",\"client_id\":\"app\",\"cnf\":{\"jkt\":\"k\"}}");
    Token<App, Member> bound = builder().build().getToken("opaque-2");
    assertEquals("k", bound.confirmation().jkt());
    assertNull(bound.accessTokenExpiresAt());
    assertNull(bound.user());
    assertTrue(builder().build().toString().startsWith("IntrospectionTokenReader["));
  }

  @Test
  void refusesInactiveOrMismatchedTokens() throws Exception {
    IntrospectionTokenReader<App, Member> strict = builder().issuer(AS).audience("api").build();
    String[] refused = {
      "{\"active\":false}",
      "{\"active\":\"true\",\"token_type\":\"Bearer\",\"client_id\":\"app\"}",
      active("").replace("Bearer", "mac"),
      active(",\"iss\":\"https://evil.example\",\"aud\":\"api\""),
      active(",\"iss\":\"" + AS + "\",\"aud\":\"web\""),
      active(",\"iss\":\"" + AS + "\",\"aud\":\"api\"")
          .replace("\"exp\":" + (NOW + 60), "\"exp\":" + NOW),
      active(",\"iss\":\"" + AS + "\",\"aud\":\"api\",\"nbf\":" + (NOW + 1)),
      active(",\"iss\":\"" + AS + "\",\"aud\":\"api\",\"nbf\":\"soon\""),
      active(",\"iss\":\"" + AS + "\",\"aud\":\"api\"")
          .replace("\"exp\":" + (NOW + 60), "\"exp\":\"later\""),
      "{\"active\":true,\"token_type\":\"DPoP\",\"client_id\":\"app\",\"iss\":\""
          + AS
          + "\",\"aud\":\"api\"}",
    };
    for (String response : refused) {
      answer.set(response);
      assertNull(strict.getToken("opaque"), response);
    }
    assertNull(strict.getToken(Secret.PLACEHOLDER));
    assertNull(strict.getToken(""));
  }

  @Test
  void aFailedRequestIsTemporarilyUnavailable() {
    status.set(503);
    OAuth2Exception failure =
        assertThrows(OAuth2Exception.class, () -> builder().build().getToken("opaque"));
    assertEquals(ErrorCode.Standard.TEMPORARILY_UNAVAILABLE, failure.code());
    assertTrue(failure.getCause() instanceof UpstreamOAuth2Exception);
  }

  @Test
  void theBuilderNeedsAClientProjection() {
    assertThrows(
        IllegalArgumentException.class,
        () -> IntrospectionTokenReader.<App, Member>builder(client()).build());
    assertThrows(IllegalArgumentException.class, () -> builder().issuer("").build());
    assertThrows(IllegalArgumentException.class, () -> builder().audience(""));
  }
}
