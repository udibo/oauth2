package com.udibo.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

class ClientTokenSizesTest {
  record App(
      String id,
      AccessTokenFormat accessTokenFormat,
      @Nullable SigningAlgorithm idTokenSignedResponseAlg,
      @Nullable SigningAlgorithm accessTokenSignedResponseAlg)
      implements Client {}

  private static final SigningKey ES = SigningKey.generate(SigningAlgorithm.ES256);
  private static final SigningKey RS = SigningKey.generate(SigningAlgorithm.RS256);
  private static final SigningKeyProvider KEYS = new StaticSigningKeyProvider(List.of(ES, RS));
  private static final Clock CLOCK =
      Clock.fixed(Instant.ofEpochSecond(1_700_000_000L), ZoneOffset.UTC);

  private static ClientTokenSizes.Options.Builder options() {
    return ClientTokenSizes.Options.builder(KEYS, "https://auth.example.com").clock(CLOCK);
  }

  @Test
  void reportsTheExpectedSizesOfBothTokens() throws Exception {
    App app = new App("dashboard", AccessTokenFormat.JWT, null, SigningAlgorithm.RS256);
    ClientTokenSizes sizes =
        ClientTokenSizes.check(
            app,
            options()
                .idTokenClaims(Map.of("name", "Ada Lovelace", "email", "ada@example.com"))
                .accessTokenClaims(Map.of("roles", List.of("admin")))
                .scope("openid profile")
                .audience("https://api.example.com")
                .subject("user-1")
                .build());
    assertNotNull(sizes.idToken());
    assertEquals(SigningAlgorithm.ES256, sizes.idToken().alg());
    assertTrue(sizes.idToken().bytes() > 300 && sizes.idToken().bytes() < 3900);
    assertNotNull(sizes.accessToken());
    assertEquals(SigningAlgorithm.RS256, sizes.accessToken().alg());
    assertTrue(sizes.accessToken().bytes() > 342);
  }

  @Test
  void skipsTheIdTokenAndAnOpaqueAccessToken() throws Exception {
    App opaque = new App("svc", AccessTokenFormat.OPAQUE, null, null);
    ClientTokenSizes sizes = ClientTokenSizes.check(opaque, options().withoutIdToken().build());
    assertNull(sizes.idToken());
    assertNull(sizes.accessToken());
  }

  @Test
  void refusesATokenOverItsBudget() {
    App app = new App("big", AccessTokenFormat.JWT, null, null);
    IllegalArgumentException id =
        assertThrows(
            IllegalArgumentException.class,
            () -> ClientTokenSizes.check(app, options().maxIdTokenBytes(100).build()));
    assertTrue(id.getMessage().startsWith("the ES256 ID token for client big would be about "));
    assertTrue(id.getMessage().endsWith("bytes, over the 100-byte maxIdTokenBytes budget"));
    IllegalArgumentException access =
        assertThrows(
            IllegalArgumentException.class,
            () ->
                ClientTokenSizes.check(
                    app, options().withoutIdToken().maxAccessTokenBytes(100).build()));
    assertTrue(access.getMessage().contains("access token for client big"));
    assertThrows(IllegalArgumentException.class, () -> options().maxIdTokenBytes(0));
    assertThrows(IllegalArgumentException.class, () -> options().maxAccessTokenBytes(-1));
  }

  @Test
  void refusesAnAlgorithmWithoutACurrentKey() {
    App app = new App("pq", AccessTokenFormat.JWT, SigningAlgorithm.ML_DSA_65, null);
    OAuth2Exception e =
        assertThrows(OAuth2Exception.class, () -> ClientTokenSizes.check(app, options().build()));
    assertTrue(e.getMessage().contains("client pq requests ML-DSA-65 ID tokens"));
  }
}
