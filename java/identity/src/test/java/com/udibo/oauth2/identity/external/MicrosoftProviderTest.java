package com.udibo.oauth2.identity.external;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.DiscoveryEntry;
import com.udibo.oauth2.MemoryDiscoveryCache;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

class MicrosoftProviderTest {
  private static final String DOCUMENT =
      """
      {"issuer":"https://login.microsoftonline.com/{tenantid}/v2.0",
      "authorization_endpoint":"https://login.microsoftonline.com/a",
      "token_endpoint":"https://login.microsoftonline.com/t",
      "jwks_uri":"https://login.microsoftonline.com/k"}
      """;
  private static final ExternalAuthorizationUrlInput INPUT =
      new ExternalAuthorizationUrlInput(
          "https://app.test/callback",
          "state",
          Secret.of("verifier"),
          "nonce",
          List.of("openid"),
          null);

  @Test
  void genericDiscoveryNeverConsumesTheCachedTemplate() throws Exception {
    AtomicInteger calls = new AtomicInteger();
    HttpTransport transport =
        (request, limits) -> {
          calls.incrementAndGet();
          return HttpResponse.of(200, HttpHeaders.of("content-type", "application/json"), DOCUMENT);
        };
    MemoryDiscoveryCache cache = MemoryDiscoveryCache.create();
    for (int i = 0; i < 2; i++) {
      MicrosoftProvider provider =
          MicrosoftProvider.builder("common", "client", Secret.of("secret"))
              .transport(transport)
              .discoveryCache(cache)
              .build();
      assertTrue(
          provider.buildAuthorizationUrl(INPUT).startsWith("https://login.microsoftonline.com/a?"));
    }
    assertEquals(1, calls.get());
    for (MemoryDiscoveryCache shared : List.of(cache, MemoryDiscoveryCache.create())) {
      int before = calls.get();
      OidcProvider generic =
          OidcProvider.builder("https://login.microsoftonline.com/common/v2.0", "client")
              .transport(transport)
              .discoveryCache(shared)
              .build();
      assertEquals(
          ExternalAuthErrorCode.CONFIGURATION,
          assertThrows(ExternalAuthException.class, () -> generic.buildAuthorizationUrl(INPUT))
              .code());
      assertTrue(calls.get() > before);
    }
  }

  @Test
  void rechecksCachedIssuer() throws Exception {
    MicrosoftProvider provider =
        MicrosoftProvider.builder("common", "client", Secret.of("secret"))
            .discoveryCache((issuer, loader) ->
                new DiscoveryEntry(DOCUMENT.replace("{tenantid}", "common"), Instant.MAX))
            .transport((request, limits) -> {
              throw new AssertionError("unexpected request");
            })
            .build();
    assertEquals(
        ExternalAuthErrorCode.CONFIGURATION,
        assertThrows(ExternalAuthException.class, () -> provider.buildAuthorizationUrl(INPUT))
            .code());
  }
}
