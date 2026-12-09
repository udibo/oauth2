package com.udibo.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.udibo.oauth2.http.HttpHeaders;
import com.udibo.oauth2.http.HttpResponse;
import org.junit.jupiter.api.Test;

/** RP-initiated logout URLs. */
class EndSessionTest {
  private static final String AS = "https://as.example";
  private static final String BACK = "https://app.example/bye";

  private static DirectClient discovering(String metadataExtra) {
    String metadata =
        "{\"issuer\":\"" + AS + "\",\"token_endpoint\":\"" + AS + "/token\"" + metadataExtra + "}";
    return DirectClient.builder("app")
        .issuer(AS)
        .transport((request, limits) ->
            request.uri().toString().endsWith("/oauth-authorization-server")
                ? HttpResponse.of(200, HttpHeaders.of("Content-Type", "application/json"), metadata)
                : HttpResponse.of(404, HttpHeaders.EMPTY, ""))
        .build();
  }

  @Test
  void buildsTheDiscoveredEndpointWithItsOwnParametersReplaced() throws Exception {
    DirectClient client =
        discovering(
            ",\"end_session_endpoint\":\"" + AS + "/logout?ui=1&client_id=x&id_token_hint=y\"");
    assertEquals(
        AS
            + "/logout?ui=1&client_id=app&post_logout_redirect_uri=https%3A%2F%2Fapp.example%2Fbye"
            + "&id_token_hint=idt",
        client.endSessionUrl(BACK, Secret.of("idt")));
    assertEquals(AS + "/logout?ui=1&client_id=app", client.endSessionUrl(null, Secret.of("")));
  }

  @Test
  void fallsBackToTheRedirectWithoutAnEndpoint() throws Exception {
    assertEquals(BACK, discovering("").endSessionUrl(BACK, null));
    assertNull(discovering("").endSessionUrl(null, null));
    DirectClient noIssuer =
        DirectClient.builder("app").endpoint("token_endpoint", AS + "/token").build();
    assertEquals(BACK, noIssuer.endSessionUrl(BACK, null));
  }

  @Test
  void refusesUnsafeRedirectsAndForeignDiscoveredEndpoints() {
    assertThrows(
        IllegalArgumentException.class,
        () -> discovering("").endSessionUrl("http://app.example/bye", null));
    DirectClient foreign =
        discovering(",\"end_session_endpoint\":\"https://elsewhere.example/logout\"");
    assertThrows(UpstreamOAuth2Exception.class, () -> foreign.endSessionUrl(BACK, null));
  }

  @Test
  void aConfiguredEndpointNeedsNoDiscovery() throws Exception {
    DirectClient client =
        DirectClient.builder("app")
            .endpoint("token_endpoint", AS + "/token")
            .endpoint("end_session_endpoint", "https://sso.example/end")
            .build();
    assertEquals(
        "https://sso.example/end?client_id=app&id_token_hint=idt",
        client.endSessionUrl(null, Secret.of("idt")));
  }
}
