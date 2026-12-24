package com.udibo.oauth2;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class AuthorizationServerDefaultsTest {
  @Test
  void maxBodyBytesMatchesTheSharedDefault() throws Exception {
    @SuppressWarnings("unchecked")
    List<Map<String, Object>> defaults =
        (List<Map<String, Object>>) Fixtures.spec("defaults.yaml").get("defaults");
    Map<String, Object> values = new LinkedHashMap<>();
    defaults.forEach(d -> values.put((String) d.get("name"), d.get("value")));
    assertEquals(
        ((Number) values.get("max_request_body_bytes")).intValue(),
        AuthorizationServer.DEFAULT_MAX_BODY_BYTES);
    assertEquals(
        ((Number) values.get("request_timeout")).longValue(),
        DirectClient.DEFAULT_REQUEST_TIMEOUT.toSeconds());
    assertEquals(
        ((Number) values.get("jwks_fetch_timeout")).longValue(),
        JwksTokenReader.DEFAULT_FETCH_TIMEOUT.toSeconds());
  }
}
