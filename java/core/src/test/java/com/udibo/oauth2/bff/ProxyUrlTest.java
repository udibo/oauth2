package com.udibo.oauth2.bff;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.udibo.oauth2.Fixtures;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class ProxyUrlTest {
  @Test
  void mapsRequestsAsTheVectorSays() throws Exception {
    List<Map<String, Object>> cases = Fixtures.cases("bff-proxy-url.json", "cases");
    for (Map<String, Object> c : cases) {
      String name = (String) c.get("name");
      String base = (String) c.get("base");
      String request = (String) c.get("request_url");
      String prefix = (String) c.get("strip_prefix");
      if (c.containsKey("error")) {
        ProxyUrl.RefusedPath refused =
            assertThrows(
                ProxyUrl.RefusedPath.class,
                () -> ProxyUrl.resolve(ProxyUrl.checkBase(base), request, prefix),
                name);
        assertEquals(c.get("error"), refused.getMessage(), name);
      } else {
        assertEquals(
            c.get("url"), ProxyUrl.resolve(ProxyUrl.checkBase(base), request, prefix), name);
      }
    }
  }

  @Test
  void refusesOtherInboundShapes() throws Exception {
    java.net.URI base = ProxyUrl.checkBase("https://API.example.com:443/v1");
    for (String bad :
        List.of(
            "/api/x", "://x", "1http://h/x", "ht~p://h/x", "http://", "http:///x", "http://?x")) {
      assertEquals(
          ProxyUrl.Problem.INVALID_URL,
          assertThrows(ProxyUrl.RefusedPath.class, () -> ProxyUrl.resolve(base, bad, null)).problem,
          bad);
    }
    assertEquals("https://api.example.com/v1/", ProxyUrl.resolve(base, "http://h", null));
    assertEquals(
        "https://api.example.com/v1/x?a=%27", ProxyUrl.resolve(base, "http://h/x?a='#f", null));
    assertEquals(
        "http://h.example:8080/?u=1&k=v",
        ProxyUrl.resolve(
                ProxyUrl.checkBase("http://h.example:8080?k=v"), "http://x/?u=1&&k=2&=", null)
            .replace("&=", ""));
    for (String bad :
        List.of("not a url::", "ftp://h/x", "/relative", "https://u@h/x", "https:/x")) {
      assertThrows(IllegalArgumentException.class, () -> ProxyUrl.checkBase(bad), bad);
    }
  }
}
