package com.udibo.oauth2.identity.external;

import com.udibo.oauth2.identity.Fixtures;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

final class ProviderTestSupport {
  private ProviderTestSupport() {}

  static final class MovableClock extends Clock {
    Instant now;

    MovableClock(Instant start) {
      this.now = start;
    }

    @Override
    public ZoneId getZone() {
      return ZoneOffset.UTC;
    }

    @Override
    public Clock withZone(ZoneId zone) {
      return this;
    }

    @Override
    public Instant instant() {
      return now;
    }
  }

  @SuppressWarnings("unchecked")
  static Map<String, Object> privateKey(String kid) {
    return (Map<String, Object>) ((Map<?, ?>) Fixtures.vector("jws.json").get("keys")).get(kid);
  }

  static Map<String, Object> publicKey(String kid) {
    Map<String, Object> jwk = new LinkedHashMap<>(privateKey(kid));
    jwk.keySet().removeAll(List.of("d", "p", "q", "dp", "dq", "qi"));
    jwk.put("kid", kid);
    return jwk;
  }
}
