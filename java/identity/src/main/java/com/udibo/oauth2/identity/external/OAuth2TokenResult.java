package com.udibo.oauth2.identity.external;

import com.udibo.oauth2.Secret;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * The token response an {@link OAuth2ProfileMapper} sees. {@link #toString()} redacts the token and
 * lists only the names in {@code raw}.
 *
 * @param accessToken the access token
 * @param raw the whole token response
 */
public record OAuth2TokenResult(Secret accessToken, Map<String, @Nullable Object> raw) {
  /**
   * Copies {@code raw}.
   *
   * @param accessToken the access token
   * @param raw the whole token response
   */
  public OAuth2TokenResult {
    Objects.requireNonNull(accessToken, "accessToken");
    Map<String, @Nullable Object> copy = new LinkedHashMap<>(raw);
    raw = Collections.unmodifiableMap(copy);
  }

  @Override
  public String toString() {
    return "OAuth2TokenResult[accessToken=" + accessToken + ", raw=" + raw.keySet() + "]";
  }
}
