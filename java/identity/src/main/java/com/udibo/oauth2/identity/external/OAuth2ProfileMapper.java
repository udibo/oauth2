package com.udibo.oauth2.identity.external;

import java.util.Map;
import org.jspecify.annotations.Nullable;

/**
 * Maps a provider's profile (the user-info response, or the token response when the connector has
 * no user-info endpoint) to an {@link OAuth2ProfileMapping}.
 */
@FunctionalInterface
public interface OAuth2ProfileMapper {
  /**
   * Picks the normalized fields.
   *
   * @param profile the profile JSON object
   * @param tokens the token response
   * @return the mapping
   * @throws Exception any failure, which fails the sign-in
   */
  OAuth2ProfileMapping map(Map<String, @Nullable Object> profile, OAuth2TokenResult tokens)
      throws Exception;
}
