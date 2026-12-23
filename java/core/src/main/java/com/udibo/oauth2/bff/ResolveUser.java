package com.udibo.oauth2.bff;

import com.udibo.oauth2.ClientToken;
import java.util.Map;
import org.jspecify.annotations.Nullable;

/**
 * Chooses the user a new session records, for example from UserInfo or the application's own
 * records.
 */
@FunctionalInterface
public interface ResolveUser {
  /**
   * Answers the user to record.
   *
   * @param tokens the tokens the sign-in received
   * @param idTokenClaims the verified ID token's claims, or {@code null} without one
   * @return the user, or {@code null} for none
   * @throws Exception when the user cannot be resolved; the sign-in fails
   */
  @Nullable Map<String, @Nullable Object> resolveUser(
      ClientToken tokens, @Nullable Map<String, @Nullable Object> idTokenClaims) throws Exception;
}
