package com.udibo.oauth2;

import java.util.Map;
import org.jspecify.annotations.Nullable;

/**
 * Builds an application model from a token's verified claims, such as a client from {@code
 * client_id} or a user from {@code sub}. A projection may look the model up in a database. The
 * reader checks that the model's id equals the claim it came from.
 *
 * @param <T> the model type
 */
@FunctionalInterface
public interface ClaimProjection<T> {
  /**
   * Builds the model.
   *
   * @param claims the verified claims, unmodifiable
   * @return the model, or {@code null} when it does not exist (the token is then refused)
   * @throws Exception when the lookup fails; the failure reaches the caller rather than refusing
   *     the token
   */
  @Nullable T project(Map<String, @Nullable Object> claims) throws Exception;
}
