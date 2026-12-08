package com.udibo.oauth2;

import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * The credentials a client presents: its id and, for a confidential client, its secret.
 *
 * @param clientId the client id
 * @param clientSecret the client secret, or {@code null} for a public client
 */
public record ClientCredentials(String clientId, @Nullable Secret clientSecret) {
  /**
   * Checks the id.
   *
   * @throws IllegalArgumentException when the client id is empty
   */
  public ClientCredentials {
    Objects.requireNonNull(clientId, "clientId");
    if (clientId.isEmpty()) {
      throw new IllegalArgumentException("a client id cannot be empty");
    }
  }
}
