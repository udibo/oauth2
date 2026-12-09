package com.udibo.oauth2;

import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * The credentials a request presents, with the method that presented them.
 *
 * @param clientId the presented client id
 * @param clientSecret the presented secret, or {@code null} for a public client
 * @param method the method the credentials arrived by
 */
public record PresentedClientCredentials(
    String clientId, @Nullable Secret clientSecret, ClientAuthenticationMethod method) {
  /** Checks the required fields. */
  public PresentedClientCredentials {
    Objects.requireNonNull(clientId, "clientId");
    Objects.requireNonNull(method, "method");
  }
}
