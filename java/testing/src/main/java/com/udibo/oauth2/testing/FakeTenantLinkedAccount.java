package com.udibo.oauth2.testing;

import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * An external account a person can sign in with.
 *
 * @param provider the provider's key, such as {@code google} or {@code github}
 * @param displayName how the provider is named to the person, or {@code null} for the key
 * @param email the address the provider reported, or {@code null}
 */
public record FakeTenantLinkedAccount(
    String provider, @Nullable String displayName, @Nullable String email) {
  /** Checks the provider. */
  public FakeTenantLinkedAccount {
    Objects.requireNonNull(provider, "provider");
  }
}
