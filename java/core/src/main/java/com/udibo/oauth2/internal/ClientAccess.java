package com.udibo.oauth2.internal;

import com.udibo.oauth2.DirectClient;
import java.util.Objects;
import java.util.function.Consumer;
import org.jspecify.annotations.Nullable;

/**
 * Settings of {@link DirectClient} that only this library's own modules may use, like TypeScript's
 * {@code ID_TOKEN_VERIFIED_BY_CALLER} symbol. {@link DirectClient} installs the hooks when it is
 * initialized.
 */
public final class ClientAccess {
  private static volatile @Nullable Consumer<DirectClient.Builder> idTokenVerifiedByCaller;

  private ClientAccess() {}

  /**
   * Installs the hook. Called once, by {@link DirectClient}.
   *
   * @param hook marks a builder's ID tokens as verified by the caller
   */
  public static void install(Consumer<DirectClient.Builder> hook) {
    idTokenVerifiedByCaller = hook;
  }

  /**
   * Leaves a token response's ID token unchecked beyond being a string: the caller verifies its
   * signature and claims itself, with its own clock tolerance and messages.
   *
   * @param builder the builder, from {@link DirectClient#builder(String)}
   * @return the builder
   */
  public static DirectClient.Builder idTokenVerifiedByCaller(DirectClient.Builder builder) {
    Objects.requireNonNull(idTokenVerifiedByCaller, "DirectClient is not initialized")
        .accept(builder);
    return builder;
  }
}
