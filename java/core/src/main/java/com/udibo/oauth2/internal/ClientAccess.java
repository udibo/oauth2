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
  private static volatile @Nullable IssuerCheck issuerCheck;

  /** Checks an authorization response's {@code iss} before anything else reads the response. */
  @FunctionalInterface
  public interface IssuerCheck {
    /**
     * Checks the response's {@code iss} as {@link DirectClient#callback} does.
     *
     * @param client the client
     * @param iss the response's {@code iss} values
     * @param origin the origin the sign-in was moved to, whose issuer is accepted too, or {@code
     *     null}
     * @return why the response is refused, or {@code null} when it may proceed
     * @throws InterruptedException when the thread is interrupted
     */
    @Nullable String problem(
        DirectClient client, java.util.List<String> iss, @Nullable String origin)
        throws InterruptedException;
  }

  private ClientAccess() {}

  /**
   * Installs the hook. Called once, by {@link DirectClient}.
   *
   * @param hook marks a builder's ID tokens as verified by the caller
   * @param check checks an authorization response's {@code iss}
   */
  public static void install(Consumer<DirectClient.Builder> hook, IssuerCheck check) {
    idTokenVerifiedByCaller = hook;
    issuerCheck = check;
  }

  /**
   * Checks an authorization response's {@code iss} values the way {@link DirectClient#callback}
   * does, so the BFF can refuse a mixed-up response before it reads the error or the state.
   *
   * @param client the client
   * @param iss the response's {@code iss} values
   * @param origin the origin the sign-in was moved to, or {@code null}
   * @return why the response is refused, or {@code null}
   * @throws com.udibo.oauth2.UpstreamOAuth2Exception when discovery fails
   * @throws InterruptedException when the thread is interrupted
   */
  public static @Nullable String issuerProblem(
      DirectClient client, java.util.List<String> iss, @Nullable String origin)
      throws InterruptedException {
    return Objects.requireNonNull(issuerCheck, "DirectClient is not initialized")
        .problem(client, iss, origin);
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
