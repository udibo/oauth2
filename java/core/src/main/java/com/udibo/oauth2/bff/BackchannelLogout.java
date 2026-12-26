package com.udibo.oauth2.bff;

import com.udibo.oauth2.DpopReplayStore;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * Turns on the OpenID Connect Back-Channel Logout receiver. It needs a session store that is a
 * {@link BackchannelLogoutStore}.
 *
 * @param verifier verifies each logout token
 * @param maxBodyBytes the largest request body read; {@link #DEFAULT_MAX_BODY_BYTES} by default
 * @param replayStore spends each verified token's {@code jti} (as {@code logout-token:<jti>}, until
 *     its {@code exp} plus the ID token clock tolerance) so a replayed token is refused with {@code
 *     400 invalid_request}; while it is set, a token without a {@code jti} or {@code exp} is
 *     refused. {@code null} (the default) does not detect replay. Share one store across instances
 *     behind a load balancer.
 */
public record BackchannelLogout(
    LogoutTokenVerifier verifier, int maxBodyBytes, @Nullable DpopReplayStore replayStore) {
  /** The default body cap: 64 KiB. */
  public static final int DEFAULT_MAX_BODY_BYTES = 65_536;

  /**
   * Checks the options.
   *
   * @throws IllegalArgumentException when {@code maxBodyBytes} is less than 1
   */
  public BackchannelLogout {
    Objects.requireNonNull(verifier, "verifier");
    if (maxBodyBytes < 1) {
      throw new IllegalArgumentException("backchannel maxBodyBytes must be at least 1");
    }
  }

  /**
   * The receiver without a replay store.
   *
   * @param verifier verifies each logout token
   * @param maxBodyBytes the largest request body read
   */
  public BackchannelLogout(LogoutTokenVerifier verifier, int maxBodyBytes) {
    this(verifier, maxBodyBytes, null);
  }

  /**
   * The receiver with the default body cap.
   *
   * @param verifier verifies each logout token
   * @return the options
   */
  public static BackchannelLogout of(LogoutTokenVerifier verifier) {
    return new BackchannelLogout(verifier, DEFAULT_MAX_BODY_BYTES);
  }

  /**
   * These options with a replay store.
   *
   * @param replayStore where each logout token's {@code jti} is spent
   * @return the options
   */
  public BackchannelLogout withReplayStore(DpopReplayStore replayStore) {
    return new BackchannelLogout(
        verifier, maxBodyBytes, Objects.requireNonNull(replayStore, "replayStore"));
  }
}
