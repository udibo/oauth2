package com.udibo.oauth2.bff;

import java.util.Objects;

/**
 * Turns on the OpenID Connect Back-Channel Logout receiver. It needs a session store that is a
 * {@link BackchannelLogoutStore}.
 *
 * @param verifier verifies each logout token
 * @param maxBodyBytes the largest request body read; {@link #DEFAULT_MAX_BODY_BYTES} by default
 */
public record BackchannelLogout(LogoutTokenVerifier verifier, int maxBodyBytes) {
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
   * The receiver with the default body cap.
   *
   * @param verifier verifies each logout token
   * @return the options
   */
  public static BackchannelLogout of(LogoutTokenVerifier verifier) {
    return new BackchannelLogout(verifier, DEFAULT_MAX_BODY_BYTES);
  }
}
