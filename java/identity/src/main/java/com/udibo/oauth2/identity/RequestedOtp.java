package com.udibo.oauth2.identity;

import java.time.Instant;
import java.util.Objects;

/**
 * What {@link EmailOtpService#request} answers once the code is stored and delivered.
 *
 * @param expiresAt when the code expires
 * @param id the stored record's id, for {@link EmailOtpService#invalidateCode}
 */
public record RequestedOtp(Instant expiresAt, String id) {
  /**
   * Checks the fields.
   *
   * @param expiresAt when the code expires
   * @param id the stored record's id
   */
  public RequestedOtp {
    Objects.requireNonNull(expiresAt, "expiresAt");
    Objects.requireNonNull(id, "id");
  }
}
