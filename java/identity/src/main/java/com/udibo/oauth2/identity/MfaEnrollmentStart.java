package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;
import java.util.Objects;

/**
 * What {@link MfaService#startEnrollment} answers for the enrollment screen.
 *
 * @param base32 the pending secret, for manual entry into an authenticator
 * @param otpauthUri the {@code otpauth://} URI to render as a QR code
 */
public record MfaEnrollmentStart(Secret base32, Secret otpauthUri) {
  /**
   * Checks the fields.
   *
   * @param base32 the pending secret
   * @param otpauthUri the provisioning URI
   */
  public MfaEnrollmentStart {
    Objects.requireNonNull(base32, "base32");
    Objects.requireNonNull(otpauthUri, "otpauthUri");
  }
}
