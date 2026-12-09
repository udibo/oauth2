package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;
import java.util.List;

/**
 * What {@link MfaService#confirmEnrollment} answers.
 *
 * @param confirmed whether the credential is now active
 * @param recoveryCodes the recovery codes to show once when confirmed; empty otherwise
 */
public record MfaEnrollmentConfirmation(boolean confirmed, List<Secret> recoveryCodes) {
  private static final MfaEnrollmentConfirmation NOT_CONFIRMED =
      new MfaEnrollmentConfirmation(false, List.of());

  /**
   * Copies the codes and checks an unconfirmed answer has none.
   *
   * @param confirmed whether the credential is now active
   * @param recoveryCodes the recovery codes
   */
  public MfaEnrollmentConfirmation {
    recoveryCodes = List.copyOf(recoveryCodes);
    if (!confirmed && !recoveryCodes.isEmpty()) {
      throw new IllegalArgumentException("an unconfirmed enrollment carries no codes");
    }
  }

  /**
   * The answer for a wrong code, no pending enrollment or a concurrent replacement.
   *
   * @return the unconfirmed answer
   */
  public static MfaEnrollmentConfirmation notConfirmed() {
    return NOT_CONFIRMED;
  }
}
