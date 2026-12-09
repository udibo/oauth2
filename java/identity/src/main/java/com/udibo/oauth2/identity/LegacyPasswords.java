package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;
import java.util.List;
import java.util.Optional;

/** Selection among {@link LegacyPasswordVerifier}s, as the sign-in flow selects. */
public final class LegacyPasswords {
  private LegacyPasswords() {}

  /**
   * The first verifier whose {@link LegacyPasswordVerifier#canVerify} accepts the stored hash; a
   * verifier that throws there is passed over.
   *
   * @param verifiers the verifiers, in order
   * @param phc the stored hash
   * @return the verifier, or empty when none recognizes it
   */
  public static Optional<LegacyPasswordVerifier> find(
      List<? extends LegacyPasswordVerifier> verifiers, Secret phc) {
    for (LegacyPasswordVerifier verifier : verifiers) {
      boolean accepts;
      try {
        accepts = verifier.canVerify(phc);
      } catch (RuntimeException e) {
        accepts = false;
      }
      if (accepts) {
        return Optional.of(verifier);
      }
    }
    return Optional.empty();
  }

  /**
   * Verifies a password with the first matching verifier, for a bulk-import dry run. A verifier
   * failure other than {@link PasswordNotCheckedException} or an interrupt reads as a mismatch.
   *
   * @param verifiers the verifiers, in order
   * @param password the password presented
   * @param phc the stored hash
   * @return whether it matches; {@code false} when no verifier recognizes the hash
   * @throws PasswordNotCheckedException when the matched verifier did not check the password
   * @throws InterruptedException when the check is interrupted
   */
  public static boolean verify(
      List<? extends LegacyPasswordVerifier> verifiers, Secret password, Secret phc)
      throws PasswordNotCheckedException, InterruptedException {
    Optional<LegacyPasswordVerifier> verifier = find(verifiers, phc);
    if (verifier.isEmpty()) {
      return false;
    }
    try {
      return verifier.get().verify(password, phc);
    } catch (PasswordNotCheckedException | InterruptedException e) {
      throw e;
    } catch (Exception e) {
      return false;
    }
  }
}
