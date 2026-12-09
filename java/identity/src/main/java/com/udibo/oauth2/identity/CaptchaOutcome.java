package com.udibo.oauth2.identity;

import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * The result of {@link Captcha#verify}.
 *
 * @param decision pass or fail
 * @param challenged whether a provider was configured, so the request was challenged
 * @param score the provider's score, or {@code null}
 * @param degraded whether the provider failed and the decision came from the fail-open setting
 */
public record CaptchaOutcome(
    CaptchaDecision decision, boolean challenged, @Nullable Double score, boolean degraded) {
  /**
   * Checks the fields.
   *
   * @param decision pass or fail
   * @param challenged whether the request was challenged
   * @param score the provider's score, or {@code null}
   * @param degraded whether the provider failed
   */
  public CaptchaOutcome {
    Objects.requireNonNull(decision, "decision");
  }

  /**
   * Whether the request may go on.
   *
   * @return {@code true} for {@link CaptchaDecision#PASS}
   */
  public boolean passed() {
    return decision == CaptchaDecision.PASS;
  }
}
