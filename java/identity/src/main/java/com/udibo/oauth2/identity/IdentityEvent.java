package com.udibo.oauth2.identity;

import java.time.Duration;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * An auth-outcome event for audit capture, delivered to an {@link IdentityEventHook}. Each event is
 * a record; {@link #type()} is the wire name TypeScript uses, such as {@code mfa.disabled}. Events
 * carry no secrets.
 */
public sealed interface IdentityEvent {
  /**
   * The event's wire name.
   *
   * @return the name, such as {@code mfa.verify.failed}
   */
  String type();

  /**
   * MFA enrollment was confirmed.
   *
   * @param userId the account
   */
  record MfaEnrollmentConfirmed(String userId) implements IdentityEvent {
    /**
     * Checks the field.
     *
     * @param userId the account
     */
    public MfaEnrollmentConfirmed {
      Objects.requireNonNull(userId, "userId");
    }

    @Override
    public String type() {
      return "mfa.enrollment.confirmed";
    }
  }

  /**
   * A second-factor code was accepted.
   *
   * @param userId the account
   * @param method the factor that accepted it
   * @param remainingRecoveryCodes unused recovery codes left, for a recovery code; else {@code
   *     null}
   */
  record MfaVerifySucceeded(
      String userId, MfaMethod method, @Nullable Integer remainingRecoveryCodes)
      implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param userId the account
     * @param method the factor that accepted it
     * @param remainingRecoveryCodes unused recovery codes left, or {@code null}
     */
    public MfaVerifySucceeded {
      Objects.requireNonNull(userId, "userId");
      Objects.requireNonNull(method, "method");
    }

    @Override
    public String type() {
      return "mfa.verify.succeeded";
    }
  }

  /**
   * A second-factor code was refused.
   *
   * @param userId the account
   * @param reason why
   */
  record MfaVerifyFailed(String userId, MfaVerifyFailureReason reason) implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param userId the account
     * @param reason why
     */
    public MfaVerifyFailed {
      Objects.requireNonNull(userId, "userId");
      Objects.requireNonNull(reason, "reason");
    }

    @Override
    public String type() {
      return "mfa.verify.failed";
    }
  }

  /**
   * MFA verification hit the per-user rate limit.
   *
   * @param userId the account
   * @param retryAfter how long until a retry
   * @param enforced whether the attempt was refused ({@code false} in log-only mode)
   */
  record MfaVerifyRateLimited(String userId, Duration retryAfter, boolean enforced)
      implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param userId the account
     * @param retryAfter how long until a retry
     * @param enforced whether the attempt was refused
     */
    public MfaVerifyRateLimited {
      Objects.requireNonNull(userId, "userId");
      Objects.requireNonNull(retryAfter, "retryAfter");
    }

    @Override
    public String type() {
      return "mfa.verify.rate_limited";
    }
  }

  /**
   * The user's recovery codes were replaced.
   *
   * @param userId the account
   */
  record MfaRecoveryCodesRegenerated(String userId) implements IdentityEvent {
    /**
     * Checks the field.
     *
     * @param userId the account
     */
    public MfaRecoveryCodesRegenerated {
      Objects.requireNonNull(userId, "userId");
    }

    @Override
    public String type() {
      return "mfa.recovery_codes.regenerated";
    }
  }

  /**
   * MFA was removed from the account.
   *
   * @param userId the account
   */
  record MfaDisabled(String userId) implements IdentityEvent {
    /**
     * Checks the field.
     *
     * @param userId the account
     */
    public MfaDisabled {
      Objects.requireNonNull(userId, "userId");
    }

    @Override
    public String type() {
      return "mfa.disabled";
    }
  }

  /**
   * A password-policy validator could not finish its check, such as a breached-password lookup
   * whose range API was unreachable.
   *
   * @param validator the validator, as a stable snake_case name such as {@code breached_password}
   * @param failedOpen {@code true} when the password was accepted anyway, {@code false} when it was
   *     refused instead
   * @param error what went wrong
   */
  record PasswordPolicyCheckUnavailable(String validator, boolean failedOpen, String error)
      implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param validator the validator's name
     * @param failedOpen whether the password was accepted anyway
     * @param error what went wrong
     */
    public PasswordPolicyCheckUnavailable {
      Objects.requireNonNull(validator, "validator");
      Objects.requireNonNull(error, "error");
    }

    @Override
    public String type() {
      return "password_policy.check_unavailable";
    }
  }
}
