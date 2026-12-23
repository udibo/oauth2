package com.udibo.oauth2.identity;

import java.time.Duration;
import java.time.Instant;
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

  /**
   * A sign-in succeeded.
   *
   * @param userId the account
   * @param identifier the identifier, in its canonical form
   */
  record SignInSucceeded(String userId, String identifier) implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param userId the account
     * @param identifier the identifier, in its canonical form
     */
    public SignInSucceeded {
      Objects.requireNonNull(userId, "userId");
      Objects.requireNonNull(identifier, "identifier");
    }

    @Override
    public String type() {
      return "sign_in.succeeded";
    }
  }

  /**
   * A sign-in was refused.
   *
   * @param identifier the identifier, in its canonical form
   * @param reason why
   * @param userId the account, when one was found
   */
  record SignInFailed(String identifier, SignInFailureReason reason, @Nullable String userId)
      implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param identifier the identifier, in its canonical form
     * @param reason why
     * @param userId the account, when one was found
     */
    public SignInFailed {
      Objects.requireNonNull(identifier, "identifier");
      Objects.requireNonNull(reason, "reason");
    }

    @Override
    public String type() {
      return "sign_in.failed";
    }
  }

  /**
   * A sign-in hit the per-identifier rate limit.
   *
   * @param identifier the identifier, in its canonical form
   * @param retryAfter how long until a retry
   * @param enforced whether the request was refused ({@code false} in log-only mode)
   */
  record SignInRateLimited(String identifier, Duration retryAfter, boolean enforced)
      implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param identifier the identifier, in its canonical form
     * @param retryAfter how long until a retry
     * @param enforced whether the request was refused ({@code false} in log-only mode)
     */
    public SignInRateLimited {
      Objects.requireNonNull(identifier, "identifier");
      Objects.requireNonNull(retryAfter, "retryAfter");
    }

    @Override
    public String type() {
      return "sign_in.rate_limited";
    }
  }

  /**
   * A sign-in reached a locked account.
   *
   * @param userId the account
   * @param identifier the identifier, in its canonical form
   * @param enforced whether the request was refused ({@code false} in log-only mode)
   */
  record SignInLocked(String userId, String identifier, boolean enforced) implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param userId the account
     * @param identifier the identifier, in its canonical form
     * @param enforced whether the request was refused ({@code false} in log-only mode)
     */
    public SignInLocked {
      Objects.requireNonNull(userId, "userId");
      Objects.requireNonNull(identifier, "identifier");
    }

    @Override
    public String type() {
      return "sign_in.locked";
    }
  }

  /**
   * An account just locked after repeated wrong passwords.
   *
   * @param userId the account
   * @param identifier the identifier, in its canonical form
   * @param failures consecutive failures counted
   * @param lockedUntil when the lock lifts, or {@code null} for a lock with no end
   * @param enforced whether the request was refused ({@code false} in log-only mode)
   */
  record Lockout(
      String userId,
      String identifier,
      int failures,
      @Nullable Instant lockedUntil,
      boolean enforced)
      implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param userId the account
     * @param identifier the identifier, in its canonical form
     * @param failures consecutive failures counted
     * @param lockedUntil when the lock lifts, or {@code null} for a lock with no end
     * @param enforced whether the request was refused ({@code false} in log-only mode)
     */
    public Lockout {
      Objects.requireNonNull(userId, "userId");
      Objects.requireNonNull(identifier, "identifier");
    }

    @Override
    public String type() {
      return "lockout";
    }
  }

  /**
   * An account-unlock link was minted.
   *
   * @param userId the account
   * @param email the address as requested
   */
  record AccountUnlockRequested(String userId, String email) implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param userId the account
     * @param email the address as requested
     */
    public AccountUnlockRequested {
      Objects.requireNonNull(userId, "userId");
      Objects.requireNonNull(email, "email");
    }

    @Override
    public String type() {
      return "account_unlock.requested";
    }
  }

  /**
   * An account-unlock request hit the per-user rate limit.
   *
   * @param userId the account
   * @param email the address as requested
   * @param retryAfter how long until a retry
   * @param enforced whether the request was refused ({@code false} in log-only mode)
   */
  record AccountUnlockRateLimited(
      String userId, String email, Duration retryAfter, boolean enforced) implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param userId the account
     * @param email the address as requested
     * @param retryAfter how long until a retry
     * @param enforced whether the request was refused ({@code false} in log-only mode)
     */
    public AccountUnlockRateLimited {
      Objects.requireNonNull(userId, "userId");
      Objects.requireNonNull(email, "email");
      Objects.requireNonNull(retryAfter, "retryAfter");
    }

    @Override
    public String type() {
      return "account_unlock.rate_limited";
    }
  }

  /**
   * An account-unlock link cleared the lockout.
   *
   * @param userId the account
   */
  record AccountUnlockCompleted(String userId) implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param userId the account
     */
    public AccountUnlockCompleted {
      Objects.requireNonNull(userId, "userId");
    }

    @Override
    public String type() {
      return "account_unlock.completed";
    }
  }

  /**
   * An account-unlock link was refused.
   *
   * @param reason {@code EXPIRED} or {@code INVALID}
   */
  record AccountUnlockFailed(TokenFailureReason reason) implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param reason {@code EXPIRED} or {@code INVALID}
     */
    public AccountUnlockFailed {
      Objects.requireNonNull(reason, "reason");
    }

    @Override
    public String type() {
      return "account_unlock.failed";
    }
  }

  /**
   * A user signed up.
   *
   * @param userId the account
   */
  record SignUp(String userId) implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param userId the account
     */
    public SignUp {
      Objects.requireNonNull(userId, "userId");
    }

    @Override
    public String type() {
      return "sign_up";
    }
  }

  /**
   * An imported password was rehashed into the native format on sign-in.
   *
   * @param userId the account
   * @param verifierId the legacy verifier that accepted it
   */
  record PasswordUpgraded(String userId, String verifierId) implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param userId the account
     * @param verifierId the legacy verifier that accepted it
     */
    public PasswordUpgraded {
      Objects.requireNonNull(userId, "userId");
      Objects.requireNonNull(verifierId, "verifierId");
    }

    @Override
    public String type() {
      return "password.upgraded";
    }
  }

  /**
   * A password reset was requested.
   *
   * @param email the address as requested
   * @param userId the account, when one was found
   */
  record PasswordResetRequested(String email, @Nullable String userId) implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param email the address as requested
     * @param userId the account, when one was found
     */
    public PasswordResetRequested {
      Objects.requireNonNull(email, "email");
    }

    @Override
    public String type() {
      return "password_reset.requested";
    }
  }

  /**
   * A password-reset request hit the per-address rate limit.
   *
   * @param email the address as requested
   * @param retryAfter how long until a retry
   * @param enforced whether the request was refused ({@code false} in log-only mode)
   */
  record PasswordResetRateLimited(String email, Duration retryAfter, boolean enforced)
      implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param email the address as requested
     * @param retryAfter how long until a retry
     * @param enforced whether the request was refused ({@code false} in log-only mode)
     */
    public PasswordResetRateLimited {
      Objects.requireNonNull(email, "email");
      Objects.requireNonNull(retryAfter, "retryAfter");
    }

    @Override
    public String type() {
      return "password_reset.rate_limited";
    }
  }

  /**
   * A password reset completed.
   *
   * @param userId the account
   * @param sessionsRevoked the sessions the store and the sessions service revoked
   */
  record PasswordResetCompleted(String userId, int sessionsRevoked) implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param userId the account
     * @param sessionsRevoked the sessions the store and the sessions service revoked
     */
    public PasswordResetCompleted {
      Objects.requireNonNull(userId, "userId");
    }

    @Override
    public String type() {
      return "password_reset.completed";
    }
  }

  /**
   * A password reset failed.
   *
   * @param reason what failed, and so what already changed
   * @param userId the account, once the link was spent
   */
  record PasswordResetFailed(PasswordResetFailureReason reason, @Nullable String userId)
      implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param reason what failed, and so what already changed
     * @param userId the account, once the link was spent
     */
    public PasswordResetFailed {
      Objects.requireNonNull(reason, "reason");
    }

    @Override
    public String type() {
      return "password_reset.failed";
    }
  }

  /**
   * A request could not mint its token or code; nothing was sent.
   *
   * @param flow the request flow
   * @param error what went wrong
   */
  record CredentialMintFailed(CredentialMintFlow flow, String error) implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param flow the request flow
     * @param error what went wrong
     */
    public CredentialMintFailed {
      Objects.requireNonNull(flow, "flow");
      Objects.requireNonNull(error, "error");
    }

    @Override
    public String type() {
      return "credential_mint.failed";
    }
  }

  /**
   * An email-verification link was minted.
   *
   * @param userId the account
   * @param email the address as requested
   */
  record EmailVerificationRequested(String userId, String email) implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param userId the account
     * @param email the address as requested
     */
    public EmailVerificationRequested {
      Objects.requireNonNull(userId, "userId");
      Objects.requireNonNull(email, "email");
    }

    @Override
    public String type() {
      return "email_verification.requested";
    }
  }

  /**
   * An email-verification request hit the per-user rate limit.
   *
   * @param userId the account
   * @param email the address as requested
   * @param retryAfter how long until a retry
   * @param enforced whether the request was refused ({@code false} in log-only mode)
   */
  record EmailVerificationRateLimited(
      String userId, String email, Duration retryAfter, boolean enforced) implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param userId the account
     * @param email the address as requested
     * @param retryAfter how long until a retry
     * @param enforced whether the request was refused ({@code false} in log-only mode)
     */
    public EmailVerificationRateLimited {
      Objects.requireNonNull(userId, "userId");
      Objects.requireNonNull(email, "email");
      Objects.requireNonNull(retryAfter, "retryAfter");
    }

    @Override
    public String type() {
      return "email_verification.rate_limited";
    }
  }

  /**
   * An email address was verified.
   *
   * @param userId the account
   * @param email the address the link was issued for, or {@code null}
   */
  record EmailVerificationCompleted(String userId, @Nullable String email)
      implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param userId the account
     * @param email the address the link was issued for, or {@code null}
     */
    public EmailVerificationCompleted {
      Objects.requireNonNull(userId, "userId");
    }

    @Override
    public String type() {
      return "email_verification.completed";
    }
  }

  /**
   * An email-verification link was refused.
   *
   * @param reason {@code EXPIRED} or {@code INVALID}
   */
  record EmailVerificationFailed(TokenFailureReason reason) implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param reason {@code EXPIRED} or {@code INVALID}
     */
    public EmailVerificationFailed {
      Objects.requireNonNull(reason, "reason");
    }

    @Override
    public String type() {
      return "email_verification.failed";
    }
  }

  /**
   * A sign-in link was requested.
   *
   * @param email the address as requested
   * @param userId the account, when one was found
   */
  record SignInLinkRequested(String email, @Nullable String userId) implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param email the address as requested
     * @param userId the account, when one was found
     */
    public SignInLinkRequested {
      Objects.requireNonNull(email, "email");
    }

    @Override
    public String type() {
      return "signin_link.requested";
    }
  }

  /**
   * A sign-in link was redeemed.
   *
   * @param userId the account
   */
  record SignInLinkConsumed(String userId) implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param userId the account
     */
    public SignInLinkConsumed {
      Objects.requireNonNull(userId, "userId");
    }

    @Override
    public String type() {
      return "signin_link.consumed";
    }
  }

  /**
   * A sign-in link was refused.
   *
   * @param reason why
   */
  record SignInLinkFailed(TokenFailureReason reason) implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param reason why
     */
    public SignInLinkFailed {
      Objects.requireNonNull(reason, "reason");
    }

    @Override
    public String type() {
      return "signin_link.failed";
    }
  }

  /**
   * A sign-in link request hit the per-address rate limit.
   *
   * @param email the address as requested
   * @param retryAfter how long until a retry
   * @param enforced whether the request was refused ({@code false} in log-only mode)
   */
  record SignInLinkRateLimited(String email, Duration retryAfter, boolean enforced)
      implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param email the address as requested
     * @param retryAfter how long until a retry
     * @param enforced whether the request was refused ({@code false} in log-only mode)
     */
    public SignInLinkRateLimited {
      Objects.requireNonNull(email, "email");
      Objects.requireNonNull(retryAfter, "retryAfter");
    }

    @Override
    public String type() {
      return "signin_link.rate_limited";
    }
  }

  /**
   * A sign-in code was requested.
   *
   * @param email the address as requested
   * @param userId the account, when one was found
   */
  record SignInCodeRequested(String email, @Nullable String userId) implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param email the address as requested
     * @param userId the account, when one was found
     */
    public SignInCodeRequested {
      Objects.requireNonNull(email, "email");
    }

    @Override
    public String type() {
      return "signin_code.requested";
    }
  }

  /**
   * A sign-in code was accepted.
   *
   * @param userId the account
   */
  record SignInCodeVerified(String userId) implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param userId the account
     */
    public SignInCodeVerified {
      Objects.requireNonNull(userId, "userId");
    }

    @Override
    public String type() {
      return "signin_code.verified";
    }
  }

  /**
   * A sign-in code was refused.
   *
   * @param email the address as requested
   * @param reason why
   */
  record SignInCodeFailed(String email, SignInCodeFailureReason reason) implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param email the address as requested
     * @param reason why
     */
    public SignInCodeFailed {
      Objects.requireNonNull(email, "email");
      Objects.requireNonNull(reason, "reason");
    }

    @Override
    public String type() {
      return "signin_code.failed";
    }
  }

  /**
   * A sign-in code request or attempt hit the per-address rate limit.
   *
   * @param email the address as requested
   * @param retryAfter how long until a retry
   * @param enforced whether the request was refused ({@code false} in log-only mode)
   */
  record SignInCodeRateLimited(String email, Duration retryAfter, boolean enforced)
      implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param email the address as requested
     * @param retryAfter how long until a retry
     * @param enforced whether the request was refused ({@code false} in log-only mode)
     */
    public SignInCodeRateLimited {
      Objects.requireNonNull(email, "email");
      Objects.requireNonNull(retryAfter, "retryAfter");
    }

    @Override
    public String type() {
      return "signin_code.rate_limited";
    }
  }

  /**
   * A delivery hook threw; the minted credential was invalidated if possible.
   *
   * @param hook the hook that threw
   * @param invalidated whether the credential was invalidated; {@code false} means it stays live
   *     until it expires
   * @param error what went wrong
   */
  record DeliveryFailed(DeliveryHookName hook, boolean invalidated, String error)
      implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param hook the hook that threw
     * @param invalidated whether the credential was invalidated; {@code false} means it stays live
     *     until it expires
     * @param error what went wrong
     */
    public DeliveryFailed {
      Objects.requireNonNull(hook, "hook");
      Objects.requireNonNull(error, "error");
    }

    @Override
    public String type() {
      return "delivery.failed";
    }
  }

  /**
   * A passkey was registered.
   *
   * @param userId the account
   * @param credentialId the new passkey's credential id
   * @param multiDevice whether the passkey may sync between devices
   */
  record PasskeyRegistered(String userId, String credentialId, boolean multiDevice)
      implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param userId the account
     * @param credentialId the new passkey's credential id
     * @param multiDevice whether the passkey may sync between devices
     */
    public PasskeyRegistered {
      Objects.requireNonNull(userId, "userId");
      Objects.requireNonNull(credentialId, "credentialId");
    }

    @Override
    public String type() {
      return "passkey.registered";
    }
  }

  /**
   * A passkey registration was refused.
   *
   * @param userId the account
   * @param reason why
   */
  record PasskeyRegistrationFailed(String userId, PasskeyRegistrationFailureReason reason)
      implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param userId the account
     * @param reason why
     */
    public PasskeyRegistrationFailed {
      Objects.requireNonNull(userId, "userId");
      Objects.requireNonNull(reason, "reason");
    }

    @Override
    public String type() {
      return "passkey.registration.failed";
    }
  }

  /**
   * A passkey sign-in was verified.
   *
   * @param userId the account
   * @param credentialId the passkey's credential id
   * @param userVerified whether the authenticator verified the person (PIN or biometric)
   */
  record PasskeyVerifySucceeded(String userId, String credentialId, boolean userVerified)
      implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param userId the account
     * @param credentialId the passkey's credential id
     * @param userVerified whether the authenticator verified the person (PIN or biometric)
     */
    public PasskeyVerifySucceeded {
      Objects.requireNonNull(userId, "userId");
      Objects.requireNonNull(credentialId, "credentialId");
    }

    @Override
    public String type() {
      return "passkey.verify.succeeded";
    }
  }

  /**
   * A passkey sign-in was refused. {@link PasskeyVerifyFailureReason#SIGN_COUNT} means the
   * authenticator's counter went backwards: a possible cloned authenticator, worth an alert.
   *
   * @param reason why
   * @param userId the account, when the passkey resolved to one
   * @param credentialId the credential id, when the response carried a well-formed one
   */
  record PasskeyVerifyFailed(
      PasskeyVerifyFailureReason reason, @Nullable String userId, @Nullable String credentialId)
      implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param reason why
     * @param userId the account, when the passkey resolved to one
     * @param credentialId the credential id, when the response carried a well-formed one
     */
    public PasskeyVerifyFailed {
      Objects.requireNonNull(reason, "reason");
    }

    @Override
    public String type() {
      return "passkey.verify.failed";
    }
  }

  /**
   * A passkey sign-in hit the rate limit.
   *
   * @param userId the account, when one is known
   * @param credentialId the credential id, when the response carried a well-formed one
   * @param retryAfter how long until a retry
   * @param enforced whether the attempt was refused ({@code false} in log-only mode)
   */
  record PasskeyVerifyRateLimited(
      @Nullable String userId, @Nullable String credentialId, Duration retryAfter, boolean enforced)
      implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param userId the account, when one is known
     * @param credentialId the credential id, when the response carried a well-formed one
     * @param retryAfter how long until a retry
     * @param enforced whether the attempt was refused ({@code false} in log-only mode)
     */
    public PasskeyVerifyRateLimited {
      Objects.requireNonNull(retryAfter, "retryAfter");
    }

    @Override
    public String type() {
      return "passkey.verify.rate_limited";
    }
  }

  /**
   * A passkey was renamed.
   *
   * @param userId the account
   * @param credentialId the passkey's credential id
   */
  record PasskeyRenamed(String userId, String credentialId) implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param userId the account
     * @param credentialId the passkey's credential id
     */
    public PasskeyRenamed {
      Objects.requireNonNull(userId, "userId");
      Objects.requireNonNull(credentialId, "credentialId");
    }

    @Override
    public String type() {
      return "passkey.renamed";
    }
  }

  /**
   * A passkey was removed.
   *
   * @param userId the account
   * @param credentialId the passkey's credential id
   */
  record PasskeyRemoved(String userId, String credentialId) implements IdentityEvent {
    /**
     * Checks the fields.
     *
     * @param userId the account
     * @param credentialId the passkey's credential id
     */
    public PasskeyRemoved {
      Objects.requireNonNull(userId, "userId");
      Objects.requireNonNull(credentialId, "credentialId");
    }

    @Override
    public String type() {
      return "passkey.removed";
    }
  }
}
