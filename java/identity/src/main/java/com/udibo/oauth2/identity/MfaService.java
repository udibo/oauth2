package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;
import java.time.Clock;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import org.jspecify.annotations.Nullable;

/**
 * Orchestrates TOTP enrollment, verification and recovery codes over an app-owned {@link MfaStore}.
 * It owns the lifecycle rules (pending and active secrets, TOTP replay refusal, recovery-code
 * burning); the app owns the rows, the routes and when MFA is required.
 *
 * <p>{@link #startEnrollment} stores a pending secret, which {@link #verify} ignores, so an
 * unconfirmed enrollment never locks a user out. {@link #confirmEnrollment} proves the
 * authenticator works, activates the secret and issues recovery codes. {@link #verify} accepts a
 * TOTP code (refusing replays through the stored last step) or a recovery code (burning it).
 * Replacing an active credential needs {@link #disable} first: gate that route behind a fresh
 * re-authentication.
 */
public final class MfaService {
  private static final System.Logger LOG = System.getLogger("com.udibo.oauth2.identity");

  private final MfaStore store;
  private final TotpParams totp;
  private final int windows;
  private final int recoveryCodeCount;
  private final RateLimiter rateLimiter;
  private final ProtectionMode protectionMode;
  private final @Nullable IdentityEventHook onEvent;
  private final Clock clock;

  private MfaService(Builder builder) {
    this.store = builder.store;
    this.totp = builder.totp;
    this.windows = builder.windows;
    this.recoveryCodeCount = builder.recoveryCodeCount;
    this.clock = builder.clock;
    RateLimiter limiter = builder.rateLimiter;
    this.rateLimiter =
        limiter != null
            ? limiter
            : DefaultRateLimiter.builder(new MemoryRateLimitStore()).clock(builder.clock).build();
    this.protectionMode = builder.protectionMode;
    this.onEvent = builder.onEvent;
  }

  /**
   * Starts a service over a store.
   *
   * @param store the app-owned storage
   * @return a builder
   */
  public static Builder builder(MfaStore store) {
    return new Builder(store);
  }

  /**
   * Begins TOTP enrollment: generates a secret, stores it as pending and answers what the
   * enrollment screen needs. Repeating the call replaces the pending secret.
   *
   * @param userId the account
   * @param issuer the service name the authenticator shows
   * @param accountName the account label, typically the email
   * @return the pending secret and its provisioning URI
   * @throws IdentityException {@code mfa_already_enrolled} when an active credential exists
   * @throws Exception when the store fails
   */
  public MfaEnrollmentStart startEnrollment(String userId, String issuer, String accountName)
      throws Exception {
    assertNotEnrolled(store.getTotp(userId));
    Secret base32 = Totp.generateSecret().base32();
    store.setPendingTotp(userId, base32);
    return new MfaEnrollmentStart(
        base32, Secret.of(Totp.otpauthUri(base32, issuer, accountName, totp)));
  }

  /**
   * Confirms enrollment by verifying a code against the pending secret. On success the secret
   * becomes active and a fresh recovery-code set is stored and answered for one-time display. If
   * storing the codes fails, the credential is cleared and the error rethrown, leaving the user not
   * enrolled. Guesses count toward the same per-user window as {@link #verify}, and a confirmed
   * enrollment resets it.
   *
   * @param userId the account
   * @param code the code from the authenticator
   * @return whether the credential is now active, with the recovery codes
   * @throws IdentityException {@code mfa_already_enrolled} when an active credential exists, or
   *     {@code rate_limited} when the per-user limit is hit under enforcement
   * @throws Exception when the store fails
   */
  public MfaEnrollmentConfirmation confirmEnrollment(String userId, Secret code) throws Exception {
    throttle(userId);
    Optional<MfaTotpRecord> record = store.getTotp(userId);
    assertNotEnrolled(record);
    Secret pending = record.map(MfaTotpRecord::pendingSecretBase32).orElse(null);
    if (pending == null || pending.isEmpty()) {
      return MfaEnrollmentConfirmation.notConfirmed();
    }
    TotpVerification result = Totp.verify(pending, code, clock.instant(), windows, totp);
    if (!result.valid() || !store.activateTotp(userId, pending, result.matchedStep())) {
      return MfaEnrollmentConfirmation.notConfirmed();
    }
    List<Secret> recoveryCodes;
    try {
      recoveryCodes = issueRecoveryCodes(userId);
    } catch (Exception e) {
      store.clearTotp(userId);
      throw e;
    }
    resetThrottle(userId);
    emit(new IdentityEvent.MfaEnrollmentConfirmed(userId));
    return new MfaEnrollmentConfirmation(true, recoveryCodes);
  }

  /**
   * Verifies a code, trying TOTP and then a recovery code.
   *
   * @param userId the account
   * @param code the submitted code
   * @return the outcome
   * @throws IdentityException {@code rate_limited} when the per-user limit is hit under enforcement
   * @throws Exception when the store fails
   * @see #verify(String, Secret, MfaMethod)
   */
  public MfaVerification verify(String userId, Secret code) throws Exception {
    return verify(userId, code, null);
  }

  /**
   * Verifies a second-factor code against the active secret, then as a recovery code, or only one
   * when {@code method} is given (pass {@link MfaMethod#TOTP} when the authenticator field must
   * never burn a recovery code). An accepted TOTP code spends its step through {@link
   * MfaStore#advanceLastStep}; an accepted recovery code is burned through {@link
   * MfaStore#consumeRecoveryHash}. Without an active credential every code is refused. Success
   * resets the per-user window; a reset that fails is logged and does not fail the verification.
   *
   * @param userId the account
   * @param code the submitted code
   * @param method the only factor to check, or {@code null} for both
   * @return the outcome
   * @throws IdentityException {@code rate_limited} when the per-user limit is hit under enforcement
   * @throws Exception when the store fails
   */
  public MfaVerification verify(String userId, Secret code, @Nullable MfaMethod method)
      throws Exception {
    throttle(userId);
    Secret secret = store.getTotp(userId).map(MfaTotpRecord::secretBase32).orElse(null);
    if (secret == null || secret.isEmpty()) {
      return verifyFailed(userId, MfaVerifyFailureReason.INVALID);
    }
    if (method != MfaMethod.RECOVERY) {
      MfaVerification outcome = verifyTotp(userId, secret, code);
      if (outcome != null) {
        return outcome;
      }
    }
    if (method != MfaMethod.TOTP) {
      MfaVerification outcome = verifyRecovery(userId, code);
      if (outcome != null) {
        return outcome;
      }
    }
    return verifyFailed(userId, MfaVerifyFailureReason.INVALID);
  }

  /**
   * Whether the user has an active, confirmed credential.
   *
   * @param userId the account
   * @return whether MFA is active
   * @throws Exception when the store fails
   */
  public boolean isEnrolled(String userId) throws Exception {
    return store.getTotp(userId).map(MfaTotpRecord::secretBase32).isPresent();
  }

  /**
   * The user's enrollment stage. Unlike {@link #isEnrolled}, this also reveals a started but
   * unconfirmed enrollment, so a screen can resume it.
   *
   * @param userId the account
   * @return the stage
   * @throws Exception when the store fails
   */
  public MfaEnrollmentStatus enrollmentStatus(String userId) throws Exception {
    Optional<MfaTotpRecord> record = store.getTotp(userId);
    if (record.map(MfaTotpRecord::secretBase32).isPresent()) {
      return MfaEnrollmentStatus.ACTIVE;
    }
    if (record.map(MfaTotpRecord::pendingSecretBase32).isPresent()) {
      return MfaEnrollmentStatus.PENDING;
    }
    return MfaEnrollmentStatus.NONE;
  }

  /**
   * Removes the user's MFA: recovery codes first, then the secrets, so a partial failure leaves MFA
   * on, never an account whose old recovery codes still work. Gate the route behind a fresh
   * re-authentication.
   *
   * @param userId the account
   * @throws Exception when the store fails
   */
  public void disable(String userId) throws Exception {
    store.setRecoveryHashes(userId, List.of());
    store.clearTotp(userId);
    emit(new IdentityEvent.MfaDisabled(userId));
  }

  /**
   * Replaces the user's recovery codes and answers the new ones for one-time display.
   *
   * @param userId the account
   * @return the new codes
   * @throws IdentityException {@code mfa_not_enrolled} when MFA is not active
   * @throws Exception when the store fails
   */
  public List<Secret> regenerateRecoveryCodes(String userId) throws Exception {
    if (!isEnrolled(userId)) {
      throw new IdentityException(
          IdentityErrorCode.MFA_NOT_ENROLLED,
          "cannot regenerate recovery codes: MFA is not enrolled");
    }
    List<Secret> codes = issueRecoveryCodes(userId);
    emit(new IdentityEvent.MfaRecoveryCodesRegenerated(userId));
    return codes;
  }

  @Override
  public String toString() {
    return "MfaService[totp="
        + totp
        + ", windows="
        + windows
        + ", recoveryCodeCount="
        + recoveryCodeCount
        + ", protectionMode="
        + protectionMode
        + "]";
  }

  private @Nullable MfaVerification verifyTotp(String userId, Secret secret, Secret code)
      throws Exception {
    TotpVerification result = Totp.verify(secret, code, clock.instant(), windows, totp);
    if (!result.valid()) {
      return null;
    }
    if (!store.advanceLastStep(userId, result.matchedStep())) {
      return verifyFailed(userId, MfaVerifyFailureReason.REPLAYED);
    }
    resetThrottle(userId);
    emit(new IdentityEvent.MfaVerifySucceeded(userId, MfaMethod.TOTP, null));
    return new MfaVerification.TotpAccepted();
  }

  private @Nullable MfaVerification verifyRecovery(String userId, Secret code) throws Exception {
    if (RecoveryCodes.normalize(code.expose()).length() != RecoveryCodes.CODE_LENGTH) {
      return null;
    }
    String hash = RecoveryCodes.hash(code);
    List<String> stored = store.getRecoveryHashes(userId);
    if (!store.consumeRecoveryHash(userId, hash)) {
      return null;
    }
    int remaining = (int) stored.stream().filter(candidate -> !candidate.equals(hash)).count();
    resetThrottle(userId);
    emit(new IdentityEvent.MfaVerifySucceeded(userId, MfaMethod.RECOVERY, remaining));
    return new MfaVerification.RecoveryAccepted(remaining);
  }

  private static boolean hasSecret(@Nullable Secret value) {
    return value != null && !value.isEmpty();
  }

  private static void assertNotEnrolled(Optional<MfaTotpRecord> record) throws IdentityException {
    if (hasSecret(record.map(MfaTotpRecord::secretBase32).orElse(null))) {
      throw new IdentityException(
          IdentityErrorCode.MFA_ALREADY_ENROLLED,
          "disable MFA before enrolling a new authenticator");
    }
  }

  private List<Secret> issueRecoveryCodes(String userId) throws Exception {
    GeneratedRecoveryCodes generated = RecoveryCodes.generate(recoveryCodeCount);
    store.setRecoveryHashes(userId, generated.hashes());
    return generated.codes();
  }

  private static String rateKey(String userId) {
    return "mfa:verify:" + userId;
  }

  private void throttle(String userId) throws IdentityException, InterruptedException {
    RateLimits.enforce(
        rateLimiter,
        rateKey(userId),
        "too many MFA attempts",
        protectionMode,
        (retryAfter, enforced) ->
            new IdentityEvent.MfaVerifyRateLimited(userId, retryAfter, enforced),
        onEvent,
        "mfa");
  }

  private void resetThrottle(String userId) throws InterruptedException {
    try {
      rateLimiter.reset(rateKey(userId));
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      LOG.log(
          System.Logger.Level.ERROR,
          "MFA rate-limit reset failed; the window stays filled until it lapses: {0}",
          e.getClass().getName());
    }
  }

  private MfaVerification verifyFailed(String userId, MfaVerifyFailureReason reason)
      throws InterruptedException {
    emit(new IdentityEvent.MfaVerifyFailed(userId, reason));
    return new MfaVerification.Refused(reason);
  }

  private void emit(IdentityEvent event) throws InterruptedException {
    IdentityEvents.dispatch(onEvent, "mfa", event);
  }

  /** Configures an {@link MfaService}. */
  public static final class Builder {
    private final MfaStore store;
    private TotpParams totp = TotpParams.DEFAULTS;
    private int windows = Totp.DEFAULT_WINDOWS;
    private int recoveryCodeCount = RecoveryCodes.DEFAULT_COUNT;
    private @Nullable RateLimiter rateLimiter;
    private ProtectionMode protectionMode = ProtectionMode.ENFORCE;
    private @Nullable IdentityEventHook onEvent;
    private Clock clock = Clock.systemUTC();

    private Builder(MfaStore store) {
      this.store = Objects.requireNonNull(store, "store");
    }

    /**
     * Sets the TOTP parameters (default six digits, 30 seconds, SHA-1). Set them once: changing
     * them later breaks enrolled authenticators.
     *
     * @param totp the parameters
     * @return this builder
     */
    public Builder totp(TotpParams totp) {
      this.totp = Objects.requireNonNull(totp, "totp");
      return this;
    }

    /**
     * Sets the steps of clock skew accepted on each side (default 1).
     *
     * @param windows the skew, not negative
     * @return this builder
     */
    public Builder windows(int windows) {
      if (windows < 0) {
        throw new IllegalArgumentException("totp windows must be a non-negative integer");
      }
      this.windows = windows;
      return this;
    }

    /**
     * Sets how many recovery codes to issue (default 10).
     *
     * @param recoveryCodeCount the count, positive
     * @return this builder
     */
    public Builder recoveryCodeCount(int recoveryCodeCount) {
      if (recoveryCodeCount <= 0) {
        throw new IllegalArgumentException("recoveryCodeCount must be a positive integer");
      }
      this.recoveryCodeCount = recoveryCodeCount;
      return this;
    }

    /**
     * Throttles verification and confirmation per user. Defaults to a {@link DefaultRateLimiter}
     * over a {@link MemoryRateLimitStore} (10 checks per user per 15 minutes); behind a load
     * balancer, pass a limiter over a shared store.
     *
     * @param rateLimiter the limiter, or {@code null} for the default
     * @return this builder
     */
    public Builder rateLimiter(@Nullable RateLimiter rateLimiter) {
      this.rateLimiter = rateLimiter;
      return this;
    }

    /**
     * Sets whether a rate-limited attempt is refused (default {@link ProtectionMode#ENFORCE}).
     *
     * @param protectionMode the mode
     * @return this builder
     */
    public Builder protectionMode(ProtectionMode protectionMode) {
      this.protectionMode = Objects.requireNonNull(protectionMode, "protectionMode");
      return this;
    }

    /**
     * Receives {@code mfa.*} events.
     *
     * @param onEvent the hook, or {@code null} for none
     * @return this builder
     */
    public Builder onEvent(@Nullable IdentityEventHook onEvent) {
      this.onEvent = onEvent;
      return this;
    }

    /**
     * Sets the clock for TOTP steps and the default limiter (default the system clock).
     *
     * @param clock the clock
     * @return this builder
     */
    public Builder clock(Clock clock) {
      this.clock = Objects.requireNonNull(clock, "clock");
      return this;
    }

    /**
     * Builds the service.
     *
     * @return the service
     */
    public MfaService build() {
      return new MfaService(this);
    }
  }
}
