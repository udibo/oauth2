package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.UnaryOperator;
import org.jspecify.annotations.Nullable;

/**
 * Composable own-auth flows over an application-owned {@link IdentityUserStore}: sign-up, sign-in,
 * password reset, email verification, account unlock, and passwordless sign-in by link or code.
 * Build one with your dependencies and call its methods from your routes; the forms, copy and
 * session creation stay in the application.
 *
 * <p>Every refusal of {@link #signIn}, every password reset, sign-in link and sign-in code request,
 * and every invalid sign-in code check is held to the failed-sign-in floor (250 ms by default)
 * measured in real monotonic time from the sensitive lookup, so an unknown account and a known one
 * take the same time while their work finishes under it.
 *
 * @param <TUser> the application's user type
 */
public final class IdentityService<TUser extends IdentityUser> {
  /** The failed-sign-in floor unless another is set. */
  public static final Duration DEFAULT_FAILED_SIGN_IN_FLOOR = Duration.ofMillis(250);

  /** Password-reset link lifetime unless another is set. */
  public static final Duration DEFAULT_PASSWORD_RESET_TTL = Duration.ofHours(1);

  /** Email-verification link lifetime unless another is set. */
  public static final Duration DEFAULT_EMAIL_VERIFICATION_TTL = Duration.ofHours(24);

  /** Account-unlock link lifetime unless another is set. */
  public static final Duration DEFAULT_ACCOUNT_UNLOCK_TTL = Duration.ofHours(1);

  /** Sign-in link lifetime unless another is set. */
  public static final Duration DEFAULT_SIGN_IN_LINK_TTL = Duration.ofMinutes(15);

  private static final System.Logger LOG = System.getLogger("com.udibo.oauth2.identity");
  private static final String LABEL = "identity";

  /** Waits out the rest of the failed-sign-in floor. */
  @FunctionalInterface
  public interface Sleeper {
    /**
     * Waits for {@code duration}. A sleeper that returns early turns the floor off.
     *
     * @param duration how long to wait
     * @throws InterruptedException when the wait is cancelled
     */
    void sleep(Duration duration) throws InterruptedException;
  }

  /**
   * Resolves a sign-in whose identifier matches no account, typically by checking the password
   * against the system users are moving from and creating the account on a match.
   *
   * @param <TUser> the application's user type
   */
  @FunctionalInterface
  public interface UnknownIdentifierResolver<TUser> {
    /**
     * Resolves an unknown identifier. The service signs the returned user in only when {@link
     * IdentityUserStore#findByIdentifier} now finds that same account and its stored credential
     * accepts the password. Throw {@link PasswordNotCheckedException} when the password was not
     * checked at all; any other throw refuses and is logged without its message.
     *
     * @param identifier the identifier in its canonical form
     * @param password the password as submitted
     * @return the user to sign in, or {@code null} to refuse
     * @throws Exception when the check fails
     */
    @Nullable TUser resolve(String identifier, Secret password) throws Exception;
  }

  private enum Flow {
    SIGN_IN,
    PASSWORD_RESET,
    EMAIL_VERIFICATION,
    ACCOUNT_UNLOCK,
    SIGN_IN_LINK,
    SIGN_IN_CODE
  }

  private enum Authenticated {
    AUTHENTICATED,
    NO_PASSWORD,
    WRONG_PASSWORD,
    NOT_CHECKED,
    REFUSED
  }

  private enum LegacyCheck {
    VERIFIED,
    REJECTED,
    NOT_CHECKED
  }

  @FunctionalInterface
  private interface Step {
    void run() throws Exception;
  }

  private final IdentityUserStore<TUser> users;
  private final @Nullable TokenFlowService tokens;
  private final PasswordHasher passwords;
  private final List<LegacyPasswordVerifier> legacyVerifiers;
  private final Duration floor;
  private final Sleeper sleeper;
  private final @Nullable UnaryOperator<String> normalizeIdentifier;
  private final @Nullable UnknownIdentifierResolver<TUser> resolveUnknownIdentifier;
  private final @Nullable RevocableSessionService sessions;
  private final DeliveryHooks delivery;
  private final @Nullable String baseUrl;
  private final Duration passwordResetTtl;
  private final Duration emailVerificationTtl;
  private final Duration accountUnlockTtl;
  private final Duration signInLinkTtl;
  private final @Nullable EmailOtpService otp;
  private final PasswordPolicy passwordPolicy;
  private final Map<Flow, RateLimiter> rateLimiters;
  private final @Nullable AccountLockout lockout;
  private final ProtectionMode protectionMode;
  private final boolean enforce;
  private final @Nullable IdentityEventHook onEvent;

  private IdentityService(Builder<TUser> builder) {
    this.users = builder.users;
    this.tokens = builder.tokens;
    PasswordHasher hasher = builder.passwords;
    this.passwords = hasher == null ? new PasswordIdentityService() : hasher;
    this.legacyVerifiers = List.copyOf(builder.legacyVerifiers);
    this.floor = builder.floor;
    this.sleeper = builder.sleeper;
    this.normalizeIdentifier = builder.normalizeIdentifier;
    this.resolveUnknownIdentifier = builder.resolveUnknownIdentifier;
    this.sessions = builder.sessions;
    this.delivery = builder.delivery;
    this.baseUrl = builder.baseUrl;
    this.passwordResetTtl = builder.passwordResetTtl;
    this.emailVerificationTtl = builder.emailVerificationTtl;
    this.accountUnlockTtl = builder.accountUnlockTtl;
    this.signInLinkTtl = builder.signInLinkTtl;
    this.otp = builder.otp;
    this.passwordPolicy = builder.passwordPolicy;
    this.lockout = builder.lockout;
    this.protectionMode = builder.protectionMode;
    this.enforce = builder.protectionMode == ProtectionMode.ENFORCE;
    this.onEvent = builder.onEvent;
    RateLimiter fallback = builder.rateLimiter;
    // Every mail flow sends to an address the caller names, and a new code resets its own guess
    // count, so each is bounded per address by default.
    RateLimiter mail =
        fallback != null
            ? fallback
            : DefaultRateLimiter.builder(new MemoryRateLimitStore()).clock(builder.clock).build();
    IdentityRateLimiters overrides = builder.rateLimiters;
    Map<Flow, RateLimiter> limiters = new HashMap<>();
    putLimiter(limiters, Flow.SIGN_IN, overrides.signIn(), fallback);
    putLimiter(limiters, Flow.PASSWORD_RESET, overrides.passwordReset(), mail);
    putLimiter(limiters, Flow.EMAIL_VERIFICATION, overrides.emailVerification(), mail);
    putLimiter(limiters, Flow.ACCOUNT_UNLOCK, overrides.accountUnlock(), mail);
    putLimiter(limiters, Flow.SIGN_IN_LINK, overrides.signInLink(), mail);
    putLimiter(limiters, Flow.SIGN_IN_CODE, overrides.signInCode(), mail);
    this.rateLimiters = limiters;
  }

  private static void putLimiter(
      Map<Flow, RateLimiter> limiters,
      Flow flow,
      @Nullable RateLimiter override,
      @Nullable RateLimiter fallback) {
    RateLimiter chosen = override != null ? override : fallback;
    if (chosen != null) {
      limiters.put(flow, chosen);
    }
  }

  /**
   * Starts a service over an application-owned user store.
   *
   * @param users the user store
   * @param <TUser> the application's user type
   * @return a builder
   */
  public static <TUser extends IdentityUser> Builder<TUser> builder(
      IdentityUserStore<TUser> users) {
    return new Builder<>(users);
  }

  /**
   * Creates a user with a hashed password.
   *
   * @param password the password, checked against the password policy first
   * @param profile the application's sign-up fields
   * @return the new user
   * @throws IdentityException {@link IdentityErrorCode#WEAK_PASSWORD} when the password breaks the
   *     policy, or whatever the store throws
   * @throws Exception when the store or hasher fails
   */
  public TUser signUp(Secret password, Map<String, Object> profile) throws Exception {
    passwordPolicy.enforce(password);
    PasswordCredential credential = passwords.hash(password);
    TUser user = users.create(profile, credential);
    emit(new IdentityEvent.SignUp(user.id()));
    return user;
  }

  /**
   * Checks credentials. Answers the user, or empty for an unknown identifier, an account with no
   * password, a wrong password or (under {@link ProtectionMode#ENFORCE}) a locked account, without
   * saying which. Establishing a session is the application's job.
   *
   * <p>The identifier is trimmed and passed through the normalizer before anything reads it, and
   * the throttle window is keyed on that form (lower-cased when no normalizer is set). Every
   * refusal is held to the failed-sign-in floor; a success returns at once.
   *
   * @param identifier the sign-in identifier
   * @param password the password as submitted
   * @return the user, or empty
   * @throws IdentityException {@link IdentityErrorCode#RATE_LIMITED} when a sign-in rate limiter is
   *     set, the identifier's limit is hit and protection is enforced; thrown before the lookup and
   *     not held to the floor
   * @throws Exception when a store fails
   */
  public Optional<TUser> signIn(String identifier, Secret password) throws Exception {
    long startedAt = System.nanoTime();
    String canonical = canonicalIdentifier(identifier);
    // Throttle before lookup so a refusal doesn't reveal whether the account exists.
    throttle(
        Flow.SIGN_IN,
        signInWindow(canonical),
        "too many sign-in attempts",
        (retryAfter, enforced) ->
            new IdentityEvent.SignInRateLimited(canonical, retryAfter, enforced));
    // An empty identifier names no account, even one a store keeps under "".
    Optional<TUser> found =
        canonical.isEmpty() ? Optional.empty() : users.findByIdentifier(canonical);
    if (found.isEmpty()) {
      return signInUnknownIdentifier(canonical, password, startedAt);
    }
    TUser user = found.get();
    boolean lockReported = reportLock(user.id(), canonical);
    if (lockReported && enforce) {
      equalizeTiming(password);
      return rejectSignIn(startedAt);
    }
    SignInAttempt attempt = new SignInAttempt(user.id(), canonical, lockReported);
    Authenticated outcome;
    try {
      outcome = authenticate(user.id(), password, attempt);
    } catch (Exception e) {
      attempt.abandon();
      throw e;
    }
    if (outcome == Authenticated.REFUSED) {
      return rejectSignIn(startedAt);
    }
    if (outcome != Authenticated.AUTHENTICATED) {
      SignInFailureReason reason =
          switch (outcome) {
            case NO_PASSWORD -> SignInFailureReason.NO_PASSWORD;
            case NOT_CHECKED -> SignInFailureReason.NOT_CHECKED;
            default -> SignInFailureReason.WRONG_PASSWORD;
          };
      emit(new IdentityEvent.SignInFailed(canonical, reason, user.id()));
      if (outcome == Authenticated.WRONG_PASSWORD) {
        attempt.fail();
      }
      if (outcome == Authenticated.NOT_CHECKED) {
        attempt.release();
      }
      return rejectSignIn(startedAt);
    }
    return Optional.of(completeSignIn(user, canonical));
  }

  private Optional<TUser> signInUnknownIdentifier(
      String identifier, Secret password, long startedAt) throws Exception {
    boolean notChecked = false;
    TUser resolved = null;
    UnknownIdentifierResolver<TUser> resolver = resolveUnknownIdentifier;
    if (resolver != null && !identifier.isEmpty()) {
      try {
        resolved = resolver.resolve(identifier, password);
      } catch (PasswordNotCheckedException e) {
        notChecked = true;
      } catch (InterruptedException e) {
        throw e;
      } catch (Exception e) {
        // Never log the error itself: it may echo the submitted password.
        LOG.log(System.Logger.Level.ERROR, "resolveUnknownIdentifier threw");
      }
    }
    TUser user = resolved == null ? null : bindResolvedUser(resolved, identifier, password);
    if (user != null) {
      if (reportLock(user.id(), identifier) && enforce) {
        equalizeTiming(password);
        return rejectSignIn(startedAt);
      }
      return Optional.of(completeSignIn(user, identifier));
    }
    equalizeTiming(password);
    emit(
        new IdentityEvent.SignInFailed(
            identifier,
            notChecked ? SignInFailureReason.NOT_CHECKED : SignInFailureReason.UNKNOWN_IDENTIFIER,
            null));
    return rejectSignIn(startedAt);
  }

  private @Nullable TUser bindResolvedUser(TUser resolved, String identifier, Secret password)
      throws Exception {
    Optional<TUser> found = users.findByIdentifier(identifier);
    if (found.isPresent() && found.get().id().equals(resolved.id())) {
      Optional<PasswordCredential> credential = users.getCredential(found.get().id());
      if (credential.isPresent() && passwords.verify(password, credential.get())) {
        return found.get();
      }
    }
    LOG.log(
        System.Logger.Level.ERROR,
        "resolveUnknownIdentifier returned an account the identifier and password do not sign in"
            + " to; refused");
    return null;
  }

  private TUser completeSignIn(TUser user, String identifier) throws Exception {
    resetThrottle(Flow.SIGN_IN, signInWindow(identifier));
    AccountLockout locks = lockout;
    if (locks != null) {
      locks.reset(user.id());
    }
    emit(new IdentityEvent.SignInSucceeded(user.id(), identifier));
    return user;
  }

  /**
   * Clears the sign-in rate-limit window for one identifier. Call it after a flow that proves
   * account ownership (unlock, password reset) with each identifier the user signs in with. A no-op
   * without a sign-in limiter.
   *
   * @param identifier the identifier
   * @throws Exception when the limiter fails
   */
  public void resetSignInThrottle(String identifier) throws Exception {
    resetThrottle(Flow.SIGN_IN, signInWindow(canonicalIdentifier(identifier)));
  }

  private String signInWindow(String canonical) {
    return normalizeIdentifier != null ? canonical : canonical.toLowerCase(Locale.ROOT);
  }

  private String canonicalIdentifier(String identifier) {
    String trimmed = Identifiers.trim(identifier);
    UnaryOperator<String> normalize = normalizeIdentifier;
    return normalize != null ? Identifiers.trim(normalize.apply(trimmed)) : trimmed;
  }

  /**
   * Requests a password reset. Answers the same whether or not the email maps to a user; when it
   * does, mints a single-use reset token (voiding outstanding ones) and calls the reset hook. Held
   * to the failed-sign-in floor from the lookup on. A token store that throws while minting is
   * trapped: a {@code credential_mint.failed} event fires and nothing is sent.
   *
   * @param email the address the requester typed
   * @throws IdentityException {@link IdentityErrorCode#RATE_LIMITED} when the per-address limit is
   *     hit and protection is enforced; catch it and answer with your uniform response
   * @throws IllegalStateException when the builder was given no token flow service
   * @throws Exception when the user store's lookup fails
   */
  public void requestPasswordReset(String email) throws Exception {
    TokenFlowService flow = requireTokens("requestPasswordReset");
    String normalized = Identifiers.trim(email);
    throttle(
        Flow.PASSWORD_RESET,
        normalized,
        "too many password reset requests",
        (retryAfter, enforced) ->
            new IdentityEvent.PasswordResetRateLimited(normalized, retryAfter, enforced));
    long startedAt = System.nanoTime();
    Optional<TUser> user = users.findByEmail(normalized);
    Step unmailed = () -> emit(new IdentityEvent.PasswordResetRequested(normalized, null));
    if (user.isEmpty()) {
      holdToFloor(startedAt, unmailed);
      return;
    }
    TUser found = user.get();
    holdToFloor(
        startedAt,
        () ->
            trapMintFailure(
                CredentialMintFlow.PASSWORD_RESET,
                () -> {
                  String to = mailAddress(found);
                  if (to == null) {
                    unmailed.run();
                    return;
                  }
                  issueAndDeliver(
                      flow,
                      DeliveryHookName.SEND_PASSWORD_RESET,
                      to,
                      found.id(),
                      passwordResetTtl,
                      new IdentityEvent.PasswordResetRequested(normalized, found.id()),
                      null);
                }));
  }

  /**
   * Spends a reset token, sets the new password, revokes every session of the user and clears any
   * lockout. Answers the user id, or empty for an invalid, expired or spent token, including one
   * whose address no longer finds this user (that refusal leaves it unspent). The token is spent
   * first, so of two concurrent submissions only one sets its password. Outstanding sign-in links
   * and the pending sign-in code are voided too, best effort.
   *
   * <p>Any failure after the token is spent fires {@code password_reset.failed} with a reason and
   * rethrows.
   *
   * @param token the token from the link
   * @param password the new password, checked against the policy before the token is spent
   * @return the user id, or empty
   * @throws IdentityException {@link IdentityErrorCode#WEAK_PASSWORD} when the password breaks the
   *     policy; the token stays unspent
   * @throws IllegalStateException when the builder was given no token flow service
   * @throws Exception when a store fails
   */
  public Optional<String> resetPassword(String token, Secret password) throws Exception {
    TokenFlowService flow = requireTokens("resetPassword");
    // Check the policy before spending the link so a weak password doesn't burn it.
    passwordPolicy.enforce(password);
    Consumed consumed =
        consumeToken(
            flow,
            TokenPurpose.PASSWORD_RESET,
            token,
            reason ->
                new IdentityEvent.PasswordResetFailed(
                    PasswordResetFailureReason.INVALID_TOKEN, null),
            true,
            null,
            null);
    if (!(consumed instanceof Consumed.Success success)) {
      return Optional.empty();
    }
    String userId = success.resolved().subject();
    int[] revoked = {0};
    failResetOnThrow(
        userId,
        PasswordResetFailureReason.CREDENTIAL_WRITE_FAILED,
        () -> revoked[0] = users.resetCredential(userId, passwords.hash(password)));
    voidPasswordlessCredentials(flow, userId, emailFromData(success.resolved().data()));
    RevocableSessionService sessionService = sessions;
    if (sessionService != null) {
      failResetOnThrow(
          userId,
          PasswordResetFailureReason.SESSION_REVOCATION_FAILED,
          () -> revoked[0] += sessionService.revokeAllByUser(userId));
    }
    AccountLockout locks = lockout;
    if (locks != null) {
      failResetOnThrow(
          userId, PasswordResetFailureReason.LOCKOUT_RESET_FAILED, () -> locks.reset(userId));
    }
    emit(new IdentityEvent.PasswordResetCompleted(userId, revoked[0]));
    return Optional.of(userId);
  }

  private void failResetOnThrow(String userId, PasswordResetFailureReason reason, Step step)
      throws Exception {
    try {
      step.run();
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      emit(new IdentityEvent.PasswordResetFailed(reason, userId));
      throw e;
    }
  }

  /**
   * Mints and delivers an email-verification link. Call it after sign-up or from an authenticated
   * resend action, never from an unauthenticated route.
   *
   * @param userId the account
   * @param email the address to verify
   * @throws IdentityException {@link IdentityErrorCode#RATE_LIMITED} when the per-user limit is hit
   *     and protection is enforced
   * @throws IllegalStateException when the builder was given no token flow service
   * @throws Exception when the token store fails
   */
  public void requestEmailVerification(String userId, String email) throws Exception {
    TokenFlowService flow = requireTokens("requestEmailVerification");
    throttle(
        Flow.EMAIL_VERIFICATION,
        userId,
        "too many verification email requests",
        (retryAfter, enforced) ->
            new IdentityEvent.EmailVerificationRateLimited(userId, email, retryAfter, enforced));
    issueAndDeliver(
        flow,
        DeliveryHookName.SEND_EMAIL_VERIFICATION,
        email,
        userId,
        emailVerificationTtl,
        new IdentityEvent.EmailVerificationRequested(userId, email),
        null);
  }

  /**
   * Spends a verification token and marks the email verified. The token verifies only for a request
   * signed in as the user it was minted for; a live token with no session answers {@code
   * SignInRequired}, and with another user's session {@code WrongAccount}, both leaving it unspent.
   * The email is marked verified before the token is spent, so a failing store leaves the link
   * usable.
   *
   * @param token the token from the link
   * @param sessionUserId the user signed in on the request, from the session, or {@code null}
   * @return the outcome
   * @throws IllegalStateException when the builder was given no token flow service
   * @throws Exception when a store fails
   */
  public VerifyEmailResult verifyEmail(String token, @Nullable String sessionUserId)
      throws Exception {
    TokenFlowService flow = requireTokens("verifyEmail");
    Consumed result =
        consumeToken(
            flow,
            TokenPurpose.EMAIL_VERIFICATION,
            token,
            IdentityEvent.EmailVerificationFailed::new,
            false,
            (subject, data) -> {
              if (sessionUserId == null || sessionUserId.isEmpty()) {
                return new VerifyEmailResult.SignInRequired();
              }
              return sessionUserId.equals(subject) ? null : new VerifyEmailResult.WrongAccount();
            },
            (subject, data) -> users.markEmailVerified(subject, emailFromData(data)));
    return switch (result) {
      case Consumed.Expired e -> new VerifyEmailResult.Expired();
      case Consumed.Invalid i -> new VerifyEmailResult.Invalid();
      case Consumed.Refused r -> (VerifyEmailResult) r.refusal();
      case Consumed.Success s -> {
        String userId = s.resolved().subject();
        String email = emailFromData(s.resolved().data());
        emit(new IdentityEvent.EmailVerificationCompleted(userId, email));
        yield new VerifyEmailResult.Success(userId, email);
      }
    };
  }

  /**
   * Mints and delivers a single-use account-unlock link after a lockout. {@code email} must be the
   * address stored for the account, one {@link IdentityUserStore#findByEmail} resolves to {@code
   * userId}, never the identifier a lockout event carries.
   *
   * @param userId the locked account
   * @param email the account's stored address
   * @throws IdentityException {@link IdentityErrorCode#RATE_LIMITED} when the per-user limit is hit
   *     and protection is enforced
   * @throws IllegalStateException when the builder was given no token flow service
   * @throws Exception when the token store fails
   */
  public void requestAccountUnlock(String userId, String email) throws Exception {
    TokenFlowService flow = requireTokens("requestAccountUnlock");
    throttle(
        Flow.ACCOUNT_UNLOCK,
        userId,
        "too many account unlock requests",
        (retryAfter, enforced) ->
            new IdentityEvent.AccountUnlockRateLimited(userId, email, retryAfter, enforced));
    issueAndDeliver(
        flow,
        DeliveryHookName.SEND_ACCOUNT_UNLOCK,
        email,
        userId,
        accountUnlockTtl,
        new IdentityEvent.AccountUnlockRequested(userId, email),
        null);
  }

  /**
   * Spends an unlock token and clears the account's lockout. A link whose address no longer finds
   * this user answers {@code Invalid} and stays unspent.
   *
   * @param token the token from the link
   * @return the outcome
   * @throws IllegalStateException when the builder was given no token flow service
   * @throws Exception when a store fails
   */
  public UnlockAccountResult unlockAccount(String token) throws Exception {
    TokenFlowService flow = requireTokens("unlockAccount");
    Consumed result =
        consumeToken(
            flow,
            TokenPurpose.ACCOUNT_UNLOCK,
            token,
            IdentityEvent.AccountUnlockFailed::new,
            true,
            null,
            null);
    return switch (result) {
      case Consumed.Expired e -> new UnlockAccountResult.Expired();
      case Consumed.Success s -> {
        String userId = s.resolved().subject();
        AccountLockout locks = lockout;
        if (locks != null) {
          locks.reset(userId);
        }
        emit(new IdentityEvent.AccountUnlockCompleted(userId));
        yield new UnlockAccountResult.Success(userId);
      }
      default -> new UnlockAccountResult.Invalid();
    };
  }

  /**
   * Requests a sign-in link with the default lifetime and no browser binding.
   *
   * @param email the address the requester typed
   * @throws IdentityException {@link IdentityErrorCode#RATE_LIMITED} when the per-address limit is
   *     hit and protection is enforced
   * @throws IllegalStateException when the builder was given no token flow service
   * @throws Exception when the user store's lookup fails
   * @see #requestSignInLink(String, Duration, String)
   */
  public void requestSignInLink(String email) throws Exception {
    requestSignInLink(email, null, null);
  }

  /**
   * Requests a sign-in link. Answers the same whether or not the email maps to a user; when it
   * does, mints a single-use sign-in token (voiding outstanding ones) and calls the sign-in link
   * hook. Held to the failed-sign-in floor from the lookup on. A token store that throws while
   * minting is trapped like a throwing hook.
   *
   * <p>Pass a {@code binding} from {@link SignInLinkBinding#create} to tie the link to the
   * requesting browser: the token stores it, the URL carries it as {@link SignInLinkBinding#PARAM}
   * and the delivery message as {@code binding}.
   *
   * @param email the address the requester typed
   * @param ttl the link lifetime, or {@code null} for the default
   * @param binding the browser binding, or {@code null}
   * @throws IdentityException {@link IdentityErrorCode#RATE_LIMITED} when the per-address limit is
   *     hit and protection is enforced
   * @throws IllegalStateException when the builder was given no token flow service
   * @throws Exception when the user store's lookup fails
   */
  public void requestSignInLink(String email, @Nullable Duration ttl, @Nullable String binding)
      throws Exception {
    TokenFlowService flow = requireTokens("requestSignInLink");
    String normalized = Identifiers.trim(email);
    throttle(
        Flow.SIGN_IN_LINK,
        normalized,
        "too many sign-in link requests",
        (retryAfter, enforced) ->
            new IdentityEvent.SignInLinkRateLimited(normalized, retryAfter, enforced));
    long startedAt = System.nanoTime();
    Optional<TUser> user = users.findByEmail(normalized);
    Step unmailed = () -> emit(new IdentityEvent.SignInLinkRequested(normalized, null));
    if (user.isEmpty()) {
      holdToFloor(startedAt, unmailed);
      return;
    }
    TUser found = user.get();
    holdToFloor(
        startedAt,
        () ->
            trapMintFailure(
                CredentialMintFlow.SIGNIN_LINK,
                () -> {
                  String to = mailAddress(found);
                  if (to == null) {
                    unmailed.run();
                    return;
                  }
                  issueAndDeliver(
                      flow,
                      DeliveryHookName.SEND_SIGN_IN_LINK,
                      to,
                      found.id(),
                      ttl != null ? ttl : signInLinkTtl,
                      new IdentityEvent.SignInLinkRequested(normalized, found.id()),
                      binding);
                }));
  }

  /**
   * Spends a sign-in link token with no browser nonce.
   *
   * @param token the token from the link
   * @return the outcome
   * @throws IllegalStateException when the builder was given no token flow service
   * @throws Exception when a store fails
   * @see #consumeSignInLink(String, ConsumeSignInLinkOptions)
   */
  public ConsumeSignInLinkResult consumeSignInLink(String token) throws Exception {
    return consumeSignInLink(token, ConsumeSignInLinkOptions.NONE);
  }

  /**
   * Spends a sign-in link token. {@code Success} carries the user to sign in; establishing the
   * session, running an MFA gate and re-checking that the user may still sign in stay the
   * application's job. A link whose address no longer finds this user answers {@code Invalid} and
   * stays unspent. A link requested with a binding redeems only with the nonce it was made from;
   * otherwise it answers {@code OtherBrowser} and stays unspent.
   *
   * @param token the token from the link
   * @param options the browser's nonce and whether a binding is required
   * @return the outcome
   * @throws IllegalStateException when the builder was given no token flow service
   * @throws Exception when a store fails
   */
  public ConsumeSignInLinkResult consumeSignInLink(String token, ConsumeSignInLinkOptions options)
      throws Exception {
    Objects.requireNonNull(options, "options");
    TokenFlowService flow = requireTokens("consumeSignInLink");
    Consumed result =
        consumeToken(
            flow,
            TokenPurpose.SIGN_IN,
            token,
            IdentityEvent.SignInLinkFailed::new,
            true,
            (subject, data) -> otherBrowserRefusal(data, options),
            null);
    return switch (result) {
      case Consumed.Expired e -> new ConsumeSignInLinkResult.Expired();
      case Consumed.Invalid i -> new ConsumeSignInLinkResult.Invalid();
      case Consumed.Refused r -> {
        emit(new IdentityEvent.SignInLinkFailed(TokenFailureReason.OTHER_BROWSER));
        yield new ConsumeSignInLinkResult.OtherBrowser();
      }
      case Consumed.Success s -> {
        String userId = s.resolved().subject();
        emit(new IdentityEvent.SignInLinkConsumed(userId));
        yield new ConsumeSignInLinkResult.Success(userId, emailFromData(s.resolved().data()));
      }
    };
  }

  /**
   * Requests a one-time sign-in code. Answers the same whether or not the email maps to a user;
   * when it does, mints a code (invalidating any outstanding one) and calls the sign-in code hook.
   * Held to the failed-sign-in floor. Shares its throttle key with {@link #verifySignInCode}. A
   * throwing hook invalidates exactly that code; a store outage while minting is trapped.
   *
   * @param email the address the requester typed
   * @throws IdentityException {@link IdentityErrorCode#RATE_LIMITED} when the per-address limit is
   *     hit and protection is enforced
   * @throws IllegalStateException when no {@code otp} service is set
   * @throws Exception when the user store's lookup fails
   */
  public void requestSignInCode(String email) throws Exception {
    EmailOtpService codes = requireOtp("requestSignInCode");
    String normalized = Identifiers.trim(email);
    throttle(
        Flow.SIGN_IN_CODE,
        normalized,
        "too many sign-in code requests",
        (retryAfter, enforced) ->
            new IdentityEvent.SignInCodeRateLimited(normalized, retryAfter, enforced));
    long startedAt = System.nanoTime();
    Optional<TUser> user = users.findByEmail(normalized);
    Step unmailed = () -> emit(new IdentityEvent.SignInCodeRequested(normalized, null));
    if (user.isEmpty()) {
      holdToFloor(startedAt, unmailed);
      return;
    }
    TUser found = user.get();
    holdToFloor(
        startedAt,
        () ->
            trapMintFailure(
                CredentialMintFlow.SIGNIN_CODE,
                () -> {
                  String to = mailAddress(found);
                  if (to == null) {
                    unmailed.run();
                    return;
                  }
                  codes.request(
                      to,
                      TokenPurpose.SIGN_IN,
                      found.id(),
                      (code, expiresAt, codeId) ->
                          deliverCode(codes, to, code, found.id(), expiresAt, codeId));
                  emit(new IdentityEvent.SignInCodeRequested(normalized, found.id()));
                }));
  }

  /**
   * Checks a one-time sign-in code. An unknown email does the same hash work as a known one and
   * answers plain {@code Invalid}. Invalid results are held to the failed-sign-in floor from
   * account lookup through failure-event dispatch. Success spends the code without waiting for the
   * floor and resets the flow's throttle window.
   *
   * @param email the address the requester typed
   * @param code the code as typed
   * @return the outcome
   * @throws IdentityException {@link IdentityErrorCode#RATE_LIMITED} when the per-address limit is
   *     hit and protection is enforced
   * @throws IllegalStateException when no {@code otp} service is set
   * @throws Exception when a store fails
   */
  public VerifySignInCodeResult verifySignInCode(String email, Secret code) throws Exception {
    EmailOtpService codes = requireOtp("verifySignInCode");
    String normalized = Identifiers.trim(email);
    throttle(
        Flow.SIGN_IN_CODE,
        normalized,
        "too many sign-in code attempts",
        (retryAfter, enforced) ->
            new IdentityEvent.SignInCodeRateLimited(normalized, retryAfter, enforced));
    long startedAt = System.nanoTime();
    Optional<TUser> user = users.findByEmail(normalized);
    String codeAddress = user.isPresent() ? codeAddress(user.get()) : null;
    VerifyOtpResult result =
        codes.verify(
            codeAddress != null ? codeAddress : normalized,
            TokenPurpose.SIGN_IN,
            user.map(IdentityUser::id).orElse(null),
            code);
    if (user.isEmpty() || codeAddress == null) {
      holdToFloor(
          startedAt,
          () ->
              emit(
                  new IdentityEvent.SignInCodeFailed(
                      normalized, SignInCodeFailureReason.UNKNOWN_EMAIL)));
      return new VerifySignInCodeResult.Invalid();
    }
    if (result != VerifyOtpResult.SUCCESS) {
      SignInCodeFailureReason reason =
          switch (result) {
            case EXPIRED -> SignInCodeFailureReason.EXPIRED;
            case LOCKED -> SignInCodeFailureReason.LOCKED;
            default -> SignInCodeFailureReason.INVALID;
          };
      holdToFloor(startedAt, () -> emit(new IdentityEvent.SignInCodeFailed(normalized, reason)));
      return new VerifySignInCodeResult.Invalid();
    }
    try {
      resetThrottle(Flow.SIGN_IN_CODE, normalized);
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      logPersistFailure("sign-in code throttle reset", e);
    }
    String userId = user.get().id();
    emit(new IdentityEvent.SignInCodeVerified(userId));
    return new VerifySignInCodeResult.Success(userId);
  }

  private void throttle(Flow flow, String value, String message, RateLimits.RateLimitedEvent event)
      throws IdentityException, InterruptedException {
    RateLimits.enforce(
        rateLimiters.get(flow),
        rateKey(flow, value),
        message,
        protectionMode,
        event,
        onEvent,
        LABEL);
  }

  private void resetThrottle(Flow flow, String value) throws Exception {
    RateLimiter limiter = rateLimiters.get(flow);
    if (limiter != null) {
      limiter.reset(rateKey(flow, value));
    }
  }

  private static String rateKey(Flow flow, String value) {
    return switch (flow) {
      case SIGN_IN -> "signin:" + value;
      case PASSWORD_RESET -> "pwreset:" + Identifiers.foldEmail(value);
      case EMAIL_VERIFICATION -> "verifyemail:" + value;
      case ACCOUNT_UNLOCK -> "unlock:" + value;
      case SIGN_IN_LINK -> "pwless:" + Identifiers.foldEmail(value);
      case SIGN_IN_CODE -> EmailOtpService.rateKey(TokenPurpose.SIGN_IN, value);
    };
  }

  private void equalizeTiming(Secret password) throws Exception {
    passwords.hash(password);
  }

  private void holdToFloor(long startedAt, Step work) throws Exception {
    try {
      work.run();
    } finally {
      waitOutFloor(startedAt);
    }
  }

  private Optional<TUser> rejectSignIn(long startedAt) throws InterruptedException {
    waitOutFloor(startedAt);
    return Optional.empty();
  }

  private void waitOutFloor(long startedAt) throws InterruptedException {
    Duration remaining = floor.minusNanos(System.nanoTime() - startedAt);
    if (!remaining.isNegative() && !remaining.isZero()) {
      sleeper.sleep(remaining);
    }
  }

  private boolean reportLock(String userId, String identifier) throws Exception {
    AccountLockout locks = lockout;
    if (locks == null) {
      return false;
    }
    if (!locks.status(userId).locked()) {
      return false;
    }
    emit(new IdentityEvent.SignInLocked(userId, identifier, enforce));
    return true;
  }

  private void emitLockout(String userId, String identifier, LockoutAttempt result)
      throws InterruptedException {
    if (!result.justLocked()) {
      return;
    }
    emit(
        new IdentityEvent.Lockout(
            userId, identifier, result.failures(), result.lockedUntil(), enforce));
  }

  /** One sign-in's reservation against the lockout. */
  private final class SignInAttempt {
    private final String userId;
    private final String identifier;
    private final boolean lockReported;
    private @Nullable LockoutAttempt reservation;

    SignInAttempt(String userId, String identifier, boolean lockReported) {
      this.userId = userId;
      this.identifier = identifier;
      this.lockReported = lockReported;
    }

    boolean admit() throws Exception {
      AccountLockout locks = lockout;
      if (locks == null) {
        return true;
      }
      LockoutAttempt reserved = locks.reserveAttempt(userId);
      reservation = reserved;
      if (!reserved.locked() || reserved.justLocked()) {
        return true;
      }
      if (!lockReported) {
        emit(new IdentityEvent.SignInLocked(userId, identifier, enforce));
      }
      if (!enforce) {
        return true;
      }
      locks.releaseAttempt(userId);
      return false;
    }

    void fail() throws InterruptedException {
      announceLock();
    }

    void abandon() throws InterruptedException {
      announceLock();
    }

    void release() throws Exception {
      AccountLockout locks = lockout;
      if (locks == null) {
        return;
      }
      boolean released;
      try {
        released = locks.releaseAttempt(userId);
      } catch (Exception e) {
        announceLock();
        throw e;
      }
      if (!released) {
        announceLock();
        return;
      }
      LockoutAttempt reserved = reservation;
      if (reserved != null && reserved.justLocked()) {
        LockoutStatus status = locks.status(userId);
        if (status.locked()) {
          emitLockout(
              userId,
              identifier,
              new LockoutAttempt(status.failures(), true, true, status.lockedUntil()));
        }
      }
    }

    private void announceLock() throws InterruptedException {
      LockoutAttempt reserved = reservation;
      if (reserved != null) {
        emitLockout(userId, identifier, reserved);
      }
    }
  }

  private Authenticated authenticate(String userId, Secret password, SignInAttempt attempt)
      throws Exception {
    Optional<PasswordCredential> credential = users.getCredential(userId);
    // The native credential is authoritative: only try an imported hash when there is none, so a
    // wrong password can't bring a stale one back.
    Secret legacyHash = credential.isPresent() ? null : legacyCredential(userId);
    if (credential.isEmpty() && legacyHash == null) {
      equalizeTiming(password);
      return Authenticated.NO_PASSWORD;
    }
    if (!attempt.admit()) {
      equalizeTiming(password);
      return Authenticated.REFUSED;
    }
    if (credential.isPresent()) {
      if (passwords.verify(password, credential.get())) {
        return rehashCredential(userId, password, credential.get())
            ? Authenticated.AUTHENTICATED
            : Authenticated.WRONG_PASSWORD;
      }
      return Authenticated.WRONG_PASSWORD;
    }
    Secret phc = Objects.requireNonNull(legacyHash);
    Optional<LegacyPasswordVerifier> verifier = LegacyPasswords.find(legacyVerifiers, phc);
    LegacyCheck check =
        verifier.isPresent() ? tryLegacy(verifier.get(), password, phc) : LegacyCheck.REJECTED;
    if (verifier.isEmpty() || check != LegacyCheck.VERIFIED) {
      equalizeTiming(password);
      return check == LegacyCheck.NOT_CHECKED
          ? Authenticated.NOT_CHECKED
          : Authenticated.WRONG_PASSWORD;
    }
    return upgradeCredential(userId, password, verifier.get().id(), phc)
        ? Authenticated.AUTHENTICATED
        : Authenticated.WRONG_PASSWORD;
  }

  private @Nullable Secret legacyCredential(String userId) throws Exception {
    if (legacyVerifiers.isEmpty()) {
      return null;
    }
    return users.getLegacyCredential(userId).orElse(null);
  }

  private static LegacyCheck tryLegacy(LegacyPasswordVerifier verifier, Secret password, Secret phc)
      throws InterruptedException {
    try {
      return verifier.verify(password, phc) ? LegacyCheck.VERIFIED : LegacyCheck.REJECTED;
    } catch (PasswordNotCheckedException e) {
      return LegacyCheck.NOT_CHECKED;
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      // Never log the error itself: a verifier may echo the hash or the password. Fail closed.
      LOG.log(System.Logger.Level.ERROR, "legacy password verifier {0} threw", verifier.id());
      return LegacyCheck.REJECTED;
    }
  }

  private boolean rehashCredential(String userId, Secret password, PasswordCredential credential)
      throws Exception {
    if (!passwords.needsRehash(credential)) {
      return true;
    }
    boolean replaced;
    try {
      replaced = users.replaceCredential(userId, credential, passwords.hash(password), null);
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      logPersistFailure("password rehash", e);
      return true;
    }
    return replaced || verifyCurrentCredential(userId, password);
  }

  private boolean upgradeCredential(
      String userId, Secret password, String verifierId, Secret legacyHash) throws Exception {
    boolean upgraded;
    try {
      upgraded =
          users.replaceCredential(
              userId, null, passwords.hash(password), new ReplaceCredentialBinding(legacyHash));
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      logPersistFailure("upgrade-on-login", e);
      return true;
    }
    if (!upgraded) {
      return verifyCurrentCredential(userId, password);
    }
    try {
      users.clearLegacyCredential(userId);
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      logPersistFailure("upgrade-on-login", e);
    }
    emit(new IdentityEvent.PasswordUpgraded(userId, verifierId));
    return true;
  }

  private boolean verifyCurrentCredential(String userId, Secret password) throws Exception {
    Optional<PasswordCredential> current = users.getCredential(userId);
    return current.isPresent() && passwords.verify(password, current.get());
  }

  private static void logPersistFailure(String operation, Exception e) {
    LOG.log(
        System.Logger.Level.ERROR, "{0} persist failed: {1}", operation, e.getClass().getName());
  }

  private void voidPasswordlessCredentials(
      TokenFlowService flow, String subject, @Nullable String email) throws InterruptedException {
    logVoidFailure("sign-in links", () -> flow.invalidate(TokenPurpose.SIGN_IN, subject));
    EmailOtpService codes = otp;
    if (email != null && codes != null) {
      logVoidFailure("sign-in code", () -> codes.invalidate(email, TokenPurpose.SIGN_IN));
    }
  }

  private static void logVoidFailure(String credential, Step invalidate)
      throws InterruptedException {
    try {
      invalidate.run();
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      LOG.log(
          System.Logger.Level.ERROR,
          "resetPassword could not void the outstanding {0}, usable until expiry: {1}",
          credential,
          e.getClass().getName());
    }
  }

  private void trapMintFailure(CredentialMintFlow flow, Step mint) throws Exception {
    try {
      mint.run();
    } catch (IdentityException | InterruptedException e) {
      throw e;
    } catch (Exception e) {
      LOG.log(
          System.Logger.Level.ERROR,
          "{0} request could not mint its credential; nothing was sent: {1}",
          flow.value(),
          e.getClass().getName());
      emit(new IdentityEvent.CredentialMintFailed(flow, errorText(e)));
    }
  }

  private void issueAndDeliver(
      TokenFlowService flow,
      DeliveryHookName hook,
      String to,
      String subject,
      Duration ttl,
      IdentityEvent requested,
      @Nullable String binding)
      throws Exception {
    Map<String, Object> data =
        binding == null ? Map.of("email", to) : Map.of("email", to, "binding", binding);
    CreatedToken created = flow.create(purposeOf(hook), subject, data, ttl, true);
    deliver(flow, hook, to, created.token(), subject, created.expiresAt(), binding);
    emit(requested);
  }

  private void deliver(
      TokenFlowService flow,
      DeliveryHookName hook,
      String to,
      Secret token,
      String subject,
      Instant expiresAt,
      @Nullable String binding)
      throws InterruptedException {
    DeliveryHook send =
        switch (hook) {
          case SEND_EMAIL_VERIFICATION -> delivery.sendEmailVerification();
          case SEND_PASSWORD_RESET -> delivery.sendPasswordReset();
          case SEND_ACCOUNT_UNLOCK -> delivery.sendAccountUnlock();
          default -> delivery.sendSignInLink();
        };
    if (send == null) {
      return;
    }
    String url = null;
    String base = baseUrl;
    if (base != null) {
      url =
          switch (hook) {
            case SEND_EMAIL_VERIFICATION -> DeliveryUrls.buildVerificationUrl(base, token);
            case SEND_PASSWORD_RESET -> DeliveryUrls.buildResetUrl(base, token);
            case SEND_ACCOUNT_UNLOCK -> DeliveryUrls.buildUnlockUrl(base, token);
            default -> DeliveryUrls.buildSignInUrl(base, token);
          };
      if (binding != null) {
        url = DeliveryUrls.withParam(url, SignInLinkBinding.PARAM, binding);
      }
    }
    DeliveryMessage message = new DeliveryMessage(to, url, token, subject, expiresAt, binding);
    trapDeliveryFailure(
        hook, () -> send.deliver(message), () -> flow.consume(purposeOf(hook), token.expose()));
  }

  private void deliverCode(
      EmailOtpService codes,
      String to,
      Secret code,
      String subject,
      Instant expiresAt,
      String codeId)
      throws InterruptedException {
    CodeDeliveryHook send = delivery.sendSignInCode();
    if (send == null) {
      return;
    }
    trapDeliveryFailure(
        DeliveryHookName.SEND_SIGN_IN_CODE,
        () -> send.deliver(new CodeDeliveryMessage(to, code, subject, expiresAt)),
        () -> codes.invalidateCode(codeId));
  }

  private void trapDeliveryFailure(DeliveryHookName hook, Step send, Step invalidate)
      throws InterruptedException {
    try {
      send.run();
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      boolean invalidated;
      try {
        invalidate.run();
        invalidated = true;
        LOG.log(
            System.Logger.Level.ERROR,
            "delivery hook {0} failed; minted credential invalidated: {1}",
            hook.value(),
            e.getClass().getName());
      } catch (InterruptedException interrupted) {
        throw interrupted;
      } catch (Exception cleanup) {
        invalidated = false;
        LOG.log(
            System.Logger.Level.ERROR,
            "delivery hook {0} failed AND the minted credential could not be invalidated; it"
                + " stays live until it expires. Send failure: {1}. Invalidation failure: {2}",
            hook.value(),
            e.getClass().getName(),
            cleanup.getClass().getName());
      }
      emit(new IdentityEvent.DeliveryFailed(hook, invalidated, errorText(e)));
    }
  }

  private static String purposeOf(DeliveryHookName hook) {
    return switch (hook) {
      case SEND_EMAIL_VERIFICATION -> TokenPurpose.EMAIL_VERIFICATION;
      case SEND_PASSWORD_RESET -> TokenPurpose.PASSWORD_RESET;
      case SEND_ACCOUNT_UNLOCK -> TokenPurpose.ACCOUNT_UNLOCK;
      default -> TokenPurpose.SIGN_IN;
    };
  }

  private static String errorText(Exception e) {
    String message = e.getMessage();
    return message == null ? e.getClass().getName() : message;
  }

  /** What {@link #consumeToken} found. */
  private sealed interface Consumed {
    record Success(ResolvedToken resolved) implements Consumed {}

    record Expired() implements Consumed {}

    record Invalid() implements Consumed {}

    record Refused(Object refusal) implements Consumed {}
  }

  @FunctionalInterface
  private interface Refusal {
    @Nullable Object refuse(String subject, @Nullable Map<String, Object> data);
  }

  @FunctionalInterface
  private interface BeforeConsume {
    void run(String subject, @Nullable Map<String, Object> data) throws Exception;
  }

  @FunctionalInterface
  private interface FailedEvent {
    IdentityEvent create(TokenFailureReason reason);
  }

  private Consumed consumeToken(
      TokenFlowService flow,
      String purpose,
      String token,
      FailedEvent failed,
      boolean addressBound,
      @Nullable Refusal refuse,
      @Nullable BeforeConsume beforeConsume)
      throws Exception {
    TokenStatus status = flow.inspect(purpose, token);
    if (status instanceof TokenStatus.Expired) {
      emit(failed.create(TokenFailureReason.EXPIRED));
      return new Consumed.Expired();
    }
    if (!(status instanceof TokenStatus.Valid valid)
        || (addressBound && !stillAddressedTo(valid.subject(), valid.data()))) {
      emit(failed.create(TokenFailureReason.INVALID));
      return new Consumed.Invalid();
    }
    if (refuse != null) {
      Object refusal = refuse.refuse(valid.subject(), valid.data());
      if (refusal != null) {
        return new Consumed.Refused(refusal);
      }
    }
    if (beforeConsume != null) {
      beforeConsume.run(valid.subject(), valid.data());
    }
    Optional<ResolvedToken> resolved = flow.consume(purpose, token);
    if (resolved.isEmpty()) {
      emit(failed.create(TokenFailureReason.INVALID));
      return new Consumed.Invalid();
    }
    return new Consumed.Success(resolved.get());
  }

  private @Nullable String codeAddress(TUser user) throws InterruptedException {
    try {
      return mailAddress(user);
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      logPersistFailure("stored address lookup", e);
      return null;
    }
  }

  private @Nullable String mailAddress(TUser user) throws Exception {
    Optional<String> stored = users.emailOf(user);
    return stored.isPresent() && !Identifiers.trim(stored.get()).isEmpty() ? stored.get() : null;
  }

  private boolean stillAddressedTo(String subject, @Nullable Map<String, Object> data)
      throws Exception {
    String email = emailFromData(data);
    if (email == null) {
      return true;
    }
    Optional<TUser> found = users.findByEmail(email);
    return found.isPresent() && found.get().id().equals(subject);
  }

  private static @Nullable Object otherBrowserRefusal(
      @Nullable Map<String, Object> data, ConsumeSignInLinkOptions options) {
    Object binding = data == null ? null : data.get("binding");
    if (!(binding instanceof String text)) {
      return options.requireBinding() ? Boolean.TRUE : null;
    }
    return SignInLinkBinding.verify(options.nonce(), text) ? null : Boolean.TRUE;
  }

  private static @Nullable String emailFromData(@Nullable Map<String, Object> data) {
    Object email = data == null ? null : data.get("email");
    return email instanceof String text ? text : null;
  }

  private void emit(IdentityEvent event) throws InterruptedException {
    IdentityEvents.dispatch(onEvent, LABEL, event);
  }

  private TokenFlowService requireTokens(String method) {
    TokenFlowService flow = tokens;
    if (flow == null) {
      throw new IllegalStateException("IdentityService." + method + "() requires a tokens service");
    }
    return flow;
  }

  private EmailOtpService requireOtp(String method) {
    EmailOtpService codes = otp;
    if (codes == null) {
      throw new IllegalStateException("IdentityService." + method + "() requires an otp service");
    }
    return codes;
  }

  @Override
  public String toString() {
    return "IdentityService[protectionMode=" + protectionMode + ", floor=" + floor + "]";
  }

  /**
   * Builds an {@link IdentityService}.
   *
   * @param <TUser> the application's user type
   */
  public static final class Builder<TUser extends IdentityUser> {
    private final IdentityUserStore<TUser> users;
    private @Nullable TokenFlowService tokens;
    private @Nullable PasswordHasher passwords;
    private List<LegacyPasswordVerifier> legacyVerifiers = List.of();
    private Duration floor = DEFAULT_FAILED_SIGN_IN_FLOOR;
    private Sleeper sleeper = Thread::sleep;
    private @Nullable UnaryOperator<String> normalizeIdentifier;
    private @Nullable UnknownIdentifierResolver<TUser> resolveUnknownIdentifier;
    private @Nullable RevocableSessionService sessions;
    private DeliveryHooks delivery = DeliveryHooks.NONE;
    private @Nullable String baseUrl;
    private Duration passwordResetTtl = DEFAULT_PASSWORD_RESET_TTL;
    private Duration emailVerificationTtl = DEFAULT_EMAIL_VERIFICATION_TTL;
    private Duration accountUnlockTtl = DEFAULT_ACCOUNT_UNLOCK_TTL;
    private Duration signInLinkTtl = DEFAULT_SIGN_IN_LINK_TTL;
    private @Nullable EmailOtpService otp;
    private PasswordPolicy passwordPolicy = PasswordPolicy.defaults();
    private @Nullable RateLimiter rateLimiter;
    private IdentityRateLimiters rateLimiters = IdentityRateLimiters.NONE;
    private @Nullable AccountLockout lockout;
    private ProtectionMode protectionMode = ProtectionMode.ENFORCE;
    private @Nullable IdentityEventHook onEvent;
    private Clock clock = Clock.systemUTC();

    private Builder(IdentityUserStore<TUser> users) {
      this.users = Objects.requireNonNull(users, "users");
    }

    /**
     * The token flow for the emailed links. The methods that mint or spend them throw {@link
     * IllegalStateException} without it.
     *
     * @param tokens the token flow service
     * @return this builder
     */
    public Builder<TUser> tokens(TokenFlowService tokens) {
      this.tokens = Objects.requireNonNull(tokens, "tokens");
      return this;
    }

    /**
     * The password hasher. Defaults to a new {@link PasswordIdentityService} (PBKDF2-SHA-256). When
     * it reports that a credential needs a rehash, sign-in re-hashes and stores it through {@link
     * IdentityUserStore#replaceCredential}.
     *
     * @param passwords the hasher
     * @return this builder
     */
    public Builder<TUser> passwords(PasswordHasher passwords) {
      this.passwords = Objects.requireNonNull(passwords, "passwords");
      return this;
    }

    /**
     * Foreign password-hash verifiers for upgrade-on-login, tried in order for a user with no
     * native credential.
     *
     * @param legacyVerifiers the verifiers
     * @return this builder
     */
    public Builder<TUser> legacyVerifiers(List<LegacyPasswordVerifier> legacyVerifiers) {
      this.legacyVerifiers = List.copyOf(legacyVerifiers);
      return this;
    }

    /**
     * The least time a refused sign-in, every password reset, sign-in link and sign-in code
     * request, and every invalid sign-in code check takes. Defaults to 250 ms. Set it above your
     * slowest refusal. Zero turns the floor off; a negative value falls back to the default.
     *
     * @param floor the floor
     * @return this builder
     */
    public Builder<TUser> failedSignInFloor(Duration floor) {
      Objects.requireNonNull(floor, "floor");
      this.floor = floor.isNegative() ? DEFAULT_FAILED_SIGN_IN_FLOOR : floor;
      return this;
    }

    /**
     * Waits out the rest of the floor. Defaults to {@link Thread#sleep(Duration)}. Pass a fake in
     * tests; in production keep the default.
     *
     * @param sleeper the sleeper
     * @return this builder
     */
    public Builder<TUser> sleeper(Sleeper sleeper) {
      this.sleeper = Objects.requireNonNull(sleeper, "sleeper");
      return this;
    }

    /**
     * The canonical form of a sign-in identifier, applied after trimming. Without it the identifier
     * is only trimmed and the throttle window is keyed on its lower-cased form.
     *
     * @param normalizeIdentifier the normalizer
     * @return this builder
     */
    public Builder<TUser> normalizeIdentifier(UnaryOperator<String> normalizeIdentifier) {
      this.normalizeIdentifier = Objects.requireNonNull(normalizeIdentifier, "normalizeIdentifier");
      return this;
    }

    /**
     * Resolves sign-ins whose identifier matches no account. Its running time adds to a refusal's
     * work, so set the floor above its slowest refusal plus one password hash.
     *
     * @param resolver the resolver
     * @return this builder
     */
    public Builder<TUser> resolveUnknownIdentifier(UnknownIdentifierResolver<TUser> resolver) {
      this.resolveUnknownIdentifier = Objects.requireNonNull(resolver, "resolver");
      return this;
    }

    /**
     * Session revocation, called after a password reset commits, for session state the store's
     * transaction can't reach.
     *
     * @param sessions the session service
     * @return this builder
     */
    public Builder<TUser> sessions(RevocableSessionService sessions) {
      this.sessions = Objects.requireNonNull(sessions, "sessions");
      return this;
    }

    /**
     * Delivery transports for the emailed links and sign-in codes.
     *
     * @param delivery the hooks
     * @return this builder
     */
    public Builder<TUser> delivery(DeliveryHooks delivery) {
      this.delivery = Objects.requireNonNull(delivery, "delivery");
      return this;
    }

    /**
     * The origin (or origin and prefix) the action links are built on. Without it, hooks receive
     * only the raw token.
     *
     * @param baseUrl the base URL
     * @return this builder
     */
    public Builder<TUser> baseUrl(String baseUrl) {
      this.baseUrl = Objects.requireNonNull(baseUrl, "baseUrl");
      return this;
    }

    /**
     * The password-reset link lifetime. Defaults to one hour.
     *
     * @param ttl the lifetime
     * @return this builder
     */
    public Builder<TUser> passwordResetTtl(Duration ttl) {
      this.passwordResetTtl = positive(ttl);
      return this;
    }

    /**
     * The email-verification link lifetime. Defaults to 24 hours.
     *
     * @param ttl the lifetime
     * @return this builder
     */
    public Builder<TUser> emailVerificationTtl(Duration ttl) {
      this.emailVerificationTtl = positive(ttl);
      return this;
    }

    /**
     * The account-unlock link lifetime. Defaults to one hour.
     *
     * @param ttl the lifetime
     * @return this builder
     */
    public Builder<TUser> accountUnlockTtl(Duration ttl) {
      this.accountUnlockTtl = positive(ttl);
      return this;
    }

    /**
     * The sign-in link lifetime. Defaults to 15 minutes.
     *
     * @param ttl the lifetime
     * @return this builder
     */
    public Builder<TUser> signInLinkTtl(Duration ttl) {
      this.signInLinkTtl = positive(ttl);
      return this;
    }

    private static Duration positive(Duration ttl) {
      Objects.requireNonNull(ttl, "ttl");
      if (ttl.isNegative() || ttl.isZero()) {
        throw new IllegalArgumentException("ttl must be positive, got " + ttl);
      }
      return ttl;
    }

    /**
     * The one-time sign-in code service, built over the application's {@link OtpStore} with the
     * digits, lifetime, attempt budget and clock you want. Leave its own rate limiter unset: the
     * code flow's throttle is this service's {@code signInCode} limiter.
     *
     * @param otp the code service
     * @return this builder
     */
    public Builder<TUser> otp(EmailOtpService otp) {
      this.otp = Objects.requireNonNull(otp, "otp");
      return this;
    }

    /**
     * The password policy sign-up and reset enforce before hashing. Defaults to {@link
     * PasswordPolicy#defaults()} (8 to 256 characters). Sign-in is outside the policy by design.
     *
     * @param passwordPolicy the policy
     * @return this builder
     */
    public Builder<TUser> passwordPolicy(PasswordPolicy passwordPolicy) {
      this.passwordPolicy = Objects.requireNonNull(passwordPolicy, "passwordPolicy");
      return this;
    }

    /**
     * The default limiter for every flow. Without it the five mail flows still count in one
     * process-local {@link DefaultRateLimiter} (10 per address or user per 15 minutes), and sign-in
     * stays unthrottled.
     *
     * @param rateLimiter the limiter
     * @return this builder
     */
    public Builder<TUser> rateLimiter(RateLimiter rateLimiter) {
      this.rateLimiter = Objects.requireNonNull(rateLimiter, "rateLimiter");
      return this;
    }

    /**
     * Per-flow limiter overrides; unset entries fall back to {@link #rateLimiter}.
     *
     * @param rateLimiters the overrides
     * @return this builder
     */
    public Builder<TUser> rateLimiters(IdentityRateLimiters rateLimiters) {
      this.rateLimiters = Objects.requireNonNull(rateLimiters, "rateLimiters");
      return this;
    }

    /**
     * Failed-attempt account lockout for sign-in.
     *
     * @param lockout the lockout
     * @return this builder
     */
    public Builder<TUser> lockout(AccountLockout lockout) {
      this.lockout = Objects.requireNonNull(lockout, "lockout");
      return this;
    }

    /**
     * How the protections respond when tripped. Defaults to {@link ProtectionMode#ENFORCE}.
     *
     * @param protectionMode the mode
     * @return this builder
     */
    public Builder<TUser> protectionMode(ProtectionMode protectionMode) {
      this.protectionMode = Objects.requireNonNull(protectionMode, "protectionMode");
      return this;
    }

    /**
     * Receives an {@link IdentityEvent} after each flow outcome. A hook that throws is logged and
     * never changes the flow's answer.
     *
     * @param onEvent the hook
     * @return this builder
     */
    public Builder<TUser> onEvent(IdentityEventHook onEvent) {
      this.onEvent = Objects.requireNonNull(onEvent, "onEvent");
      return this;
    }

    /**
     * The clock for the default mail-flow rate limiter. Defaults to the system clock. The floor
     * never reads it.
     *
     * @param clock the clock
     * @return this builder
     */
    public Builder<TUser> clock(Clock clock) {
      this.clock = Objects.requireNonNull(clock, "clock");
      return this;
    }

    /**
     * Builds the service.
     *
     * @return the service
     */
    public IdentityService<TUser> build() {
      return new IdentityService<>(this);
    }
  }
}
