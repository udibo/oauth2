package com.udibo.oauth2.identity;

import com.udibo.oauth2.crypto.Crypto;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.security.Signature;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * Passkey registration, sign-in and management over application-owned stores. Every passkey is
 * discoverable, attestation is never requested, and user verification is preferred and reported
 * rather than required (unless {@link Builder#userVerification} says otherwise), so security keys
 * without a PIN still work as a second factor. Deciding what a verified passkey is worth, and
 * minting the session, are the application's job.
 *
 * <p>Build one with {@link #builder(PasskeyStore, PasskeyChallengeStore)}.
 */
public final class PasskeyService {
  /**
   * The RFC 8176 {@code amr} value for a passkey: proof of possession of a key. {@code hwk} and
   * {@code swk} would claim to know where the key lives, which an unattested passkey cannot show.
   */
  public static final String AMR = "pop";

  /** The default most passkeys one user may register. */
  public static final int DEFAULT_MAX_PASSKEYS_PER_USER = 25;

  /** The default ceremony lifetime. */
  public static final Duration DEFAULT_CHALLENGE_TTL = Duration.ofMinutes(5);

  private static final System.Logger LOG = System.getLogger("com.udibo.oauth2.identity");
  private static final int MAX_NAME_CODE_POINTS = 64;
  private static final int MAX_CREDENTIAL_ID_CHARS = 1366;
  private static final String DEFAULT_NAME = "Passkey";

  private final PasskeyStore store;
  private final PasskeyChallengeStore challenges;
  private final int maxPasskeys;
  private final Duration challengeTtl;
  private final List<PasskeyAlgorithm> algorithms;
  private final @Nullable RateLimiter rateLimiter;
  private final ProtectionMode protectionMode;
  private final @Nullable IdentityEventHook onEvent;
  private final Clock clock;
  private final PasskeyUserVerification userVerification;

  private PasskeyService(Builder builder) {
    this.store = builder.store;
    this.challenges = builder.challenges;
    this.maxPasskeys = builder.maxPasskeys;
    this.challengeTtl = builder.challengeTtl;
    this.algorithms = builder.algorithms;
    this.rateLimiter = builder.rateLimiter;
    this.protectionMode = builder.protectionMode;
    this.onEvent = builder.onEvent;
    this.clock = builder.clock;
    this.userVerification = builder.userVerification;
  }

  /**
   * Starts configuring a service: at most 25 passkeys per user, five-minute ceremonies, {@link
   * PasskeyAlgorithm#DEFAULTS}, no rate limiter.
   *
   * @param store where passkeys live
   * @param challenges where in-flight ceremony challenges live
   * @return the builder
   */
  public static Builder builder(PasskeyStore store, PasskeyChallengeStore challenges) {
    return new Builder(store, challenges);
  }

  /**
   * The most passkeys one user may register.
   *
   * @return the limit
   */
  public int maxPasskeysPerUser() {
    return maxPasskeys;
  }

  /**
   * Begins adding a passkey to a signed-in account, excluding the user's passkeys under this
   * relying party. Call it only after confirming it is really the account holder.
   *
   * @param relyingParty the relying party the passkey binds to
   * @param user the signed-in account the passkey is for
   * @return the ceremony: send {@code options().toJson()} to the browser and bind {@code
   *     ceremonyId()} to it (an HttpOnly cookie or server session)
   * @throws IdentityException {@code passkey_limit_reached} when the user holds the maximum
   * @throws InterruptedException when the thread is interrupted inside a store
   * @throws Exception when a store fails
   */
  public PasskeyCeremony<PasskeyRegistrationOptions> startRegistration(
      PasskeyRelyingParty relyingParty, PasskeyUser user) throws Exception {
    Objects.requireNonNull(relyingParty, "relyingParty");
    Objects.requireNonNull(user, "user");
    List<Passkey> existing = store.listPasskeys(user.id(), null);
    if (existing.size() >= maxPasskeys) {
      throw new IdentityException(
          IdentityErrorCode.PASSKEY_LIMIT_REACHED,
          "a user may register at most " + maxPasskeys + " passkeys");
    }
    String challenge = Crypto.randomToken(32);
    List<PasskeyCredentialDescriptor> exclude = new ArrayList<>();
    for (Passkey passkey : existing) {
      if (passkey.rpId().equals(relyingParty.id())) {
        exclude.add(PasskeyCredentialDescriptor.of(passkey));
      }
    }
    String displayName = user.displayName();
    PasskeyRegistrationOptions options =
        new PasskeyRegistrationOptions(
            challenge,
            relyingParty.id(),
            relyingParty.name(),
            Crypto.base64urlEncode(user.id().getBytes(StandardCharsets.UTF_8)),
            user.name(),
            displayName == null ? user.name() : displayName,
            algorithms,
            challengeTtl,
            exclude,
            userVerification);
    String ceremonyId =
        putChallenge(challenge, PasskeyCeremonyKind.REGISTRATION, relyingParty, user.id());
    return new PasskeyCeremony<>(ceremonyId, options);
  }

  /**
   * Verifies the browser's registration response and stores the new passkey, named {@code Passkey}.
   *
   * @param relyingParty the same relying party the ceremony started with
   * @param ceremonyId from {@link #startRegistration}
   * @param userId the signed-in account; must be the one the ceremony started for
   * @param response the browser's response
   * @return the stored passkey, or why it was refused
   * @throws InterruptedException when the thread is interrupted inside a store
   * @throws Exception when a store fails
   * @see #finishRegistration(PasskeyRelyingParty, String, String, PasskeyRegistrationResponse,
   *     String)
   */
  public PasskeyRegistration finishRegistration(
      PasskeyRelyingParty relyingParty,
      String ceremonyId,
      String userId,
      PasskeyRegistrationResponse response)
      throws Exception {
    return finishRegistration(relyingParty, ceremonyId, userId, response, null);
  }

  /**
   * Verifies the browser's registration response and stores the new passkey. The challenge is spent
   * whatever the outcome. An attestation statement the authenticator volunteers is ignored whatever
   * its format; the attestation object only has to be well-formed CBOR.
   *
   * @param relyingParty the same relying party the ceremony started with
   * @param ceremonyId from {@link #startRegistration}
   * @param userId the signed-in account; must be the one the ceremony started for
   * @param response the browser's response
   * @param name a label for the new passkey: trimmed, cut at 64 characters, and {@code Passkey}
   *     when empty or {@code null}
   * @return the stored passkey, or why it was refused
   * @throws InterruptedException when the thread is interrupted inside a store
   * @throws Exception when a store fails
   */
  public PasskeyRegistration finishRegistration(
      PasskeyRelyingParty relyingParty,
      String ceremonyId,
      String userId,
      PasskeyRegistrationResponse response,
      @Nullable String name)
      throws Exception {
    Objects.requireNonNull(relyingParty, "relyingParty");
    Objects.requireNonNull(ceremonyId, "ceremonyId");
    Objects.requireNonNull(userId, "userId");
    Objects.requireNonNull(response, "response");
    PasskeyChallenge challenge = takeChallenge(ceremonyId);
    if (challenge == null) {
      return registrationFailed(userId, PasskeyRegistrationFailureReason.EXPIRED_CHALLENGE);
    }
    if (challenge.ceremony() != PasskeyCeremonyKind.REGISTRATION
        || !challenge.rpId().equals(relyingParty.id())
        || !userId.equals(challenge.userId())) {
      return registrationFailed(userId, PasskeyRegistrationFailureReason.INVALID);
    }
    WebAuthn.VerifiedRegistration verified;
    try {
      verified =
          WebAuthn.verifyRegistration(
              new WebAuthn.RegistrationInput(
                  response.id(),
                  response.rawId(),
                  response.type(),
                  response.clientDataJson(),
                  response.attestationObject(),
                  response.transports()),
              expected(relyingParty, challenge.challenge()),
              algorithms);
    } catch (WebAuthn.Invalid e) {
      return registrationFailed(userId, PasskeyRegistrationFailureReason.INVALID);
    }
    if (userVerification == PasskeyUserVerification.REQUIRED && !verified.userVerified()) {
      return registrationFailed(userId, PasskeyRegistrationFailureReason.INVALID);
    }
    Passkey passkey =
        Passkey.builder(
                verified.credentialId(),
                userId,
                relyingParty.id(),
                verified.publicKey(),
                clock.instant())
            .signCount(verified.signCount())
            .transports(verified.transports())
            .aaguid(verified.aaguid())
            .multiDevice(verified.multiDevice())
            .backedUp(verified.backedUp())
            .name(normalizeName(name))
            .build();
    PasskeyAddResult added = store.addPasskey(passkey, maxPasskeys);
    switch (added) {
      case ADDED -> {}
      case DUPLICATE -> {
        return registrationFailed(userId, PasskeyRegistrationFailureReason.DUPLICATE);
      }
      case LIMIT_REACHED -> {
        return registrationFailed(userId, PasskeyRegistrationFailureReason.LIMIT_REACHED);
      }
    }
    emit(
        new IdentityEvent.PasskeyRegistered(userId, passkey.credentialId(), passkey.multiDevice()));
    return new PasskeyRegistration.Registered(passkey, verified.userVerified());
  }

  /**
   * Begins a passkey sign-in with no identified user: the browser offers every passkey it holds for
   * this relying party, which cannot reveal whether an account exists.
   *
   * @param relyingParty the relying party to authenticate against
   * @return the ceremony
   * @throws InterruptedException when the thread is interrupted inside a store
   * @throws Exception when a store fails
   */
  public PasskeyCeremony<PasskeyAuthenticationOptions> startAuthentication(
      PasskeyRelyingParty relyingParty) throws Exception {
    return startAuthentication(relyingParty, null);
  }

  /**
   * Begins a passkey sign-in. With {@code userId} (a second factor, a re-authentication) only that
   * user's passkeys are allowed; without it the browser offers every passkey it holds for this
   * relying party.
   *
   * @param relyingParty the relying party to authenticate against
   * @param userId the already-identified user, or {@code null} for passkey sign-in
   * @return the ceremony
   * @throws IdentityException {@code passkey_not_registered} when {@code userId} has no passkey
   *     under this relying party
   * @throws InterruptedException when the thread is interrupted inside a store
   * @throws Exception when a store fails
   */
  public PasskeyCeremony<PasskeyAuthenticationOptions> startAuthentication(
      PasskeyRelyingParty relyingParty, @Nullable String userId) throws Exception {
    Objects.requireNonNull(relyingParty, "relyingParty");
    List<PasskeyCredentialDescriptor> allow = null;
    if (userId != null) {
      List<Passkey> passkeys = store.listPasskeys(userId, relyingParty.id());
      if (passkeys.isEmpty()) {
        throw new IdentityException(
            IdentityErrorCode.PASSKEY_NOT_REGISTERED,
            "the user has no passkey for this relying party");
      }
      allow = new ArrayList<>();
      for (Passkey passkey : passkeys) {
        allow.add(PasskeyCredentialDescriptor.of(passkey));
      }
    }
    String challenge = Crypto.randomToken(32);
    PasskeyAuthenticationOptions options =
        new PasskeyAuthenticationOptions(
            relyingParty.id(), challenge, allow, challengeTtl, userVerification);
    String ceremonyId =
        putChallenge(challenge, PasskeyCeremonyKind.AUTHENTICATION, relyingParty, userId);
    return new PasskeyCeremony<>(ceremonyId, options);
  }

  /**
   * Verifies a passkey sign-in response with no identified user and no rate-limit key.
   *
   * @param relyingParty the same relying party the ceremony started with
   * @param ceremonyId from {@link #startAuthentication}
   * @param response the browser's response
   * @return the verified passkey, or why it was refused
   * @throws IdentityException {@code rate_limited} when enforcing a hit limit
   * @throws InterruptedException when the thread is interrupted inside a store
   * @throws Exception when a store fails
   */
  public PasskeyVerification finishAuthentication(
      PasskeyRelyingParty relyingParty, String ceremonyId, PasskeyAuthenticationResponse response)
      throws Exception {
    return finishAuthentication(
        relyingParty, ceremonyId, response, FinishPasskeyAuthentication.NONE);
  }

  /**
   * Verifies a sign-in response. The challenge is spent whatever the outcome; on success the
   * passkey's sign count and last-used time are recorded and the rate-limit window resets. This
   * never starts a session: apply your account checks and MFA policy to the user first.
   *
   * @param relyingParty the same relying party the ceremony started with
   * @param ceremonyId from {@link #startAuthentication}
   * @param response the browser's response
   * @param options the identified user and rate-limit key
   * @return the verified passkey, or why it was refused
   * @throws IdentityException {@code rate_limited} when enforcing a hit limit
   * @throws InterruptedException when the thread is interrupted inside a store
   * @throws Exception when a store fails
   */
  public PasskeyVerification finishAuthentication(
      PasskeyRelyingParty relyingParty,
      String ceremonyId,
      PasskeyAuthenticationResponse response,
      FinishPasskeyAuthentication options)
      throws Exception {
    Objects.requireNonNull(relyingParty, "relyingParty");
    Objects.requireNonNull(ceremonyId, "ceremonyId");
    Objects.requireNonNull(response, "response");
    Objects.requireNonNull(options, "options");
    PasskeyChallenge challenge = takeChallenge(ceremonyId);
    String credentialId = credentialIdOf(response.id());
    String expectedUserId = options.userId();
    String boundUserId = challenge == null ? null : challenge.userId();
    String throttledUserId = expectedUserId != null ? expectedUserId : boundUserId;
    String rateKey = null;
    if (throttledUserId != null) {
      rateKey = "passkey:verify:" + throttledUserId;
    } else if (options.rateLimitKey() != null) {
      rateKey = "passkey:verify:anonymous:" + options.rateLimitKey();
    }
    if (rateKey != null) {
      String user = throttledUserId;
      RateLimits.enforce(
          rateLimiter,
          rateKey,
          "too many passkey attempts",
          protectionMode,
          (retryAfter, enforced) ->
              new IdentityEvent.PasskeyVerifyRateLimited(user, credentialId, retryAfter, enforced),
          onEvent,
          "passkeys");
    }
    if (challenge == null) {
      return verifyFailed(
          PasskeyVerifyFailureReason.EXPIRED_CHALLENGE, credentialId, expectedUserId);
    }
    if (challenge.ceremony() != PasskeyCeremonyKind.AUTHENTICATION
        || !challenge.rpId().equals(relyingParty.id())
        || (expectedUserId != null && !expectedUserId.equals(boundUserId))) {
      return verifyFailed(PasskeyVerifyFailureReason.INVALID, credentialId, throttledUserId);
    }
    Optional<Passkey> found =
        credentialId == null ? Optional.empty() : store.findPasskey(credentialId);
    if (found.isEmpty() || !found.get().rpId().equals(relyingParty.id())) {
      return verifyFailed(PasskeyVerifyFailureReason.UNKNOWN_PASSKEY, credentialId, boundUserId);
    }
    Passkey passkey = found.get();
    if ((boundUserId != null && !passkey.userId().equals(boundUserId))
        || !userHandleMatches(response.userHandle(), passkey.userId())) {
      String named = boundUserId != null ? boundUserId : passkey.userId();
      return verifyFailed(PasskeyVerifyFailureReason.INVALID, credentialId, named);
    }
    WebAuthn.VerifiedAssertion verified;
    try {
      verified =
          WebAuthn.verifyAssertion(
              new WebAuthn.AssertionInput(
                  response.id(),
                  response.rawId(),
                  response.type(),
                  response.clientDataJson(),
                  response.authenticatorData(),
                  response.signature()),
              expected(relyingParty, challenge.challenge()),
              passkey.publicKey());
    } catch (WebAuthn.Invalid e) {
      return verifyFailed(PasskeyVerifyFailureReason.INVALID, credentialId, passkey.userId());
    }
    if ((userVerification == PasskeyUserVerification.REQUIRED && !verified.userVerified())
        || verified.multiDevice() != passkey.multiDevice()) {
      return verifyFailed(PasskeyVerifyFailureReason.INVALID, credentialId, passkey.userId());
    }
    if ((verified.signCount() > 0 || passkey.signCount() > 0)
        && verified.signCount() <= passkey.signCount()) {
      return verifyFailed(PasskeyVerifyFailureReason.SIGN_COUNT, credentialId, passkey.userId());
    }
    Instant usedAt = clock.instant();
    boolean recorded =
        store.recordUse(
            passkey.credentialId(),
            new PasskeyUse(passkey.signCount(), verified.signCount(), verified.backedUp(), usedAt));
    if (!recorded) {
      return verifyFailed(PasskeyVerifyFailureReason.REPLAYED, credentialId, passkey.userId());
    }
    if (rateKey != null) {
      resetThrottle(rateKey);
    }
    emit(
        new IdentityEvent.PasskeyVerifySucceeded(
            passkey.userId(), passkey.credentialId(), verified.userVerified()));
    Passkey used =
        passkey.toBuilder()
            .signCount(verified.signCount())
            .backedUp(verified.backedUp())
            .lastUsedAt(usedAt)
            .build();
    return new PasskeyVerification.Verified(passkey.userId(), used, verified.userVerified());
  }

  /**
   * The user's passkeys, oldest first.
   *
   * @param userId the account
   * @param rpId only passkeys under this RP ID, or {@code null} for all
   * @return the passkeys
   * @throws InterruptedException when the thread is interrupted inside the store
   * @throws Exception when the store fails
   */
  public List<Passkey> listPasskeys(String userId, @Nullable String rpId) throws Exception {
    return store.listPasskeys(Objects.requireNonNull(userId, "userId"), rpId);
  }

  /**
   * Renames one of the user's passkeys: trimmed, cut at 64 characters, and {@code Passkey} when
   * empty.
   *
   * @param userId the account
   * @param credentialId the passkey
   * @param name the new label
   * @return {@code false} when the passkey is not theirs
   * @throws InterruptedException when the thread is interrupted inside the store
   * @throws Exception when the store fails
   */
  public boolean renamePasskey(String userId, String credentialId, String name) throws Exception {
    Objects.requireNonNull(userId, "userId");
    Objects.requireNonNull(credentialId, "credentialId");
    Objects.requireNonNull(name, "name");
    boolean renamed = store.renamePasskey(userId, credentialId, normalizeName(name));
    if (renamed) {
      emit(new IdentityEvent.PasskeyRenamed(userId, credentialId));
    }
    return renamed;
  }

  /**
   * Removes one of the user's passkeys. Gate the route behind a fresh confirmation, and refuse it
   * yourself when it would leave the account with no way to sign in.
   *
   * @param userId the account
   * @param credentialId the passkey
   * @return {@code false} when the passkey is not theirs
   * @throws InterruptedException when the thread is interrupted inside the store
   * @throws Exception when the store fails
   */
  public boolean removePasskey(String userId, String credentialId) throws Exception {
    Objects.requireNonNull(userId, "userId");
    Objects.requireNonNull(credentialId, "credentialId");
    boolean removed = store.removePasskey(userId, credentialId);
    if (removed) {
      emit(new IdentityEvent.PasskeyRemoved(userId, credentialId));
    }
    return removed;
  }

  private static WebAuthn.Expected expected(PasskeyRelyingParty relyingParty, String challenge) {
    return new WebAuthn.Expected(
        challenge, relyingParty.allowedOrigins(), relyingParty.topOrigins(), relyingParty.id());
  }

  private String putChallenge(
      String challenge,
      PasskeyCeremonyKind ceremony,
      PasskeyRelyingParty relyingParty,
      @Nullable String userId)
      throws Exception {
    String ceremonyId = Crypto.randomToken(32);
    Instant expiresAt = Instants.plus(clock.instant(), challengeTtl);
    challenges.put(
        ceremonyId,
        new PasskeyChallenge(challenge, ceremony, relyingParty.id(), userId, expiresAt));
    return ceremonyId;
  }

  private @Nullable PasskeyChallenge takeChallenge(String ceremonyId) throws Exception {
    if (ceremonyId.isEmpty()) {
      return null;
    }
    Optional<PasskeyChallenge> challenge = challenges.take(ceremonyId);
    if (challenge.isEmpty() || !challenge.get().expiresAt().isAfter(clock.instant())) {
      return null;
    }
    return challenge.get();
  }

  private PasskeyRegistration registrationFailed(
      String userId, PasskeyRegistrationFailureReason reason) throws InterruptedException {
    emit(new IdentityEvent.PasskeyRegistrationFailed(userId, reason));
    return new PasskeyRegistration.Failed(reason);
  }

  private PasskeyVerification verifyFailed(
      PasskeyVerifyFailureReason reason, @Nullable String credentialId, @Nullable String userId)
      throws InterruptedException {
    emit(new IdentityEvent.PasskeyVerifyFailed(reason, userId, credentialId));
    return new PasskeyVerification.Failed(reason);
  }

  private void resetThrottle(String key) throws InterruptedException {
    RateLimiter limiter = rateLimiter;
    if (limiter == null) {
      return;
    }
    try {
      limiter.reset(key);
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      LOG.log(
          System.Logger.Level.ERROR,
          "passkey rate-limit reset failed; the window stays filled until it lapses: {0}",
          e.getClass().getName());
    }
  }

  private void emit(IdentityEvent event) throws InterruptedException {
    IdentityEvents.dispatch(onEvent, "passkeys", event);
  }

  /** Trimmed, cut at 64 code points, and {@code Passkey} when empty. */
  static String normalizeName(@Nullable String name) {
    String trimmed = Identifiers.trim(name == null ? "" : name);
    if (trimmed.codePointCount(0, trimmed.length()) > MAX_NAME_CODE_POINTS) {
      trimmed = trimmed.substring(0, trimmed.offsetByCodePoints(0, MAX_NAME_CODE_POINTS));
    }
    return trimmed.isEmpty() ? DEFAULT_NAME : trimmed;
  }

  /** The credential id when it is short canonical base64url; anything else is never looked up. */
  static @Nullable String credentialIdOf(String id) {
    if (id.isEmpty() || id.length() > MAX_CREDENTIAL_ID_CHARS) {
      return null;
    }
    for (int i = 0; i < id.length(); i++) {
      char c = id.charAt(i);
      boolean ok =
          (c >= 'A' && c <= 'Z')
              || (c >= 'a' && c <= 'z')
              || (c >= '0' && c <= '9')
              || c == '-'
              || c == '_';
      if (!ok) {
        return null;
      }
    }
    return WebAuthn.isCanonicalBase64url(id) ? id : null;
  }

  static boolean userHandleMatches(
      PasskeyAuthenticationResponse.UserHandle userHandle, String userId) {
    return switch (userHandle) {
      case PasskeyAuthenticationResponse.UserHandle.Absent a -> true;
      case PasskeyAuthenticationResponse.UserHandle.JsonNull n -> false;
      case PasskeyAuthenticationResponse.UserHandle.Present p ->
          p.value().isEmpty()
              || p.value().equals(Crypto.base64urlEncode(userId.getBytes(StandardCharsets.UTF_8)));
    };
  }

  /** Configures a {@link PasskeyService}. */
  public static final class Builder {
    private final PasskeyStore store;
    private final PasskeyChallengeStore challenges;
    private int maxPasskeys = DEFAULT_MAX_PASSKEYS_PER_USER;
    private Duration challengeTtl = DEFAULT_CHALLENGE_TTL;
    private List<PasskeyAlgorithm> algorithms = PasskeyAlgorithm.DEFAULTS;
    private @Nullable RateLimiter rateLimiter;
    private ProtectionMode protectionMode = ProtectionMode.ENFORCE;
    private @Nullable IdentityEventHook onEvent;
    private Clock clock = Clock.systemUTC();
    private PasskeyUserVerification userVerification = PasskeyUserVerification.PREFERRED;

    private Builder(PasskeyStore store, PasskeyChallengeStore challenges) {
      this.store = Objects.requireNonNull(store, "store");
      this.challenges = Objects.requireNonNull(challenges, "challenges");
    }

    /**
     * Sets the most passkeys one user may register (default 25).
     *
     * @param max the limit, positive
     * @return this builder
     */
    public Builder maxPasskeysPerUser(int max) {
      if (max <= 0) {
        throw new IllegalArgumentException("maxPasskeysPerUser must be a positive integer");
      }
      this.maxPasskeys = max;
      return this;
    }

    /**
     * Sets how long a ceremony stays open (default five minutes); also the timeout sent to the
     * browser.
     *
     * @param challengeTtl the lifetime, positive and at least a millisecond
     * @return this builder
     */
    public Builder challengeTtl(Duration challengeTtl) {
      Objects.requireNonNull(challengeTtl, "challengeTtl");
      if (challengeTtl.toMillis() <= 0) {
        throw new IllegalArgumentException("challengeTtl must be at least one millisecond");
      }
      this.challengeTtl = challengeTtl;
      return this;
    }

    /**
     * Sets the algorithms a new passkey may use, most preferred first (default {@link
     * PasskeyAlgorithm#DEFAULTS}). They are sent as {@code pubKeyCredParams}; a registration made
     * with any other is refused. Passkeys already stored keep signing in whatever their algorithm,
     * so changing the list never locks anyone out. The ML-DSA algorithms need a JDK that implements
     * ML-DSA (JDK 24 or later); stored ML-DSA passkeys also need it to sign in.
     *
     * @param algorithms the algorithms, not empty, none repeated
     * @return this builder
     * @throws IllegalArgumentException when the list is empty, repeats an algorithm, or names
     *     ML-DSA on a JDK without it
     */
    public Builder algorithms(List<PasskeyAlgorithm> algorithms) {
      List<PasskeyAlgorithm> copy = List.copyOf(algorithms);
      if (copy.isEmpty()) {
        throw new IllegalArgumentException("algorithms must list at least one passkey algorithm");
      }
      Set<PasskeyAlgorithm> seen = EnumSet.noneOf(PasskeyAlgorithm.class);
      for (PasskeyAlgorithm algorithm : copy) {
        if (!seen.add(algorithm)) {
          throw new IllegalArgumentException(
              "passkey algorithm listed twice: " + algorithm.value());
        }
        if (isMlDsa(algorithm) && !mlDsaAvailable()) {
          throw new IllegalArgumentException(
              "passkey algorithm "
                  + algorithm.value()
                  + " needs a JDK that implements ML-DSA, such as JDK 24 or later");
        }
      }
      this.algorithms = copy;
      return this;
    }

    /**
     * Throttles {@link PasskeyService#finishAuthentication}: per user for a ceremony bound to one,
     * and per the caller's rate-limit key for passkey sign-in (unthrottled here without one: put
     * your own per-IP limit in front). Every finish counts, including one naming no live ceremony.
     * No limiter by default.
     *
     * @param rateLimiter the limiter, or {@code null} for none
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
     * Receives {@code passkey.*} events.
     *
     * @param onEvent the hook, or {@code null} for none
     * @return this builder
     */
    public Builder onEvent(@Nullable IdentityEventHook onEvent) {
      this.onEvent = onEvent;
      return this;
    }

    /**
     * Sets the time source for ceremony expiry and passkey timestamps (default the system clock).
     *
     * @param clock the clock
     * @return this builder
     */
    public Builder clock(Clock clock) {
      this.clock = Objects.requireNonNull(clock, "clock");
      return this;
    }

    /**
     * Sets whether registration and sign-in require user verification (default {@link
     * PasskeyUserVerification#PREFERRED}).
     *
     * @param userVerification the requirement
     * @return this builder
     */
    public Builder userVerification(PasskeyUserVerification userVerification) {
      this.userVerification = Objects.requireNonNull(userVerification, "userVerification");
      return this;
    }

    /**
     * Builds the service.
     *
     * @return the service
     */
    public PasskeyService build() {
      return new PasskeyService(this);
    }

    private static boolean isMlDsa(PasskeyAlgorithm algorithm) {
      return switch (algorithm) {
        case ML_DSA_44, ML_DSA_65, ML_DSA_87 -> true;
        case EDDSA, ES256, RS256 -> false;
      };
    }

    private static boolean mlDsaAvailable() {
      try {
        Signature.getInstance("ML-DSA");
        return true;
      } catch (NoSuchAlgorithmException e) {
        return false;
      }
    }
  }
}
