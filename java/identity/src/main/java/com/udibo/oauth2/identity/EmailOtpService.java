package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.crypto.Crypto;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import org.jspecify.annotations.Nullable;

/**
 * Issues and verifies short-lived numeric one-time codes over an app-owned {@link OtpStore}: the
 * "email me a code" half of passwordless sign-in, and a reusable step-up factor. One instance can
 * serve several purposes (sign-in, step-up, verification).
 *
 * <p>A short code is guessable online, so every code carries an attempt budget: each verification
 * attempt is counted and the code ends ({@link VerifyOtpResult#LOCKED}) when the budget is spent.
 * Codes are stored as SHA-256 hashes bound to the email and purpose, compared in constant time; the
 * raw code exists only in the {@link OtpDelivery}.
 */
public final class EmailOtpService {
  /** Code length in digits by default. */
  public static final int DEFAULT_DIGITS = 6;

  /** Code lifetime by default. */
  public static final Duration DEFAULT_TTL = Duration.ofMinutes(10);

  /** Attempt budget by default. */
  public static final int DEFAULT_MAX_ATTEMPTS = 5;

  private static final SecureRandom RANDOM = new SecureRandom();
  // UUIDv4 always has version and variant bits, so the nil UUID cannot identify a real code.
  private static final String DUMMY_ATTEMPT_ID = "00000000-0000-0000-0000-000000000000";

  private final OtpStore store;
  private final int digits;
  private final Duration ttl;
  private final int maxAttempts;
  private final @Nullable RateLimiter rateLimiter;
  private final ProtectionMode protectionMode;
  private final Clock clock;

  private EmailOtpService(Builder builder) {
    this.store = builder.store;
    this.digits = builder.digits;
    this.ttl = builder.ttl;
    this.maxAttempts = builder.maxAttempts;
    this.rateLimiter = builder.rateLimiter;
    this.protectionMode = builder.protectionMode;
    this.clock = builder.clock;
  }

  /**
   * Starts a service over a store.
   *
   * @param store app-owned code storage
   * @return a builder
   */
  public static Builder builder(OtpStore store) {
    return new Builder(store);
  }

  /**
   * The rate-limit key a code request is throttled under: {@code otp:<purpose>:<folded email>}.
   * Casing variants of one mailbox share a window.
   *
   * @param purpose the purpose
   * @param email the address
   * @return the key
   */
  public static String rateKey(String purpose, String email) {
    return "otp:" + purpose + ":" + Identifiers.foldEmail(email);
  }

  /**
   * Mints a code for {@code (email, purpose)}: invalidates any earlier active code, stores the new
   * code's hash and hands the raw code to {@code delivery}. Nothing is stored or delivered when a
   * configured limiter refuses the request under enforcement.
   *
   * <p>A throw from {@code delivery} propagates and the stored code stays active. Catch it and call
   * {@link #invalidateCode} with the code id you were handed if a live, unsent code matters.
   *
   * @param email the address; case-folded, so casing need not match later
   * @param purpose what the code authorizes
   * @param delivery sends the raw code
   * @return when the code expires and its record id
   * @throws IdentityException {@code rate_limited} when the limiter refuses the request
   * @throws Exception when the store or the delivery fails
   */
  public RequestedOtp request(String email, String purpose, OtpDelivery delivery) throws Exception {
    return request(email, purpose, null, delivery);
  }

  /**
   * Mints a code bound to an immutable account subject.
   *
   * @param email the address
   * @param purpose what the code authorizes
   * @param subject the account id, or null for a purpose-generic code
   * @param delivery sends the raw code
   * @return when the code expires and its record id
   * @throws Exception when the store or delivery fails
   */
  public RequestedOtp request(
      String email, String purpose, @Nullable String subject, OtpDelivery delivery)
      throws Exception {
    Objects.requireNonNull(purpose, "purpose");
    Objects.requireNonNull(delivery, "delivery");
    String folded = Identifiers.foldEmail(email);
    RateLimits.enforce(
        rateLimiter, rateKey(purpose, folded), "too many code requests", protectionMode);
    store.invalidate(folded, purpose);
    String code = generateNumericCode(digits);
    Instant now = clock.instant();
    Instant expiresAt = now.plus(ttl);
    String id = UUID.randomUUID().toString();
    store.create(
        new OtpRecord(
            id,
            folded,
            purpose,
            Secret.of(hash(folded, purpose, code)),
            expiresAt,
            0,
            maxAttempts,
            now,
            subject));
    delivery.deliver(Secret.of(code), expiresAt, id);
    return new RequestedOtp(expiresAt, id);
  }

  /**
   * Drops every active code for {@code (email, purpose)}, for an abandoned flow or an address that
   * no longer belongs to the account. Not for a failed send, which could drop a newer code a retry
   * already delivered: use {@link #invalidateCode} there.
   *
   * @param email the address
   * @param purpose the purpose
   * @throws Exception when the store fails
   */
  public void invalidate(String email, String purpose) throws Exception {
    store.invalidate(Identifiers.foldEmail(email), purpose);
  }

  /**
   * Drops exactly the code with this id. A code another request has since delivered survives. A
   * no-op for an unknown id.
   *
   * @param id the code id handed to the delivery, or {@link RequestedOtp#id()}
   * @throws Exception when the store fails
   */
  public void invalidateCode(String id) throws Exception {
    store.invalidateById(id);
  }

  /**
   * Checks a submitted code against the active record for {@code (email, purpose)}. A missing
   * record reserves an attempt on a sentinel unknown id, equalizing persistence work without
   * touching a real budget. A live attempt is reserved through the store's atomic count before the
   * compare, so at most {@code maxAttempts} guesses ever reach it. Spending the budget ends the
   * code; success consumes it and, through {@link OtpStore#consume}, retires any older code for the
   * pair.
   *
   * @param email the address; any casing matches
   * @param purpose the purpose the code was issued for
   * @param code the submitted code; whitespace is ignored
   * @return the outcome
   * @throws Exception when the store fails
   */
  public VerifyOtpResult verify(String email, String purpose, Secret code) throws Exception {
    return verify(email, purpose, null, code);
  }

  /**
   * Checks a code only for the immutable account subject selected by the caller.
   *
   * @param email the address
   * @param purpose the purpose
   * @param subject the expected account id, or null for a purpose-generic code
   * @param code the submitted code
   * @return the outcome
   * @throws Exception when the store fails
   */
  public VerifyOtpResult verify(String email, String purpose, @Nullable String subject, Secret code)
      throws Exception {
    Objects.requireNonNull(purpose, "purpose");
    String folded = Identifiers.foldEmail(email);
    String submitted = hash(folded, purpose, stripWhitespace(code.expose()));
    Optional<OtpRecord> found = store.findActive(folded, purpose);
    if (found.isEmpty() || !Objects.equals(found.get().subject(), subject)) {
      store.recordAttempt(DUMMY_ATTEMPT_ID);
      Crypto.timingSafeEqual(submitted, submitted);
      return VerifyOtpResult.INVALID;
    }
    OtpRecord record = found.get();
    if (!record.expiresAt().isAfter(clock.instant())) {
      return VerifyOtpResult.EXPIRED;
    }
    int attempts = store.recordAttempt(record.id());
    if (attempts > record.maxAttempts()) {
      store.invalidate(folded, purpose);
      return VerifyOtpResult.LOCKED;
    }
    if (Crypto.timingSafeEqual(record.codeHash().expose(), submitted)) {
      return store.consume(record.id()) ? VerifyOtpResult.SUCCESS : VerifyOtpResult.INVALID;
    }
    if (attempts == record.maxAttempts()) {
      store.invalidate(folded, purpose);
      return VerifyOtpResult.LOCKED;
    }
    return VerifyOtpResult.INVALID;
  }

  @Override
  public String toString() {
    return "EmailOtpService[digits="
        + digits
        + ", ttl="
        + ttl
        + ", maxAttempts="
        + maxAttempts
        + ", protectionMode="
        + protectionMode
        + "]";
  }

  static String generateNumericCode(int digits) {
    StringBuilder code = new StringBuilder(digits);
    byte[] bytes = new byte[digits * 2];
    while (code.length() < digits) {
      RANDOM.nextBytes(bytes);
      for (byte b : bytes) {
        int value = b & 0xff;
        if (value < 250 && code.length() < digits) {
          code.append((char) ('0' + value % 10));
        }
      }
    }
    return code.toString();
  }

  static String hash(String email, String purpose, String code) {
    return Crypto.sha256Hex(purpose + "\n" + email + "\n" + code);
  }

  private static String stripWhitespace(String code) {
    StringBuilder out = new StringBuilder(code.length());
    code.codePoints().filter(cp -> !Identifiers.isTextWhitespace(cp)).forEach(out::appendCodePoint);
    return out.toString();
  }

  /** Configures an {@link EmailOtpService}. */
  public static final class Builder {
    private final OtpStore store;
    private int digits = DEFAULT_DIGITS;
    private Duration ttl = DEFAULT_TTL;
    private int maxAttempts = DEFAULT_MAX_ATTEMPTS;
    private @Nullable RateLimiter rateLimiter;
    private ProtectionMode protectionMode = ProtectionMode.ENFORCE;
    private Clock clock = Clock.systemUTC();

    private Builder(OtpStore store) {
      this.store = Objects.requireNonNull(store, "store");
    }

    /**
     * Sets the code length (default 6).
     *
     * @param digits the length, at least 1
     * @return this builder
     */
    public Builder digits(int digits) {
      if (digits < 1) {
        throw new IllegalArgumentException("digits must be a positive integer");
      }
      this.digits = digits;
      return this;
    }

    /**
     * Sets the code lifetime (default 10 minutes).
     *
     * @param ttl the lifetime, positive
     * @return this builder
     */
    public Builder ttl(Duration ttl) {
      if (ttl.isNegative() || ttl.isZero()) {
        throw new IllegalArgumentException("ttl must be positive, got " + ttl);
      }
      this.ttl = ttl;
      return this;
    }

    /**
     * Sets the attempt budget (default 5).
     *
     * @param maxAttempts the budget, at least 1
     * @return this builder
     */
    public Builder maxAttempts(int maxAttempts) {
      if (maxAttempts < 1) {
        throw new IllegalArgumentException("maxAttempts must be at least 1");
      }
      this.maxAttempts = maxAttempts;
      return this;
    }

    /**
     * Throttles {@link #request} per {@code (purpose, email)} under {@link #rateKey}. For direct
     * use of this service: {@code IdentityService} throttles its sign-in-code flow itself.
     *
     * @param rateLimiter the limiter, or {@code null} for none (the default)
     * @return this builder
     */
    public Builder rateLimiter(@Nullable RateLimiter rateLimiter) {
      this.rateLimiter = rateLimiter;
      return this;
    }

    /**
     * Sets whether a rate-limited request is refused (default {@link ProtectionMode#ENFORCE}).
     *
     * @param protectionMode the mode
     * @return this builder
     */
    public Builder protectionMode(ProtectionMode protectionMode) {
      this.protectionMode = Objects.requireNonNull(protectionMode, "protectionMode");
      return this;
    }

    /**
     * Sets the clock (default the system clock).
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
    public EmailOtpService build() {
      return new EmailOtpService(this);
    }
  }
}
