package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.identity.EmailOtpService;
import com.udibo.oauth2.identity.OtpRecord;
import com.udibo.oauth2.identity.OtpStore;
import com.udibo.oauth2.identity.VerifyOtpResult;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The {@code otp-store} contract suite ({@code conformance/contracts/otp-store.yaml}). Implement it
 * in a test class whose {@link #newStore()} returns a fresh, empty store.
 *
 * <p>Record ids, known and unknown, are UUIDs, the ids {@link EmailOtpService} issues. The
 * concurrency cases need each overlapping {@code recordAttempt} to see its own count and one winner
 * among racing {@code consume} calls. The {@code consume} cases need a successful claim to retire
 * every older active code for the pair and to leave newer codes, other pairs and, when the claim
 * fails, everything else active. Override {@link #oneActiveCode()} for a store that keeps one code
 * per pair.
 */
public interface OtpStoreContract {
  /** The address most cases use. */
  String EMAIL = "user@example.com";

  /** A second address. */
  String OTHER_EMAIL = "other@example.com";

  /** A third address. */
  String THIRD_EMAIL = "third@example.com";

  /** The purpose most cases use. */
  String PURPOSE = "signin";

  /** A second purpose. */
  String OTHER_PURPOSE = "step-up";

  /** A third purpose. */
  String THIRD_PURPOSE = "email-change";

  /** Callers in the consume race. */
  int CONCURRENT_CALLERS = 8;

  /**
   * A fresh, empty store for one test.
   *
   * @return the store under test
   * @throws Exception when it cannot be built
   */
  OtpStore newStore() throws Exception;

  /**
   * The clock the fixtures are stamped from. The system clock by default.
   *
   * @return the clock
   */
  default Clock clock() {
    return Clock.systemUTC();
  }

  /**
   * Whether the store keeps at most one active code per {@code (email, purpose)}, with {@code
   * create} replacing the pair's code (such as an upsert on a unique index). Such a store conforms:
   * the suite then needs {@code create} to replace the code and skips the cases that need two codes
   * active at once. {@code false} by default.
   *
   * @return whether the store keeps one code per pair
   */
  default boolean oneActiveCode() {
    return false;
  }

  private OtpRecord record() {
    return record(EMAIL, PURPOSE, clock().instant(), "hash", 5);
  }

  private OtpRecord record(Instant createdAt) {
    return record(EMAIL, PURPOSE, createdAt, "hash", 5);
  }

  private OtpRecord record(String email, String purpose, Instant createdAt) {
    return record(email, purpose, createdAt, "hash", 5);
  }

  private OtpRecord record(
      String email, String purpose, Instant createdAt, String codeHash, int maxAttempts) {
    return new OtpRecord(
        UUID.randomUUID().toString(),
        email,
        purpose,
        Secret.of(codeHash),
        clock().instant().plus(Duration.ofMinutes(10)),
        0,
        maxAttempts,
        createdAt);
  }

  private static @Nullable String activeId(OtpStore store, String email, String purpose)
      throws Exception {
    return store.findActive(email, purpose).map(OtpRecord::id).orElse(null);
  }

  /**
   * Returns nothing when the pair has no code.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "create / findActive: returns null when the pair has no code"
          + " [contract:otp-store/create-findactive/returns-null-pair-has-no]")
  default void findActiveReturnsNullPairHasNo() throws Exception {
    OtpStore store = newStore();
    assertTrue(store.findActive(EMAIL, PURPOSE).isEmpty());
  }

  /**
   * Round-trips every field of a created record.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "create / findActive: round-trips every field of a created record"
          + " [contract:otp-store/create-findactive/round-trips-every-field-created]")
  default void findActiveRoundTripsEveryFieldCreated() throws Exception {
    OtpStore store = newStore();
    OtpRecord created = record(EMAIL, PURPOSE, clock().instant(), "hash-1", 3);
    store.create(created);
    Optional<OtpRecord> found = store.findActive(EMAIL, PURPOSE);
    assertTrue(found.isPresent(), "a created record must be findable");
    OtpRecord got = found.get();
    assertEquals(created.id(), got.id());
    assertEquals(created.email(), got.email());
    assertEquals(created.purpose(), got.purpose());
    assertTrue(created.codeHash().matches(got.codeHash()), "codeHash must round-trip");
    assertEquals(created.expiresAt(), got.expiresAt());
    assertEquals(0, got.attempts());
    assertEquals(3, got.maxAttempts());
  }

  /**
   * Returns the most recently created active record.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "create / findActive: returns the most recently created active record"
          + " [contract:otp-store/create-findactive/returns-most-recently-created-active]")
  default void findActiveReturnsMostRecentlyCreatedActive() throws Exception {
    OtpStore store = newStore();
    Instant now = clock().instant();
    OtpRecord older = record(EMAIL, PURPOSE, now.minusSeconds(1), "old", 5);
    OtpRecord newer = record(EMAIL, PURPOSE, now, "new", 5);
    store.create(older);
    store.create(newer);
    assertEquals(
        newer.id(), activeId(store, EMAIL, PURPOSE), "a re-send supersedes the code before it");
  }

  /**
   * Replaces the pair's active code, for a store that keeps one code per pair.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "create / findActive: replaces the pair's active code (oneActiveCode)"
          + " [contract:otp-store/create-findactive/replaces-pairs-active-code]")
  default void findActiveReplacesPairsActiveCode() throws Exception {
    assumeTrue(oneActiveCode(), "only for a store that keeps one code per pair");
    OtpStore store = newStore();
    Instant now = clock().instant();
    OtpRecord older = record(EMAIL, PURPOSE, now.minusSeconds(1), "old", 5);
    OtpRecord newer = record(EMAIL, PURPOSE, now, "new", 5);
    store.create(older);
    store.create(newer);
    assertFalse(
        store.consume(older.id()),
        "oneActiveCode() declares that a new code replaces the pair's code; this store kept the"
            + " older one active");
    assertEquals(newer.id(), activeId(store, EMAIL, PURPOSE));
  }

  /**
   * Skipped for a store keeping one code per pair: it answers the code created last, whatever its
   * createdAt, since there is no other code to order it against.
   */
  @Test
  @DisplayName(
      "create / findActive: a store keeping one code per pair returns the code created last"
          + " (oneActiveCode: true)"
          + " [contract:otp-store/create-findactive/store-keeping-code-per-pair]")
  default void findActiveStoreKeepingCodePerPair() {
    assumeFalse(true, "documents the case a one-code store skips");
  }

  /**
   * Returns the greatest createdAt, not the last inserted.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "create / findActive: returns the greatest createdAt, not the last inserted"
          + " [contract:otp-store/create-findactive/returns-greatest-createdat-not-last]")
  default void findActiveReturnsGreatestCreatedatNotLast() throws Exception {
    assumeFalse(oneActiveCode(), "a one-code store keeps only the code created last");
    OtpStore store = newStore();
    Instant now = clock().instant();
    OtpRecord higher = record(now);
    OtpRecord lower = record(now.minusSeconds(1));
    store.create(higher);
    store.create(lower);
    assertEquals(
        higher.id(),
        activeId(store, EMAIL, PURPOSE),
        "verify consumes the record findActive returns and consume retires records created no"
            + " later than it; ordering by insertion leaves the other code redeemable");
  }

  /**
   * Returns an expired record rather than hiding it.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "create / findActive: returns an expired record rather than hiding it"
          + " [contract:otp-store/create-findactive/returns-expired-record-rather-than]")
  default void findActiveReturnsExpiredRecordRatherThan() throws Exception {
    OtpStore store = newStore();
    Instant now = clock().instant();
    OtpRecord expired =
        new OtpRecord(
            UUID.randomUUID().toString(),
            EMAIL,
            PURPOSE,
            Secret.of("hash"),
            now.minusSeconds(1),
            0,
            5,
            now);
    store.create(expired);
    assertTrue(
        store.findActive(EMAIL, PURPOSE).isPresent(),
        "expiry is the service's call: it reports expired apart from invalid, which it cannot do"
            + " if the store hides the record");
  }

  /**
   * Scopes lookups by email and by purpose.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "create / findActive: scopes lookups by email and by purpose"
          + " [contract:otp-store/create-findactive/scopes-lookups-email-purpose]")
  default void findActiveScopesLookupsEmailPurpose() throws Exception {
    OtpStore store = newStore();
    store.create(record());
    assertTrue(store.findActive(OTHER_EMAIL, PURPOSE).isEmpty());
    assertTrue(store.findActive(EMAIL, OTHER_PURPOSE).isEmpty());
  }

  /**
   * Claims an active code for exactly one of the concurrent consumers.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "consume: claims an active code for exactly one of 8 concurrent consumers"
          + " [contract:otp-store/consume/claims-active-code-exactly-n]")
  default void consumeClaimsActiveCodeExactlyN() throws Exception {
    OtpStore store = newStore();
    OtpRecord created = record();
    store.create(created);
    List<Boolean> results =
        AuthRequestFixtures.race(CONCURRENT_CALLERS, i -> store.consume(created.id()));
    assertEquals(
        1,
        results.stream().filter(Boolean::booleanValue).count(),
        "a code is single-use: consumers racing one code must not each be told they claimed it");
    assertFalse(store.consume(UUID.randomUUID().toString()));
  }

  /**
   * Takes the record out of the active set.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "consume: takes the record out of the active set"
          + " [contract:otp-store/consume/takes-record-out-active-set]")
  default void consumeTakesRecordOutActiveSet() throws Exception {
    OtpStore store = newStore();
    OtpRecord created = record();
    store.create(created);
    store.consume(created.id());
    assertTrue(store.findActive(EMAIL, PURPOSE).isEmpty());
  }

  /**
   * Retires every older active code for the pair.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "consume: retires every older active code for the pair"
          + " [contract:otp-store/consume/retires-every-older-active-code]")
  default void consumeRetiresEveryOlderActiveCode() throws Exception {
    OtpStore store = newStore();
    Instant now = clock().instant();
    OtpRecord oldest = record(now.minusSeconds(2));
    OtpRecord older = record(now.minusSeconds(1));
    OtpRecord newest = record(now);
    store.create(oldest);
    store.create(older);
    store.create(newest);
    assertTrue(store.consume(newest.id()));
    assertTrue(
        store.findActive(EMAIL, PURPOSE).isEmpty(),
        "a sign-in with the newest code must end the older codes' window");
    assertFalse(store.consume(older.id()));
    assertFalse(store.consume(oldest.id()));
  }

  /**
   * Leaves a code newer than the claimed one active.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "consume: leaves a code newer than the claimed one active"
          + " [contract:otp-store/consume/leaves-code-newer-than-claimed]")
  default void consumeLeavesCodeNewerThanClaimed() throws Exception {
    assumeFalse(oneActiveCode(), "a one-code store has no newer code beside the claimed one");
    OtpStore store = newStore();
    Instant now = clock().instant();
    OtpRecord claimed = record(now.minusSeconds(1));
    OtpRecord newer = record(now);
    store.create(claimed);
    store.create(newer);
    assertTrue(store.consume(claimed.id()));
    assertEquals(
        newer.id(),
        activeId(store, EMAIL, PURPOSE),
        "a code minted after the claimed one is not older than it and must survive");
  }

  /**
   * Retires nothing when the claim fails.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "consume: retires nothing when the claim fails"
          + " [contract:otp-store/consume/retires-nothing-claim-fails]")
  default void consumeRetiresNothingClaimFails() throws Exception {
    assumeFalse(oneActiveCode(), "a one-code store has no older code beside the claimed one");
    OtpStore store = newStore();
    Instant now = clock().instant();
    OtpRecord older = record(now.minusSeconds(1));
    OtpRecord discarded = record(now);
    store.create(older);
    store.create(discarded);
    store.invalidateById(discarded.id());
    assertFalse(store.consume(discarded.id()));
    assertEquals(
        older.id(),
        activeId(store, EMAIL, PURPOSE),
        "only a successful claim retires older codes; a stale or repeated consume must leave the"
            + " delivered code usable");
  }

  /**
   * Skipped for a store keeping one code per pair: there is no newer or older code beside the
   * claimed one.
   */
  @Test
  @DisplayName(
      "consume: a store keeping one code per pair has no newer or older code beside the claimed"
          + " one (oneActiveCode: true)"
          + " [contract:otp-store/consume/store-keeping-code-per-pair]")
  default void consumeStoreKeepingCodePerPair() {
    assumeFalse(true, "documents the case a one-code store skips");
  }

  /**
   * Leaves other emails and other purposes active.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "consume: leaves other emails and other purposes active"
          + " [contract:otp-store/consume/leaves-other-emails-other-purposes]")
  default void consumeLeavesOtherEmailsOtherPurposes() throws Exception {
    OtpStore store = newStore();
    Instant now = clock().instant();
    OtpRecord claimed = record(now);
    List<OtpRecord> others =
        List.of(
            record(OTHER_EMAIL, PURPOSE, now.minusSeconds(1)),
            record(THIRD_EMAIL, PURPOSE, now.plusSeconds(1)),
            record(EMAIL, OTHER_PURPOSE, now.minusSeconds(1)),
            record(EMAIL, THIRD_PURPOSE, now.plusSeconds(1)));
    for (OtpRecord other : others) {
      store.create(other);
    }
    store.create(claimed);
    assertTrue(store.consume(claimed.id()));
    for (OtpRecord other : others) {
      assertEquals(
          other.id(),
          activeId(store, other.email(), other.purpose()),
          "a claim retires only the claimed pair's older codes");
    }
  }

  /**
   * Is a no-op for an unknown id.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "consume: is a no-op for an unknown id [contract:otp-store/consume/no-op-unknown-id]")
  default void consumeNoOpUnknownId() throws Exception {
    OtpStore store = newStore();
    OtpRecord created = record();
    store.create(created);
    store.consume(UUID.randomUUID().toString());
    assertEquals(created.id(), activeId(store, EMAIL, PURPOSE));
  }

  /**
   * Deactivates only the named record.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "invalidateById: deactivates only the named record"
          + " [contract:otp-store/invalidatebyid/deactivates-only-named-record]")
  default void invalidateByIdDeactivatesOnlyNamedRecord() throws Exception {
    assumeFalse(oneActiveCode(), "a one-code store has no older code to keep");
    OtpStore store = newStore();
    Instant now = clock().instant();
    OtpRecord undelivered = record(now);
    OtpRecord previous = record(now.minusSeconds(1));
    store.create(previous);
    store.create(undelivered);
    store.invalidateById(undelivered.id());
    assertEquals(
        previous.id(),
        activeId(store, EMAIL, PURPOSE),
        "discarding an undeliverable code must not take a concurrent request's code with it");
  }

  /** Skipped for a store keeping one code per pair: it has no older code to keep. */
  @Test
  @DisplayName(
      "invalidateById: a store keeping one code per pair has no older code to keep"
          + " (oneActiveCode: true)"
          + " [contract:otp-store/invalidatebyid/store-keeping-code-per-pair]")
  default void invalidateByIdStoreKeepingCodePerPair() {
    assumeFalse(true, "documents the case a one-code store skips");
  }

  /**
   * Leaves a newer code active.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "invalidateById: leaves a newer code active"
          + " [contract:otp-store/invalidatebyid/leaves-newer-code-active]")
  default void invalidateByIdLeavesNewerCodeActive() throws Exception {
    OtpStore store = newStore();
    Instant now = clock().instant();
    OtpRecord older = record(now.minusSeconds(1));
    OtpRecord newer = record(now);
    store.create(older);
    store.create(newer);
    store.invalidateById(older.id());
    assertEquals(
        newer.id(),
        activeId(store, EMAIL, PURPOSE),
        "a slow failed send discards its own code, never the code a retry has since delivered");
  }

  /**
   * Is a no-op for an unknown id.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "invalidateById: is a no-op for an unknown id"
          + " [contract:otp-store/invalidatebyid/no-op-unknown-id]")
  default void invalidateByIdNoOpUnknownId() throws Exception {
    OtpStore store = newStore();
    OtpRecord created = record();
    store.create(created);
    store.invalidateById(UUID.randomUUID().toString());
    assertEquals(created.id(), activeId(store, EMAIL, PURPOSE));
  }

  /**
   * Deactivates every active code for the pair.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "invalidate: deactivates every active code for the pair"
          + " [contract:otp-store/invalidate/deactivates-every-active-code-pair]")
  default void invalidateDeactivatesEveryActiveCodePair() throws Exception {
    OtpStore store = newStore();
    Instant now = clock().instant();
    store.create(record(now.minusSeconds(1)));
    store.create(record(now));
    store.invalidate(EMAIL, PURPOSE);
    assertTrue(store.findActive(EMAIL, PURPOSE).isEmpty());
  }

  /**
   * Leaves other emails and other purposes alone.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "invalidate: leaves other emails and other purposes alone"
          + " [contract:otp-store/invalidate/leaves-other-emails-other-purposes]")
  default void invalidateLeavesOtherEmailsOtherPurposes() throws Exception {
    OtpStore store = newStore();
    Instant now = clock().instant();
    store.create(record());
    store.create(record(OTHER_EMAIL, PURPOSE, now));
    store.create(record(EMAIL, OTHER_PURPOSE, now));
    store.invalidate(EMAIL, PURPOSE);
    assertTrue(store.findActive(OTHER_EMAIL, PURPOSE).isPresent());
    assertTrue(store.findActive(EMAIL, OTHER_PURPOSE).isPresent());
  }

  /**
   * Is a no-op when the pair has no active code.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "invalidate: is a no-op when the pair has no active code"
          + " [contract:otp-store/invalidate/no-op-pair-has-no]")
  default void invalidateNoOpPairHasNo() throws Exception {
    OtpStore store = newStore();
    store.invalidate(EMAIL, PURPOSE);
    assertTrue(store.findActive(EMAIL, PURPOSE).isEmpty());
  }

  /**
   * Returns the count after the increment.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "recordAttempt: returns the count after the increment"
          + " [contract:otp-store/recordattempt/returns-count-after-increment]")
  default void recordAttemptReturnsCountAfterIncrement() throws Exception {
    OtpStore store = newStore();
    OtpRecord created = record();
    store.create(created);
    assertEquals(1, store.recordAttempt(created.id()));
    assertEquals(2, store.recordAttempt(created.id()));
    assertEquals(3, store.recordAttempt(created.id()));
  }

  /**
   * Returns 0 for an unknown id.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "recordAttempt: returns 0 for an unknown id"
          + " [contract:otp-store/recordattempt/returns-0-unknown-id]")
  default void recordAttemptReturns0UnknownId() throws Exception {
    OtpStore store = newStore();
    assertEquals(0, store.recordAttempt(UUID.randomUUID().toString()));
  }

  /**
   * Counts each record separately.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "recordAttempt: counts each record separately"
          + " [contract:otp-store/recordattempt/counts-each-record-separately]")
  default void recordAttemptCountsEachRecordSeparately() throws Exception {
    OtpStore store = newStore();
    OtpRecord mine = record();
    OtpRecord theirs = record(OTHER_EMAIL, PURPOSE, clock().instant());
    store.create(mine);
    store.create(theirs);
    store.recordAttempt(mine.id());
    store.recordAttempt(mine.id());
    assertEquals(1, store.recordAttempt(theirs.id()));
  }

  /**
   * Gives every concurrent guess its own count.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "recordAttempt: gives every concurrent guess its own count"
          + " [contract:otp-store/recordattempt/gives-every-concurrent-guess-own]")
  default void recordAttemptGivesEveryConcurrentGuessOwn() throws Exception {
    OtpStore store = newStore();
    OtpRecord created = record();
    store.create(created);
    List<Integer> counts =
        AuthRequestFixtures.race(5, i -> store.recordAttempt(created.id())).stream()
            .sorted()
            .toList();
    assertEquals(
        List.of(1, 2, 3, 4, 5),
        counts,
        "the guess budget is spent by the returned count: concurrent guesses sharing one count"
            + " spend the budget once and let the rest through");
  }

  /**
   * Leaves no older code redeemable after a successful verify.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "EmailOtpService over the store: leaves no older code redeemable after a successful verify"
          + " [contract:otp-store/emailotpservice-over-store/leaves-no-older-code-redeemable]")
  default void emailOtpServiceLeavesNoOlderCodeRedeemable() throws Exception {
    OtpStore store = newStore();
    OtpStore overlapping =
        new OtpStore() {
          @Override
          public void create(OtpRecord record) throws Exception {
            store.create(record);
          }

          @Override
          public Optional<OtpRecord> findActive(String email, String purpose) throws Exception {
            return store.findActive(email, purpose);
          }

          @Override
          public int recordAttempt(String id) throws Exception {
            return store.recordAttempt(id);
          }

          @Override
          public boolean consume(String id, @Nullable String subject) throws Exception {
            return store.consume(id, subject);
          }

          @Override
          public void invalidateById(String id) throws Exception {
            store.invalidateById(id);
          }

          @Override
          public void invalidate(String email, String purpose) {}
        };
    EmailOtpService requester = EmailOtpService.builder(overlapping).clock(clock()).build();
    Map<String, Secret> codes = new LinkedHashMap<>();
    for (int i = 0; i < 2; i++) {
      requester.request(EMAIL, PURPOSE, (code, expiresAt, codeId) -> codes.put(codeId, code));
    }
    String newestId = activeId(store, EMAIL, PURPOSE);
    if (newestId == null) {
      throw new AssertionError("a requested code must be findable");
    }
    Secret newestCode = codes.get(newestId);
    @Nullable Secret olderCode = null;
    for (Map.Entry<String, Secret> entry : codes.entrySet()) {
      if (!entry.getKey().equals(newestId)) {
        olderCode = entry.getValue();
      }
    }
    if (newestCode == null || olderCode == null) {
      throw new AssertionError("both codes must be delivered");
    }
    EmailOtpService service = EmailOtpService.builder(store).clock(clock()).build();
    assertEquals(VerifyOtpResult.SUCCESS, service.verify(EMAIL, PURPOSE, newestCode));
    assertEquals(
        VerifyOtpResult.INVALID,
        service.verify(EMAIL, PURPOSE, olderCode),
        "two overlapping requests left two codes; signing in with the newest must not leave the"
            + " older one redeemable");
  }
}
