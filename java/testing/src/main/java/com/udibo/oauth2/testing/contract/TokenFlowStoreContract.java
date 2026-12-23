package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.identity.TokenFlowRecord;
import com.udibo.oauth2.identity.TokenFlowStore;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The {@code token-flow-store} contract suite ({@code
 * conformance/contracts/token-flow-store.yaml}). Implement it in a test class whose {@link
 * #newStore()} returns a fresh, empty store. Token hashes carry a per-test suffix, so a store
 * shared between tests still sees fresh keys.
 */
public interface TokenFlowStoreContract {
  /** The purpose most cases use. */
  String PURPOSE = "password-reset";

  /** A second purpose. */
  String OTHER_PURPOSE = "email-verification";

  /** Callers in the many-caller races. */
  int CONCURRENT_CALLERS = 8;

  /**
   * A fresh, empty store for one test.
   *
   * @return the store under test
   * @throws Exception when it cannot be built
   */
  TokenFlowStore newStore() throws Exception;

  /**
   * The subject the cases issue tokens for, in your application's id format. {@code user-1} by
   * default.
   *
   * @return a subject
   */
  default String subject() {
    return "user-1";
  }

  /**
   * A second subject, distinct from {@link #subject()}. {@code user-2} by default.
   *
   * @return a subject
   */
  default String otherSubject() {
    return "user-2";
  }

  /**
   * The clock the fixture times come from. The system clock by default.
   *
   * @return the clock
   */
  default Clock clock() {
    return Clock.systemUTC();
  }

  /** One test's view: the store, a hash namer and a record builder. */
  final class Run {
    final TokenFlowStore store;
    final String testId = UUID.randomUUID().toString();
    final Clock clock;
    final String subject;

    Run(TokenFlowStore store, Clock clock, String subject) {
      this.store = store;
      this.clock = clock;
      this.subject = subject;
    }

    String hash(String name) {
      return "hash-" + name + "-" + testId;
    }

    TokenFlowRecord record(String name) {
      return record(name, PURPOSE, subject, null);
    }

    TokenFlowRecord record(
        String name, String purpose, String subject, @Nullable Map<String, Object> data) {
      Instant now = clock.instant();
      return new TokenFlowRecord(
          hash(name), purpose, subject, data, now.plusSeconds(60), null, now);
    }

    @Nullable TokenFlowRecord get(String name) throws Exception {
      return store.get(hash(name)).orElse(null);
    }
  }

  private Run run() throws Exception {
    return new Run(newStore(), clock(), subject());
  }

  private static Map<String, Object> data() {
    Map<String, Object> nested = new LinkedHashMap<>();
    nested.put("list", List.of(1L, "two"));
    Map<String, Object> data = new LinkedHashMap<>();
    data.put("email", "user@example.com");
    data.put("binding", "a-sign-in-link-binding");
    data.put("nested", nested);
    return data;
  }

  private static long countTrue(List<Boolean> results) {
    return results.stream().filter(Boolean::booleanValue).count();
  }

  private static void assertSameFields(
      TokenFlowRecord expected, @Nullable TokenFlowRecord actual, String message) {
    assertNotNull(actual, message);
    assertEquals(expected.purpose(), actual.purpose());
    assertEquals(expected.subject(), actual.subject());
    assertEquals(expected.data(), actual.data(), message);
    assertEquals(expected.expiresAt(), actual.expiresAt());
    assertEquals(expected.createdAt(), actual.createdAt());
    assertNull(actual.consumedAt());
  }

  /**
   * Returns null for an unknown token hash.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "save / get: returns null for an unknown token hash"
          + " [contract:token-flow-store/save-get/returns-null-unknown-token-hash]")
  default void getReturnsNullUnknownTokenHash() throws Exception {
    Run run = run();
    assertEquals(Optional.empty(), run.store.get(run.hash("unknown")));
  }

  /**
   * Round-trips every field of a saved record.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "save / get: round-trips every field of a saved record"
          + " [contract:token-flow-store/save-get/round-trips-every-field-saved]")
  default void getRoundTripsEveryFieldSaved() throws Exception {
    Run run = run();
    TokenFlowRecord saved = run.record("1", PURPOSE, run.subject, data());
    run.store.save(saved);
    assertSameFields(saved, run.get("1"), "a saved record must be readable back");
  }

  /**
   * Returns an expired record rather than hiding it.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "save / get: returns an expired record rather than hiding it"
          + " [contract:token-flow-store/save-get/returns-expired-record-rather-than]")
  default void getReturnsExpiredRecordRatherThan() throws Exception {
    Run run = run();
    Instant now = run.clock.instant();
    run.store.save(
        new TokenFlowRecord(
            run.hash("expired"), PURPOSE, run.subject, null, now.minusSeconds(1), null, now));
    assertNotNull(
        run.get("expired"),
        "expiry is the service's call: it reports expired apart from invalid, which it cannot do"
            + " if the store hides the record");
  }

  /**
   * Keeps records with different hashes independent.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "save / get: keeps records with different hashes independent"
          + " [contract:token-flow-store/save-get/keeps-records-different-hashes-independent]")
  default void getKeepsRecordsDifferentHashesIndependent() throws Exception {
    Run run = run();
    run.store.save(run.record("1"));
    run.store.save(run.record("2"));
    assertEquals(run.hash("1"), run.store.get(run.hash("1")).orElseThrow().tokenHash());
    assertEquals(run.hash("2"), run.store.get(run.hash("2")).orElseThrow().tokenHash());
  }

  /**
   * Claims a live record and stamps it.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "markConsumed: claims a live record and stamps it"
          + " [contract:token-flow-store/markconsumed/claims-live-record-stamps]")
  default void markConsumedClaimsLiveRecordStamps() throws Exception {
    Run run = run();
    run.store.save(run.record("1"));
    Instant consumedAt = run.clock.instant();
    assertTrue(run.store.markConsumed(run.hash("1"), consumedAt));
    assertEquals(consumedAt, run.store.get(run.hash("1")).orElseThrow().consumedAt());
  }

  /**
   * Refuses a record already consumed, keeping the first stamp.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "markConsumed: refuses a record already consumed, keeping the first stamp"
          + " [contract:token-flow-store/markconsumed/refuses-record-already-consumed-keeping]")
  default void markConsumedRefusesRecordAlreadyConsumedKeeping() throws Exception {
    Run run = run();
    run.store.save(run.record("1"));
    Instant first = run.clock.instant();
    run.store.markConsumed(run.hash("1"), first);
    assertFalse(run.store.markConsumed(run.hash("1"), first.plusSeconds(5)));
    assertEquals(
        first,
        run.store.get(run.hash("1")).orElseThrow().consumedAt(),
        "a losing claim must not overwrite the winner's record");
  }

  /**
   * Refuses an unknown token hash.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "markConsumed: refuses an unknown token hash"
          + " [contract:token-flow-store/markconsumed/refuses-unknown-token-hash]")
  default void markConsumedRefusesUnknownTokenHash() throws Exception {
    Run run = run();
    assertFalse(run.store.markConsumed(run.hash("unknown"), run.clock.instant()));
  }

  /**
   * Claims a token for exactly one of the concurrent redemptions.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "markConsumed: claims a token for exactly one of 8 concurrent redemptions"
          + " [contract:token-flow-store/markconsumed/claims-token-exactly-n-concurrent]")
  default void markConsumedClaimsTokenExactlyNConcurrent() throws Exception {
    Run run = run();
    run.store.save(run.record("1"));
    Instant now = run.clock.instant();
    List<Boolean> results =
        AuthRequestFixtures.race(
            CONCURRENT_CALLERS, i -> run.store.markConsumed(run.hash("1"), now.plusMillis(i)));
    assertEquals(
        1,
        countTrue(results),
        "a link is single-use: requests racing one link must not each be told they claimed it");
  }

  /**
   * Claims both tokens when two different ones are redeemed concurrently.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "markConsumed: claims both tokens when two different ones are redeemed concurrently"
          + " [contract:token-flow-store/markconsumed/claims-both-tokens-two-different]")
  default void markConsumedClaimsBothTokensTwoDifferent() throws Exception {
    Run run = run();
    run.store.save(run.record("1"));
    run.store.save(run.record("2"));
    Instant now = run.clock.instant();
    List<Boolean> results =
        AuthRequestFixtures.race(2, i -> run.store.markConsumed(run.hash(i == 0 ? "1" : "2"), now));
    assertEquals(2, countTrue(results));
    TokenFlowRecord one = run.get("1");
    TokenFlowRecord two = run.get("2");
    assertTrue(
        one != null && one.consumedAt() != null && two != null && two.consumedAt() != null,
        "neither stamp may be lost to the other's stale read");
  }

  /**
   * Round-trips every field of the new record.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "replacePending: round-trips every field of the new record"
          + " [contract:token-flow-store/replacepending/round-trips-every-field-new]")
  default void replacePendingRoundTripsEveryFieldNew() throws Exception {
    Run run = run();
    run.store.save(run.record("old"));
    Instant now = run.clock.instant();
    TokenFlowRecord replacement =
        new TokenFlowRecord(
            run.hash("new"),
            PURPOSE,
            run.subject,
            data(),
            now.plusSeconds(120),
            null,
            now.minusSeconds(1));
    run.store.replacePending(replacement);
    assertSameFields(
        replacement,
        run.get("new"),
        "replacePending is how the service stores every delivered link; a dropped binding turns a"
            + " browser-bound link into an unbound one");
  }

  /**
   * Replaces the pair's pending records with the new one.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "replacePending: replaces the pair's pending records with the new one"
          + " [contract:token-flow-store/replacepending/replaces-pairs-pending-records-new]")
  default void replacePendingReplacesPairsPendingRecordsNew() throws Exception {
    Run run = run();
    run.store.save(run.record("old"));
    run.store.replacePending(run.record("new"));
    assertNull(run.get("old"));
    assertNotNull(run.get("new"));
  }

  /**
   * Keeps consumed records, other subjects and other purposes.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "replacePending: keeps consumed records, other subjects and other purposes"
          + " [contract:token-flow-store/replacepending/keeps-consumed-records-other-subjects]")
  default void replacePendingKeepsConsumedRecordsOtherSubjects() throws Exception {
    Run run = run();
    run.store.save(run.record("used"));
    assertTrue(run.store.markConsumed(run.hash("used"), run.clock.instant()));
    run.store.save(run.record("other-subject", PURPOSE, otherSubject(), null));
    run.store.save(run.record("other-purpose", OTHER_PURPOSE, run.subject, null));
    run.store.replacePending(run.record("new"));
    TokenFlowRecord used = run.get("used");
    assertTrue(
        used != null && used.consumedAt() != null,
        "a consumed record must survive so inspect() can answer consumed");
    assertNotNull(run.get("other-subject"));
    assertNotNull(run.get("other-purpose"));
  }

  /**
   * Leaves exactly one of the concurrent replacements pending.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "replacePending: leaves exactly one of 8 concurrent replacements pending"
          + " [contract:token-flow-store/replacepending/leaves-exactly-n-concurrent-replacements]")
  default void replacePendingLeavesExactlyNConcurrentReplacements() throws Exception {
    Run run = run();
    AuthRequestFixtures.race(
        CONCURRENT_CALLERS,
        i -> {
          run.store.replacePending(run.record("racer-" + i));
          return true;
        });
    List<TokenFlowRecord> pending = new ArrayList<>();
    for (int i = 0; i < CONCURRENT_CALLERS; i++) {
      TokenFlowRecord stored = run.get("racer-" + i);
      if (stored != null && stored.consumedAt() == null) {
        pending.add(stored);
      }
    }
    assertEquals(
        1,
        pending.size(),
        "each replacement invalidates the others: interleaved deletes and inserts leave several"
            + " live links to one mailbox");
  }

  /**
   * Drops the pending tokens for one (purpose, subject).
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "deleteBySubject: drops the pending tokens for one (purpose, subject)"
          + " [contract:token-flow-store/deletebysubject/drops-pending-tokens]")
  default void deleteBySubjectDropsPendingTokens() throws Exception {
    Run run = run();
    run.store.save(run.record("1"));
    run.store.save(run.record("2"));
    run.store.deleteBySubject(PURPOSE, run.subject);
    assertNull(run.get("1"));
    assertNull(run.get("2"));
  }

  /**
   * Leaves other subjects and other purposes alone.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "deleteBySubject: leaves other subjects and other purposes alone"
          + " [contract:token-flow-store/deletebysubject/leaves-other-subjects-other-purposes]")
  default void deleteBySubjectLeavesOtherSubjectsOtherPurposes() throws Exception {
    Run run = run();
    run.store.save(run.record("mine"));
    run.store.save(run.record("other-subject", PURPOSE, otherSubject(), null));
    run.store.save(run.record("other-purpose", OTHER_PURPOSE, run.subject, null));
    run.store.deleteBySubject(PURPOSE, run.subject);
    assertNull(run.get("mine"));
    assertNotNull(run.get("other-subject"), "another subject's token must survive");
    assertNotNull(
        run.get("other-purpose"), "the same subject's token for another purpose must survive");
  }

  /**
   * Is a no-op when the pair has no tokens.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "deleteBySubject: is a no-op when the pair has no tokens"
          + " [contract:token-flow-store/deletebysubject/no-op-pair-has-no]")
  default void deleteBySubjectNoOpPairHasNo() throws Exception {
    Run run = run();
    run.store.save(run.record("1"));
    run.store.deleteBySubject(PURPOSE, otherSubject());
    assertNotNull(run.get("1"));
  }

  /**
   * Keeps an already-consumed record so it still reads as consumed.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "deleteBySubject: keeps an already-consumed record so it still reads as consumed"
          + " [contract:token-flow-store/deletebysubject/keeps-already-consumed-record-so]")
  default void deleteBySubjectKeepsAlreadyConsumedRecordSo() throws Exception {
    Run run = run();
    run.store.save(run.record("used"));
    run.store.save(run.record("pending"));
    assertTrue(run.store.markConsumed(run.hash("used"), run.clock.instant()));
    run.store.deleteBySubject(PURPOSE, run.subject);
    assertNull(run.get("pending"), "the pending token must be dropped");
    TokenFlowRecord used = run.get("used");
    assertNotNull(
        used,
        "a consumed record must survive so inspect() can answer consumed rather than invalid");
    assertNotNull(used.consumedAt(), "the surviving record must still carry its stamp");
  }
}
