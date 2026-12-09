package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.identity.MfaStore;
import com.udibo.oauth2.identity.MfaTotpRecord;
import java.util.List;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The {@code mfa-store} contract suite ({@code conformance/contracts/mfa-store.yaml}). Implement it
 * in a test class whose {@link #newStore()} returns a fresh, empty store. The race cases check the
 * three guard methods ({@code activateTotp}, {@code advanceLastStep}, {@code consumeRecoveryHash})
 * are atomic.
 */
public interface MfaStoreContract {
  /** A pending or active secret. */
  Secret SECRET_A = Secret.of("AAAAAAAAAAAAAAAA");

  /** A second secret. */
  Secret SECRET_B = Secret.of("BBBBBBBBBBBBBBBB");

  /** Callers in the many-caller races. */
  int CONCURRENT_CALLERS = 8;

  /**
   * A fresh, empty store for one test.
   *
   * @return the store under test
   * @throws Exception when it cannot be built
   */
  MfaStore newStore() throws Exception;

  /**
   * The user the cases act on, in your application's id format. {@code user-1} by default.
   *
   * @return a user id
   */
  default String userId() {
    return "user-1";
  }

  /**
   * A second user, distinct from {@link #userId()}. {@code user-2} by default.
   *
   * @return a user id
   */
  default String otherUserId() {
    return "user-2";
  }

  private static MfaTotpRecord record(MfaStore store, String userId) throws Exception {
    return store
        .getTotp(userId)
        .orElseThrow(() -> new AssertionError("expected a TOTP record for " + userId));
  }

  private static void assertSecret(Secret expected, @Nullable Secret actual) {
    assertSecret(expected, actual, "secrets should match");
  }

  private static void assertSecret(Secret expected, @Nullable Secret actual, String message) {
    assertTrue(actual != null && actual.matches(expected), message);
  }

  private static long countTrue(List<Boolean> results) {
    return results.stream().filter(Boolean::booleanValue).count();
  }

  private void activate(MfaStore store, String user, long step) throws Exception {
    store.setPendingTotp(user, SECRET_A);
    store.activateTotp(user, SECRET_A, step);
  }

  /**
   * Returns undefined for a user with no record.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "getTotp / setPendingTotp: returns undefined for a user with no record"
          + " [contract:mfa-store/gettotp-setpendingtotp/returns-undefined-user-no-record]")
  default void getTotpReturnsUndefinedUserNoRecord() throws Exception {
    MfaStore store = newStore();
    String user = userId();
    assertTrue(store.getTotp(user).isEmpty());
  }

  /**
   * Stores a pending secret without activating it.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "getTotp / setPendingTotp: stores a pending secret without activating it"
          + " [contract:mfa-store/gettotp-setpendingtotp/stores-pending-secret-without-activating]")
  default void setPendingStoresPendingSecretWithoutActivating() throws Exception {
    MfaStore store = newStore();
    String user = userId();
    store.setPendingTotp(user, SECRET_A);
    MfaTotpRecord record = record(store, user);
    assertSecret(SECRET_A, record.pendingSecretBase32());
    assertNull(record.secretBase32());
  }

  /**
   * Replaces a previous pending secret.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "getTotp / setPendingTotp: replaces a previous pending secret"
          + " [contract:mfa-store/gettotp-setpendingtotp/replaces-previous-pending-secret]")
  default void setPendingReplacesPreviousPendingSecret() throws Exception {
    MfaStore store = newStore();
    String user = userId();
    store.setPendingTotp(user, SECRET_A);
    store.setPendingTotp(user, SECRET_B);
    assertSecret(SECRET_B, record(store, user).pendingSecretBase32());
  }

  /**
   * Keeps an active credential when a new enrollment starts.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "getTotp / setPendingTotp: keeps an active credential when a new enrollment starts"
          + " [contract:mfa-store/gettotp-setpendingtotp/keeps-active-credential-new-enrollment]")
  default void setPendingKeepsActiveCredentialNewEnrollment() throws Exception {
    MfaStore store = newStore();
    String user = userId();
    store.setPendingTotp(user, SECRET_A);
    store.activateTotp(user, SECRET_A, 100);
    store.setPendingTotp(user, SECRET_B);
    MfaTotpRecord record = record(store, user);
    assertSecret(SECRET_A, record.secretBase32());
    assertEquals(100L, record.lastStep());
    assertSecret(SECRET_B, record.pendingSecretBase32());
  }

  /**
   * Keeps each user's record separate.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "getTotp / setPendingTotp: keeps each user's record separate"
          + " [contract:mfa-store/gettotp-setpendingtotp/keeps-each-users-record-separate]")
  default void setPendingKeepsEachUsersRecordSeparate() throws Exception {
    MfaStore store = newStore();
    String user = userId();
    String other = otherUserId();
    store.setPendingTotp(user, SECRET_A);
    assertTrue(store.getTotp(other).isEmpty());
  }

  /**
   * Promotes the matching pending secret and clears it.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "activateTotp: promotes the matching pending secret and clears it"
          + " [contract:mfa-store/activatetotp/promotes-matching-pending-secret-clears]")
  default void activatePromotesMatchingPendingSecretClears() throws Exception {
    MfaStore store = newStore();
    String user = userId();
    store.setPendingTotp(user, SECRET_A);
    assertTrue(store.activateTotp(user, SECRET_A, 42));
    MfaTotpRecord record = record(store, user);
    assertSecret(SECRET_A, record.secretBase32());
    assertEquals(42L, record.lastStep());
    assertNull(record.pendingSecretBase32());
  }

  /**
   * Refuses when the user has no pending secret.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "activateTotp: refuses when the user has no pending secret"
          + " [contract:mfa-store/activatetotp/refuses-user-has-no-pending]")
  default void activateRefusesUserHasNoPending() throws Exception {
    MfaStore store = newStore();
    String user = userId();
    assertFalse(store.activateTotp(user, SECRET_A, 42));
    assertTrue(store.getTotp(user).isEmpty());
  }

  /**
   * Refuses a secret a newer enrollment replaced, changing nothing.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "activateTotp: refuses a secret a newer enrollment replaced, changing nothing"
          + " [contract:mfa-store/activatetotp/refuses-secret-newer-enrollment-replaced]")
  default void activateRefusesSecretNewerEnrollmentReplaced() throws Exception {
    MfaStore store = newStore();
    String user = userId();
    store.setPendingTotp(user, SECRET_A);
    store.setPendingTotp(user, SECRET_B);
    assertFalse(store.activateTotp(user, SECRET_A, 42));
    MfaTotpRecord record = record(store, user);
    assertNull(record.secretBase32());
    assertSecret(SECRET_B, record.pendingSecretBase32());
  }

  /**
   * Activates for exactly one of 8 concurrent confirmations.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "activateTotp: activates for exactly one of 8 concurrent confirmations"
          + " [contract:mfa-store/activatetotp/activates-exactly-n-concurrent-confirmations]")
  default void activateActivatesExactlyNConcurrentConfirmations() throws Exception {
    MfaStore store = newStore();
    String user = userId();
    store.setPendingTotp(user, SECRET_A);
    List<Boolean> results =
        AuthRequestFixtures.race(
            CONCURRENT_CALLERS, i -> store.activateTotp(user, SECRET_A, 10 + i));
    assertEquals(
        1,
        countTrue(results),
        "the pending secret must be claimable once: a second concurrent confirmation finds it"
            + " already spent");
    MfaTotpRecord record = record(store, user);
    assertSecret(SECRET_A, record.secretBase32());
    assertNull(record.pendingSecretBase32());
  }

  /**
   * Activates for exactly one of two concurrent enrollments.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "activateTotp: activates for exactly one of two concurrent enrollments"
          + " [contract:mfa-store/activatetotp/activates-exactly-two-concurrent-enrollments]")
  default void activateActivatesExactlyTwoConcurrentEnrollments() throws Exception {
    MfaStore store = newStore();
    String user = userId();
    store.setPendingTotp(user, SECRET_B);
    List<Boolean> results =
        AuthRequestFixtures.race(
            2,
            i ->
                i == 0
                    ? store.activateTotp(user, SECRET_A, 10)
                    : store.activateTotp(user, SECRET_B, 20));
    assertEquals(1, countTrue(results));
    assertSecret(
        SECRET_B,
        record(store, user).secretBase32(),
        "only the secret that was actually pending may become active");
  }

  /**
   * Removes the active credential and any pending secret.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "clearTotp: removes the active credential and any pending secret"
          + " [contract:mfa-store/cleartotp/removes-active-credential-any-pending]")
  default void clearRemovesActiveCredentialAnyPending() throws Exception {
    MfaStore store = newStore();
    String user = userId();
    store.setPendingTotp(user, SECRET_A);
    store.activateTotp(user, SECRET_A, 5);
    store.setPendingTotp(user, SECRET_B);
    store.clearTotp(user);
    assertTrue(store.getTotp(user).isEmpty());
  }

  /**
   * Is a no-op for a user with no record.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "clearTotp: is a no-op for a user with no record"
          + " [contract:mfa-store/cleartotp/no-op-user-no-record]")
  default void clearNoOpUserNoRecord() throws Exception {
    MfaStore store = newStore();
    String user = userId();
    store.clearTotp(user);
    assertTrue(store.getTotp(user).isEmpty());
  }

  /**
   * Advances to a higher step.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "advanceLastStep: advances to a higher step"
          + " [contract:mfa-store/advancelaststep/advances-higher-step]")
  default void advanceAdvancesHigherStep() throws Exception {
    MfaStore store = newStore();
    String user = userId();
    activate(store, user, 100);
    assertTrue(store.advanceLastStep(user, 101));
    assertEquals(101L, record(store, user).lastStep());
  }

  /**
   * Refuses the step already spent.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "advanceLastStep: refuses the step already spent"
          + " [contract:mfa-store/advancelaststep/refuses-step-already-spent]")
  default void advanceRefusesStepAlreadySpent() throws Exception {
    MfaStore store = newStore();
    String user = userId();
    activate(store, user, 100);
    assertFalse(store.advanceLastStep(user, 100));
    assertEquals(100L, record(store, user).lastStep());
  }

  /**
   * Refuses an earlier step, leaving the guard where it was.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "advanceLastStep: refuses an earlier step, leaving the guard where it was"
          + " [contract:mfa-store/advancelaststep/refuses-earlier-step-leaving-guard]")
  default void advanceRefusesEarlierStepLeavingGuard() throws Exception {
    MfaStore store = newStore();
    String user = userId();
    activate(store, user, 100);
    assertFalse(store.advanceLastStep(user, 99));
    assertEquals(100L, record(store, user).lastStep());
  }

  /**
   * Refuses for a user with no record.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "advanceLastStep: refuses for a user with no record"
          + " [contract:mfa-store/advancelaststep/refuses-user-no-record]")
  default void advanceRefusesUserNoRecord() throws Exception {
    MfaStore store = newStore();
    String user = userId();
    String other = otherUserId();
    activate(store, user, 100);
    assertFalse(store.advanceLastStep(other, 1));
  }

  /**
   * Admits exactly one of 8 concurrent claims on the same step.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "advanceLastStep: admits exactly one of 8 concurrent claims on the same step"
          + " [contract:mfa-store/advancelaststep/admits-exactly-n-concurrent-claims]")
  default void advanceAdmitsExactlyNConcurrentClaims() throws Exception {
    MfaStore store = newStore();
    String user = userId();
    activate(store, user, 100);
    List<Boolean> results =
        AuthRequestFixtures.race(CONCURRENT_CALLERS, i -> store.advanceLastStep(user, 101));
    assertEquals(
        1, countTrue(results), "a time step is spendable once: the loser must read as a replay");
    assertEquals(101L, record(store, user).lastStep());
  }

  /**
   * Never regresses under concurrent claims on different steps.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "advanceLastStep: never regresses under concurrent claims on different steps"
          + " [contract:mfa-store/advancelaststep/never-regresses-under-concurrent-claims]")
  default void advanceNeverRegressesUnderConcurrentClaims() throws Exception {
    MfaStore store = newStore();
    String user = userId();
    activate(store, user, 100);
    AuthRequestFixtures.race(2, i -> store.advanceLastStep(user, i == 0 ? 105 : 101));
    assertEquals(
        105L,
        record(store, user).lastStep(),
        "the highest accepted step must survive a concurrent lower one");
  }

  /**
   * Reads none and redeems none.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "recovery hashes for a user without a credential: reads none and redeems none"
          + " [contract:mfa-store/recovery-hashes-user/reads-none-redeems-none]")
  default void recoveryUserReadsNoneRedeemsNone() throws Exception {
    MfaStore store = newStore();
    String other = otherUserId();
    assertEquals(List.of(), store.getRecoveryHashes(other));
    assertFalse(store.consumeRecoveryHash(other, "h1"));
  }

  /**
   * Returns an empty list for a user with none.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "recovery hashes: returns an empty list for a user with none"
          + " [contract:mfa-store/recovery-hashes/returns-empty-list-user-none]")
  default void recoveryReturnsEmptyListUserNone() throws Exception {
    MfaStore store = newStore();
    String user = userId();
    String other = otherUserId();
    activate(store, user, 1);
    activate(store, other, 1);
    assertEquals(List.of(), store.getRecoveryHashes(user));
  }

  /**
   * Replaces the stored set exactly.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "recovery hashes: replaces the stored set exactly"
          + " [contract:mfa-store/recovery-hashes/replaces-stored-set-exactly]")
  default void recoveryReplacesStoredSetExactly() throws Exception {
    MfaStore store = newStore();
    String user = userId();
    String other = otherUserId();
    activate(store, user, 1);
    activate(store, other, 1);
    store.setRecoveryHashes(user, List.of("h1", "h2", "h3"));
    assertEquals(
        List.of("h1", "h2", "h3"), store.getRecoveryHashes(user).stream().sorted().toList());
    store.setRecoveryHashes(user, List.of("h4"));
    assertEquals(List.of("h4"), store.getRecoveryHashes(user));
  }

  /**
   * Clears the set when given an empty list.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "recovery hashes: clears the set when given an empty list"
          + " [contract:mfa-store/recovery-hashes/clears-set-given-empty-list]")
  default void recoveryClearsSetGivenEmptyList() throws Exception {
    MfaStore store = newStore();
    String user = userId();
    String other = otherUserId();
    activate(store, user, 1);
    activate(store, other, 1);
    store.setRecoveryHashes(user, List.of("h1"));
    store.setRecoveryHashes(user, List.of());
    assertEquals(List.of(), store.getRecoveryHashes(user));
  }

  /**
   * Keeps each user's codes separate.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "recovery hashes: keeps each user's codes separate"
          + " [contract:mfa-store/recovery-hashes/keeps-each-users-codes-separate]")
  default void recoveryKeepsEachUsersCodesSeparate() throws Exception {
    MfaStore store = newStore();
    String user = userId();
    String other = otherUserId();
    activate(store, user, 1);
    activate(store, other, 1);
    store.setRecoveryHashes(user, List.of("h1"));
    assertEquals(List.of(), store.getRecoveryHashes(other));
    assertFalse(store.consumeRecoveryHash(other, "h1"));
    assertEquals(List.of("h1"), store.getRecoveryHashes(user));
  }

  /**
   * Burns a consumed hash and refuses it afterwards.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "recovery hashes: burns a consumed hash and refuses it afterwards"
          + " [contract:mfa-store/recovery-hashes/burns-consumed-hash-refuses-afterwards]")
  default void recoveryBurnsConsumedHashRefusesAfterwards() throws Exception {
    MfaStore store = newStore();
    String user = userId();
    String other = otherUserId();
    activate(store, user, 1);
    activate(store, other, 1);
    store.setRecoveryHashes(user, List.of("h1", "h2"));
    assertTrue(store.consumeRecoveryHash(user, "h1"));
    assertFalse(store.consumeRecoveryHash(user, "h1"));
    assertEquals(List.of("h2"), store.getRecoveryHashes(user));
  }

  /**
   * Refuses a hash that was never stored.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "recovery hashes: refuses a hash that was never stored"
          + " [contract:mfa-store/recovery-hashes/refuses-hash-was-never-stored]")
  default void recoveryRefusesHashWasNeverStored() throws Exception {
    MfaStore store = newStore();
    String user = userId();
    String other = otherUserId();
    activate(store, user, 1);
    activate(store, other, 1);
    store.setRecoveryHashes(user, List.of("h1"));
    assertFalse(store.consumeRecoveryHash(user, "nope"));
    assertEquals(List.of("h1"), store.getRecoveryHashes(user));
  }

  /**
   * Burns a code for exactly one of 8 concurrent redemptions.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "recovery hashes: burns a code for exactly one of 8 concurrent redemptions"
          + " [contract:mfa-store/recovery-hashes/burns-code-exactly-n-concurrent]")
  default void recoveryBurnsCodeExactlyNConcurrent() throws Exception {
    MfaStore store = newStore();
    String user = userId();
    String other = otherUserId();
    activate(store, user, 1);
    activate(store, other, 1);
    store.setRecoveryHashes(user, List.of("h1", "h2"));
    List<Boolean> results =
        AuthRequestFixtures.race(CONCURRENT_CALLERS, i -> store.consumeRecoveryHash(user, "h1"));
    assertEquals(
        1,
        countTrue(results),
        "a recovery code is single-use: requests racing one code must not each be told they"
            + " redeemed it");
    assertEquals(List.of("h2"), store.getRecoveryHashes(user));
  }

  /**
   * Burns both codes when two different ones are redeemed concurrently.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "recovery hashes: burns both codes when two different ones are redeemed concurrently"
          + " [contract:mfa-store/recovery-hashes/burns-both-codes-two-different]")
  default void recoveryBurnsBothCodesTwoDifferent() throws Exception {
    MfaStore store = newStore();
    String user = userId();
    String other = otherUserId();
    activate(store, user, 1);
    activate(store, other, 1);
    store.setRecoveryHashes(user, List.of("h1", "h2", "h3"));
    List<Boolean> results =
        AuthRequestFixtures.race(2, i -> store.consumeRecoveryHash(user, i == 0 ? "h1" : "h2"));
    assertEquals(2, countTrue(results));
    assertEquals(
        List.of("h3"),
        store.getRecoveryHashes(user),
        "neither deletion may be lost to the other's stale read");
  }
}
