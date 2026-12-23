package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.udibo.oauth2.identity.Passkey;
import com.udibo.oauth2.identity.PasskeyAddResult;
import com.udibo.oauth2.identity.PasskeyStore;
import com.udibo.oauth2.identity.PasskeyUse;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The {@code passkey-store} contract suite ({@code conformance/contracts/passkey-store.yaml}).
 * Implement it in a test class whose {@link #newStore()} returns a fresh, empty store.
 *
 * <p>A passkey service relies on two atomic operations here: {@code addPasskey} (credential
 * uniqueness and the per-user cap in one step) and {@code recordUse} (compare-and-set on the sign
 * count). The race cases check each with concurrent callers.
 */
public interface PasskeyStoreContract {
  /** Callers in each race case. */
  int CONCURRENT_CALLERS = 8;

  /** The byte size of an ML-DSA-87 COSE public key, rounded up. */
  int ML_DSA_87_COSE_KEY_BYTES = 2600;

  /**
   * A fresh, empty store for one test.
   *
   * @return the store under test
   * @throws Exception when it cannot be built
   */
  PasskeyStore newStore() throws Exception;

  /**
   * The user the cases act on, in your application's id format; it must name a user that exists
   * when your rows reference a users table. {@code user-1} by default.
   *
   * @return the user id
   */
  default String userId() {
    return "user-1";
  }

  /**
   * A second user, distinct from {@link #userId()}. {@code user-2} by default.
   *
   * @return the other user id
   */
  default String otherUserId() {
    return "user-2";
  }

  /**
   * The clock the fixture times are built from. Pass the store's own clock so fixtures agree with
   * it. The system clock by default.
   *
   * @return the clock
   */
  default Clock clock() {
    return Clock.systemUTC();
  }

  private static Passkey.Builder passkey(String userId, String credentialId) {
    return passkey(userId, credentialId, "login.example.com");
  }

  private static Passkey.Builder passkey(String userId, String credentialId, String rpId) {
    return Passkey.builder(
            credentialId,
            userId,
            rpId,
            new byte[] {1, 2, 3, 4},
            Instant.parse("2026-01-01T00:00:00Z"))
        .signCount(0)
        .transports(List.of("internal", "hybrid"))
        .aaguid("00000000-0000-0000-0000-000000000000")
        .multiDevice(true)
        .backedUp(true)
        .name("Laptop");
  }

  /**
   * Stores and returns a passkey with its fields intact.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Stores and returns a passkey with its fields intact"
          + " [contract:passkey-store/stores-returns-passkey-fields-intact]")
  default void storesReturnsPasskeyFieldsIntact() throws Exception {
    PasskeyStore store = newStore();
    Passkey stored = passkey(userId(), "cred-a").build();
    assertEquals(PasskeyAddResult.ADDED, store.addPasskey(stored, 25));
    assertEquals(stored, store.findPasskey("cred-a").orElseThrow());
  }

  /**
   * Stores a post-quantum (ML-DSA-87) sized public key intact.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Stores a post-quantum (ML-DSA-87) sized public key intact"
          + " [contract:passkey-store/stores-post-quantum-sized-public]")
  default void storesPostQuantumSizedPublic() throws Exception {
    PasskeyStore store = newStore();
    byte[] publicKey = new byte[ML_DSA_87_COSE_KEY_BYTES];
    for (int i = 0; i < publicKey.length; i++) {
      publicKey[i] = (byte) (i % 251);
    }
    Passkey large =
        Passkey.builder("cred-pq", userId(), "login.example.com", publicKey, Instant.EPOCH).build();
    assertEquals(PasskeyAddResult.ADDED, store.addPasskey(large, 25));
    assertEquals(large, store.findPasskey("cred-pq").orElseThrow());
  }

  /**
   * Lists a user's passkeys oldest first, filtered by RP ID.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Lists a user's passkeys oldest first, filtered by RP ID"
          + " [contract:passkey-store/lists-users-passkeys-oldest-first]")
  default void listsUsersPasskeysOldestFirst() throws Exception {
    PasskeyStore store = newStore();
    store.addPasskey(passkey(userId(), "cred-a").build(), 25);
    Passkey later =
        Passkey.builder(
                "cred-b",
                userId(),
                "other.example.com",
                new byte[] {1},
                Instant.parse("2026-01-02T00:00:00Z"))
            .build();
    store.addPasskey(later, 25);
    store.addPasskey(passkey(otherUserId(), "cred-c").build(), 25);
    assertEquals(
        List.of("cred-a", "cred-b"),
        store.listPasskeys(userId(), null).stream().map(Passkey::credentialId).toList());
    assertEquals(
        List.of("cred-a"),
        store.listPasskeys(userId(), "login.example.com").stream()
            .map(Passkey::credentialId)
            .toList());
  }

  /**
   * Refuses a credential id that is already registered.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Refuses a credential id that is already registered"
          + " [contract:passkey-store/refuses-credential-id-already-registered]")
  default void refusesCredentialIdAlreadyRegistered() throws Exception {
    PasskeyStore store = newStore();
    store.addPasskey(passkey(userId(), "cred-a").build(), 25);
    assertEquals(
        PasskeyAddResult.DUPLICATE, store.addPasskey(passkey(otherUserId(), "cred-a").build(), 25));
    assertEquals(userId(), store.findPasskey("cred-a").orElseThrow().userId());
  }

  /**
   * Treats a credential id as unique across relying parties.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Treats a credential id as unique across relying parties"
          + " [contract:passkey-store/treats-credential-id-unique-across]")
  default void treatsCredentialIdUniqueAcross() throws Exception {
    PasskeyStore store = newStore();
    store.addPasskey(passkey(userId(), "cred-a", "login.example.com").build(), 25);
    assertEquals(
        PasskeyAddResult.DUPLICATE,
        store.addPasskey(passkey(otherUserId(), "cred-a", "other.example.com").build(), 25));
    assertEquals("login.example.com", store.findPasskey("cred-a").orElseThrow().rpId());
  }

  /**
   * Refuses to record a use of a removed passkey.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Refuses to record a use of a removed passkey"
          + " [contract:passkey-store/refuses-record-use-removed-passkey]")
  default void refusesRecordUseRemovedPasskey() throws Exception {
    PasskeyStore store = newStore();
    store.addPasskey(passkey(userId(), "cred-a").build(), 25);
    store.removePasskey(userId(), "cred-a");
    assertFalse(store.recordUse("cred-a", new PasskeyUse(0, 1, true, clock().instant())));
  }

  /**
   * Refuses a passkey over the per-user limit.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Refuses a passkey over the per-user limit"
          + " [contract:passkey-store/refuses-passkey-over-per-user]")
  default void refusesPasskeyOverPerUser() throws Exception {
    PasskeyStore store = newStore();
    store.addPasskey(passkey(userId(), "cred-a").build(), 2);
    store.addPasskey(passkey(userId(), "cred-b").build(), 2);
    assertEquals(
        PasskeyAddResult.LIMIT_REACHED, store.addPasskey(passkey(userId(), "cred-c").build(), 2));
    assertEquals(
        PasskeyAddResult.ADDED, store.addPasskey(passkey(otherUserId(), "cred-d").build(), 2));
  }

  /**
   * Holds the per-user limit under concurrent registration.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Holds the per-user limit under concurrent registration"
          + " [contract:passkey-store/holds-per-user-limit-under]")
  default void holdsPerUserLimitUnder() throws Exception {
    PasskeyStore store = newStore();
    List<PasskeyAddResult> results =
        AuthRequestFixtures.race(
            CONCURRENT_CALLERS,
            caller -> store.addPasskey(passkey(userId(), "cred-" + caller).build(), 3));
    assertEquals(
        3,
        results.stream().filter(PasskeyAddResult.ADDED::equals).count(),
        "concurrent registrations must not push a user past the passkey cap");
    assertEquals(3, store.listPasskeys(userId(), null).size());
  }

  /**
   * Adds one passkey when the same credential races itself.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Adds one passkey when the same credential races itself"
          + " [contract:passkey-store/adds-passkey-same-credential-races]")
  default void addsPasskeySameCredentialRaces() throws Exception {
    PasskeyStore store = newStore();
    List<PasskeyAddResult> results =
        AuthRequestFixtures.race(
            CONCURRENT_CALLERS,
            caller -> store.addPasskey(passkey(userId(), "cred-a").build(), 25));
    assertEquals(1, results.stream().filter(PasskeyAddResult.ADDED::equals).count());
    assertEquals(
        CONCURRENT_CALLERS - 1,
        results.stream().filter(PasskeyAddResult.DUPLICATE::equals).count());
  }

  /**
   * Records a use only while the sign count still matches.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Records a use only while the sign count still matches"
          + " [contract:passkey-store/records-use-only-sign-count]")
  default void recordsUseOnlySignCount() throws Exception {
    PasskeyStore store = newStore();
    store.addPasskey(passkey(userId(), "cred-a").build(), 25);
    Instant usedAt = Instant.parse("2026-02-01T00:00:00Z");
    assertTrue(store.recordUse("cred-a", new PasskeyUse(0, 5, false, usedAt)));
    Passkey stored = store.findPasskey("cred-a").orElseThrow();
    assertEquals(5, stored.signCount());
    assertFalse(stored.backedUp());
    assertEquals(usedAt, stored.lastUsedAt().orElseThrow());
    assertFalse(
        store.recordUse("cred-a", new PasskeyUse(0, 6, false, usedAt)),
        "a stale sign count must not overwrite a newer one");
    assertEquals(5, store.findPasskey("cred-a").orElseThrow().signCount());
  }

  /**
   * Lets one of several concurrent uses with the same counter win.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Lets one of several concurrent uses with the same counter win"
          + " [contract:passkey-store/lets-several-concurrent-uses-same]")
  default void letsSeveralConcurrentUsesSame() throws Exception {
    PasskeyStore store = newStore();
    store.addPasskey(passkey(userId(), "cred-a").build(), 25);
    Instant now = clock().instant();
    List<Boolean> results =
        AuthRequestFixtures.race(
            CONCURRENT_CALLERS,
            caller -> store.recordUse("cred-a", new PasskeyUse(0, caller + 1L, true, now)));
    assertEquals(
        1,
        results.stream().filter(Boolean::booleanValue).count(),
        "concurrent assertions with the same counter must not all be accepted");
  }

  /**
   * Renames and removes only the owner's passkey.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Renames and removes only the owner's passkey"
          + " [contract:passkey-store/renames-removes-only-owners-passkey]")
  default void renamesRemovesOnlyOwnersPasskey() throws Exception {
    PasskeyStore store = newStore();
    store.addPasskey(passkey(userId(), "cred-a").build(), 25);
    assertFalse(store.renamePasskey(otherUserId(), "cred-a", "Mine"));
    assertFalse(store.removePasskey(otherUserId(), "cred-a"));
    assertTrue(store.renamePasskey(userId(), "cred-a", "Phone"));
    assertEquals("Phone", store.findPasskey("cred-a").orElseThrow().name());
    assertTrue(store.removePasskey(userId(), "cred-a"));
    assertTrue(store.findPasskey("cred-a").isEmpty());
    assertFalse(store.removePasskey(userId(), "cred-a"));
  }
}
