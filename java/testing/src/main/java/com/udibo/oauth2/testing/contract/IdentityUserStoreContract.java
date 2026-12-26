package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.identity.IdentityUser;
import com.udibo.oauth2.identity.IdentityUserStore;
import com.udibo.oauth2.identity.PasswordCredential;
import com.udibo.oauth2.identity.PasswordHashParams;
import com.udibo.oauth2.identity.ReplaceCredentialBinding;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The {@code identity-user-store} contract suite ({@code
 * conformance/contracts/identity-user-store.yaml}). Implement it in a test class whose {@link
 * #newFixture()} builds a fresh fixture over an empty store. Credentials here are serialized
 * values, not real passwords: the suite checks persistence, lookup and conditional writes, not
 * hashing. Concurrent cases can expose read-then-write races but cannot prove every interleaving.
 *
 * @param <TUser> the application's user type
 */
public interface IdentityUserStoreContract<TUser extends IdentityUser> {
  /**
   * A fresh fixture for one test.
   *
   * @return the fixture
   * @throws Exception when it cannot be built
   */
  IdentityUserStoreFixture<TUser> newFixture() throws Exception;

  /**
   * Whether to seed imported hashes through {@link IdentityUserStoreFixture#setLegacyCredential}
   * and check lookup, clearing, imported upgrades, and that a reset drops the imported hash. Off by
   * default, for a store that never imports passwords.
   *
   * @return whether to check legacy credentials
   */
  default boolean legacyCredentials() {
    return false;
  }

  /**
   * A credential with fixed values, as a store would hold it.
   *
   * @param hashByte the hex byte the hash repeats
   * @param saltByte the hex byte the salt repeats
   * @param params the params, or {@code null}
   * @return the credential
   */
  private static PasswordCredential credential(
      String hashByte, String saltByte, @Nullable PasswordHashParams params) {
    return new PasswordCredential(
        Secret.of(hashByte.repeat(32)), Secret.of(saltByte.repeat(16)), params);
  }

  private static PasswordCredential original() {
    return credential("11", "22", new PasswordHashParams("pbkdf2-sha256", 600_000));
  }

  private static PasswordCredential replacement() {
    return credential("33", "44", new PasswordHashParams("pbkdf2-sha256", 700_000));
  }

  private static void assertCredential(
      @Nullable PasswordCredential expected, Optional<PasswordCredential> actual, String message) {
    if (expected == null) {
      assertTrue(actual.isEmpty(), message + ": expected no credential");
      return;
    }
    assertTrue(actual.isPresent(), message + ": expected a credential");
    assertTrue(expected.sameAs(actual.get()), message + ": credential differs");
  }

  private static <TUser extends IdentityUser> TUser create(
      IdentityUserStoreFixture<TUser> fixture, int sequence) throws Exception {
    return fixture.store().create(fixture.profile(sequence).profile(), original());
  }

  private static Optional<String> idOf(Optional<? extends IdentityUser> user) {
    return user.map(IdentityUser::id);
  }

  /**
   * Answers empty for unknown lookup keys and credentials.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Returns undefined for unknown lookup keys and credentials"
          + " [contract:identity-user-store/returns-undefined-unknown-lookup-keys]")
  default void returnsUndefinedUnknownLookupKeys() throws Exception {
    IdentityUserStoreFixture<TUser> fixture = newFixture();
    try {
      IdentityUserStore<TUser> store = fixture.store();
      assertTrue(store.findByIdentifier("missing-identity-contract@example.invalid").isEmpty());
      assertTrue(store.findByEmail("missing-identity-contract@example.invalid").isEmpty());
      assertTrue(store.getCredential(fixture.unknownUserId()).isEmpty());
    } finally {
      fixture.dispose();
    }
  }

  /**
   * Creates distinct users and resolves each profile's lookup keys.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Creates distinct users and resolves each profile's lookup keys"
          + " [contract:identity-user-store/creates-distinct-users-resolves-each]")
  default void createsDistinctUsersResolvesEach() throws Exception {
    IdentityUserStoreFixture<TUser> fixture = newFixture();
    try {
      IdentityUserStore<TUser> store = fixture.store();
      TUser first = create(fixture, 1);
      TUser second = create(fixture, 2);
      assertFalse(first.id().isEmpty());
      assertFalse(second.id().isEmpty());
      assertNotEquals(first.id(), second.id(), "distinct users must have distinct ids");
      List<TUser> users = List.of(first, second);
      for (int sequence = 1; sequence <= 2; sequence++) {
        IdentityUserContractProfile profile = fixture.profile(sequence);
        String id = users.get(sequence - 1).id();
        assertEquals(Optional.of(id), idOf(store.findByIdentifier(profile.identifier())));
        assertEquals(Optional.of(id), idOf(store.findByEmail(profile.email())));
        assertCredential(original(), store.getCredential(id), "the created credential");
      }
    } finally {
      fixture.dispose();
    }
  }

  /**
   * Replaces every credential field without changing another user.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Replaces every credential field without changing another user"
          + " [contract:identity-user-store/replaces-every-credential-field-without]")
  default void replacesEveryCredentialFieldWithout() throws Exception {
    IdentityUserStoreFixture<TUser> fixture = newFixture();
    try {
      IdentityUserStore<TUser> store = fixture.store();
      TUser first = create(fixture, 1);
      TUser second = create(fixture, 2);
      store.setCredential(first.id(), replacement());
      assertCredential(replacement(), store.getCredential(first.id()), "the replaced credential");
      assertCredential(original(), store.getCredential(second.id()), "another user's credential");
      PasswordCredential bare = credential("11", "22", null);
      store.setCredential(first.id(), bare);
      assertCredential(bare, store.getCredential(first.id()), "a credential without params");
    } finally {
      fixture.dispose();
    }
  }

  /**
   * Compares credential values, including every parameter and absent params.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Compares credential values, including every parameter and absent params"
          + " [contract:identity-user-store/compares-credential-values-including-every]")
  default void comparesCredentialValuesIncludingEvery() throws Exception {
    IdentityUserStoreFixture<TUser> fixture = newFixture();
    try {
      IdentityUserStore<TUser> store = fixture.store();
      TUser user = create(fixture, 1);
      PasswordHashParams params = new PasswordHashParams("pbkdf2-sha256", 600_000);
      List<PasswordCredential> mismatches =
          List.of(
              credential("33", "22", params),
              credential("11", "44", params),
              credential("11", "22", new PasswordHashParams("other", 600_000)),
              credential("11", "22", new PasswordHashParams("pbkdf2-sha256", 600_001)),
              credential("11", "22", null));
      for (PasswordCredential expected : mismatches) {
        assertFalse(store.replaceCredential(user.id(), expected, replacement(), null));
        assertCredential(
            original(),
            store.getCredential(user.id()),
            "a failed compare-and-set must preserve the winner");
      }
      assertTrue(store.replaceCredential(user.id(), original(), replacement(), null));
      assertCredential(replacement(), store.getCredential(user.id()), "the replaced credential");
      assertFalse(store.replaceCredential(user.id(), original(), original(), null));
      assertCredential(
          replacement(),
          store.getCredential(user.id()),
          "read after a lost compare-and-set must see the committed credential");
      PasswordCredential bare = credential("11", "22", null);
      store.setCredential(user.id(), bare);
      assertTrue(
          store.replaceCredential(user.id(), credential("11", "22", null), replacement(), null));
    } finally {
      fixture.dispose();
    }
  }

  /**
   * Upgrades an absent credential only once, however many callers race.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Upgrades an absent credential only once"
          + " [contract:identity-user-store/upgrades-absent-credential-only-once]")
  default void upgradesAbsentCredentialOnlyOnce() throws Exception {
    IdentityUserStoreFixture<TUser> fixture = newFixture();
    try {
      IdentityUserStore<TUser> store = fixture.store();
      TUser user = create(fixture, 1);
      fixture.removeCredential(user.id());
      assertTrue(store.getCredential(user.id()).isEmpty());
      List<Boolean> results =
          AuthRequestFixtures.race(
              8, i -> store.replaceCredential(user.id(), null, replacement(), null));
      assertEquals(
          1,
          results.stream().filter(Boolean::booleanValue).count(),
          "exactly one concurrent imported upgrade may win");
      assertCredential(replacement(), store.getCredential(user.id()), "the upgraded credential");
    } finally {
      fixture.dispose();
    }
  }

  /**
   * Allows exactly one of several concurrent replacements of the same credential.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Allows exactly one concurrent replacement of the same credential"
          + " [contract:identity-user-store/allows-exactly-concurrent-replacement-same]")
  default void allowsExactlyConcurrentReplacementSame() throws Exception {
    IdentityUserStoreFixture<TUser> fixture = newFixture();
    try {
      IdentityUserStore<TUser> store = fixture.store();
      TUser user = create(fixture, 1);
      TUser other = create(fixture, 2);
      List<PasswordCredential> candidates = new ArrayList<>();
      for (int i = 0; i < 8; i++) {
        candidates.add(
            credential(
                String.format("%02x", i + 5),
                "44",
                new PasswordHashParams("pbkdf2-sha256", 700_000)));
      }
      List<Boolean> results =
          AuthRequestFixtures.race(
              8, i -> store.replaceCredential(user.id(), original(), candidates.get(i), null));
      assertEquals(
          1,
          results.stream().filter(Boolean::booleanValue).count(),
          "exactly one concurrent replacement may win");
      assertCredential(
          candidates.get(results.indexOf(true)),
          store.getCredential(user.id()),
          "the winning credential");
      assertCredential(original(), store.getCredential(other.id()), "another user's credential");
    } finally {
      fixture.dispose();
    }
  }

  /**
   * Resets the credential and revokes every session of the user, and only that user.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Resets the credential and revokes every session of the user, and only that user"
          + " [contract:identity-user-store/resets-credential-revokes-every-session]")
  default void resetsCredentialRevokesEverySession() throws Exception {
    IdentityUserStoreFixture<TUser> fixture = newFixture();
    try {
      IdentityUserStore<TUser> store = fixture.store();
      IdentityUserResetSetup<TUser> setup =
          IdentityUserResetSetup.of(fixture, original(), legacyCredentials());
      assertEquals(
          2,
          store.resetCredential(setup.user.id(), replacement()),
          "resetCredential must report the sessions it revoked");
      assertCredential(replacement(), store.getCredential(setup.user.id()), "the reset credential");
      assertEquals(
          List.of(false, false),
          setup.liveness(fixture),
          "resetCredential revokes every session of the user");
      if (legacyCredentials()) {
        assertTrue(
            store.getLegacyCredential(setup.user.id()).isEmpty(),
            "resetCredential drops the imported hash");
      }
      assertCredential(
          original(), store.getCredential(setup.other.id()), "another user's credential");
      assertTrue(
          fixture.isSessionLive(setup.otherSession),
          "resetCredential must not revoke another user's sessions");
      assertEquals(0, store.resetCredential(setup.user.id(), replacement()));
    } finally {
      fixture.dispose();
    }
  }

  /**
   * Changes nothing when the reset fails at any of its steps, each tried on a fresh fixture.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Changes nothing when the reset fails at any step"
          + " [contract:identity-user-store/changes-nothing-reset-fails-step]")
  default void changesNothingResetFailsStep() throws Exception {
    List<IdentityUserStoreFixture.ResetStep> steps =
        legacyCredentials()
            ? List.of(
                IdentityUserStoreFixture.ResetStep.CREDENTIAL,
                IdentityUserStoreFixture.ResetStep.LEGACY,
                IdentityUserStoreFixture.ResetStep.SESSIONS)
            : List.of(
                IdentityUserStoreFixture.ResetStep.CREDENTIAL,
                IdentityUserStoreFixture.ResetStep.SESSIONS);
    for (IdentityUserStoreFixture.ResetStep step : steps) {
      IdentityUserStoreFixture<TUser> fixture = newFixture();
      try {
        IdentityUserStore<TUser> store = fixture.store();
        IdentityUserResetSetup<TUser> setup =
            IdentityUserResetSetup.of(fixture, original(), legacyCredentials());
        fixture.failNextReset(step);
        assertThrows(
            Exception.class,
            () -> store.resetCredential(setup.user.id(), replacement()),
            "resetCredential must throw when the " + step + " step fails");
        assertCredential(
            original(),
            store.getCredential(setup.user.id()),
            "a reset failing at " + step + " must leave the credential unchanged");
        assertEquals(
            List.of(true, true),
            setup.liveness(fixture),
            "a reset failing at " + step + " must leave the sessions live");
        if (legacyCredentials()) {
          assertEquals(
              Optional.of("imported-hash-one"),
              store.getLegacyCredential(setup.user.id()).map(Secret::expose),
              "a reset failing at " + step + " must leave the imported hash in place");
        }
      } finally {
        fixture.dispose();
      }
    }
  }

  /**
   * Verifies only the email a link was issued for, idempotently.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Verifies only the issued-for email and is idempotent"
          + " [contract:identity-user-store/verifies-only-issued-email-idempotent]")
  default void verifiesOnlyIssuedEmailIdempotent() throws Exception {
    IdentityUserStoreFixture<TUser> fixture = newFixture();
    try {
      IdentityUserStore<TUser> store = fixture.store();
      TUser user = create(fixture, 1);
      TUser other = create(fixture, 2);
      String originalEmail = fixture.profile(1).email();
      String changedEmail = "changed-identity-contract@example.invalid";
      assertFalse(fixture.isEmailVerified(user.id()));
      fixture.setEmail(user.id(), changedEmail);
      store.markEmailVerified(user.id(), originalEmail);
      assertFalse(
          fixture.isEmailVerified(user.id()),
          "a token for an old email must not verify the new one");
      store.markEmailVerified(user.id(), changedEmail);
      store.markEmailVerified(user.id(), changedEmail);
      assertTrue(fixture.isEmailVerified(user.id()));
      assertFalse(fixture.isEmailVerified(other.id()));
    } finally {
      fixture.dispose();
    }
  }

  /**
   * Upgrades an imported credential only while its imported hash stands. Skipped unless {@link
   * #legacyCredentials()} is on.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Upgrades an imported credential only while its imported hash stands"
          + " [contract:identity-user-store/upgrades-imported-credential-only-imported]")
  default void upgradesImportedCredentialOnlyImported() throws Exception {
    assumeTrue(legacyCredentials(), "the store does not import passwords");
    IdentityUserStoreFixture<TUser> fixture = newFixture();
    try {
      IdentityUserStore<TUser> store = fixture.store();
      TUser user = create(fixture, 1);
      fixture.removeCredential(user.id());
      fixture.setLegacyCredential(user.id(), Secret.of("imported-hash-one"));
      assertFalse(
          store.replaceCredential(
              user.id(),
              null,
              replacement(),
              new ReplaceCredentialBinding(Secret.of("imported-hash-two"))),
          "an imported upgrade must not outlive its imported hash");
      store.clearLegacyCredential(user.id());
      assertFalse(
          store.replaceCredential(
              user.id(),
              null,
              replacement(),
              new ReplaceCredentialBinding(Secret.of("imported-hash-one"))),
          "an imported upgrade must not outlive its imported hash");
      assertTrue(store.getCredential(user.id()).isEmpty());
      fixture.setLegacyCredential(user.id(), Secret.of("imported-hash-one"));
      assertTrue(
          store.replaceCredential(
              user.id(),
              null,
              replacement(),
              new ReplaceCredentialBinding(Secret.of("imported-hash-one"))));
      assertCredential(replacement(), store.getCredential(user.id()), "the upgraded credential");
    } finally {
      fixture.dispose();
    }
  }

  /**
   * Clears the selected user's imported credential, idempotently. Skipped unless {@link
   * #legacyCredentials()} is on.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Clears the selected imported credential and is idempotent"
          + " [contract:identity-user-store/clears-selected-imported-credential-idempotent]")
  default void clearsSelectedImportedCredentialIdempotent() throws Exception {
    assumeTrue(legacyCredentials(), "the store does not import passwords");
    IdentityUserStoreFixture<TUser> fixture = newFixture();
    try {
      IdentityUserStore<TUser> store = fixture.store();
      TUser user = create(fixture, 1);
      TUser other = create(fixture, 2);
      assertTrue(store.getLegacyCredential(user.id()).isEmpty());
      fixture.setLegacyCredential(user.id(), Secret.of("imported-hash-one"));
      fixture.setLegacyCredential(other.id(), Secret.of("imported-hash-two"));
      assertEquals(
          Optional.of("imported-hash-one"),
          store.getLegacyCredential(user.id()).map(Secret::expose));
      store.clearLegacyCredential(user.id());
      store.clearLegacyCredential(user.id());
      assertTrue(store.getLegacyCredential(user.id()).isEmpty());
      assertEquals(
          Optional.of("imported-hash-two"),
          store.getLegacyCredential(other.id()).map(Secret::expose));
      assertCredential(original(), store.getCredential(user.id()), "the native credential");
    } finally {
      fixture.dispose();
    }
  }
}
