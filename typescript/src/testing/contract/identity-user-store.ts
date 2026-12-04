/**
 * Reusable checks for app-owned identity users and password credentials.
 * Optional capabilities are selected explicitly so an omitted implementation
 * cannot silently pass a capability the application intends to provide.
 * @module
 */

import { afterEach, assert, beforeEach, describe, expect, it } from "vitest";
import type {
  IdentityUser,
  IdentityUserStore,
} from "../../identity/service.ts";
import type { PasswordCredential } from "../../identity/password.ts";

/** App-specific profile and lookup keys for one fresh test user. */
export interface IdentityUserContractProfile {
  /** Valid sign-up fields for your application. */
  profile: Record<string, unknown>;
  /** Identifier that findByIdentifier must resolve for this profile. */
  identifier: string;
  /** Email that findByEmail must resolve for this profile. */
  email: string;
}

/** Isolated store and app-owned setup helpers for one test. */
export interface IdentityUserStoreContractFixture<User extends IdentityUser> {
  /** Fresh, empty implementation being verified. */
  store: IdentityUserStore<User>;
  /** Valid app-shaped user id that is absent from this fixture. */
  unknownUserId: string;
  /** Distinct valid profiles; return the same profile for the same sequence (1 or 2). */
  makeProfile(sequence: number): IdentityUserContractProfile;
  /** Remove a native credential to exercise compare-and-set from undefined. */
  removeCredential?(userId: string): Promise<void>;
  /** Change the current email without verifying it. */
  setEmail(userId: string, email: string): Promise<void>;
  /** Read the persisted verification flag. */
  isEmailVerified(userId: string): Promise<boolean>;
  /** Seed an imported hash. Required for legacyCredentials. */
  setLegacyCredential?(userId: string, hash: string): Promise<void>;
  /** Start a live session for the user and return its id. */
  startSession(userId: string): Promise<string>;
  /** Whether the application would still accept the session. */
  isSessionLive(sessionId: string): Promise<boolean>;
  /**
   * Make the next resetCredential call throw at `step`, after the other
   * writes have had their chance to run inside the transaction. The suite
   * calls it once for each step (`"legacy"` only
   * with legacyCredentials) to prove that no write survives another failing,
   * whichever order your transaction runs them in.
   */
  failNextReset(
    step: "credential" | "legacy" | "sessions",
  ): Promise<void> | void;
  /** Release resources and remove this test's records after all calls finish. */
  dispose?(): Promise<void> | void;
}

/** Options for runIdentityUserStoreContractTests. */
export interface IdentityUserStoreContractOptions<User extends IdentityUser> {
  /** Create an isolated fixture for each test. */
  makeFixture():
    | IdentityUserStoreContractFixture<User>
    | Promise<IdentityUserStoreContractFixture<User>>;
  /** Override the outer suite's name. */
  describeName?: string;
  /**
   * Seed imported hashes through `setLegacyCredential` and check lookup,
   * clearing, imported upgrades, and that a reset drops the imported hash.
   * Leave it off for a store that never imports passwords.
   */
  legacyCredentials?: boolean;
}

const ORIGINAL: PasswordCredential = {
  hash: "11".repeat(32),
  salt: "22".repeat(16),
  params: { algorithm: "pbkdf2-sha256", iterations: 600_000 },
};
const REPLACEMENT: PasswordCredential = {
  hash: "33".repeat(32),
  salt: "44".repeat(16),
  params: { algorithm: "pbkdf2-sha256", iterations: 700_000 },
};

async function drain<T>(calls: Promise<T>[]): Promise<T[]> {
  const results = await Promise.allSettled(calls);
  return results.map((result) => {
    if (result.status === "rejected") throw result.reason;
    return result.value;
  });
}

/**
 * Register the IdentityUserStore suite in a Vitest test file. Credential fixtures
 * are serialized values, not real passwords: these checks verify persistence,
 * lookup, and conditional writes, rather than password hashing. Concurrent
 * checks can expose read-then-write races but cannot prove every interleaving.
 * Application validation and identifier normalization remain
 * app-owned and are outside this suite.
 */
export function runIdentityUserStoreContractTests<User extends IdentityUser>(
  options: IdentityUserStoreContractOptions<User>,
): void {
  describe(options.describeName ?? "IdentityUserStore contract", () => {
    let fixture: IdentityUserStoreContractFixture<User>;
    let store: IdentityUserStore<User>;
    beforeEach(async () => {
      fixture = await options.makeFixture();
      store = fixture.store;
    });
    afterEach(async () => {
      await fixture?.dispose?.();
    });

    async function create(sequence = 1): Promise<User> {
      return await store.create(
        fixture.makeProfile(sequence).profile,
        structuredClone(ORIGINAL),
      );
    }

    it("returns undefined for unknown lookup keys and credentials [contract:identity-user-store/returns-undefined-unknown-lookup-keys]", async () => {
      expect(
        await store.findByIdentifier(
          "missing-identity-contract@example.invalid",
        ),
      ).toBe(undefined);
      expect(
        await store.findByEmail("missing-identity-contract@example.invalid"),
      ).toBe(undefined);
      expect(await store.getCredential(fixture.unknownUserId)).toBe(undefined);
    });
    it("creates distinct users and resolves each profile's lookup keys [contract:identity-user-store/creates-distinct-users-resolves-each]", async () => {
      const first = await create();
      const second = await create(2);
      assert(first.id.length > 0);
      assert(second.id.length > 0);
      assert(first.id !== second.id, "distinct users must have distinct ids");
      for (const [sequence, user] of [
        [1, first],
        [2, second],
      ] as const) {
        const profile = fixture.makeProfile(sequence);
        expect(
          (await store.findByIdentifier(profile.identifier))?.id,
        ).toStrictEqual(user.id);
        expect((await store.findByEmail(profile.email))?.id).toStrictEqual(
          user.id,
        );
        expect(await store.getCredential(user.id)).toStrictEqual(ORIGINAL);
      }
    });
    it("replaces every credential field without changing another user [contract:identity-user-store/replaces-every-credential-field-without]", async () => {
      const first = await create();
      const second = await create(2);
      await store.setCredential(first.id, structuredClone(REPLACEMENT));
      expect(await store.getCredential(first.id)).toStrictEqual(REPLACEMENT);
      expect(await store.getCredential(second.id)).toStrictEqual(ORIGINAL);
      await store.setCredential(first.id, {
        hash: ORIGINAL.hash,
        salt: ORIGINAL.salt,
      });
      expect(await store.getCredential(first.id)).toStrictEqual({
        hash: ORIGINAL.hash,
        salt: ORIGINAL.salt,
      });
    });

    it("compares credential values, including every parameter and absent params [contract:identity-user-store/compares-credential-values-including-every]", async () => {
      const user = await create();
      const mismatches: PasswordCredential[] = [
        { ...ORIGINAL, hash: REPLACEMENT.hash },
        { ...ORIGINAL, salt: REPLACEMENT.salt },
        { ...ORIGINAL, params: { algorithm: "other", iterations: 600_000 } },
        {
          ...ORIGINAL,
          params: { algorithm: "pbkdf2-sha256", iterations: 600_001 },
        },
        { hash: ORIGINAL.hash, salt: ORIGINAL.salt },
      ];
      for (const expected of mismatches) {
        expect(
          await store.replaceCredential(user.id, expected, REPLACEMENT),
        ).toBe(false);
        expect(
          await store.getCredential(user.id),
          "a failed compare-and-set must preserve the winner",
        ).toStrictEqual(ORIGINAL);
      }
      expect(
        await store.replaceCredential(
          user.id,
          structuredClone(ORIGINAL),
          REPLACEMENT,
        ),
      ).toBe(true);
      expect(await store.getCredential(user.id)).toStrictEqual(REPLACEMENT);
      expect(await store.replaceCredential(user.id, ORIGINAL, ORIGINAL)).toBe(
        false,
      );
      expect(
        await store.getCredential(user.id),
        "read after a lost compare-and-set must see the committed credential",
      ).toStrictEqual(REPLACEMENT);
      await store.setCredential(user.id, {
        hash: ORIGINAL.hash,
        salt: ORIGINAL.salt,
      });
      expect(
        await store.replaceCredential(
          user.id,
          {
            hash: ORIGINAL.hash,
            salt: ORIGINAL.salt,
          },
          REPLACEMENT,
        ),
      ).toBe(true);
    });
    it("upgrades an absent credential only once [contract:identity-user-store/upgrades-absent-credential-only-once]", async () => {
      const user = await create();
      assert.exists(
        fixture.removeCredential,
        "removeCredential setup helper is required",
      );
      await fixture.removeCredential(user.id);
      expect(await store.getCredential(user.id)).toBe(undefined);
      const results = await drain(
        Array.from({ length: 8 }, () =>
          store.replaceCredential(
            user.id,
            undefined,
            structuredClone(REPLACEMENT),
          ),
        ),
      );
      expect(
        results.filter(Boolean).length,
        "exactly one concurrent imported upgrade may win",
      ).toStrictEqual(1);
      expect(await store.getCredential(user.id)).toStrictEqual(REPLACEMENT);
    });
    it("allows exactly one concurrent replacement of the same credential [contract:identity-user-store/allows-exactly-concurrent-replacement-same]", async () => {
      const user = await create();
      const other = await create(2);
      const candidates = Array.from({ length: 8 }, (_, index) => ({
        ...REPLACEMENT,
        hash: (index + 5).toString(16).padStart(2, "0").repeat(32),
      }));
      const results = await drain(
        candidates.map((credential) =>
          store.replaceCredential(
            user.id,
            structuredClone(ORIGINAL),
            credential,
          ),
        ),
      );
      expect(
        results.filter(Boolean).length,
        "exactly one concurrent replacement may win",
      ).toStrictEqual(1);
      expect(await store.getCredential(user.id)).toStrictEqual(
        candidates[results.indexOf(true)],
      );
      expect(await store.getCredential(other.id)).toStrictEqual(ORIGINAL);
    });
    async function resetSetup(): Promise<{
      user: User;
      other: User;
      sessions: string[];
      otherSession: string;
    }> {
      const user = await create();
      const other = await create(2);
      if (options.legacyCredentials) {
        assert.exists(fixture.setLegacyCredential);
        await fixture.setLegacyCredential(user.id, "imported-hash-one");
      }
      return {
        user,
        other,
        sessions: [
          await fixture.startSession(user.id),
          await fixture.startSession(user.id),
        ],
        otherSession: await fixture.startSession(other.id),
      };
    }
    async function liveness(ids: string[]): Promise<boolean[]> {
      return await Promise.all(ids.map((id) => fixture.isSessionLive(id)));
    }

    it("resets the credential and revokes every session of the user, and only that user [contract:identity-user-store/resets-credential-revokes-every-session]", async () => {
      const { user, other, sessions, otherSession } = await resetSetup();
      expect(
        await store.resetCredential(user.id, structuredClone(REPLACEMENT)),
        "resetCredential must report the sessions it revoked",
      ).toStrictEqual(2);
      expect(await store.getCredential(user.id)).toStrictEqual(REPLACEMENT);
      expect(
        await liveness(sessions),
        "resetCredential revokes every session of the user",
      ).toStrictEqual([false, false]);
      if (options.legacyCredentials) {
        expect(
          await store.getLegacyCredential(user.id),
          "resetCredential drops the imported hash",
        ).toBe(null);
      }
      expect(await store.getCredential(other.id)).toStrictEqual(ORIGINAL);
      expect(
        await fixture.isSessionLive(otherSession),
        "resetCredential must not revoke another user's sessions",
      ).toBe(true);
      expect(
        await store.resetCredential(user.id, structuredClone(REPLACEMENT)),
      ).toStrictEqual(0);
    });
    const steps = options.legacyCredentials
      ? (["credential", "legacy", "sessions"] as const)
      : (["credential", "sessions"] as const);
    for (const step of steps) {
      it(`changes nothing when the reset fails at the ${step} step [contract:identity-user-store/changes-nothing-reset-fails-step]`, async () => {
        const { user, sessions } = await resetSetup();
        await fixture.failNextReset(step);
        const outcome = await store
          .resetCredential(user.id, structuredClone(REPLACEMENT))
          .then(
            () => "resolved",
            () => "rejected",
          );
        expect(
          outcome,
          "resetCredential must reject when failNextReset injected a failure",
        ).toStrictEqual("rejected");
        expect(
          await store.getCredential(user.id),
          "a failed reset must leave the credential unchanged",
        ).toStrictEqual(ORIGINAL);
        expect(
          await liveness(sessions),
          "a failed reset must leave the sessions live",
        ).toStrictEqual([true, true]);
        if (options.legacyCredentials) {
          expect(
            await store.getLegacyCredential(user.id),
            "a failed reset must leave the imported hash in place",
          ).toStrictEqual("imported-hash-one");
        }
      });
    }
    it("verifies only the issued-for email and is idempotent [contract:identity-user-store/verifies-only-issued-email-idempotent]", async () => {
      const user = await create();
      const other = await create(2);
      const originalEmail = fixture.makeProfile(1).email;
      const changedEmail = "changed-identity-contract@example.invalid";
      expect(await fixture.isEmailVerified(user.id)).toBe(false);
      await fixture.setEmail(user.id, changedEmail);
      await store.markEmailVerified(user.id, originalEmail);
      expect(
        await fixture.isEmailVerified(user.id),
        "a token for an old email must not verify the new email",
      ).toBe(false);
      await store.markEmailVerified(user.id, changedEmail);
      await store.markEmailVerified(user.id, changedEmail);
      expect(await fixture.isEmailVerified(user.id)).toBe(true);
      expect(await fixture.isEmailVerified(other.id)).toBe(false);
    });
    if (options.legacyCredentials) {
      it("upgrades an imported credential only while its imported hash stands [contract:identity-user-store/upgrades-imported-credential-only-imported]", async () => {
        const user = await create();
        assert.exists(fixture.removeCredential);
        assert.exists(fixture.setLegacyCredential);
        await fixture.removeCredential(user.id);
        await fixture.setLegacyCredential(user.id, "imported-hash-one");

        expect(
          await store.replaceCredential(user.id, undefined, REPLACEMENT, {
            legacyCredential: "imported-hash-two",
          }),
          "an imported upgrade must not outlive its imported hash",
        ).toBe(false);
        await store.clearLegacyCredential(user.id);
        expect(
          await store.replaceCredential(user.id, undefined, REPLACEMENT, {
            legacyCredential: "imported-hash-one",
          }),
          "an imported upgrade must not outlive its imported hash",
        ).toBe(false);
        expect(await store.getCredential(user.id)).toBe(undefined);

        await fixture.setLegacyCredential(user.id, "imported-hash-one");
        expect(
          await store.replaceCredential(user.id, undefined, REPLACEMENT, {
            legacyCredential: "imported-hash-one",
          }),
        ).toBe(true);
        expect(await store.getCredential(user.id)).toStrictEqual(REPLACEMENT);
      });
    }
    if (options.legacyCredentials) {
      it("clears the selected imported credential and is idempotent [contract:identity-user-store/clears-selected-imported-credential-idempotent]", async () => {
        const user = await create();
        const other = await create(2);
        assert.exists(fixture.setLegacyCredential);
        expect(await store.getLegacyCredential(user.id)).toBe(null);
        await fixture.setLegacyCredential(user.id, "imported-hash-one");
        await fixture.setLegacyCredential(other.id, "imported-hash-two");
        expect(await store.getLegacyCredential(user.id)).toStrictEqual(
          "imported-hash-one",
        );
        await store.clearLegacyCredential(user.id);
        await store.clearLegacyCredential(user.id);
        expect(await store.getLegacyCredential(user.id)).toBe(null);
        expect(await store.getLegacyCredential(other.id)).toStrictEqual(
          "imported-hash-two",
        );
        expect(await store.getCredential(user.id)).toStrictEqual(ORIGINAL);
      });
    }
  });
}
