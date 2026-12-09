import { runIdentityUserStoreContractTests } from "../src/testing/contract/mod.ts";
import { HarnessUsers } from "./identity-harness.ts";

const setup = (users: HarnessUsers, id: string) => {
  const record = users.records.get(id);
  if (!record) throw new Error(`no user ${id}`);
  return record;
};

runIdentityUserStoreContractTests({
  describeName: "the identity harness's user store",
  legacyCredentials: true,
  makeFixture: () => {
    const users = new HarnessUsers();
    return {
      store: users.store(async () => false),
      unknownUserId: "user-999",
      makeProfile: (n) => ({
        profile: { login: `user${n}`, email: `user${n}@example.invalid` },
        identifier: `user${n}`,
        email: `user${n}@example.invalid`,
      }),
      removeCredential: async (id) => {
        setup(users, id).credential = undefined;
      },
      setEmail: async (id, email) => {
        const record = setup(users, id);
        record.user.email = email;
        record.verified = false;
      },
      isEmailVerified: async (id) => setup(users, id).verified,
      setLegacyCredential: async (id, hash) => {
        setup(users, id).legacy = hash;
      },
      startSession: async (id) => users.startSession(id),
      isSessionLive: async (key) => users.sessions.has(key),
      failNextReset: (step) => {
        users.failReset = step;
      },
    };
  },
});
