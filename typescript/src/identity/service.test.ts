import { assert, describe, expect, it, vi } from "vitest";
import { FakeTime } from "../_test_fake-time.ts";
import { delay } from "../utils/_delay.ts";
import { rejection } from "../_test_assert.ts";
import type { CodeDeliveryMessage, DeliveryMessage } from "./delivery.ts";
import type { IdentityEvent } from "./events.ts";
import { EmailOtpService, MemoryOtpStore } from "./otp.ts";
import {
  DEFAULT_PBKDF2_ITERATIONS,
  generateSalt,
  hashPassword,
  LEGACY_PBKDF2_ITERATIONS,
  type PasswordCredential,
  type PasswordHasher,
  PasswordIdentityService,
  PBKDF2_SHA256,
} from "./password.ts";
import {
  MemoryTokenFlowStore,
  TokenFlowService,
  type TokenFlowStore,
  TokenPurpose,
} from "./token-flow.ts";
import {
  DefaultAccountLockout,
  type AccountLockout,
  MemoryLockoutStore,
} from "./lockout.ts";
import {
  MemoryRateLimitStore,
  DefaultRateLimiter,
  type RateLimiter,
} from "./rate-limit.ts";
import { IdentityError } from "./errors.ts";
import {
  type IdentityRateLimiters,
  IdentityService,
  type IdentityServiceOptions,
  type IdentityUserStore,
} from "./service.ts";
import {
  type LegacyPasswordVerifier,
  PasswordNotCheckedError,
  pbkdf2Verifier,
} from "./migration.ts";
import {
  createSignInLinkBinding,
  SIGN_IN_LINK_BINDING_PARAM,
  verifySignInLinkBinding,
} from "./sign-in-link-binding.ts";

interface TestUser {
  id: string;
  email?: string;
  username?: string;
}

function serviceWithoutSignInFloor(
  options: IdentityServiceOptions<TestUser>,
): IdentityService<TestUser> {
  return new IdentityService<TestUser>({
    failedSignInFloorMs: 0,
    ...options,
  });
}

function makeStore() {
  const byId = new Map<string, TestUser>();
  const emailToId = new Map<string, string>();
  const usernameToId = new Map<string, string>();
  const creds = new Map<string, PasswordCredential>();
  const verified = new Set<string>();
  let seq = 0;

  const store: IdentityUserStore<TestUser> = {
    create(profile, credential) {
      const id = `u${++seq}`;
      const user: TestUser = {
        id,
        email: profile.email as string | undefined,
        username: profile.username as string | undefined,
      };
      byId.set(id, user);
      if (user.email) emailToId.set(user.email, id);
      if (user.username) usernameToId.set(user.username, id);
      creds.set(id, credential);
      return Promise.resolve(user);
    },
    findByIdentifier(identifier) {
      const id = emailToId.get(identifier) ?? usernameToId.get(identifier);
      return Promise.resolve(id ? byId.get(id) : undefined);
    },
    findByEmail(email) {
      const id = emailToId.get(email);
      return Promise.resolve(id ? byId.get(id) : undefined);
    },
    emailOf(user) {
      return byId.get(user.id)?.email;
    },
    getCredential(userId) {
      return Promise.resolve(creds.get(userId));
    },
    setCredential(userId, credential) {
      creds.set(userId, credential);
      return Promise.resolve();
    },
    resetCredential(userId, credential) {
      creds.set(userId, credential);
      return Promise.resolve(0);
    },
    replaceCredential(userId, expected, credential) {
      if (creds.get(userId) !== expected) return Promise.resolve(false);
      creds.set(userId, credential);
      return Promise.resolve(true);
    },
    getLegacyCredential: () => Promise.resolve(null),
    clearLegacyCredential: () => Promise.resolve(),
    markEmailVerified(userId, email) {
      const user = byId.get(userId);
      if (!user) return Promise.resolve();
      if (email !== undefined && user.email !== email) {
        return Promise.resolve();
      }
      verified.add(userId);
      return Promise.resolve();
    },
  };

  function changeEmail(userId: string, email: string): void {
    const user = byId.get(userId)!;
    if (user.email) emailToId.delete(user.email);
    user.email = email;
    emailToId.set(email, userId);
  }

  return { store, verified, changeEmail };
}

function eventsOfType<T extends IdentityEvent["type"]>(
  events: IdentityEvent[],
  type: T,
): Extract<IdentityEvent, { type: T }>[] {
  return events.filter(
    (event): event is Extract<IdentityEvent, { type: T }> =>
      event.type === type,
  );
}

function lastEventOfType<T extends IdentityEvent["type"]>(
  events: IdentityEvent[],
  type: T,
): Extract<IdentityEvent, { type: T }> {
  const last = eventsOfType(events, type).at(-1);
  assert.exists(last, `expected a ${type} event`);
  return last;
}

function makeEventService(options?: {
  onEvent?: (event: IdentityEvent) => void | Promise<void>;
  limit?: number;
  ttl?: IdentityServiceOptions<TestUser>["ttl"];
  sessions?: IdentityServiceOptions<TestUser>["sessions"];
}) {
  const { store, verified } = makeStore();
  const events: IdentityEvent[] = [];
  const minted = {
    passwordReset: [] as string[],
    emailVerification: [] as string[],
    accountUnlock: [] as string[],
    signInLink: [] as string[],
  };
  const service = serviceWithoutSignInFloor({
    users: store,
    tokens: new TokenFlowService({ store: new MemoryTokenFlowStore() }),
    sessions: options?.sessions ?? {
      revokeAllByUser: () => Promise.resolve(1),
      revokeOthers: () => Promise.resolve(0),
    },
    ttl: options?.ttl,
    delivery: {
      sendPasswordReset: (msg) => {
        minted.passwordReset.push(msg.token.expose());
      },
      sendEmailVerification: (msg) => {
        minted.emailVerification.push(msg.token.expose());
      },
      sendAccountUnlock: (msg) => {
        minted.accountUnlock.push(msg.token.expose());
      },
      sendSignInLink: (msg) => {
        minted.signInLink.push(msg.token.expose());
      },
    },
    rateLimiter:
      options?.limit !== undefined
        ? new DefaultRateLimiter({
            limit: options.limit,
            windowMs: 60_000,
            store: new MemoryRateLimitStore(),
          })
        : undefined,
    onEvent:
      options?.onEvent ??
      ((event) => {
        events.push(event);
      }),
  });
  return { service, events, verified, minted };
}

function makeService(extra?: { revoked?: string[] }) {
  const { store, verified, changeEmail } = makeStore();
  const sent: Array<{ hook: string; msg: DeliveryMessage }> = [];
  const revoked = extra?.revoked ?? [];
  const service = serviceWithoutSignInFloor({
    users: store,
    tokens: new TokenFlowService({ store: new MemoryTokenFlowStore() }),
    sessions: {
      revokeAllByUser(userId) {
        revoked.push(userId);
        return Promise.resolve(1);
      },
      revokeOthers() {
        return Promise.resolve(0);
      },
    },
    delivery: {
      sendPasswordReset: (msg) => {
        sent.push({ hook: "reset", msg });
      },
      sendEmailVerification: (msg) => {
        sent.push({ hook: "verify", msg });
      },
    },
    baseUrl: "https://app.example",
  });
  return { service, sent, verified, revoked, changeEmail };
}

describe("IdentityService", () => {
  it("signUp rejects a non-string password with no policy configured", async () => {
    const { service } = makeService();
    for (const password of [{}, { a: 1 }, 12345678901234, ["x"], true, null]) {
      const err = await rejection(
        () =>
          service.signUp({
            password: password as unknown as string,
            profile: { email: "a@b.co" },
          }),
        IdentityError,
        undefined,
        `${JSON.stringify(password)} must not reach the hash`,
      );
      expect((err as IdentityError).code).toStrictEqual("weak_password");
    }
  });

  it("resetPassword rejects a non-string password without burning the token", async () => {
    const { service, sent } = makeService();
    await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });
    await service.requestPasswordReset("a@b.co");
    const token = sent[0].msg.token;

    const err = await rejection(
      () =>
        service.resetPassword({
          token: token.expose(),
          password: {} as unknown as string,
        }),
      IdentityError,
    );
    expect((err as IdentityError).code).toStrictEqual("weak_password");

    assert.exists(
      await service.resetPassword({
        token: token.expose(),
        password: "goodpass1",
      }),
    );
    assert.exists(
      await service.signIn({ identifier: "a@b.co", password: "goodpass1" }),
    );
  });

  it("signUp applies the default password policy when none is configured", async () => {
    const { service } = makeService();
    for (const password of ["short", "a".repeat(257)]) {
      const err = await rejection(
        () => service.signUp({ password, profile: { email: "a@b.co" } }),
        IdentityError,
        undefined,
        `${password.length}-character password must not reach the hash`,
      );
      expect(err.code).toStrictEqual("weak_password");
    }
    assert.exists(
      await service.signUp({
        password: "a".repeat(256),
        profile: { email: "a@b.co" },
      }),
    );
  });

  it("resetPassword applies the default password policy without burning the token", async () => {
    const { service, sent } = makeService();
    await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });
    await service.requestPasswordReset("a@b.co");
    const token = sent[0].msg.token;

    for (const password of ["short", "a".repeat(257)]) {
      const err = await rejection(
        () => service.resetPassword({ token: token.expose(), password }),
        IdentityError,
        undefined,
        `${password.length}-character password must not reach the hash`,
      );
      expect(err.code).toStrictEqual("weak_password");
    }

    assert.exists(
      await service.resetPassword({
        token: token.expose(),
        password: "goodpass1",
      }),
    );
    assert.exists(
      await service.signIn({ identifier: "a@b.co", password: "goodpass1" }),
    );
  });

  it("signUp creates a user, signIn verifies credentials", async () => {
    const { service } = makeService();
    const user = await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co", username: "alice" },
    });
    assert.exists(user.id);

    expect(
      (
        await service.signIn({
          identifier: "a@b.co",
          password: "hunter2hunter2",
        })
      )?.id,
    ).toStrictEqual(user.id);
    expect(
      (
        await service.signIn({
          identifier: "alice",
          password: "hunter2hunter2",
        })
      )?.id,
    ).toStrictEqual(user.id);
    expect(
      await service.signIn({ identifier: "a@b.co", password: "nope" }),
    ).toStrictEqual(null);
    expect(
      await service.signIn({ identifier: "ghost", password: "hunter2hunter2" }),
    ).toStrictEqual(null);
  });

  it("signIn never looks up or resolves an empty identifier, even one a store keeps under an empty login", async () => {
    const { store } = makeStore();
    const findByIdentifier = store.findByIdentifier.bind(store);
    const looked: string[] = [];
    store.findByIdentifier = (identifier) => {
      looked.push(identifier);
      return findByIdentifier(identifier);
    };
    const resolved: string[] = [];
    const passwords = new PasswordIdentityService({ iterations: 10 });
    const identity = serviceWithoutSignInFloor({
      users: store,
      passwords,
      resolveUnknownIdentifier: ({ identifier }) => {
        resolved.push(identifier);
        return Promise.resolve(null);
      },
    });
    await identity.signUp({
      password: "correct horse battery",
      profile: { username: "", email: "e@example.com" },
    });
    for (const identifier of ["", " \t\n"]) {
      expect(
        await identity.signIn({
          identifier,
          password: "correct horse battery",
        }),
      ).toBeNull();
    }
    expect(looked).toEqual([]);
    expect(resolved).toEqual([]);
  });

  it("signIn spends a hash even when the user has no stored credential", async () => {
    const passwords = new PasswordIdentityService();
    using hashSpy = vi.spyOn(passwords, "hash");
    const store: IdentityUserStore<TestUser> = {
      create() {
        throw new Error("unused");
      },
      findByIdentifier(identifier) {
        return Promise.resolve(
          identifier === "sso@b.co"
            ? { id: "u1", email: "sso@b.co" }
            : undefined,
        );
      },
      findByEmail() {
        return Promise.resolve(undefined);
      },
      emailOf: (user) => user.email,
      getCredential() {
        return Promise.resolve(undefined);
      },
      setCredential() {
        return Promise.resolve();
      },
      resetCredential: () => Promise.resolve(0),
      replaceCredential: () => Promise.resolve(false),
      markEmailVerified: () => Promise.resolve(),
      getLegacyCredential: () => Promise.resolve(null),
      clearLegacyCredential: () => Promise.resolve(),
    };
    const service = serviceWithoutSignInFloor({ users: store, passwords });

    expect(
      await service.signIn({ identifier: "sso@b.co", password: "whatever12" }),
    ).toStrictEqual(null);
    expect(hashSpy.mock.calls.length).toStrictEqual(1);
  });

  it("password reset is enumeration-safe and rotates the credential + sessions", async () => {
    const { service, sent, revoked } = makeService();
    await service.signUp({
      password: "oldpassword1",
      profile: { email: "a@b.co", username: "alice" },
    });

    await service.requestPasswordReset("nobody@b.co");
    expect(sent.length).toStrictEqual(0);

    await service.requestPasswordReset("a@b.co");
    expect(sent.length).toStrictEqual(1);
    expect(sent[0].hook).toStrictEqual("reset");
    const { token, url } = sent[0].msg;
    expect(url).toStrictEqual(
      `https://app.example/reset-password?token=${token.expose()}`,
    );

    const result = await service.resetPassword({
      token: token.expose(),
      password: "newpassword1",
    });
    assert.exists(result);
    expect(revoked.length).toStrictEqual(1);
    expect(
      await service.signIn({ identifier: "a@b.co", password: "oldpassword1" }),
    ).toStrictEqual(null);
    expect(
      (
        await service.signIn({
          identifier: "a@b.co",
          password: "newpassword1",
        })
      )?.id,
    ).toStrictEqual(result!.userId);

    expect(
      await service.resetPassword({
        token: token.expose(),
        password: "again12345",
      }),
    ).toStrictEqual(null);
  });

  it("email verification delivers a link and marks verified on consume", async () => {
    const { service, sent, verified } = makeService();
    const user = await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });
    await service.requestEmailVerification({
      userId: user.id,
      email: "a@b.co",
    });
    expect(sent.length).toStrictEqual(1);
    expect(sent[0].hook).toStrictEqual("verify");
    const { token, url } = sent[0].msg;
    expect(url).toStrictEqual(
      `https://app.example/verify-email?token=${token.expose()}`,
    );

    const result = await service.verifyEmail({
      token: token.expose(),
      sessionUserId: user.id,
    });
    expect(result.status).toStrictEqual("success");
    if (result.status === "success") {
      expect(result.userId).toStrictEqual(user.id);
      expect(result.email).toStrictEqual("a@b.co");
    }
    expect(verified.has(user.id)).toStrictEqual(true);

    expect(
      (
        await service.verifyEmail({
          token: token.expose(),
          sessionUserId: user.id,
        })
      ).status,
    ).toStrictEqual("invalid");
    expect(
      (await service.verifyEmail({ token: "garbage", sessionUserId: user.id }))
        .status,
    ).toStrictEqual("invalid");
  });

  it("verifyEmail passes the address the token was issued for, so a link cannot verify an address swapped in afterwards", async () => {
    const { service, sent, verified, changeEmail } = makeService();
    const user = await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "attacker@evil.example" },
    });
    await service.requestEmailVerification({
      userId: user.id,
      email: "attacker@evil.example",
    });
    const { token } = sent[0].msg;

    changeEmail(user.id, "victim@corp.example");
    const result = await service.verifyEmail({
      token: token.expose(),
      sessionUserId: user.id,
    });

    expect(result.status).toStrictEqual("success");
    expect(verified.has(user.id)).toStrictEqual(false);
  });

  it("verifyEmail reports an expired token distinctly", async () => {
    using time = new FakeTime();
    const { service, sent } = makeService();
    const user = await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });
    await service.requestEmailVerification({
      userId: user.id,
      email: "a@b.co",
    });
    const { token } = sent[0].msg;

    await time.tickAsync(24 * 60 * 60 * 1000 + 1000);
    expect(
      (
        await service.verifyEmail({
          token: token.expose(),
          sessionUserId: user.id,
        })
      ).status,
    ).toStrictEqual("expired");
  });

  it("verifyEmail asks a request with no session to sign in, verifying nothing and keeping the link for its account", async () => {
    const { service, sent, verified } = makeService();
    const owner = await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });
    await service.requestEmailVerification({
      userId: owner.id,
      email: "a@b.co",
    });
    const { token } = sent[0].msg;

    for (const sessionUserId of [null, ""]) {
      expect(
        await service.verifyEmail({ token: token.expose(), sessionUserId }),
      ).toStrictEqual({ status: "sign-in-required" });
    }
    expect(verified.size, "a click with no session must not vouch").toBe(0);

    expect(
      await service.verifyEmail({
        token: token.expose(),
        sessionUserId: owner.id,
      }),
    ).toStrictEqual({ status: "success", userId: owner.id, email: "a@b.co" });
    expect(verified.has(owner.id)).toBe(true);
  });

  it("verifyEmail refuses another account's session, verifying neither account and keeping the link", async () => {
    const { service, sent, verified } = makeService();
    const owner = await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });
    const other = await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "other@b.co" },
    });
    await service.requestEmailVerification({
      userId: owner.id,
      email: "a@b.co",
    });
    const { token } = sent[0].msg;

    expect(
      await service.verifyEmail({
        token: token.expose(),
        sessionUserId: other.id,
      }),
    ).toStrictEqual({ status: "wrong-account" });
    expect(verified.size).toBe(0);

    expect(
      (
        await service.verifyEmail({
          token: token.expose(),
          sessionUserId: owner.id,
        })
      ).status,
    ).toStrictEqual("success");
    expect([...verified]).toStrictEqual([owner.id]);
  });

  it("verifyEmail reports an expired, spent or unknown link as such whatever session presents it", async () => {
    using time = new FakeTime();
    const { service, sent } = makeService();
    const owner = await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });
    await service.requestEmailVerification({
      userId: owner.id,
      email: "a@b.co",
    });
    const spent = sent[0].msg.token;
    expect(
      (
        await service.verifyEmail({
          token: spent.expose(),
          sessionUserId: owner.id,
        })
      ).status,
    ).toStrictEqual("success");
    await service.requestEmailVerification({
      userId: owner.id,
      email: "a@b.co",
    });
    const expiring = sent[1].msg.token;

    for (const sessionUserId of [null, "someone-else", owner.id]) {
      expect(
        (await service.verifyEmail({ token: spent.expose(), sessionUserId }))
          .status,
      ).toStrictEqual("invalid");
      expect(
        (await service.verifyEmail({ token: "garbage", sessionUserId })).status,
      ).toStrictEqual("invalid");
    }
    await time.tickAsync(24 * 60 * 60 * 1000 + 1000);
    for (const sessionUserId of [null, "someone-else"]) {
      expect(
        (await service.verifyEmail({ token: expiring.expose(), sessionUserId }))
          .status,
      ).toStrictEqual("expired");
    }
  });

  it("invalidates the minted token and stays uniform when delivery throws", async () => {
    const { store } = makeStore();
    const tokens = new TokenFlowService({ store: new MemoryTokenFlowStore() });
    let capturedToken = "";
    const service = serviceWithoutSignInFloor({
      users: store,
      tokens,
      delivery: {
        sendPasswordReset: (msg) => {
          capturedToken = msg.token.expose();
          throw new Error("mailer down");
        },
      },
    });
    await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });

    await service.requestPasswordReset("a@b.co");
    assert(capturedToken.length > 0);

    expect(
      await service.resetPassword({
        token: capturedToken,
        password: "newpassword1",
      }),
    ).toStrictEqual(null);
  });

  it("reports invalidated: false and leaves the token live when cleanup fails too", async () => {
    const { store } = makeStore();
    const tokens = new TokenFlowService({ store: new MemoryTokenFlowStore() });
    const realConsume = tokens.consume.bind(tokens);
    let failNextConsume = true;
    tokens.consume = (purpose, token) => {
      if (failNextConsume) {
        failNextConsume = false;
        return Promise.reject(new Error("store down"));
      }
      return realConsume(purpose, token);
    };
    const events: IdentityEvent[] = [];
    let capturedToken = "";
    const service = serviceWithoutSignInFloor({
      users: store,
      tokens,
      delivery: {
        sendPasswordReset: (msg) => {
          capturedToken = msg.token.expose();
          throw new Error("mailer down");
        },
      },
      onEvent: (event) => {
        events.push(event);
      },
    });
    await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });

    expect(await service.requestPasswordReset("a@b.co")).toStrictEqual(
      undefined,
    );
    expect(lastEventOfType(events, "delivery.failed")).toStrictEqual({
      type: "delivery.failed",
      hook: "sendPasswordReset",
      invalidated: false,
      error: "mailer down",
    });
    assert.exists(
      await service.resetPassword({
        token: capturedToken,
        password: "newpassword1",
      }),
      "invalidated: false means exactly this — an undelivered token stays live",
    );
  });

  it("verifyEmail leaves the link usable when markEmailVerified throws", async () => {
    const { store } = makeStore();
    const tokens = new TokenFlowService({ store: new MemoryTokenFlowStore() });
    let failNext = true;
    const marked: string[] = [];
    store.markEmailVerified = (userId) => {
      if (failNext) {
        failNext = false;
        return Promise.reject(new Error("db write failed"));
      }
      marked.push(userId);
      return Promise.resolve();
    };
    let capturedToken = "";
    const service = serviceWithoutSignInFloor({
      users: store,
      tokens,
      delivery: {
        sendEmailVerification: (msg) => {
          capturedToken = msg.token.expose();
        },
      },
    });
    const user = await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });
    await service.requestEmailVerification({
      userId: user.id,
      email: "a@b.co",
    });

    await rejection(
      () =>
        service.verifyEmail({ token: capturedToken, sessionUserId: user.id }),
      Error,
      "db write failed",
    );

    const result = await service.verifyEmail({
      token: capturedToken,
      sessionUserId: user.id,
    });
    expect(result.status).toStrictEqual("success");
    expect(marked).toStrictEqual([user.id]);
  });

  it("resetPassword reports failed and rethrows when session revocation throws", async () => {
    const { service, events, minted } = makeEventService({
      sessions: {
        revokeAllByUser: () => Promise.reject(new Error("session store down")),
        revokeOthers: () => Promise.resolve(0),
      },
    });
    const user = await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });
    await service.requestPasswordReset("a@b.co");

    await rejection(
      () =>
        service.resetPassword({
          token: minted.passwordReset[0],
          password: "newpassword1",
        }),
      Error,
      "session store down",
    );

    expect(eventsOfType(events, "password_reset.completed")).toStrictEqual([]);
    expect(
      lastEventOfType(events, "password_reset.failed").reason,
    ).toStrictEqual("session_revocation_failed");

    expect(
      (await service.signIn({ identifier: "a@b.co", password: "newpassword1" }))
        ?.id,
    ).toStrictEqual(user.id);
  });

  it("resetPassword lets exactly one of two concurrent submissions of a link set the password", async () => {
    using time = new FakeTime();
    const { store } = makeStore();
    const events: IdentityEvent[] = [];
    let resetToken = "";
    let credentialWrites = 0;
    const service = serviceWithoutSignInFloor({
      users: {
        ...store,
        async resetCredential(userId, credential) {
          if (credentialWrites++ === 0) await delay(200);
          return await store.resetCredential(userId, credential);
        },
      },
      tokens: new TokenFlowService({ store: new MemoryTokenFlowStore() }),
      delivery: {
        sendPasswordReset: (msg) => {
          resetToken = msg.token.expose();
        },
      },
      onEvent: (event) => {
        events.push(event);
      },
    });
    const user = await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });
    await service.requestPasswordReset("a@b.co");
    const passwords = ["firstpassword1", "secondpassword2"];

    const pending = Promise.all(
      passwords.map((password) =>
        service.resetPassword({ token: resetToken, password }),
      ),
    );
    const results = await time.settle(pending);

    const winners = results.flatMap((result, i) => (result ? [i] : []));
    expect(winners.length).toStrictEqual(1);
    const [winner] = winners;
    expect(results[winner]).toStrictEqual({ userId: user.id });
    expect(credentialWrites).toStrictEqual(1);
    expect(
      (
        await service.signIn({
          identifier: "a@b.co",
          password: passwords[winner],
        })
      )?.id,
    ).toStrictEqual(user.id);
    expect(
      await service.signIn({
        identifier: "a@b.co",
        password: passwords[1 - winner],
      }),
    ).toStrictEqual(null);
    expect(
      eventsOfType(events, "password_reset.completed").length,
    ).toStrictEqual(1);
  });

  it("enforces the password policy on signUp and resetPassword", async () => {
    const { store } = makeStore();
    const tokens = new TokenFlowService({ store: new MemoryTokenFlowStore() });
    let resetToken = "";
    const service = serviceWithoutSignInFloor({
      users: store,
      tokens,
      passwordPolicy: { minLength: 10 },
      delivery: {
        sendPasswordReset: (msg) => {
          resetToken = msg.token.expose();
        },
      },
    });

    const signUpErr = await rejection(
      () => service.signUp({ password: "short", profile: { email: "a@b.co" } }),
      IdentityError,
    );
    expect((signUpErr as IdentityError).code).toStrictEqual("weak_password");

    const user = await service.signUp({
      password: "longenough1",
      profile: { email: "a@b.co" },
    });
    assert.exists(user.id);

    await service.requestPasswordReset("a@b.co");
    const resetErr = await rejection(
      () => service.resetPassword({ token: resetToken, password: "short" }),
      IdentityError,
    );
    expect((resetErr as IdentityError).code).toStrictEqual("weak_password");

    const result = await service.resetPassword({
      token: resetToken,
      password: "newlongpass1",
    });
    assert.exists(result);
  });

  it("bounds the mail flows per address when no limiter is configured", async () => {
    const { service, sent } = makeService();
    await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });
    for (let i = 0; i < 10; i++) await service.requestPasswordReset("a@b.co");
    const err = await rejection(
      () => service.requestPasswordReset("A@B.co"),
      IdentityError,
    );
    expect((err as IdentityError).code).toStrictEqual("rate_limited");
    expect(sent.filter((m) => m.hook === "reset")).toHaveLength(10);
    await service.requestPasswordReset("other@b.co");
  });

  it("bounds email verification per user when no limiter is configured", async () => {
    const { service, sent } = makeService();
    const { id: userId } = await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });
    for (let i = 0; i < 10; i++) {
      await service.requestEmailVerification({ userId, email: "a@b.co" });
    }
    const err = await rejection(
      () => service.requestEmailVerification({ userId, email: "a@b.co" }),
      IdentityError,
    );
    expect((err as IdentityError).code).toStrictEqual("rate_limited");
    expect(sent.filter((m) => m.hook === "verify")).toHaveLength(10);
  });

  it("throttles signIn per identifier (429 + retryAfterMs)", async () => {
    const { store } = makeStore();
    const service = serviceWithoutSignInFloor({
      users: store,
      rateLimiter: new DefaultRateLimiter({
        limit: 3,
        windowMs: 60_000,
        store: new MemoryRateLimitStore(),
      }),
    });
    await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });

    for (let i = 0; i < 3; i++) {
      expect(
        await service.signIn({ identifier: "a@b.co", password: "wrong" }),
      ).toStrictEqual(null);
    }
    const err = await rejection(
      () => service.signIn({ identifier: "a@b.co", password: "wrong" }),
      IdentityError,
    );
    expect((err as IdentityError).code).toStrictEqual("rate_limited");
    expect(typeof (err as IdentityError).retryAfterMs).toStrictEqual("number");

    expect(
      await service.signIn({ identifier: "other@b.co", password: "x" }),
    ).toStrictEqual(null);
  });

  it("shares one signIn window across letter-casings of an identifier", async () => {
    const { store } = makeStore();
    const service = serviceWithoutSignInFloor({
      users: store,
      rateLimiter: new DefaultRateLimiter({
        limit: 3,
        windowMs: 60_000,
        store: new MemoryRateLimitStore(),
      }),
    });
    await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });

    for (const identifier of ["a@b.co", "A@b.co", "a@B.CO"]) {
      expect(
        await service.signIn({ identifier, password: "wrong" }),
      ).toStrictEqual(null);
    }
    const err = await rejection(
      () => service.signIn({ identifier: " A@B.CO ", password: "wrong" }),
      IdentityError,
    );
    expect((err as IdentityError).code).toStrictEqual("rate_limited");

    await service.resetSignInThrottle("A@B.co");
    expect(
      await service.signIn({ identifier: "a@b.co", password: "wrong" }),
    ).toStrictEqual(null);
  });

  it("throttles and resets on the normalizeIdentifier form", async () => {
    const { store } = makeStore();
    const service = serviceWithoutSignInFloor({
      users: store,
      normalizeIdentifier: (identifier) => identifier.replace(/[^\d+]/g, ""),
      rateLimiter: new DefaultRateLimiter({
        limit: 3,
        windowMs: 60_000,
        store: new MemoryRateLimitStore(),
      }),
    });

    for (const identifier of [
      "+1 555 010 0000",
      "+1-555-010-0000",
      "+15550100000",
    ]) {
      expect(
        await service.signIn({ identifier, password: "wrong" }),
      ).toStrictEqual(null);
    }
    const err = await rejection(
      () => service.signIn({ identifier: "+1 (555) 010-0000", password: "x" }),
      IdentityError,
    );
    expect((err as IdentityError).code).toStrictEqual("rate_limited");

    await service.resetSignInThrottle("+1 (555) 010 0000");
    expect(
      await service.signIn({ identifier: "+15550100000", password: "wrong" }),
    ).toStrictEqual(null);
  });

  it("keeps a case-preserving normalizeIdentifier's identifiers in separate windows", async () => {
    const { store } = makeStore();
    const service = serviceWithoutSignInFloor({
      users: store,
      normalizeIdentifier: (identifier) => identifier,
      rateLimiter: new DefaultRateLimiter({
        limit: 3,
        windowMs: 60_000,
        store: new MemoryRateLimitStore(),
      }),
    });
    await service.signUp({
      password: "attacker-pass",
      profile: { username: "Bob" },
    });
    await service.signUp({
      password: "victim-pass-1",
      profile: { username: "bob" },
    });

    for (let i = 0; i < 2; i++) {
      expect(
        await service.signIn({ identifier: "bob", password: "guess" }),
      ).toStrictEqual(null);
    }
    assert.exists(
      await service.signIn({ identifier: "Bob", password: "attacker-pass" }),
    );
    expect(
      await service.signIn({ identifier: "bob", password: "guess" }),
    ).toStrictEqual(null);
    const err = await rejection(
      () => service.signIn({ identifier: "bob", password: "guess" }),
      IdentityError,
    );
    expect((err as IdentityError).code).toStrictEqual("rate_limited");
  });

  it("looks up, reports and signs in on the normalizeIdentifier form", async () => {
    const { store } = makeStore();
    const looked: string[] = [];
    const findByIdentifier = store.findByIdentifier.bind(store);
    const events: IdentityEvent[] = [];
    const service = serviceWithoutSignInFloor({
      users: {
        ...store,
        findByIdentifier(identifier) {
          looked.push(identifier);
          return findByIdentifier(identifier);
        },
      },
      normalizeIdentifier: (identifier) =>
        identifier.includes("@") ? identifier.toLowerCase() : identifier,
      rateLimiter: new DefaultRateLimiter({
        limit: 2,
        windowMs: 60_000,
        store: new MemoryRateLimitStore(),
      }),
      onEvent: (event) => {
        events.push(event);
      },
    });
    await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });

    expect(
      await service.signIn({ identifier: " A@B.CO ", password: "wrong" }),
    ).toStrictEqual(null);
    expect(looked).toStrictEqual(["a@b.co"]);
    expect(lastEventOfType(events, "sign_in.failed").identifier).toStrictEqual(
      "a@b.co",
    );
    assert.exists(
      await service.signIn({
        identifier: "A@b.Co",
        password: "hunter2hunter2",
      }),
    );
    expect(
      lastEventOfType(events, "sign_in.succeeded").identifier,
    ).toStrictEqual("a@b.co");
  });

  it("throttles an unknown identifier identically (no enumeration via 429)", async () => {
    const { store } = makeStore();
    const service = serviceWithoutSignInFloor({
      users: store,
      rateLimiter: new DefaultRateLimiter({
        limit: 2,
        windowMs: 60_000,
        store: new MemoryRateLimitStore(),
      }),
    });
    expect(
      await service.signIn({ identifier: "ghost@b.co", password: "x" }),
    ).toStrictEqual(null);
    expect(
      await service.signIn({ identifier: "ghost@b.co", password: "x" }),
    ).toStrictEqual(null);
    const err = await rejection(
      () => service.signIn({ identifier: "ghost@b.co", password: "x" }),
      IdentityError,
    );
    expect((err as IdentityError).code).toStrictEqual("rate_limited");
  });

  it("resets the signIn throttle on a successful sign-in", async () => {
    const { store } = makeStore();
    const service = serviceWithoutSignInFloor({
      users: store,
      rateLimiter: new DefaultRateLimiter({
        limit: 2,
        windowMs: 60_000,
        store: new MemoryRateLimitStore(),
      }),
    });
    await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });

    expect(
      await service.signIn({ identifier: "a@b.co", password: "wrong" }),
    ).toStrictEqual(null);
    assert.exists(
      await service.signIn({
        identifier: "a@b.co",
        password: "hunter2hunter2",
      }),
    );
    expect(
      await service.signIn({ identifier: "a@b.co", password: "wrong" }),
    ).toStrictEqual(null);
    expect(
      await service.signIn({ identifier: "a@b.co", password: "wrong" }),
    ).toStrictEqual(null);
  });

  it("throttles requestPasswordReset per email, known and unknown alike", async () => {
    const { store } = makeStore();
    const sent: DeliveryMessage[] = [];
    const service = serviceWithoutSignInFloor({
      users: store,
      tokens: new TokenFlowService({ store: new MemoryTokenFlowStore() }),
      delivery: {
        sendPasswordReset: (msg) => {
          sent.push(msg);
        },
      },
      rateLimiter: new DefaultRateLimiter({
        limit: 2,
        windowMs: 60_000,
        store: new MemoryRateLimitStore(),
      }),
    });
    await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });

    await service.requestPasswordReset("a@b.co");
    await service.requestPasswordReset("a@b.co");
    expect(sent.length).toStrictEqual(2);

    const err = await rejection(
      () => service.requestPasswordReset("a@b.co"),
      IdentityError,
    );
    expect((err as IdentityError).code).toStrictEqual("rate_limited");
    expect(typeof (err as IdentityError).retryAfterMs).toStrictEqual("number");
    expect(sent.length).toStrictEqual(2);

    await service.requestPasswordReset("ghost@b.co");
    await service.requestPasswordReset("ghost@b.co");
    const ghostErr = await rejection(
      () => service.requestPasswordReset("ghost@b.co"),
      IdentityError,
    );
    expect((ghostErr as IdentityError).code).toStrictEqual("rate_limited");
    expect(sent.length).toStrictEqual(2);
  });

  it("throttles requestEmailVerification per user", async () => {
    const { store } = makeStore();
    const sent: DeliveryMessage[] = [];
    const service = serviceWithoutSignInFloor({
      users: store,
      tokens: new TokenFlowService({ store: new MemoryTokenFlowStore() }),
      delivery: {
        sendEmailVerification: (msg) => {
          sent.push(msg);
        },
      },
      rateLimiter: new DefaultRateLimiter({
        limit: 1,
        windowMs: 60_000,
        store: new MemoryRateLimitStore(),
      }),
    });
    const alice = await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });
    const bob = await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "b@b.co" },
    });

    await service.requestEmailVerification({
      userId: alice.id,
      email: "a@b.co",
    });
    const err = await rejection(
      () =>
        service.requestEmailVerification({ userId: alice.id, email: "a@b.co" }),
      IdentityError,
    );
    expect((err as IdentityError).code).toStrictEqual("rate_limited");
    expect(sent.length).toStrictEqual(1);

    await service.requestEmailVerification({ userId: bob.id, email: "b@b.co" });
    expect(sent.length).toStrictEqual(2);
  });

  it("case-folds the requestPasswordReset throttle key so casing variants share one window", async () => {
    const { store } = makeStore();
    const sent: DeliveryMessage[] = [];
    const service = serviceWithoutSignInFloor({
      users: store,
      tokens: new TokenFlowService({ store: new MemoryTokenFlowStore() }),
      delivery: {
        sendPasswordReset: (msg) => {
          sent.push(msg);
        },
      },
      rateLimiter: new DefaultRateLimiter({
        limit: 2,
        windowMs: 60_000,
        store: new MemoryRateLimitStore(),
      }),
    });

    await service.requestPasswordReset("ghost@b.co");
    await service.requestPasswordReset("Ghost@B.Co");
    const err = await rejection(
      () => service.requestPasswordReset("GHOST@B.CO"),
      IdentityError,
    );
    expect((err as IdentityError).code).toStrictEqual("rate_limited");
    expect(sent.length).toStrictEqual(0);
  });

  it("throttles requestAccountUnlock per user", async () => {
    const { store } = makeStore();
    const sent: DeliveryMessage[] = [];
    const service = serviceWithoutSignInFloor({
      users: store,
      tokens: new TokenFlowService({ store: new MemoryTokenFlowStore() }),
      delivery: {
        sendAccountUnlock: (msg) => {
          sent.push(msg);
        },
      },
      rateLimiter: new DefaultRateLimiter({
        limit: 1,
        windowMs: 60_000,
        store: new MemoryRateLimitStore(),
      }),
    });
    const alice = await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });

    await service.requestAccountUnlock({ userId: alice.id, email: "a@b.co" });
    const err = await rejection(
      () => service.requestAccountUnlock({ userId: alice.id, email: "a@b.co" }),
      IdentityError,
    );
    expect((err as IdentityError).code).toStrictEqual("rate_limited");
    expect(sent.length).toStrictEqual(1);
  });

  it("log-only mode sends the email and never throws on the email-flow throttle", async () => {
    const { store } = makeStore();
    const sent: DeliveryMessage[] = [];
    const events: IdentityEvent[] = [];
    const service = serviceWithoutSignInFloor({
      users: store,
      tokens: new TokenFlowService({ store: new MemoryTokenFlowStore() }),
      delivery: {
        sendPasswordReset: (msg) => {
          sent.push(msg);
        },
      },
      rateLimiter: new DefaultRateLimiter({
        limit: 1,
        windowMs: 60_000,
        store: new MemoryRateLimitStore(),
      }),
      protectionMode: "log-only",
      onEvent: (event) => {
        events.push(event);
      },
    });
    await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });

    await service.requestPasswordReset("a@b.co");
    await service.requestPasswordReset("a@b.co");
    expect(sent.length).toStrictEqual(2);

    const limited = lastEventOfType(events, "password_reset.rate_limited");
    expect(limited.email).toStrictEqual("a@b.co");
    expect(limited.enforced).toStrictEqual(false);
  });
});

describe("IdentityService events", () => {
  it("emits sign_up and sign_in.succeeded", async () => {
    const { service, events } = makeEventService();
    const user = await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });
    await service.signIn({
      identifier: "a@b.co",
      password: "hunter2hunter2",
    });

    expect(lastEventOfType(events, "sign_up")).toStrictEqual({
      type: "sign_up",
      userId: user.id,
    });
    expect(lastEventOfType(events, "sign_in.succeeded")).toStrictEqual({
      type: "sign_in.succeeded",
      userId: user.id,
      identifier: "a@b.co",
    });
  });

  it("emits sign_in.failed with the failure reason", async () => {
    const { service, events } = makeEventService();
    const user = await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });

    await service.signIn({ identifier: "ghost@b.co", password: "x" });
    await service.signIn({ identifier: "a@b.co", password: "wrong" });

    expect(eventsOfType(events, "sign_in.failed")).toStrictEqual([
      {
        type: "sign_in.failed",
        identifier: "ghost@b.co",
        reason: "unknown_identifier",
      },
      {
        type: "sign_in.failed",
        identifier: "a@b.co",
        reason: "wrong_password",
        userId: user.id,
      },
    ]);
  });

  it("emits sign_in.rate_limited before throwing", async () => {
    const { service, events } = makeEventService({ limit: 1 });
    await service.signIn({ identifier: "ghost@b.co", password: "x" });
    await rejection(
      () => service.signIn({ identifier: "ghost@b.co", password: "x" }),
      IdentityError,
    );

    const limited = lastEventOfType(events, "sign_in.rate_limited");
    expect(limited.identifier).toStrictEqual("ghost@b.co");
    expect(typeof limited.retryAfterMs).toStrictEqual("number");
  });

  it("emits a rate_limited event for each email flow before throwing", async () => {
    const { service, events } = makeEventService({ limit: 1 });
    const user = await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });

    await service.requestPasswordReset("a@b.co");
    await rejection(
      () => service.requestPasswordReset("a@b.co"),
      IdentityError,
    );
    const resetLimited = lastEventOfType(events, "password_reset.rate_limited");
    expect(resetLimited.email).toStrictEqual("a@b.co");
    expect(resetLimited.enforced).toStrictEqual(true);
    expect(typeof resetLimited.retryAfterMs).toStrictEqual("number");

    await service.requestEmailVerification({
      userId: user.id,
      email: "a@b.co",
    });
    await rejection(
      () =>
        service.requestEmailVerification({ userId: user.id, email: "a@b.co" }),
      IdentityError,
    );
    const verifyLimited = lastEventOfType(
      events,
      "email_verification.rate_limited",
    );
    expect(verifyLimited.userId).toStrictEqual(user.id);
    expect(verifyLimited.enforced).toStrictEqual(true);

    await service.requestAccountUnlock({ userId: user.id, email: "a@b.co" });
    await rejection(
      () => service.requestAccountUnlock({ userId: user.id, email: "a@b.co" }),
      IdentityError,
    );
    const unlockLimited = lastEventOfType(
      events,
      "account_unlock.rate_limited",
    );
    expect(unlockLimited.userId).toStrictEqual(user.id);
    expect(unlockLimited.enforced).toStrictEqual(true);
    expect(typeof unlockLimited.retryAfterMs).toStrictEqual("number");
  });

  it("emits password_reset.requested with userId only for a known email", async () => {
    const { service, events } = makeEventService();
    const user = await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });

    await service.requestPasswordReset("a@b.co");
    await service.requestPasswordReset("ghost@b.co");

    expect(eventsOfType(events, "password_reset.requested")).toStrictEqual([
      { type: "password_reset.requested", email: "a@b.co", userId: user.id },
      { type: "password_reset.requested", email: "ghost@b.co" },
    ]);
  });

  it("emits password_reset.completed on success and .failed on a bad token", async () => {
    const { service, events, minted } = makeEventService();
    const user = await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });
    await service.requestPasswordReset("a@b.co");

    await service.resetPassword({ token: "garbage", password: "newpass123" });
    const result = await service.resetPassword({
      token: minted.passwordReset[0],
      password: "newpass123",
    });
    assert.exists(result);

    expect(lastEventOfType(events, "password_reset.failed")).toStrictEqual({
      type: "password_reset.failed",
      reason: "invalid_token",
    });
    expect(lastEventOfType(events, "password_reset.completed")).toStrictEqual({
      type: "password_reset.completed",
      userId: user.id,
      sessionsRevoked: 1,
    });
  });

  it("collapses an expired reset token to invalid_token", async () => {
    using time = new FakeTime();
    const { service, events, minted } = makeEventService();
    await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });
    await service.requestPasswordReset("a@b.co");

    await time.tickAsync(60 * 60 * 1000 + 1000);
    expect(
      await service.resetPassword({
        token: minted.passwordReset[0],
        password: "newpass123",
      }),
    ).toStrictEqual(null);
    expect(lastEventOfType(events, "password_reset.failed")).toStrictEqual({
      type: "password_reset.failed",
      reason: "invalid_token",
    });
  });

  it("emits email_verification requested, completed, and invalid-failed", async () => {
    const { service, events, minted } = makeEventService();
    const user = await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });
    await service.requestEmailVerification({
      userId: user.id,
      email: "a@b.co",
    });
    await service.verifyEmail({ token: "garbage", sessionUserId: user.id });
    await service.verifyEmail({
      token: minted.emailVerification[0],
      sessionUserId: user.id,
    });

    expect(
      lastEventOfType(events, "email_verification.requested"),
    ).toStrictEqual({
      type: "email_verification.requested",
      userId: user.id,
      email: "a@b.co",
    });
    expect(lastEventOfType(events, "email_verification.failed")).toStrictEqual({
      type: "email_verification.failed",
      reason: "invalid",
    });
    expect(
      lastEventOfType(events, "email_verification.completed"),
    ).toStrictEqual({
      type: "email_verification.completed",
      userId: user.id,
      email: "a@b.co",
    });
  });

  it("emits email_verification.failed with reason expired", async () => {
    using time = new FakeTime();
    const { service, events, minted } = makeEventService({
      ttl: { emailVerification: 1000 },
    });
    const user = await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });
    await service.requestEmailVerification({
      userId: user.id,
      email: "a@b.co",
    });
    time.tick(2000);
    const result = await service.verifyEmail({
      token: minted.emailVerification[0],
      sessionUserId: user.id,
    });

    expect(result.status).toStrictEqual("expired");
    expect(lastEventOfType(events, "email_verification.failed")).toStrictEqual({
      type: "email_verification.failed",
      reason: "expired",
    });
  });

  it("a throwing hook is swallowed and never breaks the flow", async () => {
    const errors: unknown[] = [];
    const original = console.error;
    console.error = (...args: unknown[]) => {
      errors.push(args);
    };
    try {
      const { service } = makeEventService({
        onEvent: () => Promise.reject(new Error("audit store down")),
      });
      const user = await service.signUp({
        password: "hunter2hunter2",
        profile: { email: "a@b.co" },
      });
      assert.exists(user.id);
      assert.exists(
        await service.signIn({
          identifier: "a@b.co",
          password: "hunter2hunter2",
        }),
      );
    } finally {
      console.error = original;
    }
    expect(errors.length).toStrictEqual(2);
  });

  it("flows behave identically with no hook configured", async () => {
    const { store } = makeStore();
    const service = serviceWithoutSignInFloor({ users: store });
    const user = await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });
    assert.exists(
      await service.signIn({
        identifier: "a@b.co",
        password: "hunter2hunter2",
      }),
    );
    expect(user.email).toStrictEqual("a@b.co");
  });
});

describe("IdentityService lockout", () => {
  function makeLockoutService(options?: {
    protectionMode?: "enforce" | "log-only";
    delivery?: { sendAccountUnlock: (msg: DeliveryMessage) => void };
  }) {
    const { store } = makeStore();
    const events: IdentityEvent[] = [];
    const service = serviceWithoutSignInFloor({
      users: store,
      tokens: new TokenFlowService({ store: new MemoryTokenFlowStore() }),
      lockout: new DefaultAccountLockout({
        maxAttempts: 3,
        lockDurationMs: 60_000,
        store: new MemoryLockoutStore(),
      }),
      protectionMode: options?.protectionMode,
      delivery: options?.delivery,
      baseUrl: "https://app.example",
      onEvent: (event) => {
        events.push(event);
      },
    });
    return { service, events };
  }

  async function signUpAlice(service: IdentityService<TestUser>) {
    return await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });
  }

  it("locks after repeated failures and rejects even the correct password", async () => {
    const { service, events } = makeLockoutService();
    const user = await signUpAlice(service);

    for (let i = 0; i < 3; i++) {
      expect(
        await service.signIn({ identifier: "a@b.co", password: "wrong" }),
      ).toStrictEqual(null);
    }

    const lockEvent = lastEventOfType(events, "lockout");
    expect(lockEvent.userId).toStrictEqual(user.id);
    expect(lockEvent.failures).toStrictEqual(3);
    expect(lockEvent.enforced).toStrictEqual(true);

    expect(
      await service.signIn({
        identifier: "a@b.co",
        password: "hunter2hunter2",
      }),
    ).toStrictEqual(null);
    lastEventOfType(events, "sign_in.locked");
  });

  it("resets the failure count on a successful sign-in", async () => {
    const { service, events } = makeLockoutService();
    await signUpAlice(service);

    await service.signIn({ identifier: "a@b.co", password: "wrong" });
    await service.signIn({ identifier: "a@b.co", password: "wrong" });
    assert.exists(
      await service.signIn({
        identifier: "a@b.co",
        password: "hunter2hunter2",
      }),
    );
    await service.signIn({ identifier: "a@b.co", password: "wrong" });
    await service.signIn({ identifier: "a@b.co", password: "wrong" });
    assert.exists(
      await service.signIn({
        identifier: "a@b.co",
        password: "hunter2hunter2",
      }),
    );
    expect(eventsOfType(events, "lockout")).toStrictEqual([]);
  });

  it("log-only mode records lockout events but never blocks", async () => {
    const { service, events } = makeLockoutService({
      protectionMode: "log-only",
    });
    await signUpAlice(service);

    for (let i = 0; i < 4; i++) {
      await service.signIn({ identifier: "a@b.co", password: "wrong" });
    }

    expect(lastEventOfType(events, "lockout").enforced).toStrictEqual(false);
    expect(lastEventOfType(events, "sign_in.locked").enforced).toStrictEqual(
      false,
    );

    assert.exists(
      await service.signIn({
        identifier: "a@b.co",
        password: "hunter2hunter2",
      }),
    );
  });

  it("log-only mode emits rate_limited without throwing", async () => {
    const { store } = makeStore();
    const events: IdentityEvent[] = [];
    const service = serviceWithoutSignInFloor({
      users: store,
      rateLimiter: new DefaultRateLimiter({
        limit: 1,
        windowMs: 60_000,
        store: new MemoryRateLimitStore(),
      }),
      protectionMode: "log-only",
      onEvent: (event) => {
        events.push(event);
      },
    });
    await service.signIn({ identifier: "ghost@b.co", password: "x" });
    await service.signIn({ identifier: "ghost@b.co", password: "x" });

    expect(
      lastEventOfType(events, "sign_in.rate_limited").enforced,
    ).toStrictEqual(false);
  });

  it("unlockAccount clears the lock via the emailed single-use token", async () => {
    let unlockMessage: DeliveryMessage | undefined;
    const { service, events } = makeLockoutService({
      delivery: {
        sendAccountUnlock: (msg) => {
          unlockMessage = msg;
        },
      },
    });
    const user = await signUpAlice(service);

    for (let i = 0; i < 3; i++) {
      await service.signIn({ identifier: "a@b.co", password: "wrong" });
    }
    expect(
      await service.signIn({
        identifier: "a@b.co",
        password: "hunter2hunter2",
      }),
    ).toStrictEqual(null);

    await service.requestAccountUnlock({ userId: user.id, email: "a@b.co" });
    assert.exists(unlockMessage);
    expect(unlockMessage!.url).toStrictEqual(
      `https://app.example/unlock-account?token=${unlockMessage!.token.expose()}`,
    );
    lastEventOfType(events, "account_unlock.requested");

    const result = await service.unlockAccount(unlockMessage!.token.expose());
    expect(result).toStrictEqual({ status: "success", userId: user.id });
    lastEventOfType(events, "account_unlock.completed");

    assert.exists(
      await service.signIn({
        identifier: "a@b.co",
        password: "hunter2hunter2",
      }),
    );

    expect(
      (await service.unlockAccount(unlockMessage!.token.expose())).status,
    ).toStrictEqual("invalid");
    expect((await service.unlockAccount("garbage")).status).toStrictEqual(
      "invalid",
    );
  });

  it("resetPassword clears an active lockout", async () => {
    const { store } = makeStore();
    let resetMessage: DeliveryMessage | undefined;
    const service = serviceWithoutSignInFloor({
      users: store,
      tokens: new TokenFlowService({ store: new MemoryTokenFlowStore() }),
      lockout: new DefaultAccountLockout({
        maxAttempts: 3,
        lockDurationMs: 60_000,
        store: new MemoryLockoutStore(),
      }),
      delivery: {
        sendPasswordReset: (msg) => {
          resetMessage = msg;
        },
      },
    });
    await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });
    for (let i = 0; i < 3; i++) {
      await service.signIn({ identifier: "a@b.co", password: "wrong" });
    }
    expect(
      await service.signIn({
        identifier: "a@b.co",
        password: "hunter2hunter2",
      }),
    ).toStrictEqual(null);

    await service.requestPasswordReset("a@b.co");
    assert.exists(resetMessage);
    assert.exists(
      await service.resetPassword({
        token: resetMessage!.token.expose(),
        password: "brand-new-pass-1",
      }),
    );

    assert.exists(
      await service.signIn({
        identifier: "a@b.co",
        password: "brand-new-pass-1",
      }),
    );
  });

  it("resetSignInThrottle clears one identifier's rate window", async () => {
    const { store } = makeStore();
    const service = serviceWithoutSignInFloor({
      users: store,
      rateLimiter: new DefaultRateLimiter({
        limit: 2,
        windowMs: 60_000,
        store: new MemoryRateLimitStore(),
      }),
    });
    await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });
    await service.signIn({ identifier: "a@b.co", password: "wrong" });
    await service.signIn({ identifier: "a@b.co", password: "wrong" });
    await rejection(
      () =>
        service.signIn({ identifier: "a@b.co", password: "hunter2hunter2" }),
      IdentityError,
    );

    await service.resetSignInThrottle("a@b.co");
    assert.exists(
      await service.signIn({
        identifier: "a@b.co",
        password: "hunter2hunter2",
      }),
    );
  });

  it("resetSignInThrottle clears the window an untrimmed identifier filled", async () => {
    const { store } = makeStore();
    const service = serviceWithoutSignInFloor({
      users: store,
      rateLimiter: new DefaultRateLimiter({
        limit: 2,
        windowMs: 60_000,
        store: new MemoryRateLimitStore(),
      }),
    });
    await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });

    await service.signIn({ identifier: " a@b.co ", password: "wrong" });
    await service.signIn({ identifier: "a@b.co", password: "wrong" });
    await rejection(
      () =>
        service.signIn({ identifier: "a@b.co ", password: "hunter2hunter2" }),
      IdentityError,
      undefined,
      "whitespace variants must share one sign-in window",
    );

    await service.resetSignInThrottle("  a@b.co  ");
    assert.exists(
      await service.signIn({
        identifier: "a@b.co",
        password: "hunter2hunter2",
      }),
      "the reset must clear the very window sign-in filled",
    );
  });
});

describe("IdentityService lockout under concurrent sign-ins", () => {
  const MAX_ATTEMPTS = 3;
  const CONCURRENT_GUESSES = 10;
  const LOCK_DURATION_MS = 60_000;

  function gatedHasher() {
    const gate = Promise.withResolvers<void>();
    const hasher = {
      verifyCalls: 0,
      release: () => gate.resolve(),
      hash: (password: string) =>
        Promise.resolve({ hash: `gated:${password}`, salt: "salt" }),
      async verify(password: string, credential: PasswordCredential) {
        hasher.verifyCalls++;
        await gate.promise;
        return credential.hash === `gated:${password}`;
      },
      needsRehash: () => false,
    };
    return hasher;
  }

  function makeConcurrentService(options?: {
    protectionMode?: "enforce" | "log-only";
  }) {
    const { store } = makeStore();
    const events: IdentityEvent[] = [];
    const hasher = gatedHasher();
    const lockout = new DefaultAccountLockout({
      maxAttempts: MAX_ATTEMPTS,
      lockDurationMs: LOCK_DURATION_MS,
      store: new MemoryLockoutStore(),
    });
    const service = serviceWithoutSignInFloor({
      users: store,
      passwords: hasher,
      lockout,
      protectionMode: options?.protectionMode,
      onEvent: (event) => {
        events.push(event);
      },
    });
    return { service, events, hasher, lockout };
  }

  async function signUpAlice(service: IdentityService<TestUser>) {
    return await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });
  }

  async function guessConcurrently(
    service: IdentityService<TestUser>,
    hasher: ReturnType<typeof gatedHasher>,
  ): Promise<(TestUser | null)[]> {
    let settled = 0;
    const guesses = Array.from({ length: CONCURRENT_GUESSES }, () =>
      service
        .signIn({ identifier: "a@b.co", password: "wrong" })
        .finally(() => {
          settled++;
        }),
    );
    await vi.waitFor(() => {
      expect(hasher.verifyCalls + settled).toStrictEqual(CONCURRENT_GUESSES);
    });
    hasher.release();
    return await Promise.all(guesses);
  }

  it("lets at most maxAttempts concurrent guesses reach the password check", async () => {
    const { service, events, hasher, lockout } = makeConcurrentService();
    const user = await signUpAlice(service);
    const signInAt = Date.now();
    using _clock = vi.spyOn(Date, "now").mockReturnValue(signInAt);

    const results = await guessConcurrently(service, hasher);

    expect(results).toStrictEqual(Array(CONCURRENT_GUESSES).fill(null));
    expect(
      hasher.verifyCalls,
      "every guess past the budget must be refused before the password check",
    ).toStrictEqual(MAX_ATTEMPTS);
    expect(eventsOfType(events, "lockout")).toStrictEqual([
      {
        type: "lockout",
        userId: user.id,
        identifier: "a@b.co",
        failures: MAX_ATTEMPTS,
        lockedUntil: signInAt + LOCK_DURATION_MS,
        enforced: true,
      },
    ]);
    expect(
      eventsOfType(events, "sign_in.locked").map((event) => event.enforced),
    ).toStrictEqual(Array(CONCURRENT_GUESSES - MAX_ATTEMPTS).fill(true));
    expect(eventsOfType(events, "sign_in.failed").length).toStrictEqual(
      MAX_ATTEMPTS,
    );
    expect((await lockout.status(user.id)).lockedUntil).toStrictEqual(
      signInAt + LOCK_DURATION_MS,
    );
  });

  it("refuses the correct password once concurrent guesses spent the budget", async () => {
    const { service, hasher } = makeConcurrentService();
    await signUpAlice(service);

    await guessConcurrently(service, hasher);

    expect(
      await service.signIn({
        identifier: "a@b.co",
        password: "hunter2hunter2",
      }),
    ).toStrictEqual(null);
    expect(hasher.verifyCalls).toStrictEqual(MAX_ATTEMPTS);
  });

  it("log-only mode verifies every concurrent guess and still locks once", async () => {
    const { service, events, hasher, lockout } = makeConcurrentService({
      protectionMode: "log-only",
    });
    const user = await signUpAlice(service);

    await guessConcurrently(service, hasher);

    expect(hasher.verifyCalls).toStrictEqual(CONCURRENT_GUESSES);
    expect(
      eventsOfType(events, "lockout").map((event) => [
        event.failures,
        event.enforced,
      ]),
    ).toStrictEqual([[MAX_ATTEMPTS, false]]);
    expect(
      eventsOfType(events, "sign_in.locked").map((event) => event.enforced),
    ).toStrictEqual(Array(CONCURRENT_GUESSES - MAX_ATTEMPTS).fill(false));
    expect((await lockout.status(user.id)).failures).toStrictEqual(
      CONCURRENT_GUESSES,
    );

    assert.exists(
      await service.signIn({
        identifier: "a@b.co",
        password: "hunter2hunter2",
      }),
    );
    expect(await lockout.status(user.id)).toStrictEqual({
      locked: false,
      failures: 0,
    });
  });

  it("log-only mode reports an account the status read already found locked once per attempt", async () => {
    const { service, events, hasher } = makeConcurrentService({
      protectionMode: "log-only",
    });
    await signUpAlice(service);
    hasher.release();

    for (let i = 0; i < MAX_ATTEMPTS; i++) {
      await service.signIn({ identifier: "a@b.co", password: "wrong" });
    }
    expect(eventsOfType(events, "sign_in.locked")).toStrictEqual([]);
    for (let i = 0; i < 2; i++) {
      await service.signIn({ identifier: "a@b.co", password: "wrong" });
    }

    expect(
      eventsOfType(events, "sign_in.locked").map((event) => event.enforced),
      "the refused reservation must not report a lock the status read already reported",
    ).toStrictEqual([false, false]);
  });

  it("fires the lockout event when the attempt that reaches the threshold throws", async () => {
    const { store } = makeStore();
    const events: IdentityEvent[] = [];
    let verifyCalls = 0;
    const lockout = new DefaultAccountLockout({
      maxAttempts: MAX_ATTEMPTS,
      lockDurationMs: 60_000,
      store: new MemoryLockoutStore(),
    });
    const service = serviceWithoutSignInFloor({
      users: store,
      passwords: {
        hash: (password) =>
          Promise.resolve({ hash: `plain:${password}`, salt: "salt" }),
        verify: (password, credential) => {
          verifyCalls++;
          if (verifyCalls === MAX_ATTEMPTS) {
            return Promise.reject(new Error("verifier unavailable"));
          }
          return Promise.resolve(credential.hash === `plain:${password}`);
        },
        needsRehash: () => false,
      },
      lockout,
      onEvent: (event) => {
        events.push(event);
      },
    });
    const user = await signUpAlice(service);

    for (let i = 0; i < MAX_ATTEMPTS - 1; i++) {
      await service.signIn({ identifier: "a@b.co", password: "wrong" });
    }
    await rejection(
      () => service.signIn({ identifier: "a@b.co", password: "wrong" }),
      Error,
      "verifier unavailable",
    );
    await service.signIn({ identifier: "a@b.co", password: "wrong" });

    expect(
      eventsOfType(events, "lockout").map((event) => [
        event.userId,
        event.failures,
      ]),
      "the lock the thrown attempt created must still announce itself, so the unlock email goes out",
    ).toStrictEqual([[user.id, MAX_ATTEMPTS]]);
    expect((await lockout.status(user.id)).locked).toStrictEqual(true);
  });

  it("signs in with the correct password on the attempt that reaches the threshold", async () => {
    const { service, events, hasher, lockout } = makeConcurrentService();
    const user = await signUpAlice(service);
    hasher.release();

    for (let i = 0; i < MAX_ATTEMPTS - 1; i++) {
      await service.signIn({ identifier: "a@b.co", password: "wrong" });
    }
    const signedIn = await service.signIn({
      identifier: "a@b.co",
      password: "hunter2hunter2",
    });

    expect(signedIn?.id).toStrictEqual(user.id);
    expect(eventsOfType(events, "lockout")).toStrictEqual([]);
    expect(await lockout.status(user.id)).toStrictEqual({
      locked: false,
      failures: 0,
    });
  });

  it("clears the reserved attempt when the sign-in succeeds", async () => {
    const { service, hasher, lockout } = makeConcurrentService();
    const user = await signUpAlice(service);
    hasher.release();

    for (let round = 0; round < MAX_ATTEMPTS; round++) {
      assert.exists(
        await service.signIn({
          identifier: "a@b.co",
          password: "hunter2hunter2",
        }),
      );
    }
    for (let i = 0; i < MAX_ATTEMPTS - 1; i++) {
      await service.signIn({ identifier: "a@b.co", password: "wrong" });
    }

    const status = await lockout.status(user.id);
    expect([status.locked, status.failures]).toStrictEqual([
      false,
      MAX_ATTEMPTS - 1,
    ]);
  });

  it("reserves no attempt for an account with no password", async () => {
    const { store } = makeStore();
    store.getCredential = () => Promise.resolve(undefined);
    const lockoutStore = new MemoryLockoutStore();
    const service = serviceWithoutSignInFloor({
      users: store,
      lockout: new DefaultAccountLockout({
        maxAttempts: 1,
        store: lockoutStore,
      }),
    });
    const user = await signUpAlice(service);

    for (let i = 0; i < 3; i++) {
      await service.signIn({ identifier: "a@b.co", password: "anything" });
    }

    expect(await lockoutStore.get(user.id, Date.now())).toBe(undefined);
  });

  it("refuses through a plain-object lockout's reserveAttempt before checking the password", async () => {
    const { store } = makeStore();
    const hasher = gatedHasher();
    hasher.release();
    const calls: string[] = [];
    const lockout: AccountLockout = {
      status: () => Promise.resolve({ locked: false, failures: 0 }),
      reserveAttempt: () => {
        calls.push("reserveAttempt");
        return Promise.resolve({
          failures: 4,
          locked: true,
          justLocked: false,
          lockedUntil: Date.now() + 60_000,
        });
      },
      releaseAttempt: () => {
        calls.push("releaseAttempt");
        return Promise.resolve(true);
      },
      reset: () => Promise.resolve(),
    };
    const service = serviceWithoutSignInFloor({
      users: store,
      passwords: hasher,
      lockout,
    });
    await signUpAlice(service);

    expect(
      await service.signIn({
        identifier: "a@b.co",
        password: "hunter2hunter2",
      }),
      "a refused reservation must refuse even the correct password",
    ).toStrictEqual(null);
    expect(hasher.verifyCalls).toStrictEqual(0);
    expect(calls).toStrictEqual(["reserveAttempt", "releaseAttempt"]);
  });
});

function makeLegacyStore() {
  const byId = new Map<string, TestUser>();
  const emailToId = new Map<string, string>();
  const creds = new Map<string, PasswordCredential>();
  const legacy = new Map<string, string>();
  let seq = 0;

  const store: IdentityUserStore<TestUser> = {
    create(profile, credential) {
      const id = `u${++seq}`;
      const user: TestUser = { id, email: profile.email as string };
      byId.set(id, user);
      if (user.email) emailToId.set(user.email, id);
      creds.set(id, credential);
      return Promise.resolve(user);
    },
    findByIdentifier(identifier) {
      const id = emailToId.get(identifier);
      return Promise.resolve(id ? byId.get(id) : undefined);
    },
    findByEmail(email) {
      const id = emailToId.get(email);
      return Promise.resolve(id ? byId.get(id) : undefined);
    },
    getCredential(userId) {
      return Promise.resolve(creds.get(userId));
    },
    emailOf(user) {
      return byId.get(user.id)?.email;
    },
    setCredential(userId, credential) {
      creds.set(userId, credential);
      return Promise.resolve();
    },
    resetCredential(userId, credential) {
      creds.set(userId, credential);
      legacy.delete(userId);
      return Promise.resolve(0);
    },
    markEmailVerified: () => Promise.resolve(),
    replaceCredential(userId, expected, credential, binding) {
      if (creds.get(userId) !== expected) return Promise.resolve(false);
      if (
        binding?.legacyCredential !== undefined &&
        legacy.get(userId) !== binding.legacyCredential
      ) {
        return Promise.resolve(false);
      }
      creds.set(userId, credential);
      return Promise.resolve(true);
    },
    getLegacyCredential(userId) {
      return Promise.resolve(legacy.get(userId) ?? null);
    },
    clearLegacyCredential(userId) {
      legacy.delete(userId);
      return Promise.resolve();
    },
  };

  function importUser(email: string, phc: string): string {
    const id = `u${++seq}`;
    byId.set(id, { id, email });
    emailToId.set(email, id);
    legacy.set(id, phc);
    return id;
  }

  return { store, creds, legacy, importUser };
}

function fakeHashVerifier(id: string, prefix: string) {
  let calls = 0;
  const verifier: LegacyPasswordVerifier = {
    id,
    canVerify: (phc) => phc.startsWith(`${prefix}$`),
    verify: (password, phc) => {
      calls++;
      return Promise.resolve(phc === `${prefix}$${password}`);
    },
  };
  return { verifier, calls: () => calls };
}

function trackReplaceCredential(store: IdentityUserStore<TestUser>) {
  const replaceCredential = store.replaceCredential!;
  const tracked = { calls: 0, wins: 0 };
  store.replaceCredential = async (userId, expected, credential) => {
    tracked.calls++;
    const replaced = await replaceCredential(userId, expected, credential);
    if (replaced) tracked.wins++;
    return replaced;
  };
  return tracked;
}

function countingLockout(failures: string[]): AccountLockout {
  const uncount = (userId: string): boolean => {
    const index = failures.lastIndexOf(userId);
    if (index === -1) return false;
    failures.splice(index, 1);
    return true;
  };
  return {
    status: () => Promise.resolve({ locked: false, failures: 0 }),
    reserveAttempt: (userId) => {
      failures.push(userId);
      return Promise.resolve({ failures: 1, locked: false, justLocked: false });
    },
    releaseAttempt: (userId) => Promise.resolve(uncount(userId)),
    reset: (userId) => {
      uncount(userId);
      return Promise.resolve();
    },
  };
}

describe("IdentityService password rehash on sign-in", () => {
  async function seedLegacyUser(store: IdentityUserStore<TestUser>) {
    const salt = generateSalt();
    const credential: PasswordCredential = {
      salt,
      hash: await hashPassword(
        "hunter2hunter2",
        salt,
        LEGACY_PBKDF2_ITERATIONS,
      ),
    };
    const user = await store.create({ email: "a@b.co" }, credential);
    return { user, credential };
  }

  it("verifies a credential stored without params against the original work factor", async () => {
    const { store } = makeLegacyStore();
    const { user } = await seedLegacyUser(store);
    const service = serviceWithoutSignInFloor({ users: store });

    const signedIn = await service.signIn({
      identifier: "a@b.co",
      password: "hunter2hunter2",
    });

    expect(signedIn?.id).toStrictEqual(user.id);
  });

  it("rehashes a credential weaker than the current configuration after it verifies", async () => {
    const { store, creds } = makeLegacyStore();
    const { user, credential } = await seedLegacyUser(store);
    const service = serviceWithoutSignInFloor({ users: store });

    await service.signIn({
      identifier: "a@b.co",
      password: "hunter2hunter2",
    });

    const stored = creds.get(user.id)!;
    expect(stored.params).toStrictEqual({
      algorithm: PBKDF2_SHA256,
      iterations: DEFAULT_PBKDF2_ITERATIONS,
    });
    assert(
      stored.hash !== credential.hash,
      "the stored hash must be replaced, not just re-labelled",
    );
  });

  it("still rejects the wrong password after a credential has been rehashed", async () => {
    const { store } = makeLegacyStore();
    await seedLegacyUser(store);
    const service = serviceWithoutSignInFloor({ users: store });

    await service.signIn({ identifier: "a@b.co", password: "hunter2hunter2" });

    expect(
      await service.signIn({
        identifier: "a@b.co",
        password: "wrong-password",
      }),
    ).toStrictEqual(null);
    assert.exists(
      await service.signIn({
        identifier: "a@b.co",
        password: "hunter2hunter2",
      }),
    );
  });

  it("leaves a credential already at the current work factor untouched", async () => {
    const { store } = makeLegacyStore();
    const passwords = new PasswordIdentityService();
    await store.create(
      { email: "a@b.co" },
      await passwords.hash("hunter2hunter2"),
    );
    const service = serviceWithoutSignInFloor({ users: store, passwords });
    using setCredential = vi.spyOn(store, "setCredential");

    await service.signIn({
      identifier: "a@b.co",
      password: "hunter2hunter2",
    });

    expect(setCredential.mock.calls.length).toStrictEqual(0);
  });

  it("rejects an unavailable credential read after losing a rehash comparison", async () => {
    const { store } = makeLegacyStore();
    await seedLegacyUser(store);
    store.replaceCredential = () => {
      store.getCredential = () =>
        Promise.reject(new Error("credential read unavailable"));
      return Promise.resolve(false);
    };
    const events: IdentityEvent[] = [];
    const failures: string[] = [];
    const service = serviceWithoutSignInFloor({
      users: store,
      lockout: countingLockout(failures),
      onEvent: (event) => {
        events.push(event);
      },
    });
    await rejection(
      () =>
        service.signIn({
          identifier: "a@b.co",
          password: "hunter2hunter2",
        }),
      Error,
      "credential read unavailable",
    );
    expect(events).toStrictEqual([]);
    expect(
      failures,
      "an attempt that throws stays counted toward the lockout",
    ).toHaveLength(1);
  });

  it("signs the user in even when persisting the rehash fails", async () => {
    const { store } = makeLegacyStore();
    const { user } = await seedLegacyUser(store);
    store.replaceCredential = () => Promise.reject(new Error("db down"));
    const service = serviceWithoutSignInFloor({ users: store });
    using errorLog = vi.spyOn(console, "error").mockImplementation(() => {});

    const signedIn = await service.signIn({
      identifier: "a@b.co",
      password: "hunter2hunter2",
    });

    expect(signedIn?.id).toStrictEqual(user.id);
    expect(errorLog.mock.calls.length).toStrictEqual(1);
  });
  it("signs in both of two overlapping correct sign-ins when only one rehash can win the compare-and-set", async () => {
    const { store, creds } = makeLegacyStore();
    const { user } = await seedLegacyUser(store);
    const replace = trackReplaceCredential(store);
    const events: IdentityEvent[] = [];
    const failures: string[] = [];
    const service = serviceWithoutSignInFloor({
      users: store,
      lockout: countingLockout(failures),
      onEvent: (event) => {
        events.push(event);
      },
    });

    const [first, second] = await Promise.all([
      service.signIn({ identifier: "a@b.co", password: "hunter2hunter2" }),
      service.signIn({ identifier: "a@b.co", password: "hunter2hunter2" }),
    ]);

    expect(replace.calls).toStrictEqual(2);
    expect(replace.wins, "exactly one rehash may win the race").toStrictEqual(
      1,
    );
    expect(
      [first?.id, second?.id],
      "the compare-and-set loser verified the same correct password",
    ).toStrictEqual([user.id, user.id]);
    expect(events.map((e) => e.type)).toStrictEqual([
      "sign_in.succeeded",
      "sign_in.succeeded",
    ]);
    expect(
      failures,
      "a lost rehash race is not a failed attempt",
    ).toStrictEqual([]);
    expect(creds.get(user.id)!.params?.iterations).toStrictEqual(
      DEFAULT_PBKDF2_ITERATIONS,
    );
  });

  it("still rejects the sign-in when the compare-and-set misses because the password changed after it verified", async () => {
    const { store, creds } = makeLegacyStore();
    const { user } = await seedLegacyUser(store);
    const changed = await new PasswordIdentityService().hash("changed-pw-1234");
    const replaceCredential = store.replaceCredential!;
    store.replaceCredential = (userId, expected, credential) => {
      creds.set(userId, changed);
      return replaceCredential(userId, expected, credential);
    };
    const events: IdentityEvent[] = [];
    const failures: string[] = [];
    const service = serviceWithoutSignInFloor({
      users: store,
      lockout: countingLockout(failures),
      onEvent: (event) => {
        events.push(event);
      },
    });

    expect(
      await service.signIn({
        identifier: "a@b.co",
        password: "hunter2hunter2",
      }),
    ).toStrictEqual(null);

    expect(
      eventsOfType(events, "sign_in.failed").map((e) => e.reason),
    ).toStrictEqual(["wrong_password"]);
    expect(failures).toStrictEqual([user.id]);
    assert(creds.get(user.id) === changed, "the miss must not write");
    assert.exists(
      await service.signIn({
        identifier: "a@b.co",
        password: "changed-pw-1234",
      }),
    );
  });

  it("rejects the sign-in when the compare-and-set misses and the credential is then absent", async () => {
    const { store, creds } = makeLegacyStore();
    const { user } = await seedLegacyUser(store);
    const replaceCredential = store.replaceCredential!;
    store.replaceCredential = (userId, expected, credential) => {
      creds.delete(userId);
      return replaceCredential(userId, expected, credential);
    };
    const events: IdentityEvent[] = [];
    const failures: string[] = [];
    const service = serviceWithoutSignInFloor({
      users: store,
      lockout: countingLockout(failures),
      onEvent: (event) => {
        events.push(event);
      },
    });

    expect(
      await service.signIn({
        identifier: "a@b.co",
        password: "hunter2hunter2",
      }),
      "an absent credential authenticates nobody",
    ).toStrictEqual(null);

    expect(
      eventsOfType(events, "sign_in.failed").map((e) => e.reason),
    ).toStrictEqual(["wrong_password"]);
    expect(eventsOfType(events, "sign_in.succeeded")).toStrictEqual([]);
    expect(failures).toStrictEqual([user.id]);
    expect(creds.has(user.id), "the miss must not write").toStrictEqual(false);
  });
});

describe("IdentityService upgrade-on-login", () => {
  it("verifies an imported hash via a BYO verifier, rehashes, and emits", async () => {
    const { store, creds, legacy, importUser } = makeLegacyStore();
    const userId = importUser("dev@b.co", "fakebcrypt$s3cret-pw");
    const bcrypt = fakeHashVerifier("bcrypt", "fakebcrypt");
    const events: IdentityEvent[] = [];
    const service = serviceWithoutSignInFloor({
      users: store,
      legacyVerifiers: [bcrypt.verifier],
      onEvent: (event) => {
        events.push(event);
      },
    });

    const user = await service.signIn({
      identifier: "dev@b.co",
      password: "s3cret-pw",
    });
    expect(user?.id).toStrictEqual(userId);

    const upgraded = creds.get(userId);
    assert.exists(upgraded);
    expect(upgraded.hash.length).toStrictEqual(64);
    expect(upgraded.salt.length).toStrictEqual(32);
    expect(legacy.has(userId)).toStrictEqual(false);

    expect(bcrypt.calls()).toStrictEqual(1);
    expect(events.map((e) => e.type)).toStrictEqual([
      "password.upgraded",
      "sign_in.succeeded",
    ]);
    expect(
      lastEventOfType(events, "password.upgraded").verifierId,
    ).toStrictEqual("bcrypt");
  });

  it("does not write back an imported password removed while its verify ran", async () => {
    const { store, creds, legacy, importUser } = makeLegacyStore();
    const userId = importUser("dev@b.co", "fakebcrypt$s3cret-pw");
    const removingDuringVerify: LegacyPasswordVerifier = {
      id: "bcrypt",
      canVerify: (phc) => phc.startsWith("fakebcrypt$"),
      verify: (password, phc) => {
        legacy.delete(userId);
        return Promise.resolve(phc === `fakebcrypt$${password}`);
      },
    };
    const service = serviceWithoutSignInFloor({
      users: store,
      legacyVerifiers: [removingDuringVerify],
    });

    const user = await service.signIn({
      identifier: "dev@b.co",
      password: "s3cret-pw",
    });

    expect(
      creds.has(userId),
      "the removal must win: no native hash of the removed password",
    ).toStrictEqual(false);
    expect(user).toStrictEqual(null);
  });

  it("binds the upgrade write to the imported hash it verified", async () => {
    const { store, importUser } = makeLegacyStore();
    importUser("dev@b.co", "fakebcrypt$s3cret-pw");
    const replaceCredential = store.replaceCredential!.bind(store);
    const bindings: unknown[] = [];
    store.replaceCredential = (userId, expected, credential, binding) => {
      bindings.push(binding);
      return replaceCredential(userId, expected, credential, binding);
    };
    const service = serviceWithoutSignInFloor({
      users: store,
      legacyVerifiers: [fakeHashVerifier("bcrypt", "fakebcrypt").verifier],
    });

    assert.exists(
      await service.signIn({ identifier: "dev@b.co", password: "s3cret-pw" }),
    );
    expect(bindings).toStrictEqual([
      { legacyCredential: "fakebcrypt$s3cret-pw" },
    ]);
  });

  it("resetPassword clears the imported hash so the old password can't resurrect it", async () => {
    const { store, legacy, importUser } = makeLegacyStore();
    const userId = importUser("reset@b.co", "fakebcrypt$old-pw");
    const bcrypt = fakeHashVerifier("bcrypt", "fakebcrypt");
    const sent: string[] = [];
    const service = serviceWithoutSignInFloor({
      users: store,
      tokens: new TokenFlowService({ store: new MemoryTokenFlowStore() }),
      legacyVerifiers: [bcrypt.verifier],
      delivery: {
        sendPasswordReset: (message) => {
          sent.push(message.token.expose());
        },
      },
    });

    await service.requestPasswordReset("reset@b.co");
    const result = await service.resetPassword({
      token: sent[0],
      password: "brand-new-pw-1",
    });
    assert.exists(result);
    expect(legacy.has(userId)).toStrictEqual(false);

    expect(
      await service.signIn({ identifier: "reset@b.co", password: "old-pw" }),
    ).toStrictEqual(null);
    assert.exists(
      await service.signIn({
        identifier: "reset@b.co",
        password: "brand-new-pw-1",
      }),
    );
  });

  it("rejects an unavailable credential read after losing an imported upgrade comparison", async () => {
    const { store, importUser } = makeLegacyStore();
    importUser("dev@b.co", "fakebcrypt$s3cret-pw");
    store.replaceCredential = () => {
      store.getCredential = () =>
        Promise.reject(new Error("credential read unavailable"));
      return Promise.resolve(false);
    };
    const bcrypt = fakeHashVerifier("bcrypt", "fakebcrypt");
    const events: IdentityEvent[] = [];
    const failures: string[] = [];
    const service = serviceWithoutSignInFloor({
      users: store,
      legacyVerifiers: [bcrypt.verifier],
      lockout: countingLockout(failures),
      onEvent: (event) => {
        events.push(event);
      },
    });
    await rejection(
      () =>
        service.signIn({
          identifier: "dev@b.co",
          password: "s3cret-pw",
        }),
      Error,
      "credential read unavailable",
    );
    expect(events).toStrictEqual([]);
    expect(
      failures,
      "an attempt that throws stays counted toward the lockout",
    ).toHaveLength(1);
  });

  it("signs in but does not emit password.upgraded when the upgrade persist fails", async () => {
    const { store, importUser } = makeLegacyStore();
    const userId = importUser("dev@b.co", "fakebcrypt$s3cret-pw");
    store.replaceCredential = () => Promise.reject(new Error("db down"));
    const bcrypt = fakeHashVerifier("bcrypt", "fakebcrypt");
    const events: IdentityEvent[] = [];
    const service = serviceWithoutSignInFloor({
      users: store,
      legacyVerifiers: [bcrypt.verifier],
      onEvent: (event) => {
        events.push(event);
      },
    });

    const user = await service.signIn({
      identifier: "dev@b.co",
      password: "s3cret-pw",
    });
    expect(user?.id).toStrictEqual(userId);
    expect(events.map((e) => e.type)).toStrictEqual(["sign_in.succeeded"]);
  });

  it("signs in both of two overlapping correct sign-ins on an imported hash and upgrades it once", async () => {
    const { store, creds, legacy, importUser } = makeLegacyStore();
    const userId = importUser("dev@b.co", "fakebcrypt$s3cret-pw");
    const bcrypt = fakeHashVerifier("bcrypt", "fakebcrypt");
    const replace = trackReplaceCredential(store);
    const events: IdentityEvent[] = [];
    const failures: string[] = [];
    const service = serviceWithoutSignInFloor({
      users: store,
      legacyVerifiers: [bcrypt.verifier],
      lockout: countingLockout(failures),
      onEvent: (event) => {
        events.push(event);
      },
    });

    const [first, second] = await Promise.all([
      service.signIn({ identifier: "dev@b.co", password: "s3cret-pw" }),
      service.signIn({ identifier: "dev@b.co", password: "s3cret-pw" }),
    ]);

    expect(replace.calls).toStrictEqual(2);
    expect(replace.wins, "exactly one upgrade may win the race").toStrictEqual(
      1,
    );
    expect(
      [first?.id, second?.id],
      "the compare-and-set loser verified the same correct password",
    ).toStrictEqual([userId, userId]);
    expect(eventsOfType(events, "password.upgraded").length).toStrictEqual(1);
    expect(eventsOfType(events, "sign_in.succeeded").length).toStrictEqual(2);
    expect(eventsOfType(events, "sign_in.failed")).toStrictEqual([]);
    expect(
      failures,
      "a lost upgrade race is not a failed attempt",
    ).toStrictEqual([]);
    assert.exists(creds.get(userId));
    expect(legacy.has(userId)).toStrictEqual(false);
  });

  it("still rejects the imported-hash sign-in when the compare-and-set misses because a different password was set", async () => {
    const { store, creds, legacy, importUser } = makeLegacyStore();
    const userId = importUser("dev@b.co", "fakebcrypt$s3cret-pw");
    const bcrypt = fakeHashVerifier("bcrypt", "fakebcrypt");
    const changed = await new PasswordIdentityService().hash("changed-pw-1234");
    const replaceCredential = store.replaceCredential!;
    store.replaceCredential = (id, expected, credential) => {
      creds.set(id, changed);
      return replaceCredential(id, expected, credential);
    };
    const events: IdentityEvent[] = [];
    const failures: string[] = [];
    const service = serviceWithoutSignInFloor({
      users: store,
      legacyVerifiers: [bcrypt.verifier],
      lockout: countingLockout(failures),
      onEvent: (event) => {
        events.push(event);
      },
    });

    expect(
      await service.signIn({ identifier: "dev@b.co", password: "s3cret-pw" }),
    ).toStrictEqual(null);

    expect(
      events.map((e) => e.type),
      "a miss that fails re-verification upgrades nothing",
    ).toStrictEqual(["sign_in.failed"]);
    expect(
      eventsOfType(events, "sign_in.failed").map((e) => e.reason),
    ).toStrictEqual(["wrong_password"]);
    expect(failures).toStrictEqual([userId]);
    assert(creds.get(userId) === changed, "the miss must not write");
    expect(legacy.get(userId)).toStrictEqual("fakebcrypt$s3cret-pw");
  });

  it("resetPassword still revokes sessions and completes when clearLegacyCredential throws", async () => {
    const { store, importUser } = makeLegacyStore();
    const userId = importUser("reset@b.co", "fakebcrypt$old-pw");
    store.clearLegacyCredential = () => Promise.reject(new Error("hook broke"));
    const revoked: string[] = [];
    const sent: string[] = [];
    const events: IdentityEvent[] = [];
    const service = serviceWithoutSignInFloor({
      users: store,
      tokens: new TokenFlowService({ store: new MemoryTokenFlowStore() }),
      sessions: {
        revokeAllByUser(id) {
          revoked.push(id);
          return Promise.resolve(1);
        },
        revokeOthers() {
          return Promise.resolve(0);
        },
      },
      delivery: {
        sendPasswordReset: (message) => {
          sent.push(message.token.expose());
        },
      },
      onEvent: (event) => {
        events.push(event);
      },
    });

    await service.requestPasswordReset("reset@b.co");
    const result = await service.resetPassword({
      token: sent[0],
      password: "brand-new-pw-1",
    });
    expect(result).toStrictEqual({ userId });
    expect(revoked).toStrictEqual([userId]);
    lastEventOfType(events, "password_reset.completed");
  });

  it("uses the native path on the next sign-in — the verifier isn't called again", async () => {
    const { store, importUser } = makeLegacyStore();
    importUser("dev@b.co", "fakebcrypt$s3cret-pw");
    const bcrypt = fakeHashVerifier("bcrypt", "fakebcrypt");
    const service = serviceWithoutSignInFloor({
      users: store,
      legacyVerifiers: [bcrypt.verifier],
    });

    assert.exists(
      await service.signIn({ identifier: "dev@b.co", password: "s3cret-pw" }),
    );
    expect(bcrypt.calls()).toStrictEqual(1);

    assert.exists(
      await service.signIn({ identifier: "dev@b.co", password: "s3cret-pw" }),
    );
    expect(bcrypt.calls()).toStrictEqual(1);
  });

  it("never consults a stale legacy hash once a native credential exists (no downgrade)", async () => {
    const { store, legacy } = makeLegacyStore();
    const bcrypt = fakeHashVerifier("bcrypt", "fakebcrypt");
    const service = serviceWithoutSignInFloor({
      users: store,
      legacyVerifiers: [bcrypt.verifier],
    });

    const user = await service.signUp({
      password: "current-native-pw",
      profile: { email: "dev@b.co" },
    });
    // A stale legacy hash for a DIFFERENT (old) password lingers on the row.
    legacy.set(user.id, "fakebcrypt$old-legacy-pw");

    expect(
      await service.signIn({
        identifier: "dev@b.co",
        password: "old-legacy-pw",
      }),
      "the old imported password must not resurrect via the legacy path",
    ).toStrictEqual(null);
    expect(
      bcrypt.calls(),
      "the legacy verifier is never consulted when a native credential exists",
    ).toStrictEqual(0);
    assert.exists(
      await service.signIn({
        identifier: "dev@b.co",
        password: "current-native-pw",
      }),
    );
  });

  it("wrong password does not upgrade and fails uniformly", async () => {
    const { store, creds, legacy, importUser } = makeLegacyStore();
    const userId = importUser("dev@b.co", "fakebcrypt$s3cret-pw");
    const bcrypt = fakeHashVerifier("bcrypt", "fakebcrypt");
    const events: IdentityEvent[] = [];
    const service = serviceWithoutSignInFloor({
      users: store,
      legacyVerifiers: [bcrypt.verifier],
      onEvent: (event) => {
        events.push(event);
      },
    });

    expect(
      await service.signIn({ identifier: "dev@b.co", password: "wrong" }),
    ).toStrictEqual(null);
    expect(creds.has(userId)).toStrictEqual(false);
    expect(legacy.get(userId)).toStrictEqual("fakebcrypt$s3cret-pw");
    expect(events.map((e) => e.type)).toStrictEqual(["sign_in.failed"]);
  });

  it("selects the verifier whose canVerify matches; none matching fails", async () => {
    const { store, creds, importUser } = makeLegacyStore();
    const bcryptId = importUser("b@b.co", "fakebcrypt$pw-one");
    const argonId = importUser("a@b.co", "fakeargon$pw-two");
    const orphanId = importUser("o@b.co", "unknownfmt$pw-three");
    const bcrypt = fakeHashVerifier("bcrypt", "fakebcrypt");
    const argon = fakeHashVerifier("argon2", "fakeargon");
    const service = serviceWithoutSignInFloor({
      users: store,
      legacyVerifiers: [bcrypt.verifier, argon.verifier],
    });

    assert.exists(
      await service.signIn({ identifier: "b@b.co", password: "pw-one" }),
    );
    assert.exists(
      await service.signIn({ identifier: "a@b.co", password: "pw-two" }),
    );
    expect(bcrypt.calls()).toStrictEqual(1);
    expect(argon.calls()).toStrictEqual(1);
    assert.exists(creds.get(bcryptId));
    assert.exists(creds.get(argonId));

    expect(
      await service.signIn({ identifier: "o@b.co", password: "pw-three" }),
    ).toStrictEqual(null);
    expect(creds.has(orphanId)).toStrictEqual(false);
  });

  it("verifies and upgrades a built-in PBKDF2 (Django) imported hash", async () => {
    const { store, creds, legacy, importUser } = makeLegacyStore();
    const userId = importUser(
      "dj@b.co",
      "pbkdf2_sha256$100000$saltysaltZ12$EQSwFOiYCoPexswCmQxKexbKLdLHxTCke89Wx+gNvTs=",
    );
    const service = serviceWithoutSignInFloor({
      users: store,
      legacyVerifiers: [pbkdf2Verifier()],
    });

    assert.exists(
      await service.signIn({
        identifier: "dj@b.co",
        password: "correct horse battery staple",
      }),
    );
    assert.exists(creds.get(userId));
    expect(legacy.has(userId)).toStrictEqual(false);
  });

  it("without legacyVerifiers, an imported-only user has no usable password", async () => {
    const { store, importUser } = makeLegacyStore();
    importUser("dev@b.co", "fakebcrypt$s3cret-pw");
    const service = serviceWithoutSignInFloor({ users: store });

    expect(
      await service.signIn({ identifier: "dev@b.co", password: "s3cret-pw" }),
    ).toStrictEqual(null);
  });
});

const DEFAULT_FLOOR_MS = 250;
const FLOOR_MS = 150;
const NATIVE_KDF_MS = 6;
const LEGACY_KDF_MS = 120;
const RATIO_BRANCHES = [
  "unknown identifier",
  "wrong native password",
  "wrong imported password",
];

function costedHasher(costMs: number): PasswordHasher {
  return {
    async hash(password) {
      await delay(costMs);
      return { hash: `costed:${password}`, salt: "salt" };
    },
    async verify(password, credential) {
      await delay(costMs);
      return credential.hash === `costed:${password}`;
    },
    needsRehash: () => false,
  };
}

function lockoutHolding(locked: {
  userId: string;
  overBudgetUserId: string;
}): AccountLockout {
  return {
    status: (userId) =>
      Promise.resolve(
        userId === locked.userId
          ? { locked: true, failures: 3, lockedUntil: Date.now() + 60_000 }
          : { locked: false, failures: 0 },
      ),
    reserveAttempt: (userId) =>
      Promise.resolve(
        userId === locked.overBudgetUserId
          ? {
              failures: 4,
              locked: true,
              justLocked: false,
              lockedUntil: Date.now() + 60_000,
            }
          : { failures: 1, locked: false, justLocked: false },
      ),
    releaseAttempt: () => Promise.resolve(true),
    reset: () => Promise.resolve(),
  };
}

function costedVerifier(costMs: number): LegacyPasswordVerifier {
  return {
    id: "costed-legacy",
    canVerify: (phc) => phc.startsWith("costed-legacy$"),
    async verify(password, phc) {
      await delay(costMs);
      return phc === `costed-legacy$${password}`;
    },
  };
}

function uncheckedVerifier(): LegacyPasswordVerifier {
  return {
    id: "unchecked",
    canVerify: (phc) => phc.startsWith("unchecked$"),
    verify: () => Promise.reject(new PasswordNotCheckedError()),
  };
}

async function elapsedMs(
  time: FakeTime,
  run: () => Promise<unknown>,
): Promise<number> {
  const startedAt = performance.now();
  await time.settle(run());
  return performance.now() - startedAt;
}

describe("IdentityService failed sign-in timing", () => {
  function makeTimingService(
    options?: Partial<IdentityServiceOptions<TestUser>>,
  ) {
    const legacyStore = makeLegacyStore();
    const locked = { userId: "", overBudgetUserId: "" };
    const service = new IdentityService<TestUser>({
      users: legacyStore.store,
      passwords: costedHasher(NATIVE_KDF_MS),
      legacyVerifiers: [costedVerifier(LEGACY_KDF_MS), uncheckedVerifier()],
      failedSignInFloorMs: FLOOR_MS,
      lockout: lockoutHolding(locked),
      ...options,
    });
    return { ...legacyStore, service, locked };
  }

  async function seedBranches(
    options?: Partial<IdentityServiceOptions<TestUser>>,
  ) {
    const { store, creds, importUser, service, locked } =
      makeTimingService(options);
    await store.create(
      { email: "native@b.co" },
      { hash: "costed:right-password", salt: "salt" },
    );
    importUser("imported@b.co", "costed-legacy$right-password");
    importUser("unreadable@b.co", "no-verifier-claims-this");
    importUser("unchecked@b.co", "unchecked$right-password");
    const passwordless = await store.create(
      { email: "none@b.co" },
      {
        hash: "x",
        salt: "x",
      },
    );
    creds.delete(passwordless.id);
    const lockedOut = await store.create(
      { email: "locked@b.co" },
      { hash: "costed:right-password", salt: "salt" },
    );
    locked.userId = lockedOut.id;
    const overBudget = await store.create(
      { email: "over-budget@b.co" },
      { hash: "costed:right-password", salt: "salt" },
    );
    locked.overBudgetUserId = overBudget.id;
    return {
      service,
      branches: {
        "unknown identifier": "ghost@b.co",
        "wrong native password": "native@b.co",
        "wrong imported password": "imported@b.co",
        "imported hash no verifier claims": "unreadable@b.co",
        "imported password not checked": "unchecked@b.co",
        "account with no password at all": "none@b.co",
        "locked account": "locked@b.co",
        "attempt refused by its reservation": "over-budget@b.co",
      } as Record<string, string>,
    };
  }

  it("holds every rejected branch to the floor, measured from entry", async () => {
    using time = new FakeTime(undefined, { performance: true });
    const { service, branches } = await seedBranches();

    for (const [branch, identifier] of Object.entries(branches)) {
      const took = await elapsedMs(time, async () =>
        expect(
          await service.signIn({ identifier, password: "wrong-password" }),
        ).toStrictEqual(null),
      );
      expect(took, `${branch} returned off the ${FLOOR_MS}ms floor`).toBe(
        FLOOR_MS,
      );
    }
  });

  it("costs the same whether the account is unknown, native, or still on an imported hash", async () => {
    using time = new FakeTime(undefined, { performance: true });
    const { service, branches } = await seedBranches();
    const timings = new Map<string, number>();

    for (const branch of RATIO_BRANCHES) {
      timings.set(
        branch,
        await elapsedMs(time, () =>
          service.signIn({
            identifier: branches[branch],
            password: "wrong-password",
          }),
        ),
      );
    }

    expect(
      Object.fromEntries(timings),
      "every branch that fits inside the floor lands exactly on it, so any difference is a branch becoming visible",
    ).toStrictEqual(
      Object.fromEntries(RATIO_BRANCHES.map((branch) => [branch, FLOOR_MS])),
    );
  });

  it("spends a password hash on an attempt its reservation refuses, as on a wrong password", async () => {
    using time = new FakeTime(undefined, { performance: true });
    const { service, branches } = await seedBranches({
      failedSignInFloorMs: 0,
    });
    const timings: Record<string, number> = {};

    for (const branch of [
      "wrong native password",
      "attempt refused by its reservation",
    ]) {
      timings[branch] = await elapsedMs(time, () =>
        service.signIn({
          identifier: branches[branch],
          password: "wrong-password",
        }),
      );
    }

    expect(
      timings,
      "with no floor to hide behind, a refusal that skipped the hash would return visibly sooner",
    ).toStrictEqual({
      "wrong native password": NATIVE_KDF_MS,
      "attempt refused by its reservation": NATIVE_KDF_MS,
    });
  });

  it("spends a password hash on an attempt whose password was not checked, as when no verifier claims the hash", async () => {
    using time = new FakeTime(undefined, { performance: true });
    const { service, branches } = await seedBranches({
      failedSignInFloorMs: 0,
    });
    const timings: Record<string, number> = {};

    for (const branch of [
      "imported hash no verifier claims",
      "imported password not checked",
    ]) {
      timings[branch] = await elapsedMs(time, () =>
        service.signIn({
          identifier: branches[branch],
          password: "wrong-password",
        }),
      );
    }

    expect(timings).toStrictEqual({
      "imported hash no verifier claims": NATIVE_KDF_MS,
      "imported password not checked": NATIVE_KDF_MS,
    });
  });

  it("floors a rejection at 250ms with no option set", async () => {
    using time = new FakeTime(undefined, { performance: true });
    const { store } = makeLegacyStore();
    const service = new IdentityService<TestUser>({
      users: store,
      passwords: costedHasher(NATIVE_KDF_MS),
    });

    const took = await elapsedMs(time, () =>
      service.signIn({ identifier: "ghost@b.co", password: "wrong-password" }),
    );

    expect(took).toBe(DEFAULT_FLOOR_MS);
  });

  it("falls back to the default floor when the option is out of range", async () => {
    using time = new FakeTime(undefined, { performance: true });
    const { store } = makeLegacyStore();
    const service = new IdentityService<TestUser>({
      users: store,
      passwords: costedHasher(NATIVE_KDF_MS),
      failedSignInFloorMs: -1,
    });

    const took = await elapsedMs(time, () =>
      service.signIn({ identifier: "ghost@b.co", password: "wrong-password" }),
    );

    expect(took, "a negative floor must not turn padding off").toBe(
      DEFAULT_FLOOR_MS,
    );
  });

  it("does not delay a successful sign-in", async () => {
    using time = new FakeTime(undefined, { performance: true });
    const { store, service } = makeTimingService({
      failedSignInFloorMs: 5_000,
    });
    await store.create(
      { email: "native@b.co" },
      { hash: "costed:right-password", salt: "salt" },
    );

    const took = await elapsedMs(time, async () =>
      assert.exists(
        await service.signIn({
          identifier: "native@b.co",
          password: "right-password",
        }),
      ),
    );

    expect(took).toBeLessThan(5_000);
  });

  it("returns as soon as the work is done when the floor is disabled", async () => {
    using time = new FakeTime(undefined, { performance: true });
    const { store, service } = makeTimingService({ failedSignInFloorMs: 0 });
    await store.create(
      { email: "native@b.co" },
      { hash: "costed:right-password", salt: "salt" },
    );

    const took = await elapsedMs(time, () =>
      service.signIn({ identifier: "native@b.co", password: "wrong-password" }),
    );

    expect(took).toBe(NATIVE_KDF_MS);
  });
});

describe("IdentityService resolveUnknownIdentifier", () => {
  const RESOLVER_MS = 40;

  function makeResolverService(
    resolve: IdentityServiceOptions<TestUser>["resolveUnknownIdentifier"],
    options?: Partial<IdentityServiceOptions<TestUser>>,
  ) {
    const { store } = makeLegacyStore();
    const events: IdentityEvent[] = [];
    const service = serviceWithoutSignInFloor({
      users: store,
      resolveUnknownIdentifier: resolve,
      onEvent: (event) => {
        events.push(event);
      },
      ...options,
    });
    return { store, service, events };
  }

  async function failedSignInEvents(
    options: Partial<IdentityServiceOptions<TestUser>>,
  ): Promise<IdentityEvent[]> {
    const { service, events } = makeResolverService(undefined, options);
    using _errorLog = vi.spyOn(console, "error").mockImplementation(() => {});
    expect(
      await service.signIn({ identifier: "ghost@b.co", password: "pw-ghost" }),
    ).toStrictEqual(null);
    return events;
  }

  it("is not consulted when the identifier finds an account", async () => {
    const resolve = vi.fn(() => Promise.resolve(null));
    const { store, service } = makeResolverService(resolve);
    await store.create(
      { email: "known@b.co" },
      await new PasswordIdentityService().hash("right-password"),
    );

    expect(
      await service.signIn({
        identifier: "known@b.co",
        password: "wrong-password",
      }),
    ).toStrictEqual(null);
    expect(resolve).not.toHaveBeenCalled();
  });

  it("is consulted after the throttle, so a rate-limited identifier never reaches it", async () => {
    const resolve = vi.fn(() => Promise.resolve(null));
    const { service } = makeResolverService(resolve, {
      rateLimiter: new DefaultRateLimiter({
        limit: 1,
        windowMs: 60_000,
        store: new MemoryRateLimitStore(),
      }),
    });

    await service.signIn({ identifier: "ghost@b.co", password: "pw" });
    await rejection(
      () => service.signIn({ identifier: "ghost@b.co", password: "pw" }),
      IdentityError,
    );

    expect(resolve).toHaveBeenCalledTimes(1);
  });

  it("receives the trimmed identifier and the password as submitted", async () => {
    const resolve = vi.fn(() => Promise.resolve(null));
    const { service } = makeResolverService(resolve);

    await service.signIn({
      identifier: "  ghost@b.co ",
      password: " pw with spaces ",
    });

    expect(resolve.mock.calls).toStrictEqual([
      [{ identifier: "ghost@b.co", password: " pw with spaces " }],
    ]);
  });

  it("signs in the user it returns", async () => {
    let created: TestUser | undefined;
    const { store, service, events } = makeResolverService(
      async ({ identifier }) => {
        created = await store.create(
          { email: identifier },
          await new PasswordIdentityService().hash("pw-remote"),
        );
        return created;
      },
    );

    const user = await service.signIn({
      identifier: "new@b.co",
      password: "pw-remote",
    });

    assert.exists(created);
    expect(user).toStrictEqual(created);
    expect(events).toStrictEqual([
      { type: "sign_in.succeeded", userId: created.id, identifier: "new@b.co" },
    ]);
  });

  it("returns the stored account, not the object the resolver returned", async () => {
    let created: TestUser | undefined;
    const { store, service } = makeResolverService(async ({ identifier }) => {
      created = await store.create(
        { email: identifier },
        await new PasswordIdentityService().hash("pw-remote"),
      );
      return { ...created, email: "other@b.co" };
    });

    const user = await service.signIn({
      identifier: "new@b.co",
      password: "pw-remote",
    });

    assert.exists(created);
    expect(user).toStrictEqual(created);
  });

  function provision(
    store: IdentityUserStore<TestUser>,
    hasher: PasswordHasher = new PasswordIdentityService(),
    onCreate?: (user: TestUser) => void,
  ): NonNullable<IdentityServiceOptions<TestUser>["resolveUnknownIdentifier"]> {
    return async ({ identifier, password }) => {
      const user = await store.create(
        { email: identifier },
        await hasher.hash(password),
      );
      onCreate?.(user);
      return user;
    };
  }

  it("resets the identifier's throttle and the account's lockout count when its user signs in", async () => {
    let accept = false;
    const resets: string[] = [];
    const locked = { userId: "", overBudgetUserId: "" };
    const lockout = lockoutHolding(locked);
    let provisioner: ReturnType<typeof provision> | undefined;
    const { store, service } = makeResolverService(
      (input) => (accept ? provisioner!(input) : Promise.resolve(null)),
      {
        rateLimiter: new DefaultRateLimiter({
          limit: 2,
          windowMs: 60_000,
          store: new MemoryRateLimitStore(),
        }),
        lockout: {
          ...lockout,
          reset: (userId) => {
            resets.push(userId);
            return Promise.resolve();
          },
        },
      },
    );
    provisioner = provision(store);

    await service.signIn({ identifier: "new@b.co", password: "pw" });
    accept = true;
    const user = await service.signIn({
      identifier: "new@b.co",
      password: "pw",
    });
    assert.exists(user);
    expect(resets).toStrictEqual([user.id]);
    await service.signIn({ identifier: "new@b.co", password: "wrong" });

    expect(
      await service.signIn({ identifier: "new@b.co", password: "wrong" }),
      "a third failure inside a limit of 2 throws unless the success reset the window",
    ).toStrictEqual(null);
  });

  it("refuses an existing account that the submitted identifier does not find", async () => {
    using errorLog = vi.spyOn(console, "error").mockImplementation(() => {});
    let victim: TestUser | undefined;
    const { store, service, events } = makeResolverService(() =>
      Promise.resolve(victim ?? null),
    );
    victim = await store.create(
      { email: "victim@b.co" },
      await new PasswordIdentityService().hash("old-leaked-pw"),
    );

    expect(
      await service.signIn({
        identifier: "Victim@b.co",
        password: "old-leaked-pw",
      }),
    ).toStrictEqual(null);
    expect(events).toStrictEqual([
      {
        type: "sign_in.failed",
        identifier: "Victim@b.co",
        reason: "unknown_identifier",
      },
    ]);
    expect(errorLog).toHaveBeenCalledTimes(1);
  });

  it("refuses a different account than the one the identifier now finds", async () => {
    using _errorLog = vi.spyOn(console, "error").mockImplementation(() => {});
    let other: TestUser | undefined;
    const { store, service, events } = makeResolverService(
      async ({ identifier, password }) => {
        await store.create(
          { email: identifier },
          await new PasswordIdentityService().hash(password),
        );
        return other ?? null;
      },
    );
    other = await store.create(
      { email: "other@b.co" },
      await new PasswordIdentityService().hash("shared-pw"),
    );

    expect(
      await service.signIn({ identifier: "new@b.co", password: "shared-pw" }),
    ).toStrictEqual(null);
    expect(eventsOfType(events, "sign_in.succeeded")).toStrictEqual([]);
  });

  it("refuses an account whose stored credential rejects the submitted password", async () => {
    using _errorLog = vi.spyOn(console, "error").mockImplementation(() => {});
    const { store, service, events } = makeResolverService(
      async ({ identifier }) =>
        await store.create(
          { email: identifier },
          await new PasswordIdentityService().hash("a-different-password"),
        ),
    );

    expect(
      await service.signIn({ identifier: "new@b.co", password: "pw-remote" }),
    ).toStrictEqual(null);
    expect(eventsOfType(events, "sign_in.succeeded")).toStrictEqual([]);
    expect(eventsOfType(events, "sign_in.failed")).toStrictEqual([
      {
        type: "sign_in.failed",
        identifier: "new@b.co",
        reason: "unknown_identifier",
      },
    ]);
  });

  it("refuses an account with no stored credential", async () => {
    using _errorLog = vi.spyOn(console, "error").mockImplementation(() => {});
    const { store, creds } = makeLegacyStore();
    const service = serviceWithoutSignInFloor({
      users: store,
      resolveUnknownIdentifier: async ({ identifier }) => {
        const user = await store.create(
          { email: identifier },
          await new PasswordIdentityService().hash("pw"),
        );
        creds.delete(user.id);
        return user;
      },
    });

    expect(
      await service.signIn({ identifier: "new@b.co", password: "pw" }),
    ).toStrictEqual(null);
  });

  it("refuses a returned account that is locked, held to the floor", async () => {
    using time = new FakeTime(undefined, { performance: true });
    const locked = { userId: "", overBudgetUserId: "" };
    const hasher = costedHasher(NATIVE_KDF_MS);
    const { store } = makeLegacyStore();
    const events: IdentityEvent[] = [];
    const service = new IdentityService<TestUser>({
      users: store,
      passwords: hasher,
      failedSignInFloorMs: FLOOR_MS,
      lockout: lockoutHolding(locked),
      onEvent: (event) => {
        events.push(event);
      },
      resolveUnknownIdentifier: provision(store, hasher, (user) => {
        locked.userId = user.id;
      }),
    });

    let result: TestUser | null | undefined;
    const took = await elapsedMs(time, async () => {
      result = await service.signIn({ identifier: "new@b.co", password: "pw" });
    });

    expect(result).toStrictEqual(null);
    expect(took).toBe(FLOOR_MS);
    expect(eventsOfType(events, "sign_in.succeeded")).toStrictEqual([]);
    expect(eventsOfType(events, "sign_in.locked")).toStrictEqual([
      {
        type: "sign_in.locked",
        userId: locked.userId,
        identifier: "new@b.co",
        enforced: true,
      },
    ]);
  });

  it("signs in a locked returned account under log-only, reporting the lock", async () => {
    const locked = { userId: "", overBudgetUserId: "" };
    const { store } = makeLegacyStore();
    const events: IdentityEvent[] = [];
    const service = serviceWithoutSignInFloor({
      users: store,
      protectionMode: "log-only",
      lockout: lockoutHolding(locked),
      onEvent: (event) => {
        events.push(event);
      },
      resolveUnknownIdentifier: provision(store, undefined, (user) => {
        locked.userId = user.id;
      }),
    });

    const user = await service.signIn({
      identifier: "new@b.co",
      password: "pw",
    });

    assert.exists(user);
    expect(events).toStrictEqual([
      {
        type: "sign_in.locked",
        userId: user.id,
        identifier: "new@b.co",
        enforced: false,
      },
      { type: "sign_in.succeeded", userId: user.id, identifier: "new@b.co" },
    ]);
  });

  it("emits the same unknown_identifier failure as having no resolver when it refuses", async () => {
    const withoutResolver = await failedSignInEvents({});

    expect(withoutResolver).toStrictEqual([
      {
        type: "sign_in.failed",
        identifier: "ghost@b.co",
        reason: "unknown_identifier",
      },
    ]);
    expect(
      await failedSignInEvents({
        resolveUnknownIdentifier: () => Promise.resolve(null),
      }),
    ).toStrictEqual(withoutResolver);
    expect(
      await failedSignInEvents({
        resolveUnknownIdentifier: () =>
          Promise.reject(new Error("remote unavailable")),
      }),
    ).toStrictEqual(withoutResolver);
  });

  it("fails closed on a throw without logging its message or the password", async () => {
    const { service } = makeResolverService(() =>
      Promise.reject(new Error("upstream echoed pw-sentinel-7c1")),
    );
    using errorLog = vi.spyOn(console, "error").mockImplementation(() => {});

    expect(
      await service.signIn({
        identifier: "ghost@b.co",
        password: "pw-sentinel-7c1",
      }),
    ).toStrictEqual(null);

    expect(errorLog).toHaveBeenCalledTimes(1);
    const logged = errorLog.mock.calls
      .flat()
      .map((arg) =>
        arg instanceof Error ? `${arg.message} ${arg.stack}` : String(arg),
      )
      .join("\n");
    expect(logged).not.toContain("pw-sentinel-7c1");
  });

  it("holds a refusal and a throw to the failed sign-in floor, measured from entry", async () => {
    using time = new FakeTime(undefined, { performance: true });
    using _errorLog = vi.spyOn(console, "error").mockImplementation(() => {});
    const outcomes = {
      refuses: async (): Promise<null> => {
        await delay(RESOLVER_MS);
        return null;
      },
      throws: async (): Promise<null> => {
        await delay(RESOLVER_MS);
        throw new Error("remote unavailable");
      },
    };
    const timings: Record<string, number> = {};

    for (const [outcome, resolve] of Object.entries(outcomes)) {
      const { service } = makeResolverService(resolve, {
        passwords: costedHasher(NATIVE_KDF_MS),
        failedSignInFloorMs: FLOOR_MS,
      });
      timings[outcome] = await elapsedMs(time, () =>
        service.signIn({ identifier: "ghost@b.co", password: "pw" }),
      );
    }

    expect(timings).toStrictEqual({ refuses: FLOOR_MS, throws: FLOOR_MS });
  });

  it("still spends the equalizing hash after a refusal", async () => {
    using time = new FakeTime(undefined, { performance: true });
    const { service } = makeResolverService(
      async () => {
        await delay(RESOLVER_MS);
        return null;
      },
      { passwords: costedHasher(NATIVE_KDF_MS), failedSignInFloorMs: 0 },
    );

    const took = await elapsedMs(time, () =>
      service.signIn({ identifier: "ghost@b.co", password: "pw" }),
    );

    expect(
      took,
      "with no floor, a refusal that skipped the hash would return sooner than an unknown identifier does without a resolver",
    ).toBe(RESOLVER_MS + NATIVE_KDF_MS);
  });
});

describe("IdentityService passwordless", () => {
  function makePasswordlessService(options?: {
    limit?: number;
    protectionMode?: "enforce" | "log-only";
    ttl?: IdentityServiceOptions<TestUser>["ttl"];
    otp?: {
      digits?: number;
      ttlMs?: number;
      maxAttempts?: number;
    };
  }) {
    const { store } = makeStore();
    const events: IdentityEvent[] = [];
    const links: DeliveryMessage[] = [];
    const codes: CodeDeliveryMessage[] = [];
    const tokens = new TokenFlowService({ store: new MemoryTokenFlowStore() });
    const service = serviceWithoutSignInFloor({
      users: store,
      tokens,
      ttl: options?.ttl,
      otp: { store: new MemoryOtpStore(), ...options?.otp },
      delivery: {
        sendSignInLink: (msg) => {
          links.push(msg);
        },
        sendSignInCode: (msg) => {
          codes.push(msg);
        },
      },
      baseUrl: "https://app.example",
      rateLimiter:
        options?.limit !== undefined
          ? new DefaultRateLimiter({
              limit: options.limit,
              windowMs: 60_000,
              store: new MemoryRateLimitStore(),
            })
          : undefined,
      protectionMode: options?.protectionMode,
      onEvent: (event) => {
        events.push(event);
      },
    });
    const signUp = () =>
      service.signUp({
        password: "hunter2hunter2",
        profile: { email: "a@b.co" },
      });
    return { service, tokens, events, links, codes, signUp };
  }

  it("requestSignInLink delivers a single-use link that consumeSignInLink redeems once", async () => {
    const { service, links, signUp } = makePasswordlessService();
    const user = await signUp();

    await service.requestSignInLink("a@b.co");
    expect(links.length).toStrictEqual(1);
    expect(links[0].to).toStrictEqual("a@b.co");
    expect(links[0].subject).toStrictEqual(user.id);
    expect(links[0].url).toStrictEqual(
      `https://app.example/signin-link?token=${links[0].token.expose()}`,
    );

    expect(
      await service.consumeSignInLink(links[0].token.expose()),
    ).toStrictEqual({
      status: "success",
      userId: user.id,
      email: "a@b.co",
    });
    expect(
      await service.consumeSignInLink(links[0].token.expose()),
    ).toStrictEqual({
      status: "invalid",
    });
  });

  it("consumeSignInLink returns the address the link was sent to", async () => {
    const { service, links, signUp } = makePasswordlessService();
    const user = await signUp();

    await service.requestSignInLink("  a@b.co ");

    expect(
      await service.consumeSignInLink(links[0].token.expose()),
    ).toStrictEqual({
      status: "success",
      userId: user.id,
      email: "a@b.co",
    });
  });

  it("consumeSignInLink returns no address for a link minted without one", async () => {
    const { service, tokens, signUp } = makePasswordlessService();
    const user = await signUp();
    const { token } = await tokens.create({
      purpose: TokenPurpose.SignIn,
      subject: user.id,
      ttlMs: 60_000,
    });

    expect(await service.consumeSignInLink(token.expose())).toStrictEqual({
      status: "success",
      userId: user.id,
    });
  });

  it("requestSignInLink puts the browser binding on the link and in the message", async () => {
    const { service, links, signUp } = makePasswordlessService();
    await signUp();
    const { nonce, binding } = createSignInLinkBinding();

    await service.requestSignInLink("a@b.co", { binding });

    const url = new URL(links[0].url!);
    expect(url.searchParams.get(SIGN_IN_LINK_BINDING_PARAM)).toBe(binding);
    expect(url.searchParams.get("token")).toBe(links[0].token.expose());
    expect(links[0].binding).toBe(binding);
    expect(
      verifySignInLinkBinding(nonce, url.searchParams.get("binding")),
    ).toBe(true);
  });

  it("consumeSignInLink redeems a bound link in the browser holding its nonce", async () => {
    const { service, links, signUp } = makePasswordlessService();
    const user = await signUp();
    const { nonce, binding } = createSignInLinkBinding();
    await service.requestSignInLink("a@b.co", { binding });

    expect(
      await service.consumeSignInLink(links[0].token.expose(), {
        nonce: nonce.expose(),
      }),
    ).toStrictEqual({ status: "success", userId: user.id, email: "a@b.co" });
  });

  it("consumeSignInLink refuses a bound link to any other nonce and leaves it unspent", async () => {
    const { service, links, events, signUp } = makePasswordlessService();
    const user = await signUp();
    const { nonce, binding } = createSignInLinkBinding();
    await service.requestSignInLink("a@b.co", { binding });
    const holder = createSignInLinkBinding();

    for (const other of [holder.nonce, undefined, null, "", binding]) {
      expect(
        await service.consumeSignInLink(links[0].token.expose(), {
          nonce: other,
        }),
      ).toStrictEqual({ status: "other-browser" });
    }
    expect(
      await service.consumeSignInLink(links[0].token.expose()),
    ).toStrictEqual({
      status: "other-browser",
    });
    expect(
      events.filter((event) => event.type === "signin_link.failed"),
    ).toStrictEqual(
      Array.from({ length: 6 }, () => ({
        type: "signin_link.failed",
        reason: "other_browser",
      })),
    );

    expect(
      await service.consumeSignInLink(links[0].token.expose(), {
        nonce: nonce.expose(),
      }),
    ).toStrictEqual({ status: "success", userId: user.id, email: "a@b.co" });
  });

  it("consumeSignInLink checks the binding the link was minted with, not one a holder supplies", async () => {
    const { service, links, signUp } = makePasswordlessService();
    await signUp();
    const { binding } = createSignInLinkBinding();
    await service.requestSignInLink("a@b.co", { binding });
    const holder = createSignInLinkBinding();

    expect(
      await service.consumeSignInLink(links[0].token.expose(), {
        nonce: holder.nonce.expose(),
      }),
    ).toStrictEqual({ status: "other-browser" });
  });

  it("consumeSignInLink reports an expired or spent bound link as such, whatever the nonce", async () => {
    using time = new FakeTime();
    const { service, links, signUp } = makePasswordlessService();
    await signUp();
    const { nonce, binding } = createSignInLinkBinding();
    const other = createSignInLinkBinding().nonce;

    await service.requestSignInLink("a@b.co", { binding });
    expect(
      await service.consumeSignInLink(links[0].token.expose(), {
        nonce: nonce.expose(),
      }),
    ).toMatchObject({ status: "success" });
    expect(
      await service.consumeSignInLink(links[0].token.expose(), {
        nonce: other.expose(),
      }),
    ).toStrictEqual({ status: "invalid" });

    await service.requestSignInLink("a@b.co", { binding });
    time.tick(15 * 60 * 1000 + 1);
    expect(
      await service.consumeSignInLink(links[1].token.expose(), {
        nonce: other.expose(),
      }),
    ).toStrictEqual({ status: "expired" });
  });

  it("consumeSignInLink redeems a link minted without a binding unless one is required", async () => {
    const { service, links, signUp } = makePasswordlessService();
    const user = await signUp();
    const { nonce } = createSignInLinkBinding();

    await service.requestSignInLink("a@b.co");
    expect(
      await service.consumeSignInLink(links[0].token.expose(), {
        nonce: nonce.expose(),
        requireBinding: true,
      }),
    ).toStrictEqual({ status: "other-browser" });
    expect(
      await service.consumeSignInLink(links[0].token.expose(), {
        nonce: nonce.expose(),
      }),
    ).toStrictEqual({ status: "success", userId: user.id, email: "a@b.co" });
  });

  it("requestSignInLink without a binding sends an unbound link", async () => {
    const { service, links, signUp } = makePasswordlessService();
    await signUp();

    await service.requestSignInLink("a@b.co");

    expect(new URL(links[0].url!).searchParams.has("binding")).toBe(false);
    expect(links[0]).not.toHaveProperty("binding");
  });

  it("requestSignInLink for an unknown email resolves identically but sends nothing", async () => {
    const { service, links, events, signUp } = makePasswordlessService();
    const user = await signUp();

    expect(await service.requestSignInLink("ghost@b.co")).toStrictEqual(
      undefined,
    );
    expect(await service.requestSignInLink("a@b.co")).toStrictEqual(undefined);
    expect(links.length).toStrictEqual(1);

    expect(eventsOfType(events, "signin_link.requested")).toStrictEqual([
      { type: "signin_link.requested", email: "ghost@b.co" },
      { type: "signin_link.requested", email: "a@b.co", userId: user.id },
    ]);
  });

  it("consumeSignInLink distinguishes expired from invalid", async () => {
    using time = new FakeTime();
    const { service, links, events, signUp } = makePasswordlessService();
    await signUp();

    expect(await service.consumeSignInLink("garbage")).toStrictEqual({
      status: "invalid",
    });

    await service.requestSignInLink("a@b.co");
    time.tick(15 * 60 * 1000 + 1);
    expect(
      await service.consumeSignInLink(links[0].token.expose()),
    ).toStrictEqual({
      status: "expired",
    });

    expect(eventsOfType(events, "signin_link.failed")).toStrictEqual([
      { type: "signin_link.failed", reason: "invalid" },
      { type: "signin_link.failed", reason: "expired" },
    ]);
  });

  it("requestSignInLink honors a custom ttlMs", async () => {
    using time = new FakeTime();
    const { service, links, signUp } = makePasswordlessService();
    const user = await signUp();

    await service.requestSignInLink("a@b.co", { ttlMs: 60_000 });
    expect(links[0].expiresAt).toStrictEqual(time.now + 60_000);
    time.tick(59_999);
    expect(
      await service.consumeSignInLink(links[0].token.expose()),
    ).toStrictEqual({
      status: "success",
      userId: user.id,
      email: "a@b.co",
    });
  });

  it("takes the sign-in link lifetime from ttl.signInLink; a per-call ttlMs still wins", async () => {
    using time = new FakeTime();
    const { service, links, signUp } = makePasswordlessService({
      ttl: { signInLink: 60_000 },
    });
    await signUp();

    await service.requestSignInLink("a@b.co");
    expect(links[0].expiresAt).toStrictEqual(time.now + 60_000);

    await service.requestSignInLink("a@b.co", { ttlMs: 5_000 });
    expect(links[1].expiresAt).toStrictEqual(time.now + 5_000);

    time.tick(5_001);
    expect(
      await service.consumeSignInLink(links[1].token.expose()),
    ).toStrictEqual({
      status: "expired",
    });
  });

  it("re-requesting a sign-in link invalidates the outstanding one", async () => {
    const { service, links, signUp } = makePasswordlessService();
    const user = await signUp();

    await service.requestSignInLink("a@b.co");
    await service.requestSignInLink("a@b.co");
    expect(
      await service.consumeSignInLink(links[0].token.expose()),
    ).toStrictEqual({
      status: "invalid",
    });
    expect(
      await service.consumeSignInLink(links[1].token.expose()),
    ).toStrictEqual({
      status: "success",
      userId: user.id,
      email: "a@b.co",
    });
  });

  it("throttles sign-in link requests per email, unknown emails identically", async () => {
    const { service, links, events, signUp } = makePasswordlessService({
      limit: 2,
    });
    await signUp();

    await service.requestSignInLink("a@b.co");
    await service.requestSignInLink("a@b.co");
    const err = await rejection(
      () => service.requestSignInLink("a@b.co"),
      IdentityError,
    );
    expect(err.code).toStrictEqual("rate_limited");
    expect(typeof err.retryAfterMs).toStrictEqual("number");
    expect(links.length).toStrictEqual(2);
    lastEventOfType(events, "signin_link.rate_limited");

    await service.requestSignInLink("ghost@b.co");
    await service.requestSignInLink("ghost@b.co");
    await rejection(
      () => service.requestSignInLink("ghost@b.co"),
      IdentityError,
    );
  });

  it("case-folds the per-email throttle so casing variants share one window", async () => {
    const { service, signUp } = makePasswordlessService({ limit: 2 });
    await signUp();

    await service.requestSignInLink("a@b.co");
    await service.requestSignInLink("A@B.co");
    const err = await rejection(
      () => service.requestSignInLink("a@B.CO"),
      IdentityError,
    );
    expect(
      err.code,
      "casing variants must not each get a fresh rate bucket",
    ).toStrictEqual("rate_limited");
  });

  it("log-only mode emits signin_link.rate_limited without blocking", async () => {
    const { service, links, events, signUp } = makePasswordlessService({
      limit: 1,
      protectionMode: "log-only",
    });
    await signUp();

    await service.requestSignInLink("a@b.co");
    await service.requestSignInLink("a@b.co");
    expect(links.length).toStrictEqual(2);
    const limited = lastEventOfType(events, "signin_link.rate_limited");
    expect(limited.email).toStrictEqual("a@b.co");
    expect(limited.enforced).toStrictEqual(false);
  });

  it("holds request answers for unknown emails to the floor", async () => {
    const { store } = makeStore();
    const service = new IdentityService<TestUser>({
      users: store,
      tokens: new TokenFlowService({ store: new MemoryTokenFlowStore() }),
      otp: { store: new MemoryOtpStore() },
      delivery: { sendSignInLink: () => {}, sendSignInCode: () => {} },
      baseUrl: "https://app.example",
      failedSignInFloorMs: 40,
    });
    for (const request of [
      () => service.requestPasswordReset("nobody@b.co"),
      () => service.requestSignInLink("nobody@b.co"),
      () => service.requestSignInCode("nobody@b.co"),
    ]) {
      const started = performance.now();
      await request();
      expect(performance.now() - started).toBeGreaterThanOrEqual(35);
    }
  });

  it("refuses the 11th sign-in code check in the window, requests included, when no limiter is given", async () => {
    const { service, signUp } = makePasswordlessService();
    await signUp();

    const operations = Array.from({ length: 11 }, (_, index) =>
      index === 0 || index === 5
        ? () => service.requestSignInCode("a@b.co")
        : () => service.verifySignInCode({ email: "a@b.co", code: "000000" }),
    );
    for (const operation of operations.slice(0, 10)) await operation();
    const error = await rejection(operations[10], IdentityError);
    expect(error.code).toStrictEqual("rate_limited");
  });

  it("requestSignInCode delivers a code that verifySignInCode redeems once", async () => {
    const { service, codes, events, signUp } = makePasswordlessService();
    const user = await signUp();

    await service.requestSignInCode("a@b.co");
    expect(codes.length).toStrictEqual(1);
    expect(codes[0].to).toStrictEqual("a@b.co");
    expect(codes[0].subject).toStrictEqual(user.id);

    expect(
      await service.verifySignInCode({
        email: "a@b.co",
        code: codes[0].code.expose(),
      }),
    ).toStrictEqual({ status: "success", userId: user.id });
    expect(
      await service.verifySignInCode({
        email: "a@b.co",
        code: codes[0].code.expose(),
      }),
    ).toStrictEqual({ status: "invalid" });

    expect(lastEventOfType(events, "signin_code.requested")).toStrictEqual({
      type: "signin_code.requested",
      email: "a@b.co",
      userId: user.id,
    });
    expect(lastEventOfType(events, "signin_code.verified")).toStrictEqual({
      type: "signin_code.verified",
      userId: user.id,
    });
    expect(lastEventOfType(events, "signin_code.failed")).toStrictEqual({
      type: "signin_code.failed",
      email: "a@b.co",
      reason: "invalid",
    });
  });

  it("invalidates the minted code and stays uniform when code delivery throws", async () => {
    const { store } = makeStore();
    const events: IdentityEvent[] = [];
    let capturedCode = "";
    const service = serviceWithoutSignInFloor({
      users: store,
      otp: { store: new MemoryOtpStore() },
      delivery: {
        sendSignInCode: (msg) => {
          capturedCode = msg.code.expose();
          throw new Error("mailer down");
        },
      },
      onEvent: (event) => {
        events.push(event);
      },
    });
    const user = await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });

    expect(await service.requestSignInCode("a@b.co")).toStrictEqual(undefined);
    assert(capturedCode.length > 0);

    expect(
      await service.verifySignInCode({ email: "a@b.co", code: capturedCode }),
    ).toStrictEqual({ status: "invalid" });
    expect(lastEventOfType(events, "delivery.failed")).toStrictEqual({
      type: "delivery.failed",
      hook: "sendSignInCode",
      invalidated: true,
      error: "mailer down",
    });
    expect(lastEventOfType(events, "signin_code.requested")).toStrictEqual({
      type: "signin_code.requested",
      email: "a@b.co",
      userId: user.id,
    });
  });

  it("resolves the same for a known and an unknown email when the mailer throws", async () => {
    const { store } = makeStore();
    const service = serviceWithoutSignInFloor({
      users: store,
      otp: { store: new MemoryOtpStore() },
      delivery: {
        sendSignInCode: () => {
          throw new Error("mailer down");
        },
      },
    });
    await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });

    expect(await service.requestSignInCode("a@b.co")).toStrictEqual(undefined);
    expect(await service.requestSignInCode("ghost@b.co")).toStrictEqual(
      undefined,
    );
  });

  it("a slow failing send does not invalidate a resend's delivered code", async () => {
    const { store } = makeStore();
    let releaseFirstSend = () => {};
    const firstSendGate = new Promise<void>((resolve) => {
      releaseFirstSend = resolve;
    });
    let announceFirstSend = () => {};
    const firstSendEntered = new Promise<void>((resolve) => {
      announceFirstSend = resolve;
    });
    const delivered: string[] = [];
    let sends = 0;
    const service = serviceWithoutSignInFloor({
      users: store,
      otp: { store: new MemoryOtpStore() },
      delivery: {
        async sendSignInCode(message) {
          sends++;
          if (sends === 1) {
            announceFirstSend();
            await firstSendGate;
            throw new Error("mailer timed out");
          }
          delivered.push(message.code.expose());
        },
      },
    });
    const user = await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });

    const stalled = service.requestSignInCode("a@b.co");
    await firstSendEntered;
    await service.requestSignInCode("a@b.co");
    releaseFirstSend();
    await stalled;

    expect(delivered.length).toStrictEqual(1);
    expect(
      await service.verifySignInCode({ email: "a@b.co", code: delivered[0] }),
    ).toStrictEqual({ status: "success", userId: user.id });
  });

  it("reports invalidated: false and leaves the code live when cleanup fails too", async () => {
    const { store } = makeStore();
    const otpStore = new MemoryOtpStore();
    otpStore.invalidateById = () => Promise.reject(new Error("store down"));
    const events: IdentityEvent[] = [];
    let capturedCode = "";
    const service = serviceWithoutSignInFloor({
      users: store,
      otp: { store: otpStore },
      delivery: {
        sendSignInCode: (msg) => {
          capturedCode = msg.code.expose();
          throw new Error("mailer down");
        },
      },
      onEvent: (event) => {
        events.push(event);
      },
    });
    const user = await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });

    expect(await service.requestSignInCode("a@b.co")).toStrictEqual(undefined);
    expect(lastEventOfType(events, "delivery.failed")).toStrictEqual({
      type: "delivery.failed",
      hook: "sendSignInCode",
      invalidated: false,
      error: "mailer down",
    });
    expect(
      await service.verifySignInCode({ email: "a@b.co", code: capturedCode }),
      "invalidated: false means exactly this — an undelivered code stays live",
    ).toStrictEqual({ status: "success", userId: user.id });
  });

  it("calls a delivery hook bound to its object, so a class instance keeps `this`", async () => {
    const { store } = makeStore();
    class Mailer {
      readonly sent: string[] = [];
      #outbox = "outbox";
      sendSignInCode(message: CodeDeliveryMessage): void {
        this.sent.push(`${this.#outbox}:${message.code.expose()}`);
      }
    }
    const mailer = new Mailer();
    const service = serviceWithoutSignInFloor({
      users: store,
      otp: { store: new MemoryOtpStore() },
      delivery: mailer,
    });
    const user = await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });

    await service.requestSignInCode("a@b.co");

    expect(mailer.sent.length).toStrictEqual(1);
    expect(
      await service.verifySignInCode({
        email: "a@b.co",
        code: mailer.sent[0].replace("outbox:", ""),
      }),
    ).toStrictEqual({ status: "success", userId: user.id });
  });

  it("requestSignInCode for an unknown email resolves identically but sends nothing", async () => {
    const { service, codes, events, signUp } = makePasswordlessService();
    await signUp();

    expect(await service.requestSignInCode("ghost@b.co")).toStrictEqual(
      undefined,
    );
    expect(codes.length).toStrictEqual(0);
    expect(lastEventOfType(events, "signin_code.requested")).toStrictEqual({
      type: "signin_code.requested",
      email: "ghost@b.co",
    });
  });

  it("verifySignInCode for an unknown email reports plain invalid", async () => {
    const { service, events, signUp } = makePasswordlessService();
    await signUp();

    expect(
      await service.verifySignInCode({
        email: "ghost@b.co",
        code: "123456",
      }),
    ).toStrictEqual({ status: "invalid" });
    expect(lastEventOfType(events, "signin_code.failed")).toStrictEqual({
      type: "signin_code.failed",
      email: "ghost@b.co",
      reason: "unknown_email",
    });
  });

  it("locks the code after the wrong-attempt budget and reports expiry", async () => {
    using time = new FakeTime();
    const { service, codes, events, signUp } = makePasswordlessService({
      otp: { maxAttempts: 2, ttlMs: 60_000 },
    });
    await signUp();

    await service.requestSignInCode("a@b.co");
    expect(
      await service.verifySignInCode({ email: "a@b.co", code: "000000" }),
    ).toStrictEqual({ status: "invalid" });
    expect(
      await service.verifySignInCode({ email: "a@b.co", code: "000000" }),
    ).toStrictEqual({ status: "invalid" });
    expect(lastEventOfType(events, "signin_code.failed")).toStrictEqual({
      type: "signin_code.failed",
      email: "a@b.co",
      reason: "locked",
    });
    expect(
      await service.verifySignInCode({
        email: "a@b.co",
        code: codes[0].code.expose(),
      }),
    ).toStrictEqual({ status: "invalid" });

    await service.requestSignInCode("a@b.co");
    time.tick(60_001);
    expect(
      await service.verifySignInCode({
        email: "a@b.co",
        code: codes[1].code.expose(),
      }),
    ).toStrictEqual({ status: "invalid" });
    expect(lastEventOfType(events, "signin_code.failed")).toStrictEqual({
      type: "signin_code.failed",
      email: "a@b.co",
      reason: "expired",
    });
  });

  it("re-requesting a sign-in code invalidates the outstanding one", async () => {
    const { service, codes, signUp } = makePasswordlessService();
    const user = await signUp();

    await service.requestSignInCode("a@b.co");
    await service.requestSignInCode("a@b.co");
    expect(
      await service.verifySignInCode({
        email: "a@b.co",
        code: codes[0].code.expose(),
      }),
    ).toStrictEqual({ status: "invalid" });
    expect(
      await service.verifySignInCode({
        email: "a@b.co",
        code: codes[1].code.expose(),
      }),
    ).toStrictEqual({ status: "success", userId: user.id });
  });

  it("request and verify share the code throttle window; success resets it", async () => {
    const { service, events, signUp } = makePasswordlessService({
      limit: 3,
    });
    await signUp();

    await service.requestSignInCode("a@b.co");
    await service.verifySignInCode({ email: "a@b.co", code: "000000" });
    await service.verifySignInCode({ email: "a@b.co", code: "000000" });
    const err = await rejection(
      () => service.verifySignInCode({ email: "a@b.co", code: "000000" }),
      IdentityError,
    );
    expect(err.code).toStrictEqual("rate_limited");
    lastEventOfType(events, "signin_code.rate_limited");

    const other = makePasswordlessService({ limit: 3 });
    const otherUser = await other.signUp();
    await other.service.requestSignInCode("a@b.co");
    await other.service.verifySignInCode({ email: "a@b.co", code: "000000" });
    expect(
      await other.service.verifySignInCode({
        email: "a@b.co",
        code: other.codes[0].code.expose(),
      }),
    ).toStrictEqual({ status: "success", userId: otherUser.id });
    await other.service.requestSignInCode("a@b.co");
    await other.service.requestSignInCode("a@b.co");
    expect(other.codes.length).toStrictEqual(3);
  });

  it("log-only mode emits signin_code.rate_limited without blocking", async () => {
    const { service, codes, events, signUp } = makePasswordlessService({
      limit: 1,
      protectionMode: "log-only",
    });
    await signUp();

    await service.requestSignInCode("a@b.co");
    await service.requestSignInCode("a@b.co");
    expect(codes.length).toStrictEqual(2);
    const limited = lastEventOfType(events, "signin_code.rate_limited");
    expect(limited.email).toStrictEqual("a@b.co");
    expect(limited.enforced).toStrictEqual(false);
  });

  it("rate-limits a code request identically for a known and an unknown email", async () => {
    const known = makePasswordlessService({ limit: 1 });
    await known.signUp();
    const unknown = makePasswordlessService({ limit: 1 });

    for (const { service } of [known, unknown]) {
      await service.requestSignInCode("a@b.co");
      const error = await rejection(
        () => service.requestSignInCode("a@b.co"),
        IdentityError,
      );
      expect(error.code).toStrictEqual("rate_limited");
    }

    expect(known.codes.length).toStrictEqual(1);
    expect(unknown.codes.length).toStrictEqual(0);
  });

  function makeStoreOutageService() {
    const { store } = makeStore();
    const events: IdentityEvent[] = [];
    const tokenBacking = new MemoryTokenFlowStore();
    const otpBacking = new MemoryOtpStore();
    let down = false;
    const service = serviceWithoutSignInFloor({
      users: store,
      tokens: new TokenFlowService({
        store: {
          save: (record) =>
            down
              ? Promise.reject(new Error("token store down"))
              : tokenBacking.save(record),
          get: (hash) => tokenBacking.get(hash),
          markConsumed: (hash, at) => tokenBacking.markConsumed(hash, at),
          deleteBySubject: (purpose, subject) =>
            tokenBacking.deleteBySubject(purpose, subject),
          replacePending: (record) =>
            down
              ? Promise.reject(new Error("token store down"))
              : tokenBacking.replacePending(record),
        },
      }),
      otp: {
        store: {
          create: (record) =>
            down
              ? Promise.reject(new Error("otp store down"))
              : otpBacking.create(record),
          findActive: (email, purpose) => otpBacking.findActive(email, purpose),
          recordAttempt: (id) => otpBacking.recordAttempt(id),
          consume: (id) => otpBacking.consume(id),
          invalidate: (email, purpose) => otpBacking.invalidate(email, purpose),
          invalidateById: (id) => otpBacking.invalidateById(id),
        },
      },
      delivery: {
        sendPasswordReset: () => {},
        sendSignInLink: () => {},
        sendSignInCode: () => {},
      },
      onEvent: (event) => {
        events.push(event);
      },
    });
    const signUp = () =>
      service.signUp({
        password: "hunter2hunter2",
        profile: { email: "a@b.co" },
      });
    return { service, events, signUp, takeDown: () => (down = true) };
  }

  for (const [method, flow] of [
    ["requestPasswordReset", "password_reset"],
    ["requestSignInLink", "signin_link"],
    ["requestSignInCode", "signin_code"],
  ] as const) {
    it(`${method} resolves for a known email when its store throws, as it does for an unknown one`, async () => {
      using consoleError = vi
        .spyOn(console, "error")
        .mockImplementation(() => {});
      const { service, events, signUp, takeDown } = makeStoreOutageService();
      await signUp();
      takeDown();

      expect(await service[method]("ghost@b.co")).toStrictEqual(undefined);
      expect(await service[method]("a@b.co")).toStrictEqual(undefined);

      const failed = eventsOfType(events, "credential_mint.failed");
      expect(failed.length).toStrictEqual(1);
      expect(failed[0].flow).toStrictEqual(flow);
      expect(consoleError.mock.calls.length).toStrictEqual(1);
    });
  }

  it("requires the tokens/otp options for the flows that need them", async () => {
    const { store } = makeStore();
    const service = serviceWithoutSignInFloor({ users: store });
    await rejection(
      () => service.requestSignInLink("a@b.co"),
      Error,
      "requires a `tokens` option",
    );
    await rejection(
      () => service.requestSignInCode("a@b.co"),
      Error,
      "requires an `otp` option",
    );
    await rejection(
      () => service.verifySignInCode({ email: "a@b.co", code: "1" }),
      Error,
      "requires an `otp` option",
    );
  });
});

describe("IdentityService bring-your-own protections", () => {
  async function signUpAlice(service: IdentityService<TestUser>) {
    return await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });
  }

  it("accepts a plain-object rateLimiter and drives it from signIn", async () => {
    const { store } = makeStore();
    const checked: string[] = [];
    const cleared: string[] = [];
    const rateLimiter: RateLimiter = {
      check(key) {
        checked.push(key);
        const allowed = checked.length < 2;
        return Promise.resolve({
          allowed,
          remaining: 0,
          resetAt: 0,
          retryAfterMs: allowed ? 0 : 90_000,
        });
      },
      reset(key) {
        cleared.push(key);
        return Promise.resolve();
      },
    };
    const service = serviceWithoutSignInFloor({
      users: store,
      rateLimiter,
    });
    await signUpAlice(service);

    assert.exists(
      await service.signIn({
        identifier: "a@b.co",
        password: "hunter2hunter2",
      }),
    );
    expect(checked).toStrictEqual(["signin:a@b.co"]);
    expect(cleared).toStrictEqual(["signin:a@b.co"]);

    const error = await rejection(
      () =>
        service.signIn({ identifier: "a@b.co", password: "hunter2hunter2" }),
      IdentityError,
    );
    expect(error.code).toStrictEqual("rate_limited");
    expect(error.retryAfterMs).toStrictEqual(90_000);
  });

  it("accepts a plain-object lockout and drives it from signIn", async () => {
    const { store } = makeStore();
    const events: IdentityEvent[] = [];
    let failures = 0;
    let lockedUntil: number | undefined;
    const lockout: AccountLockout = {
      status(_userId, now = Date.now()) {
        const locked = lockedUntil !== undefined && lockedUntil > now;
        return Promise.resolve({
          locked,
          failures,
          lockedUntil: locked ? lockedUntil : undefined,
        });
      },
      releaseAttempt() {
        failures--;
        return Promise.resolve(true);
      },
      reserveAttempt(_userId, now = Date.now()) {
        failures++;
        const justLocked = failures === 2;
        if (justLocked) lockedUntil = now + 60_000;
        return Promise.resolve({
          failures,
          locked: lockedUntil !== undefined,
          justLocked,
          lockedUntil,
        });
      },
      reset(_userId) {
        failures = 0;
        lockedUntil = undefined;
        return Promise.resolve();
      },
    };
    const service = serviceWithoutSignInFloor({
      users: store,
      lockout,
      onEvent: (event) => {
        events.push(event);
      },
    });
    await signUpAlice(service);

    for (let i = 0; i < 2; i++) {
      expect(
        await service.signIn({ identifier: "a@b.co", password: "wrong" }),
      ).toStrictEqual(null);
    }
    expect(failures).toStrictEqual(2);
    lastEventOfType(events, "lockout");

    expect(
      await service.signIn({
        identifier: "a@b.co",
        password: "hunter2hunter2",
      }),
    ).toStrictEqual(null);
    lastEventOfType(events, "sign_in.locked");
  });
});

describe("IdentityService per-flow rate limiters", () => {
  function recordingLimiter(options: { allowed?: boolean } = {}) {
    const allowed = options.allowed ?? true;
    const checked: string[] = [];
    const cleared: string[] = [];
    const limiter: RateLimiter = {
      check(key) {
        checked.push(key);
        return Promise.resolve({
          allowed,
          remaining: 0,
          resetAt: 0,
          retryAfterMs: allowed ? 0 : 60_000,
        });
      },
      reset(key) {
        cleared.push(key);
        return Promise.resolve();
      },
    };
    return { limiter, checked, cleared };
  }

  function makeLimitedService(options: {
    rateLimiter?: RateLimiter;
    rateLimiters?: IdentityRateLimiters;
  }) {
    const { store } = makeStore();
    const codes: CodeDeliveryMessage[] = [];
    const service = serviceWithoutSignInFloor({
      users: store,
      tokens: new TokenFlowService({ store: new MemoryTokenFlowStore() }),
      otp: { store: new MemoryOtpStore() },
      delivery: {
        sendSignInCode: (msg) => {
          codes.push(msg);
        },
      },
      rateLimiter: options.rateLimiter,
      rateLimiters: options.rateLimiters,
    });
    const signUp = () =>
      service.signUp({
        password: "hunter2hunter2",
        profile: { email: "a@b.co" },
      });
    return { service, codes, signUp };
  }

  async function runEveryFlow(
    service: IdentityService<TestUser>,
    userId: string,
  ): Promise<void> {
    await service.signIn({ identifier: "a@b.co", password: "hunter2hunter2" });
    await service.requestPasswordReset("a@b.co");
    await service.requestEmailVerification({ userId, email: "a@b.co" });
    await service.requestAccountUnlock({ userId, email: "a@b.co" });
    await service.requestSignInLink("a@b.co");
    await service.requestSignInCode("a@b.co");
  }

  it("routes each flow to its own configured limiter", async () => {
    const shared = recordingLimiter();
    const signIn = recordingLimiter();
    const passwordReset = recordingLimiter();
    const emailVerification = recordingLimiter();
    const accountUnlock = recordingLimiter();
    const signInLink = recordingLimiter();
    const signInCode = recordingLimiter();
    const { service, signUp } = makeLimitedService({
      rateLimiter: shared.limiter,
      rateLimiters: {
        signIn: signIn.limiter,
        passwordReset: passwordReset.limiter,
        emailVerification: emailVerification.limiter,
        accountUnlock: accountUnlock.limiter,
        signInLink: signInLink.limiter,
        signInCode: signInCode.limiter,
      },
    });
    const user = await signUp();

    await runEveryFlow(service, user.id);

    expect(shared.checked).toStrictEqual([]);
    expect(signIn.checked).toStrictEqual(["signin:a@b.co"]);
    expect(passwordReset.checked).toStrictEqual(["pwreset:a@b.co"]);
    expect(emailVerification.checked).toStrictEqual([`verifyemail:${user.id}`]);
    expect(accountUnlock.checked).toStrictEqual([`unlock:${user.id}`]);
    expect(signInLink.checked).toStrictEqual(["pwless:a@b.co"]);
    expect(signInCode.checked).toStrictEqual(["otp:signin:a@b.co"]);
  });

  it("falls back to the shared limiter for every unset flow", async () => {
    const shared = recordingLimiter();
    const { service, signUp } = makeLimitedService({
      rateLimiter: shared.limiter,
    });
    const user = await signUp();

    await runEveryFlow(service, user.id);

    expect(shared.checked).toStrictEqual([
      "signin:a@b.co",
      "pwreset:a@b.co",
      `verifyemail:${user.id}`,
      `unlock:${user.id}`,
      "pwless:a@b.co",
      "otp:signin:a@b.co",
    ]);
  });

  it("case-folds every email-addressed key so casing variants share a window", async () => {
    const shared = recordingLimiter();
    const { service, signUp } = makeLimitedService({
      rateLimiter: shared.limiter,
    });
    const user = await signUp();

    await service.requestPasswordReset("A@B.co");
    await service.requestSignInLink("A@B.co");
    await service.requestSignInCode("A@B.co");
    await service.requestEmailVerification({
      userId: user.id,
      email: "A@B.co",
    });

    expect(shared.checked).toStrictEqual([
      "pwreset:a@b.co",
      "pwless:a@b.co",
      "otp:signin:a@b.co",
      `verifyemail:${user.id}`,
    ]);
  });

  it("keys the sign-in window on the trimmed, lower-cased identifier", async () => {
    const shared = recordingLimiter();
    const { service, signUp } = makeLimitedService({
      rateLimiter: shared.limiter,
    });
    await signUp();

    await service.signIn({ identifier: "A@b.co", password: "x" });
    await service.signIn({ identifier: " a@b.co ", password: "x" });

    expect(shared.checked).toStrictEqual(["signin:a@b.co", "signin:a@b.co"]);
  });

  it("falls back per flow, overriding only the keys that are set", async () => {
    const shared = recordingLimiter();
    const passwordReset = recordingLimiter();
    const { service, signUp } = makeLimitedService({
      rateLimiter: shared.limiter,
      rateLimiters: { passwordReset: passwordReset.limiter },
    });
    const user = await signUp();

    await runEveryFlow(service, user.id);

    expect(passwordReset.checked).toStrictEqual(["pwreset:a@b.co"]);
    expect(shared.checked).toStrictEqual([
      "signin:a@b.co",
      `verifyemail:${user.id}`,
      `unlock:${user.id}`,
      "pwless:a@b.co",
      "otp:signin:a@b.co",
    ]);
  });

  it("throttles an email-sending flow while sign-in stays allowed", async () => {
    const { service, signUp } = makeLimitedService({
      rateLimiter: new DefaultRateLimiter({
        limit: 10,
        windowMs: 60_000,
        store: new MemoryRateLimitStore(),
      }),
      rateLimiters: {
        passwordReset: new DefaultRateLimiter({
          limit: 1,
          windowMs: 60_000,
          store: new MemoryRateLimitStore(),
        }),
      },
    });
    await signUp();

    await service.requestPasswordReset("a@b.co");
    const error = await rejection(
      () => service.requestPasswordReset("a@b.co"),
      IdentityError,
    );
    expect(error.code).toStrictEqual("rate_limited");

    for (let i = 0; i < 3; i++) {
      assert.exists(
        await service.signIn({
          identifier: "a@b.co",
          password: "hunter2hunter2",
        }),
      );
    }
  });

  it("runs a code request through the signInCode limiter once, known email or not", async () => {
    const signInCode = recordingLimiter();
    const { service, codes, signUp } = makeLimitedService({
      rateLimiters: { signInCode: signInCode.limiter },
    });
    await signUp();

    await service.requestSignInCode("a@b.co");
    await service.requestSignInCode("nobody@b.co");

    expect(signInCode.checked).toStrictEqual([
      "otp:signin:a@b.co",
      "otp:signin:nobody@b.co",
    ]);
    expect(codes.length).toStrictEqual(1);
  });

  it("offers no second limiter seam on the otp option", async () => {
    const stray = recordingLimiter();
    const signInCode = recordingLimiter();
    const { store } = makeStore();
    const codes: CodeDeliveryMessage[] = [];
    const options: IdentityServiceOptions<TestUser> = {
      users: store,
      otp: {
        store: new MemoryOtpStore(),
        // @ts-expect-error A limiter here would be checked only after the email
        // resolves to a user, making a known email throttle where an unknown
        // one does not. `rateLimiters.signInCode` is the only seam.
        rateLimiter: stray.limiter,
      },
      delivery: {
        sendSignInCode: (msg) => {
          codes.push(msg);
        },
      },
      rateLimiters: { signInCode: signInCode.limiter },
    };
    const service = serviceWithoutSignInFloor(options);
    await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "a@b.co" },
    });

    await service.requestSignInCode("a@b.co");

    expect(stray.checked).toStrictEqual([]);
    expect(signInCode.checked).toStrictEqual(["otp:signin:a@b.co"]);
    expect(codes.length).toStrictEqual(1);
  });

  it("offers no protection mode of its own on the otp option", () => {
    const { store } = makeStore();
    const options: IdentityServiceOptions<TestUser> = {
      users: store,
      otp: {
        store: new MemoryOtpStore(),
        // @ts-expect-error The mode belongs to a limiter the otp option no
        // longer takes; the service's own `protectionMode` governs the flow.
        protectionMode: "log-only",
      },
    };

    assert.exists(serviceWithoutSignInFloor(options));
  });

  it("applies a per-flow limiter with no shared limiter configured", async () => {
    const passwordReset = recordingLimiter();
    const { service, signUp } = makeLimitedService({
      rateLimiters: { passwordReset: passwordReset.limiter },
    });
    const user = await signUp();

    await runEveryFlow(service, user.id);

    expect(passwordReset.checked).toStrictEqual(["pwreset:a@b.co"]);
  });

  it("resets the sign-in window on the signIn limiter, not the shared one", async () => {
    const shared = recordingLimiter();
    const signIn = recordingLimiter();
    const { service, signUp } = makeLimitedService({
      rateLimiter: shared.limiter,
      rateLimiters: { signIn: signIn.limiter },
    });
    await signUp();

    assert.exists(
      await service.signIn({
        identifier: "a@b.co",
        password: "hunter2hunter2",
      }),
    );
    await service.resetSignInThrottle("a@b.co");

    expect(signIn.cleared).toStrictEqual(["signin:a@b.co", "signin:a@b.co"]);
    expect(shared.cleared).toStrictEqual([]);
  });

  it("resets the sign-in code window on the signInCode limiter", async () => {
    const shared = recordingLimiter();
    const signInCode = recordingLimiter();
    const { service, codes, signUp } = makeLimitedService({
      rateLimiter: shared.limiter,
      rateLimiters: { signInCode: signInCode.limiter },
    });
    const user = await signUp();

    await service.requestSignInCode("a@b.co");
    expect(
      await service.verifySignInCode({
        email: "a@b.co",
        code: codes[0].code.expose(),
      }),
    ).toStrictEqual({ status: "success", userId: user.id });

    expect(signInCode.cleared).toStrictEqual(["otp:signin:a@b.co"]);
    expect(shared.cleared).toStrictEqual([]);
  });

  it("blocks a flow whose own limiter denies even when the shared one allows", async () => {
    const shared = recordingLimiter();
    const signInLink = recordingLimiter({ allowed: false });
    const { service, signUp } = makeLimitedService({
      rateLimiter: shared.limiter,
      rateLimiters: { signInLink: signInLink.limiter },
    });
    await signUp();

    const error = await rejection(
      () => service.requestSignInLink("a@b.co"),
      IdentityError,
    );
    expect(error.code).toStrictEqual("rate_limited");
    expect(error.retryAfterMs).toStrictEqual(60_000);
    await service.requestPasswordReset("a@b.co");
  });
});

describe("IdentityService resetPassword voids other credentials", () => {
  function makeResetService(
    tokenStore: TokenFlowStore = new MemoryTokenFlowStore(),
  ) {
    const { store } = makeStore();
    const resets: DeliveryMessage[] = [];
    const links: DeliveryMessage[] = [];
    const codes: CodeDeliveryMessage[] = [];
    const service = serviceWithoutSignInFloor({
      users: store,
      tokens: new TokenFlowService({ store: tokenStore }),
      otp: { store: new MemoryOtpStore() },
      delivery: {
        sendPasswordReset: (msg) => {
          resets.push(msg);
        },
        sendSignInLink: (msg) => {
          links.push(msg);
        },
        sendSignInCode: (msg) => {
          codes.push(msg);
        },
      },
    });
    const signUp = () =>
      service.signUp({
        password: "hunter2hunter2",
        profile: { email: "a@b.co" },
      });
    const reset = async (password: string) => {
      await service.requestPasswordReset("a@b.co");
      return await service.resetPassword({
        token: resets.at(-1)!.token.expose(),
        password,
      });
    };
    return { service, links, codes, signUp, reset };
  }

  it("refuses a sign-in link issued before the reset", async () => {
    const { service, links, signUp, reset } = makeResetService();
    await signUp();
    await service.requestSignInLink("a@b.co");

    assert.exists(await reset("newpassword1"));

    expect(
      await service.consumeSignInLink(links[0].token.expose()),
    ).toStrictEqual({
      status: "invalid",
    });
  });

  it("refuses a sign-in code issued before the reset", async () => {
    const { service, codes, signUp, reset } = makeResetService();
    await signUp();
    await service.requestSignInCode("a@b.co");

    assert.exists(await reset("newpassword1"));

    expect(
      await service.verifySignInCode({
        email: "a@b.co",
        code: codes[0].code.expose(),
      }),
    ).toStrictEqual({ status: "invalid" });
  });

  it("still resets when the token store throws while deleting by subject", async () => {
    using consoleError = vi
      .spyOn(console, "error")
      .mockImplementation(() => {});
    const backing = new MemoryTokenFlowStore();
    const { service, signUp, reset } = makeResetService({
      save: (record) => backing.save(record),
      get: (hash) => backing.get(hash),
      markConsumed: (hash, at) => backing.markConsumed(hash, at),
      deleteBySubject: (purpose, subject) =>
        purpose === TokenPurpose.SignIn
          ? Promise.reject(new Error("store offline"))
          : backing.deleteBySubject(purpose, subject),
      replacePending: (record) => backing.replacePending(record),
    });
    const user = await signUp();

    expect(await reset("newpassword1")).toStrictEqual({ userId: user.id });
    assert.exists(
      await service.signIn({ identifier: "a@b.co", password: "newpassword1" }),
    );
    expect(consoleError.mock.calls.length).toStrictEqual(1);
  });
});

describe("IdentityService mailed links bind to the address they were sent to", () => {
  function makeMailedLinkService(
    users: (
      store: IdentityUserStore<TestUser>,
    ) => IdentityUserStore<TestUser> = (store) => store,
  ) {
    const { store, changeEmail } = makeStore();
    const tokens = new TokenFlowService({ store: new MemoryTokenFlowStore() });
    const events: IdentityEvent[] = [];
    const sent = {
      reset: [] as DeliveryMessage[],
      signIn: [] as DeliveryMessage[],
      unlock: [] as DeliveryMessage[],
    };
    const lockout = new DefaultAccountLockout({
      maxAttempts: 3,
      lockDurationMs: 60_000,
      store: new MemoryLockoutStore(),
    });
    const service = serviceWithoutSignInFloor({
      users: users(store),
      tokens,
      lockout,
      delivery: {
        sendPasswordReset: (msg) => {
          sent.reset.push(msg);
        },
        sendSignInLink: (msg) => {
          sent.signIn.push(msg);
        },
        sendAccountUnlock: (msg) => {
          sent.unlock.push(msg);
        },
      },
      onEvent: (event) => {
        events.push(event);
      },
    });
    const signUp = (email = "a@b.co") =>
      service.signUp({
        password: "hunter2hunter2",
        profile: { email },
      });
    return { service, tokens, lockout, events, sent, signUp, changeEmail };
  }

  it("stamps the delivered address on every mailed reset, sign-in and unlock token", async () => {
    const { service, tokens, sent, signUp } = makeMailedLinkService();
    const user = await signUp();

    await service.requestPasswordReset(" a@b.co ");
    await service.requestSignInLink(" a@b.co ");
    await service.requestAccountUnlock({ userId: user.id, email: "a@b.co" });

    for (const [purpose, message] of [
      [TokenPurpose.PasswordReset, sent.reset[0]],
      [TokenPurpose.SignIn, sent.signIn[0]],
      [TokenPurpose.AccountUnlock, sent.unlock[0]],
    ] as const) {
      expect(
        await tokens.inspect(purpose, message.token.expose()),
      ).toStrictEqual({
        status: "valid",
        subject: user.id,
        data: { email: "a@b.co" },
      });
    }
  });

  it("refuses a reset link after the account's email moved, leaving the password unchanged", async () => {
    const { service, events, sent, signUp, changeEmail } =
      makeMailedLinkService();
    const user = await signUp();
    await service.requestPasswordReset("a@b.co");
    changeEmail(user.id, "new@b.co");

    expect(
      await service.resetPassword({
        token: sent.reset[0].token.expose(),
        password: "attackerpassword1",
      }),
    ).toStrictEqual(null);

    expect(lastEventOfType(events, "password_reset.failed")).toStrictEqual({
      type: "password_reset.failed",
      reason: "invalid_token",
    });
    expect(eventsOfType(events, "password_reset.completed")).toStrictEqual([]);
    expect(
      await service.signIn({
        identifier: "new@b.co",
        password: "attackerpassword1",
      }),
    ).toStrictEqual(null);
    assert.exists(
      await service.signIn({
        identifier: "new@b.co",
        password: "hunter2hunter2",
      }),
    );
  });

  it("refuses a sign-in link after the account's email moved", async () => {
    const { service, events, sent, signUp, changeEmail } =
      makeMailedLinkService();
    const user = await signUp();
    await service.requestSignInLink("a@b.co");
    changeEmail(user.id, "new@b.co");

    expect(
      await service.consumeSignInLink(sent.signIn[0].token.expose()),
    ).toStrictEqual({ status: "invalid" });
    expect(lastEventOfType(events, "signin_link.failed")).toStrictEqual({
      type: "signin_link.failed",
      reason: "invalid",
    });
    expect(eventsOfType(events, "signin_link.consumed")).toStrictEqual([]);
  });

  it("refuses an unlock link after the account's email moved, leaving the lock in place", async () => {
    const { service, lockout, events, sent, signUp, changeEmail } =
      makeMailedLinkService();
    const user = await signUp();
    for (let i = 0; i < 3; i++) {
      await service.signIn({ identifier: "a@b.co", password: "wrong" });
    }
    await service.requestAccountUnlock({ userId: user.id, email: "a@b.co" });
    changeEmail(user.id, "new@b.co");

    expect(
      await service.unlockAccount(sent.unlock[0].token.expose()),
    ).toStrictEqual({
      status: "invalid",
    });
    expect(lastEventOfType(events, "account_unlock.failed")).toStrictEqual({
      type: "account_unlock.failed",
      reason: "invalid",
    });
    expect(eventsOfType(events, "account_unlock.completed")).toStrictEqual([]);
    expect((await lockout.status(user.id)).locked).toStrictEqual(true);
  });

  it("refuses a link whose address now belongs to a different account", async () => {
    const { service, sent, signUp, changeEmail } = makeMailedLinkService();
    const first = await signUp();
    await service.requestSignInLink("a@b.co");
    await service.requestPasswordReset("a@b.co");
    await service.requestAccountUnlock({ userId: first.id, email: "a@b.co" });
    changeEmail(first.id, "new@b.co");
    await signUp("a@b.co");

    expect(
      await service.consumeSignInLink(sent.signIn[0].token.expose()),
    ).toStrictEqual({ status: "invalid" });
    expect(
      await service.resetPassword({
        token: sent.reset[0].token.expose(),
        password: "attackerpassword1",
      }),
    ).toStrictEqual(null);
    expect(
      await service.unlockAccount(sent.unlock[0].token.expose()),
    ).toStrictEqual({
      status: "invalid",
    });
  });

  it("leaves a refused link unspent, so it redeems again once the account holds its address", async () => {
    const { service, sent, signUp, changeEmail } = makeMailedLinkService();
    const user = await signUp();
    await service.requestSignInLink("a@b.co");
    changeEmail(user.id, "new@b.co");
    expect(
      (await service.consumeSignInLink(sent.signIn[0].token.expose())).status,
    ).toStrictEqual("invalid");

    changeEmail(user.id, "a@b.co");

    expect(
      await service.consumeSignInLink(sent.signIn[0].token.expose()),
    ).toStrictEqual({ status: "success", userId: user.id, email: "a@b.co" });
  });

  it("matches the stamped address through the store's own email lookup, so a case-folding store redeems a differently cased request", async () => {
    const { service, sent, signUp } = makeMailedLinkService((store) => ({
      ...store,
      findByEmail: (email) => store.findByEmail(email.toLowerCase()),
    }));
    const user = await signUp();
    await service.requestSignInLink("A@B.CO");
    await service.requestPasswordReset("A@B.Co");
    await service.requestAccountUnlock({ userId: user.id, email: "A@b.co" });

    expect(
      await service.consumeSignInLink(sent.signIn[0].token.expose()),
    ).toStrictEqual({ status: "success", userId: user.id, email: "a@b.co" });
    expect(
      await service.resetPassword({
        token: sent.reset[0].token.expose(),
        password: "newpassword1",
      }),
    ).toStrictEqual({ userId: user.id });
    expect(
      await service.unlockAccount(sent.unlock[0].token.expose()),
    ).toStrictEqual({
      status: "success",
      userId: user.id,
    });
  });

  it("leaves the link unspent when the store throws during the address check", async () => {
    let lookupFails = false;
    const { service, sent, signUp } = makeMailedLinkService((store) => ({
      ...store,
      findByEmail: (email) =>
        lookupFails
          ? Promise.reject(new Error("store offline"))
          : store.findByEmail(email),
    }));
    const user = await signUp();
    await service.requestSignInLink("a@b.co");
    lookupFails = true;

    expect(
      await rejection(service.consumeSignInLink(sent.signIn[0].token.expose())),
    ).toStrictEqual(new Error("store offline"));

    lookupFails = false;
    expect(
      await service.consumeSignInLink(sent.signIn[0].token.expose()),
    ).toStrictEqual({ status: "success", userId: user.id, email: "a@b.co" });
  });

  it("still redeems a token minted without an address, as tokens issued before the address was stamped were", async () => {
    const { service, tokens, signUp, changeEmail } = makeMailedLinkService();
    const user = await signUp();
    const mint = async (purpose: string) =>
      (await tokens.create({ purpose, subject: user.id, ttlMs: 60_000 })).token;
    const signInToken = await mint(TokenPurpose.SignIn);
    const resetToken = await mint(TokenPurpose.PasswordReset);
    const unlockToken = await mint(TokenPurpose.AccountUnlock);
    changeEmail(user.id, "new@b.co");

    expect(await service.consumeSignInLink(signInToken.expose())).toStrictEqual(
      {
        status: "success",
        userId: user.id,
      },
    );
    expect(
      await service.resetPassword({
        token: resetToken.expose(),
        password: "newpassword1",
      }),
    ).toStrictEqual({ userId: user.id });
    expect(await service.unlockAccount(unlockToken.expose())).toStrictEqual({
      status: "success",
      userId: user.id,
    });
  });
});

describe("IdentityService legacy verifier that did not check the password", () => {
  const MAX_ATTEMPTS = 3;
  const IMPORTED = "imported@b.co";
  const PASSWORD = "s3cret-pw";

  function switchableVerifier() {
    const state = { checking: false, calls: 0 };
    const verifier: LegacyPasswordVerifier = {
      id: "remote",
      canVerify: (phc) => phc.startsWith("remote$"),
      verify(password, phc) {
        state.calls++;
        if (!state.checking) {
          return Promise.reject(new PasswordNotCheckedError("budget spent"));
        }
        return Promise.resolve(phc === `remote$${password}`);
      },
    };
    return { verifier, state };
  }

  function makeNotCheckedService(
    options?: Partial<IdentityServiceOptions<TestUser>>,
  ) {
    const legacyStore = makeLegacyStore();
    const userId = legacyStore.importUser(IMPORTED, `remote$${PASSWORD}`);
    const remote = switchableVerifier();
    const lockout = new DefaultAccountLockout({
      maxAttempts: MAX_ATTEMPTS,
      lockDurationMs: 60_000,
      store: new MemoryLockoutStore(),
    });
    const events: IdentityEvent[] = [];
    const service = serviceWithoutSignInFloor({
      users: legacyStore.store,
      legacyVerifiers: [remote.verifier],
      lockout,
      onEvent: (event) => {
        events.push(event);
      },
      ...options,
    });
    return { ...legacyStore, userId, remote, lockout, events, service };
  }

  it("leaves the account unlocked after more than maxAttempts consecutive unchecked attempts", async () => {
    const { service, remote, lockout, userId, events } =
      makeNotCheckedService();

    for (let i = 0; i < MAX_ATTEMPTS + 2; i++) {
      expect(
        await service.signIn({ identifier: IMPORTED, password: PASSWORD }),
      ).toStrictEqual(null);
    }

    expect(remote.state.calls).toStrictEqual(MAX_ATTEMPTS + 2);
    const status = await lockout.status(userId);
    expect(
      status.failures,
      "an attempt whose password was never checked must not count toward the lockout",
    ).toStrictEqual(0);
    expect(status.locked).toStrictEqual(false);
    expect(eventsOfType(events, "lockout")).toStrictEqual([]);

    remote.state.checking = true;
    expect(
      (await service.signIn({ identifier: IMPORTED, password: PASSWORD }))?.id,
    ).toStrictEqual(userId);
  });

  it("reports a distinct sign_in.failed reason for an unchecked attempt", async () => {
    const { service, remote, userId, events } = makeNotCheckedService();

    await service.signIn({ identifier: IMPORTED, password: PASSWORD });
    remote.state.checking = true;
    await service.signIn({ identifier: IMPORTED, password: "wrong-pw" });

    expect(eventsOfType(events, "sign_in.failed")).toStrictEqual([
      {
        type: "sign_in.failed",
        identifier: IMPORTED,
        reason: "not_checked",
        userId,
      },
      {
        type: "sign_in.failed",
        identifier: IMPORTED,
        reason: "wrong_password",
        userId,
      },
    ]);
  });

  it("does not log an unchecked attempt as a verifier that threw", async () => {
    const { service } = makeNotCheckedService();
    using errorLog = vi.spyOn(console, "error").mockImplementation(() => {});

    await service.signIn({ identifier: IMPORTED, password: PASSWORD });

    expect(errorLog).not.toHaveBeenCalled();
  });

  it("keeps counting the wrong passwords around an unchecked attempt", async () => {
    const { service, remote, lockout, userId, events } =
      makeNotCheckedService();
    remote.state.checking = true;

    await service.signIn({ identifier: IMPORTED, password: "wrong-1" });
    await service.signIn({ identifier: IMPORTED, password: "wrong-2" });
    remote.state.checking = false;
    await service.signIn({ identifier: IMPORTED, password: PASSWORD });
    expect((await lockout.status(userId)).failures).toStrictEqual(2);
    remote.state.checking = true;
    await service.signIn({ identifier: IMPORTED, password: "wrong-3" });

    expect((await lockout.status(userId)).locked).toStrictEqual(true);
    expect(lastEventOfType(events, "lockout").failures).toStrictEqual(
      MAX_ATTEMPTS,
    );
  });

  it("leaves the account unlocked when maxAttempts unchecked attempts overlap", async () => {
    const { service, remote, lockout, userId, events } =
      makeNotCheckedService();
    const gate = Promise.withResolvers<void>();
    let entered = 0;
    const verify = remote.verifier.verify;
    remote.verifier.verify = async (password, phc) => {
      entered++;
      await gate.promise;
      return await verify(password, phc);
    };

    const attempts = Array.from({ length: MAX_ATTEMPTS }, () =>
      service.signIn({ identifier: IMPORTED, password: PASSWORD }),
    );
    await vi.waitFor(() => {
      expect(entered).toStrictEqual(MAX_ATTEMPTS);
    });
    expect(
      (await lockout.status(userId)).locked,
      "the last overlapping reservation reaches the threshold before any is released",
    ).toStrictEqual(true);
    gate.resolve();

    expect(await Promise.all(attempts)).toStrictEqual(
      Array(MAX_ATTEMPTS).fill(null),
    );
    const status = await lockout.status(userId);
    expect(
      status.locked,
      "releasing the attempt that reached the threshold must drop its lock",
    ).toStrictEqual(false);
    expect(status.failures).toStrictEqual(0);
    expect(eventsOfType(events, "lockout")).toStrictEqual([]);
    remote.state.checking = true;
    expect(
      (await service.signIn({ identifier: IMPORTED, password: PASSWORD }))?.id,
    ).toStrictEqual(userId);
  });

  function gateVerifier(remote: ReturnType<typeof switchableVerifier>) {
    const gate = Promise.withResolvers<void>();
    const held = { entered: 0, open: () => gate.resolve() };
    const verify = remote.verifier.verify;
    remote.verifier.verify = async (password, phc) => {
      held.entered++;
      await gate.promise;
      return await verify(password, phc);
    };
    return held;
  }

  it("does not keep a sign-in counted that reserved after an unchecked attempt's transient lock landed", async () => {
    const { service, remote, lockout, userId, store, events } =
      makeNotCheckedService();
    const parked = Promise.withResolvers<void>();
    let parkedReads = 0;
    const getLegacyCredential = store.getLegacyCredential!.bind(store);
    store.getLegacyCredential = async (id) => {
      if (++parkedReads <= MAX_ATTEMPTS) await parked.promise;
      return await getLegacyCredential(id);
    };
    const late = Array.from({ length: MAX_ATTEMPTS }, () =>
      service.signIn({ identifier: IMPORTED, password: PASSWORD }),
    );
    await vi.waitFor(() => {
      expect(parkedReads).toStrictEqual(MAX_ATTEMPTS);
    });
    const held = gateVerifier(remote);
    const unchecked = Array.from({ length: MAX_ATTEMPTS }, () =>
      service.signIn({ identifier: IMPORTED, password: PASSWORD }),
    );
    await vi.waitFor(() => {
      expect(held.entered).toStrictEqual(MAX_ATTEMPTS);
    });
    parked.resolve();
    expect(await Promise.all(late)).toStrictEqual(
      Array(MAX_ATTEMPTS).fill(null),
    );
    held.open();
    await Promise.all(unchecked);

    const status = await lockout.status(userId);
    expect(
      status.locked,
      "no password was checked, so no lock may stand",
    ).toStrictEqual(false);
    expect(status.failures).toStrictEqual(0);
    expect(eventsOfType(events, "lockout")).toStrictEqual([]);
    remote.state.checking = true;
    expect(
      (await service.signIn({ identifier: IMPORTED, password: PASSWORD }))?.id,
    ).toStrictEqual(userId);
  });

  it("announces the lock once when an unchecked attempt reached the threshold and the lock survives its release", async () => {
    const { service, remote, lockout, userId, events } = makeNotCheckedService({
      protectionMode: "log-only",
    });
    remote.state.checking = true;
    await service.signIn({ identifier: IMPORTED, password: "wrong-1" });
    await service.signIn({ identifier: IMPORTED, password: "wrong-2" });
    const held = gateVerifier(remote);
    const verify = remote.verifier.verify;
    remote.verifier.verify = (password, phc) =>
      password === "not-checked"
        ? verify(password, phc).then(() => {
            throw new PasswordNotCheckedError();
          })
        : verify(password, phc);
    const unchecked = service.signIn({
      identifier: IMPORTED,
      password: "not-checked",
    });
    await vi.waitFor(() => {
      expect(held.entered).toStrictEqual(1);
    });
    const checkedWhileHeld = service.signIn({
      identifier: IMPORTED,
      password: "wrong-3",
    });
    await vi.waitFor(() => {
      expect(held.entered).toStrictEqual(2);
    });
    held.open();
    await Promise.all([unchecked, checkedWhileHeld]);

    expect((await lockout.status(userId)).locked).toStrictEqual(true);
    expect(
      eventsOfType(events, "lockout").map((event) => event.failures),
      "the lock that stands must be announced, or no unlock email goes out",
    ).toStrictEqual([MAX_ATTEMPTS]);
  });

  it("does not announce again when an unchecked attempt is released over a lock another attempt announced", async () => {
    const { service, remote, lockout, userId, events } = makeNotCheckedService({
      protectionMode: "log-only",
    });
    remote.state.checking = true;
    for (let i = 0; i < MAX_ATTEMPTS; i++) {
      await service.signIn({ identifier: IMPORTED, password: "wrong-pw" });
    }
    remote.state.checking = false;

    await service.signIn({ identifier: IMPORTED, password: PASSWORD });

    expect((await lockout.status(userId)).locked).toStrictEqual(true);
    expect(
      eventsOfType(events, "lockout").map((event) => event.failures),
    ).toStrictEqual([MAX_ATTEMPTS]);
  });

  it("announces the lock before rethrowing when the release itself fails", async () => {
    const lockout = new DefaultAccountLockout({
      maxAttempts: MAX_ATTEMPTS,
      lockDurationMs: 60_000,
      store: new MemoryLockoutStore(),
    });
    const failingRelease: AccountLockout = {
      status: (userId) => lockout.status(userId),
      reserveAttempt: (userId) => lockout.reserveAttempt(userId),
      releaseAttempt: () => Promise.reject(new Error("store down")),
      reset: (userId) => lockout.reset(userId),
    };
    const { service, events } = makeNotCheckedService({
      lockout: failingRelease,
    });

    for (let i = 0; i < MAX_ATTEMPTS; i++) {
      await expect(
        service.signIn({ identifier: IMPORTED, password: PASSWORD }),
      ).rejects.toThrow("store down");
    }

    expect(
      eventsOfType(events, "lockout").map((event) => event.failures),
    ).toStrictEqual([MAX_ATTEMPTS]);
  });

  it("leaves the account unlocked when a flood of unchecked attempts is refused by the transient lock", async () => {
    const { service, remote, lockout, userId, events } =
      makeNotCheckedService();
    const gate = Promise.withResolvers<void>();
    let entered = 0;
    const verify = remote.verifier.verify;
    remote.verifier.verify = async (password, phc) => {
      entered++;
      await gate.promise;
      return await verify(password, phc);
    };

    const checked = Array.from({ length: MAX_ATTEMPTS }, () =>
      service.signIn({ identifier: IMPORTED, password: PASSWORD }),
    );
    await vi.waitFor(() => {
      expect(entered).toStrictEqual(MAX_ATTEMPTS);
    });
    const refused = await Promise.all(
      Array.from({ length: MAX_ATTEMPTS * 2 }, () =>
        service.signIn({ identifier: IMPORTED, password: PASSWORD }),
      ),
    );
    expect(refused).toStrictEqual(Array(MAX_ATTEMPTS * 2).fill(null));
    expect(
      entered,
      "a refused attempt never reaches the verifier",
    ).toStrictEqual(MAX_ATTEMPTS);
    gate.resolve();
    await Promise.all(checked);

    const status = await lockout.status(userId);
    expect(
      status.locked,
      "attempts refused only by a lock no checked password created must not keep it",
    ).toStrictEqual(false);
    expect(status.failures).toStrictEqual(0);
    expect(eventsOfType(events, "lockout")).toStrictEqual([]);
  });

  it("never records a failure for an unchecked attempt when the lockout has no reserveAttempt", async () => {
    const failures: string[] = [];
    const { service, remote, userId } = makeNotCheckedService({
      lockout: countingLockout(failures),
    });

    await service.signIn({ identifier: IMPORTED, password: PASSWORD });
    expect(failures).toStrictEqual([]);
    remote.state.checking = true;
    await service.signIn({ identifier: IMPORTED, password: "wrong-pw" });

    expect(failures).toStrictEqual([userId]);
  });

  it("keeps the attempt counted and reports the lock when the lockout cannot release it", async () => {
    const lockout = new DefaultAccountLockout({
      maxAttempts: MAX_ATTEMPTS,
      lockDurationMs: 60_000,
      store: new MemoryLockoutStore(),
    });
    const withoutRelease: AccountLockout = {
      status: (userId) => lockout.status(userId),
      reserveAttempt: (userId) => lockout.reserveAttempt(userId),
      releaseAttempt: () => Promise.resolve(false),
      reset: (userId) => lockout.reset(userId),
    };
    const { service, userId, events } = makeNotCheckedService({
      lockout: withoutRelease,
    });

    for (let i = 0; i < MAX_ATTEMPTS; i++) {
      await service.signIn({ identifier: IMPORTED, password: PASSWORD });
    }

    expect((await lockout.status(userId)).locked).toStrictEqual(true);
    expect(
      eventsOfType(events, "lockout").map((event) => event.failures),
      "a lock that stands must announce itself once, or no unlock email goes out",
    ).toStrictEqual([MAX_ATTEMPTS]);
  });

  it("still counts an ordinary verifier throw as a wrong password", async () => {
    const { service, remote, lockout, userId, events } =
      makeNotCheckedService();
    remote.verifier.verify = () => Promise.reject(new Error("bad hash"));
    using errorLog = vi.spyOn(console, "error").mockImplementation(() => {});

    await service.signIn({ identifier: IMPORTED, password: PASSWORD });

    expect((await lockout.status(userId)).failures).toStrictEqual(1);
    expect(lastEventOfType(events, "sign_in.failed").reason).toStrictEqual(
      "wrong_password",
    );
    expect(errorLog).toHaveBeenCalledTimes(1);
  });

  it("refuses an unchecked attempt with the same result and floor a wrong password gets", async () => {
    using time = new FakeTime(undefined, { performance: true });
    const { service, remote } = makeNotCheckedService({
      passwords: costedHasher(NATIVE_KDF_MS),
      failedSignInFloorMs: FLOOR_MS,
    });

    const unchecked = await elapsedMs(time, async () =>
      expect(
        await service.signIn({ identifier: IMPORTED, password: PASSWORD }),
      ).toStrictEqual(null),
    );
    remote.state.checking = true;
    const wrong = await elapsedMs(time, async () =>
      expect(
        await service.signIn({ identifier: IMPORTED, password: "wrong-pw" }),
      ).toStrictEqual(null),
    );

    expect({ unchecked, wrong }).toStrictEqual({
      unchecked: FLOOR_MS,
      wrong: FLOOR_MS,
    });
  });
});

describe("IdentityService resolveUnknownIdentifier that did not check the password", () => {
  it("refuses like an unknown identifier and reports reason not_checked", async () => {
    const { store } = makeLegacyStore();
    const events: IdentityEvent[] = [];
    const service = serviceWithoutSignInFloor({
      users: store,
      resolveUnknownIdentifier: () =>
        Promise.reject(new PasswordNotCheckedError("circuit open")),
      onEvent: (event) => {
        events.push(event);
      },
    });
    using errorLog = vi.spyOn(console, "error").mockImplementation(() => {});

    expect(
      await service.signIn({ identifier: "ghost@b.co", password: "pw-ghost" }),
    ).toStrictEqual(null);

    expect(events).toStrictEqual([
      {
        type: "sign_in.failed",
        identifier: "ghost@b.co",
        reason: "not_checked",
      },
    ]);
    expect(errorLog).not.toHaveBeenCalled();
  });
});

describe("IdentityService mail to the stored address", () => {
  function foldingService() {
    const { store } = makeStore();
    const findByEmail = store.findByEmail.bind(store);
    const users: IdentityUserStore<TestUser> = {
      ...store,
      findByEmail: (email) => findByEmail(email.toLowerCase()),
      emailOf: (user: TestUser) => user.email,
    };
    const tokenStore = new MemoryTokenFlowStore();
    const sent: Array<{ hook: string; to: string; token: string }> = [];
    const service = serviceWithoutSignInFloor({
      users,
      tokens: new TokenFlowService({ store: tokenStore }),
      otp: { store: new MemoryOtpStore() },
      delivery: {
        sendPasswordReset: (msg) => {
          sent.push({ hook: "reset", to: msg.to, token: msg.token.expose() });
        },
        sendSignInLink: (msg) => {
          sent.push({ hook: "link", to: msg.to, token: msg.token.expose() });
        },
        sendSignInCode: (msg) => {
          sent.push({ hook: "code", to: msg.to, token: msg.code.expose() });
        },
      },
      baseUrl: "https://app.example",
    });
    return { service, sent };
  }

  it("mails and stamps the address the store holds, not the one typed", async () => {
    const { service, sent } = foldingService();
    await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "mike@example.com" },
    });

    await service.requestPasswordReset("MIKE@example.com");
    await service.requestSignInLink("Mike@Example.com");
    await service.requestSignInCode("miKe@example.com");

    expect(sent.map(({ hook, to }) => ({ hook, to }))).toStrictEqual([
      { hook: "reset", to: "mike@example.com" },
      { hook: "link", to: "mike@example.com" },
      { hook: "code", to: "mike@example.com" },
    ]);
    const link = await service.consumeSignInLink(sent[1].token);
    expect(link).toMatchObject({
      status: "success",
      email: "mike@example.com",
    });
    expect(
      await service.verifySignInCode({
        email: "MIKE@EXAMPLE.COM",
        code: sent[2].token,
      }),
    ).toMatchObject({ status: "success" });
  });

  it("mails nothing when the store holds no address for the account", async () => {
    const { store } = makeStore();
    const sent: string[] = [];
    const service = serviceWithoutSignInFloor({
      users: { ...store, emailOf: () => undefined },
      tokens: new TokenFlowService({ store: new MemoryTokenFlowStore() }),
      delivery: {
        sendPasswordReset: (msg) => {
          sent.push(msg.to);
        },
      },
      baseUrl: "https://app.example",
    });
    await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "mike@example.com" },
    });

    await service.requestPasswordReset("mike@example.com");

    expect(sent).toStrictEqual([]);
  });

  it("mints and checks a sign-in code under the stored address when the store folds beyond case", async () => {
    const { store } = makeStore();
    const findByEmail = store.findByEmail.bind(store);
    const codes: Array<{ to: string; code: string }> = [];
    const service = serviceWithoutSignInFloor({
      users: {
        ...store,
        findByEmail: (email) =>
          findByEmail(email.normalize("NFKC").toLowerCase()),
        emailOf: (user) => user.email,
      },
      otp: { store: new MemoryOtpStore() },
      delivery: {
        sendSignInCode: (msg) => {
          codes.push({ to: msg.to, code: msg.code.expose() });
        },
      },
    });
    await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "mike@example.com" },
    });

    await service.requestSignInCode("\uff4dike@example.com");
    expect(codes.map(({ to }) => to)).toStrictEqual(["mike@example.com"]);
    expect(
      await service.verifySignInCode({
        email: "mi\uff4be@example.com",
        code: codes[0].code,
      }),
    ).toMatchObject({ status: "success" });
  });

  it("sends nothing and answers like an unknown address when emailOf throws", async () => {
    const { store } = makeStore();
    const events: IdentityEvent[] = [];
    const sent: string[] = [];
    const service = serviceWithoutSignInFloor({
      users: {
        ...store,
        emailOf: () => Promise.reject(new Error("db down")),
      },
      tokens: new TokenFlowService({ store: new MemoryTokenFlowStore() }),
      otp: { store: new MemoryOtpStore() },
      delivery: {
        sendPasswordReset: (msg) => {
          sent.push(msg.to);
        },
        sendSignInLink: (msg) => {
          sent.push(msg.to);
        },
        sendSignInCode: (msg) => {
          sent.push(msg.to);
        },
      },
      baseUrl: "https://app.example",
      onEvent: (event) => {
        events.push(event);
      },
    });
    await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "mike@example.com" },
    });
    using _ = vi.spyOn(console, "error").mockImplementation(() => {});

    for (const email of ["mike@example.com", "ghost@example.com"]) {
      expect(await service.requestPasswordReset(email)).toBe(undefined);
      expect(await service.requestSignInLink(email)).toBe(undefined);
      expect(await service.requestSignInCode(email)).toBe(undefined);
      expect(
        await service.verifySignInCode({ email, code: "000000" }),
      ).toStrictEqual({ status: "invalid" });
    }
    expect(sent).toStrictEqual([]);
    expect(
      eventsOfType(events, "credential_mint.failed").map((e) => e.flow),
    ).toStrictEqual(["password_reset", "signin_link", "signin_code"]);
  });

  it("mails no link or code to an account without an address, and accepts no code for it", async () => {
    const { store } = makeStore();
    const sent: string[] = [];
    const otpStore = new MemoryOtpStore();
    const service = serviceWithoutSignInFloor({
      users: { ...store, emailOf: () => undefined },
      tokens: new TokenFlowService({ store: new MemoryTokenFlowStore() }),
      otp: { store: otpStore },
      delivery: {
        sendSignInLink: (msg) => {
          sent.push(msg.to);
        },
        sendSignInCode: (msg) => {
          sent.push(msg.to);
        },
      },
      baseUrl: "https://app.example",
    });
    await service.signUp({
      password: "hunter2hunter2",
      profile: { email: "mike@example.com" },
    });
    const minted: string[] = [];
    await new EmailOtpService({ store: otpStore }).request({
      email: "mike@example.com",
      purpose: TokenPurpose.SignIn,
      onDeliver: (code) => {
        minted.push(code.expose());
      },
    });

    await service.requestSignInLink("mike@example.com");
    await service.requestSignInCode("mike@example.com");

    expect(sent).toStrictEqual([]);
    expect(
      await service.verifySignInCode({
        email: "mike@example.com",
        code: minted[0],
      }),
    ).toStrictEqual({ status: "invalid" });
  });
});

describe("IdentityService sleep option", () => {
  it("waits out a refusal's floor through the injected sleeper and never a success's", async () => {
    const { store } = makeStore();
    const waits: number[] = [];
    const service = new IdentityService<TestUser>({
      users: store,
      passwords: new PasswordIdentityService({ iterations: 1 }),
      failedSignInFloorMs: 60_000,
      sleep: async (ms) => {
        waits.push(ms);
      },
    });
    await service.signUp({
      password: "correct horse battery",
      profile: { email: "a@b.co" },
    });
    expect(
      await service.signIn({
        identifier: "a@b.co",
        password: "wrong password!",
      }),
    ).toBeNull();
    expect(
      await service.signIn({
        identifier: "nobody@b.co",
        password: "wrong password!",
      }),
    ).toBeNull();
    expect(waits).toHaveLength(2);
    for (const ms of waits) {
      expect(ms).toBeGreaterThan(59_000);
      expect(ms).toBeLessThanOrEqual(60_000);
    }
    expect(
      await service.signIn({
        identifier: "a@b.co",
        password: "correct horse battery",
      }),
    ).not.toBeNull();
    expect(waits).toHaveLength(2);
  });
});
