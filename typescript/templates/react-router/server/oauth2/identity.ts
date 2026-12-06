/**
 * Own-auth identity flows: sign-up, sign-in, password reset, and email
 * verification via the library's `IdentityService`. The app's `/login` and
 * `/signup` pages post to the routes `main.ts` mounts over this service.
 *
 * The user store adapts the same `MemoryUserService` the authorization server
 * authenticates against, so credentials live in exactly one place. The email
 * address doubles as the sign-in identifier (`AppUser.username`), normalized
 * case-insensitively.
 *
 * Two demo-store shortcuts a real store should not copy: `create` seeds `add`
 * with a throwaway password then overwrites it with `setCredential` (a real
 * store writes the credential in one step), and `markEmailVerified` mutates the
 * object `get` returns, which only persists because the in-memory store hands
 * back a live reference — a DB-backed store must issue an explicit write.
 *
 * Sign-in, reset and verification requests are throttled per case-folded
 * identifier and an account locks after repeated failed passwords. Both use
 * memory stores, which hold for one process: give every instance shared stores
 * in production.
 *
 * There is no mailer — `delivery` logs each action link to the server console;
 * click it from there. Swap those two hooks for your email transport when you
 * have one (enqueue the send rather than awaiting your provider in-request, so
 * response timing stays enumeration-safe).
 *
 * @module
 */

import {
  DefaultAccountLockout,
  type DeliveryHooks,
  IdentityError,
  IdentityService,
  type IdentityUserStore,
  MemoryLockoutStore,
  MemoryRateLimitStore,
  MemoryTokenFlowStore,
  DefaultRateLimiter,
  type RevocableSessionService,
  TokenFlowService,
} from "@udibo/oauth2/identity";

import { config } from "../config.ts";
import { revokeUserSessions } from "../sessions.ts";
import { type AppUser, endAppSessions, userService } from "./server.ts";

function emailKey(email: string): string {
  return email.trim().toLowerCase();
}

const store: IdentityUserStore<AppUser> = {
  async create(profile, credential) {
    const email = emailKey(String(profile.email ?? ""));
    if (await userService.findByUsername(email)) {
      throw new IdentityError(
        "identifier_taken",
        "That email is already registered.",
      );
    }
    const user: AppUser = {
      id: `user-${crypto.randomUUID()}`,
      username: email,
      name: String(profile.name ?? "") || email,
      email,
      emailVerified: false,
    };
    await userService.add(user, crypto.randomUUID());
    await userService.setCredential(user.id, credential);
    return user;
  },
  findByIdentifier(identifier) {
    return userService.findByUsername(emailKey(identifier));
  },
  findByEmail(email) {
    return userService.findByUsername(emailKey(email));
  },
  emailOf(user) {
    return user.email;
  },
  getCredential(userId) {
    return userService.getCredential(userId);
  },
  setCredential(userId, credential) {
    return userService.setCredential(userId, credential);
  },
  async resetCredential(userId, credential) {
    await userService.setCredential(userId, credential);
    return await appSessions.revokeAllByUser(userId);
  },
  async replaceCredential(userId, expected, credential) {
    const current = await userService.getCredential(userId);
    if (JSON.stringify(current) !== JSON.stringify(expected)) return false;
    await userService.setCredential(userId, credential);
    return true;
  },
  getLegacyCredential() {
    return Promise.resolve(null);
  },
  clearLegacyCredential() {
    return Promise.resolve();
  },
  async markEmailVerified(userId, email) {
    const user = await userService.get(userId);
    if (!user) return;
    if (email !== undefined && emailKey(user.email) !== emailKey(email)) return;
    user.emailVerified = true;
  },
};

/**
 * Console "transport" for verification/reset links. Exported so tests stub
 * these methods on the instance to capture tokens instead of reading the
 * console. Replace with your mailer for real delivery.
 */
export const delivery: DeliveryHooks = {
  sendPasswordReset(message) {
    console.log(`[email] Password reset link for ${message.to}:`);
    console.log(`  ${message.url}`);
  },
  sendEmailVerification(message) {
    console.log(`[email] Verification link for ${message.to}:`);
    console.log(`  ${message.url}`);
  },
};

/**
 * Ends a user's sessions on a credential change: the issuer login sessions,
 * the BFF sessions, and every token issued to the user. `revokeOthers` keeps
 * the named issuer session, so that browser gets a fresh app session from its
 * next `/auth/login` without signing in again.
 */
export const appSessions: RevocableSessionService = {
  async revokeAllByUser(userId) {
    return revokeUserSessions(userId) + (await endAppSessions(userId));
  },
  async revokeOthers(userId, keepSessionId) {
    return (
      revokeUserSessions(userId, keepSessionId) + (await endAppSessions(userId))
    );
  },
};

/**
 * Consecutive-failure lockout for sign-in. The memory store counts for this
 * process only: give every instance one shared `LockoutStore` in production.
 */
export const lockout = new DefaultAccountLockout({
  store: new MemoryLockoutStore(),
});

/** The own-auth orchestrator behind the `/identity/*` routes. */
export const identity = new IdentityService<AppUser>({
  users: store,
  tokens: new TokenFlowService({ store: new MemoryTokenFlowStore() }),
  sessions: appSessions,
  delivery,
  baseUrl: config.origin,
  passwordPolicy: { minLength: 8 },
  normalizeIdentifier: emailKey,
  rateLimiter: new DefaultRateLimiter({ store: new MemoryRateLimitStore() }),
  lockout,
});
