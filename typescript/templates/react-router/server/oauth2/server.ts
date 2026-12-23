/**
 * Server-side OAuth2 wiring — never imported by the browser bundle (that uses
 * `app/oauth2/browser-client.ts`).
 *
 * Three pieces run in this one process:
 *
 * 1. **An authorization server** (the embedded issuer) — backed by
 *    `Memory*Service` stores so the starter stands up without a database.
 * 2. **An OAuth2 client + Hono BFF** — the BFF holds the tokens in a
 *    server-side session behind an HttpOnly cookie and exposes the `/auth/*`
 *    endpoints the browser talks to. The browser never sees a token.
 * 3. **A resource server** — validates bearer tokens against the same
 *    in-process token service, so a browser → API call costs one inbound
 *    request and zero outbound.
 *
 * The app is this issuer's own first-party client, so no consent handler is
 * configured — the framework grants without a prompt.
 *
 * Going to production: replace the `Memory*Service` stores with DB-backed
 * implementations (the contract tests in `@udibo/oauth2/testing/contract`
 * verify conformance) and set `OAUTH2_CLIENT_SECRET` (see `config.ts`).
 *
 * @module
 */

import { AsyncLocalStorage } from "node:async_hooks";

import { HonoAuthorizationServer } from "@udibo/oauth2/hono/authorization-server";
import {
  HonoBff,
  MemoryAuthRequestStorageFactory,
  MemorySessionStore,
} from "@udibo/oauth2/hono/bff";
import { HonoResourceServer } from "@udibo/oauth2/hono/resource-server";
import { DirectClient } from "@udibo/oauth2/client";
import type { Scope, SecretInput } from "@udibo/oauth2/server";
import {
  type AuthorizationCode,
  AuthorizationCodeGrant,
  type AuthorizationCodeService,
  defaultTokenPolicy,
  localAuthServerFetch,
  opaqueTokenGenerator,
  RefreshTokenGrant,
} from "@udibo/oauth2/server/authorization";
import {
  MemoryAuthorizationCodeService,
  MemoryClientService,
  MemoryTokenStore,
  MemoryUserService,
} from "@udibo/oauth2/testing";

import { config } from "../config.ts";
import { isLiveSession } from "../sessions.ts";

/**
 * Your app's user. `username` is the sign-in identifier (the email address);
 * `MemoryUserService` indexes on it. Extend with whatever fields you need.
 */
export interface AppUser {
  id: string;
  username: string;
  name: string;
  email: string;
  emailVerified: boolean;
}

/** Your app's OAuth2 client record (`id`/`grants`/`redirectUris` is the full surface the framework reads). */
export interface AppClient {
  id: string;
  grants: string[];
  redirectUris: string[];
}

/**
 * Demo account seeded only for local development (`config.demoAccount`) so the
 * app runs with zero signup: `demo@example.com` / `password`. Remove it (and
 * this export) once you have real account storage.
 */
export const DEMO_USER: AppUser = {
  id: "user-demo",
  username: "demo@example.com",
  name: "Demo User",
  email: "demo@example.com",
  emailVerified: true,
};
export const DEMO_PASSWORD = "password";

/** The app's own first-party client registration. */
export const APP_CLIENT: AppClient = {
  id: "web",
  grants: ["authorization_code", "refresh_token"],
  redirectUris: [`${config.origin}/auth/callback`],
};
const APP_CLIENT_SECRET = config.clientSecret;

export const userService = new MemoryUserService<AppUser>();
const clientService = new MemoryClientService<{
  client: AppClient;
  user: AppUser;
}>({
  userService,
});

/**
 * The issuer session the current request runs under. `auth.ts` enters it for
 * `/oauth2/authorize`, so each code records the session that granted it.
 */
export const issuerSession = new AsyncLocalStorage<string>();

type AppAuthorizationCode = AuthorizationCode<{
  client: AppClient;
  user: AppUser;
}>;

interface PendingCode {
  expiresAt: Date;
  issuerSessionId?: string;
}

/**
 * Wraps a code store with a by-user index of the codes not yet exchanged, so
 * a password reset can end a code minted before it. Each code also exchanges
 * only while the issuer session that granted it is live, so a code an
 * authorize request saves after the reset ended that session is refused too.
 * A database-backed code store keeps the user and issuer session ids on the
 * code row instead.
 */
class SessionBoundCodeService implements AuthorizationCodeService<{
  client: AppClient;
  user: AppUser;
}> {
  readonly #codes: AuthorizationCodeService<{
    client: AppClient;
    user: AppUser;
  }>;
  readonly #pendingByUser = new Map<string, Map<string, PendingCode>>();

  constructor(
    codes: AuthorizationCodeService<{
      client: AppClient;
      user: AppUser;
    }>,
  ) {
    this.#codes = codes;
  }

  generateCode(
    client: AppClient,
    user: AppUser,
    scope?: Scope | null,
  ): Promise<SecretInput> {
    return this.#codes.generateCode(client, user, scope);
  }

  expiresAt(
    client: AppClient,
    user: AppUser,
    scope?: Scope | null,
  ): Promise<Date> {
    return this.#codes.expiresAt(client, user, scope);
  }

  async save(
    authorizationCode: AppAuthorizationCode,
  ): Promise<AppAuthorizationCode> {
    const saved = await this.#codes.save(authorizationCode);
    let pending = this.#pendingByUser.get(authorizationCode.user.id);
    if (!pending) {
      pending = new Map();
      this.#pendingByUser.set(authorizationCode.user.id, pending);
    }
    const now = Date.now();
    for (const [code, entry] of pending) {
      if (entry.expiresAt.getTime() <= now) pending.delete(code);
    }
    pending.set(authorizationCode.code.expose(), {
      expiresAt: authorizationCode.expiresAt,
      issuerSessionId: issuerSession.getStore(),
    });
    return saved;
  }

  async get(code: string): Promise<AppAuthorizationCode | undefined> {
    const authorizationCode = await this.#codes.get(code);
    if (!authorizationCode) return undefined;
    const issuerSessionId = this.#pendingByUser
      .get(authorizationCode.user.id)
      ?.get(code)?.issuerSessionId;
    if (issuerSessionId === undefined || !isLiveSession(issuerSessionId)) {
      return undefined;
    }
    return authorizationCode;
  }

  revoke(code: string): Promise<boolean> {
    return this.#codes.revoke(code);
  }

  /** Revokes every code issued to `userId` that has not been exchanged. */
  async revokeAllByUser(userId: string): Promise<void> {
    const pending = this.#pendingByUser.get(userId);
    if (!pending) return;
    for (const code of pending.keys()) {
      pending.delete(code);
      await this.#codes.revoke(code);
    }
  }
}

/**
 * The code store the token store claims codes from when it exchanges one, so
 * the claim and the token save happen in one step.
 */
const codeStore = new MemoryAuthorizationCodeService<{
  client: AppClient;
  user: AppUser;
}>({
  clientService,
  userService,
});
const authorizationCodeService = new SessionBoundCodeService(codeStore);
const tokenService = new MemoryTokenStore({
  clientService,
  userService,
  authorizationCodeService: codeStore,
});
const tokenPolicy = defaultTokenPolicy<{ client: AppClient; user: AppUser }>();
/** Mints the server's opaque access and refresh tokens. */
export const tokenGenerator = opaqueTokenGenerator<{
  client: AppClient;
  user: AppUser;
}>();

if (config.demoAccount) {
  await userService.add(DEMO_USER, DEMO_PASSWORD);
}
await clientService.add(APP_CLIENT, APP_CLIENT_SECRET);

/** Looks up a user by id (used by the authorize handler in `main.ts`). */
export function getUser(id: string): Promise<AppUser | undefined> {
  return userService.get(id);
}

/** The embedded authorization server, mounted at `/oauth2/*`. */
export const authServer = new HonoAuthorizationServer({
  resolve: () => ({
    services: {
      clientService,
      tokenService,
      tokenPolicy,
      tokenGenerator,
      authorizationCodeService,
    },
    issuer: config.origin,
    tokenEndpoint: `${config.origin}/oauth2/token`,
    authorizationEndpoint: `${config.origin}/oauth2/authorize`,
    revocationEndpoint: `${config.origin}/oauth2/revoke`,
    introspectionEndpoint: `${config.origin}/oauth2/introspect`,
  }),
  grants: {
    authorizationCode: new AuthorizationCodeGrant({ allowRefreshToken: true }),
    refreshToken: new RefreshTokenGrant(),
  },
});

const oauthClient = new DirectClient({
  clientId: APP_CLIENT.id,
  clientSecret: APP_CLIENT_SECRET,
  redirectUri: `${config.origin}/auth/callback`,
  endpoints: {
    authorization: `${config.origin}/oauth2/authorize`,
    token: `${config.origin}/oauth2/token`,
    revocation: `${config.origin}/oauth2/revoke`,
  },
  idTokenKeys: { keys: [] },
  expectedIssuer: config.origin,
  fetch: localAuthServerFetch(authServer),
});

/**
 * Resource server sharing the auth server's token service, so bearer tokens
 * validate in-process. Passed to the BFF so `bff.protect()` is the only
 * middleware a protected route needs.
 */
export const resourceServer = new HonoResourceServer<{
  client: AppClient;
  user: AppUser;
}>({
  resolve: () => ({ services: { tokenService } }),
});

/** The BFF's server-side sessions, each holding one browser's tokens. */
export const sessionStore = new MemorySessionStore();

/** The Backend-For-Frontend the browser authenticates through (`/auth/*`). */
export const bff = new HonoBff({
  client: oauthClient,
  sessionStore,
  authRequestStorage: new MemoryAuthRequestStorageFactory(),
  resourceServer,
  defaultReturnTo: "/dashboard",
  resolveUser: async (tokens) => {
    const token = await tokenService.getToken(tokens.accessToken.expose());
    if (!token?.user) return null;
    return {
      sub: token.user.id,
      name: token.user.name,
      email: token.user.email,
      emailVerified: token.user.emailVerified,
    };
  },
  sessionMaxAgeMs: 14 * 24 * 60 * 60 * 1000,
  cookie: { secure: config.secureCookies },
});

/**
 * Signs `userId` out of the app everywhere: revokes the authorization codes
 * not yet exchanged, then every access and refresh token issued to them, and
 * destroys their BFF sessions, so a copied `oauth2_session` cookie, refresh
 * token or callback URL stops working. Returns the number of BFF sessions
 * destroyed. The issuer login session is `sessions.ts`'s.
 *
 * Codes go first: the grant claims a code and stores its tokens in one step
 * (`exchangeCode`), so an exchange either loses its claim or has stored its
 * tokens before they are revoked.
 */
export async function endAppSessions(userId: string): Promise<number> {
  await authorizationCodeService.revokeAllByUser(userId);
  await tokenService.revokeByUser(userId);
  return await sessionStore.destroyByLogout({ sub: userId });
}
