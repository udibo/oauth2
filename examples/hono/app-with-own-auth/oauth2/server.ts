/**
 * Wires the OAuth2 pieces for the app-with-own-auth example into one Hono process.
 *
 * Three things live here:
 *
 * 1. **An authorization server** — the same code path a real issuer
 *    runs, just backed by `Memory*Service` so the example stands up
 *    without a database.
 * 2. **An OAuth2 client + Hono BFF** — the BFF wraps the client in
 *    confidential mode, owns the session cookie, and exposes the
 *    `/auth/*` browser-facing endpoints.
 * 3. **A resource server** — validates bearer tokens against the same
 *    in-process token service the auth server uses, so a browser → API
 *    call costs one inbound request and zero outbound (the BFF's
 *    `attachToken` middleware sets the `Authorization` header in-process,
 *    and refreshes route through `localAuthServerFetch` rather than
 *    opening a socket).
 *
 * Two seeded users (`admin` and `user`) carry different scope-grant
 * caps so the demo can show one user accessing endpoints the other
 * can't.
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
import type { BasicScope } from "@udibo/oauth2/server";
import {
  AuthorizationCodeGrant,
  ClientCredentialsGrant,
  type DeviceAuthorization,
  DeviceAuthorizationGrant,
  localAuthServerFetch,
  RefreshTokenGrant,
} from "@udibo/oauth2/server/authorization";
import {
  MemoryAuthorizationCodeService,
  MemoryClientService,
  MemoryDeviceAuthorizationService,
  MemoryTokenService,
  MemoryUserService,
} from "@udibo/oauth2/testing";

import { config } from "../config.ts";
import { isLiveSession } from "../sessions.ts";

export interface DemoUser {
  id: string;
  username: string;
  name: string;
  /**
   * Space-delimited scope tokens this user is allowed to grant during
   * OAuth2 consent. The consent handler narrows the requested scope
   * down to this — so an `admin`-only API rejects a token issued for
   * the regular `user`.
   */
  maxScope: string;
  /** Recovery/verification address; the identity flows key off it. */
  email?: string;
  /** Set by the verify-email flow (`oauth2/identity.ts`). */
  emailVerified?: boolean;
}

export interface DemoClient {
  id: string;
  grants: string[];
  redirectUris: string[];
  name: string;
}

const issuer = config.publicUrl;

export const ADMIN_USER: DemoUser = {
  id: "user-admin",
  username: "admin",
  name: "Admin User",
  maxScope: "read write admin",
  email: "admin@example.com",
  emailVerified: true,
};
export const STANDARD_USER: DemoUser = {
  id: "user-1",
  username: "user",
  name: "Demo User",
  maxScope: "read write",
  email: "user@example.com",
  emailVerified: true,
};
export const DEMO_CLIENT: DemoClient = {
  id: "spa",
  grants: [
    "authorization_code",
    "refresh_token",
    "client_credentials",
    "urn:ietf:params:oauth:grant-type:device_code",
  ],
  redirectUris: [
    `${issuer}/auth/callback`,
    `${config.apiServiceOrigin}/dev/callback`,
    `${config.externalAppOrigin}/auth/callback`,
  ],
  name: "Example SPA",
};
export const DEMO_CLIENT_SECRET = "spa-secret";

export const userService = new MemoryUserService<DemoUser>();
const clientService = new MemoryClientService<DemoClient, DemoUser>(
  userService,
);

/**
 * The IDP session the current request runs under. `main.ts` enters it for
 * `/oauth2/authorize` and `/device`, so each code and device approval records
 * the session that granted it.
 */
export const issuerSession = new AsyncLocalStorage<string>();

type DemoAuthorizationCode = Parameters<
  MemoryAuthorizationCodeService<DemoClient, DemoUser>["save"]
>[0];

interface PendingCode {
  expiresAt: Date;
  issuerSessionId?: string;
}

/**
 * The in-memory code store plus a by-user index of the codes not yet
 * exchanged, so a password reset can end a code minted before it. Each code
 * also exchanges only while the IDP session that granted it is live, so a
 * code an authorize request saves after the reset ended that session is
 * refused too. A database-backed code store keeps the user and IDP session
 * ids on the code row instead.
 */
class AppAuthorizationCodeService extends MemoryAuthorizationCodeService<
  DemoClient,
  DemoUser
> {
  readonly #pendingByUser = new Map<string, Map<string, PendingCode>>();

  override async save(
    authorizationCode: DemoAuthorizationCode,
  ): Promise<DemoAuthorizationCode> {
    const saved = await super.save(authorizationCode);
    let pending = this.#pendingByUser.get(authorizationCode.user.id);
    if (!pending) {
      pending = new Map();
      this.#pendingByUser.set(authorizationCode.user.id, pending);
    }
    const now = Date.now();
    for (const [code, entry] of pending) {
      if (entry.expiresAt.getTime() <= now) pending.delete(code);
    }
    pending.set(authorizationCode.code, {
      expiresAt: authorizationCode.expiresAt,
      issuerSessionId: issuerSession.getStore(),
    });
    return saved;
  }

  override async get(code: string): Promise<DemoAuthorizationCode | undefined> {
    const authorizationCode = await super.get(code);
    if (!authorizationCode) return undefined;
    const issuerSessionId = this.#pendingByUser
      .get(authorizationCode.user.id)
      ?.get(code)?.issuerSessionId;
    if (issuerSessionId === undefined || !isLiveSession(issuerSessionId)) {
      return undefined;
    }
    return authorizationCode;
  }

  /** Revokes every code issued to `userId` that has not been exchanged. */
  async revokeAllByUser(userId: string): Promise<void> {
    const pending = this.#pendingByUser.get(userId);
    if (!pending) return;
    for (const code of pending.keys()) {
      pending.delete(code);
      await this.revoke(code);
    }
  }
}

interface IssuedDeviceCode {
  deviceCode: string;
  userCode: string;
  expiresAt: Date;
  issuerSessionId?: string;
}

/**
 * The in-memory device store plus a by-user index of the approvals no device
 * has exchanged yet, so a password reset can end an approval given before it.
 * A device's poll also sees its approval only while the IDP session that gave
 * it is live, so an approval stored after the reset ended that session is
 * refused too.
 */
class AppDeviceAuthorizationService extends MemoryDeviceAuthorizationService<
  DemoClient,
  DemoUser
> {
  readonly #approvedByUser = new Map<
    string,
    Map<string, DeviceAuthorization<DemoClient, DemoUser>>
  >();
  readonly #issuedByDeviceCode = new Map<string, IssuedDeviceCode>();
  readonly #issuedByUserCode = new Map<string, IssuedDeviceCode>();

  override async save(
    authorization: DeviceAuthorization<DemoClient, DemoUser>,
  ): Promise<DeviceAuthorization<DemoClient, DemoUser>> {
    const saved = await super.save(authorization);
    const now = Date.now();
    for (const [deviceCode, issued] of this.#issuedByDeviceCode) {
      if (issued.expiresAt.getTime() <= now) {
        this.#issuedByDeviceCode.delete(deviceCode);
        this.#issuedByUserCode.delete(issued.userCode);
      }
    }
    const { deviceCode, userCode, expiresAt } = authorization;
    if (deviceCode && userCode) {
      const issued = { deviceCode, userCode, expiresAt };
      this.#issuedByDeviceCode.set(deviceCode, issued);
      this.#issuedByUserCode.set(userCode, issued);
    }
    return saved;
  }

  override async getByDeviceCode(
    deviceCode: string,
  ): Promise<DeviceAuthorization<DemoClient, DemoUser> | undefined> {
    const authorization = await super.getByDeviceCode(deviceCode);
    if (!authorization?.authorized) return authorization;
    const issuerSessionId =
      this.#issuedByDeviceCode.get(deviceCode)?.issuerSessionId;
    if (issuerSessionId === undefined || !isLiveSession(issuerSessionId)) {
      return undefined;
    }
    return authorization;
  }

  override async approve(
    authorization: DeviceAuthorization<DemoClient, DemoUser>,
    user: DemoUser,
    scope?: BasicScope | null,
  ): Promise<DeviceAuthorization<DemoClient, DemoUser>> {
    const issued =
      this.#issuedByUserCode.get(authorization.userCode) ??
      this.#issuedByDeviceCode.get(authorization.deviceCode);
    const previousSessionId = issued?.issuerSessionId;
    if (issued) issued.issuerSessionId = issuerSession.getStore();
    let approved: DeviceAuthorization<DemoClient, DemoUser>;
    try {
      approved = await super.approve(authorization, user, scope);
    } catch (error) {
      if (issued) issued.issuerSessionId = previousSessionId;
      throw error;
    }
    let pending = this.#approvedByUser.get(user.id);
    if (!pending) {
      pending = new Map();
      this.#approvedByUser.set(user.id, pending);
    }
    const now = Date.now();
    for (const [userCode, entry] of pending) {
      if (entry.expiresAt.getTime() <= now) pending.delete(userCode);
    }
    pending.set(approved.userCode || approved.deviceCode, approved);
    return approved;
  }

  /** Revokes every approval `userId` gave that no device has exchanged. */
  async revokeAllByUser(userId: string): Promise<void> {
    const pending = this.#approvedByUser.get(userId);
    if (!pending) return;
    for (const [userCode, approved] of pending) {
      pending.delete(userCode);
      await this.revoke(approved);
    }
  }
}

const authorizationCodeService = new AppAuthorizationCodeService({
  clientService,
  userService,
});
/**
 * Device approvals, paired with the token service below so a device's poll
 * claims its approval and stores its token in one step.
 */
export const deviceService = new AppDeviceAuthorizationService({
  clientService,
  userService,
});
/**
 * The in-memory token store plus the by-user index a password reset needs to
 * revoke everything a user was issued. Every grant mints its tokens through
 * the two `generate*` methods, so recording there sees each token. A
 * database-backed token store gets the same from an index on the user id.
 */
class AppTokenService extends MemoryTokenService<DemoClient, DemoUser> {
  readonly #issuedByUser = new Map<
    string,
    { accessTokens: Set<string>; refreshTokens: Set<string> }
  >();

  override async generateAccessToken(
    client: DemoClient,
    user: DemoUser,
    scope?: BasicScope | null,
  ): Promise<string> {
    const accessToken = await super.generateAccessToken(client, user, scope);
    if (user) this.#issued(user.id).accessTokens.add(accessToken);
    return accessToken;
  }

  override async generateRefreshToken(
    client: DemoClient,
    user: DemoUser,
    scope?: BasicScope | null,
  ): Promise<string | undefined> {
    const refreshToken = await super.generateRefreshToken(client, user, scope);
    if (user && refreshToken) {
      this.#issued(user.id).refreshTokens.add(refreshToken);
    }
    return refreshToken;
  }

  /** Revokes every token issued to `userId`, with their refresh-token families. */
  async revokeAllByUser(userId: string): Promise<void> {
    const issued = this.#issuedByUser.get(userId);
    if (!issued) return;
    this.#issuedByUser.delete(userId);
    for (const refreshToken of issued.refreshTokens) {
      const record =
        (await this.getRefreshToken(refreshToken)) ??
        (await this.getRevokedRefreshToken(refreshToken));
      if (record?.familyId) await this.revokeFamily(record.familyId);
      await this.revoke(refreshToken, "refresh_token");
    }
    for (const accessToken of issued.accessTokens) {
      await this.revoke(accessToken);
    }
  }

  #issued(userId: string): {
    accessTokens: Set<string>;
    refreshTokens: Set<string>;
  } {
    let issued = this.#issuedByUser.get(userId);
    if (!issued) {
      issued = { accessTokens: new Set(), refreshTokens: new Set() };
      this.#issuedByUser.set(userId, issued);
    }
    return issued;
  }
}

const tokenService = new AppTokenService({
  clientService,
  userService,
  authorizationCodeService,
  deviceAuthorizationService: deviceService,
});

await userService.add(ADMIN_USER, "password");
await userService.add(STANDARD_USER, "password");
await clientService.add(DEMO_CLIENT, DEMO_CLIENT_SECRET);

export const authServer = new HonoAuthorizationServer<DemoClient, DemoUser>({
  resolve: () => ({
    services: { clientService, tokenService },
    issuer,
    tokenEndpoint: `${issuer}/oauth2/token`,
    authorizationEndpoint: `${issuer}/oauth2/authorize`,
    revocationEndpoint: `${issuer}/oauth2/revoke`,
    introspectionEndpoint: `${issuer}/oauth2/introspect`,
    deviceAuthorizationEndpoint: `${issuer}/oauth2/device_authorization`,
    verificationUri: `${issuer}/device`,
  }),
  grants: {
    authorization_code: new AuthorizationCodeGrant<DemoClient, DemoUser>({
      resolve: () => ({
        clientService,
        tokenService,
        authorizationCodeService,
      }),
      allowRefreshToken: true,
    }),
    client_credentials: new ClientCredentialsGrant<DemoClient, DemoUser>({
      resolve: () => ({ clientService, tokenService }),
    }),
    refresh_token: new RefreshTokenGrant<DemoClient, DemoUser>({
      resolve: () => ({ clientService, tokenService }),
    }),
    "urn:ietf:params:oauth:grant-type:device_code":
      new DeviceAuthorizationGrant<DemoClient, DemoUser>({
        resolve: () => ({
          clientService,
          tokenService,
          deviceAuthorizationService: deviceService,
        }),
        allowRefreshToken: true,
      }),
  },
  scopesSupported: ["read", "write", "admin"],
});

const oauthClient = new DirectClient({
  clientId: DEMO_CLIENT.id,
  clientSecret: DEMO_CLIENT_SECRET,
  redirectUri: `${issuer}/auth/callback`,
  endpoints: {
    authorization: `${issuer}/oauth2/authorize`,
    token: `${issuer}/oauth2/token`,
    revocation: `${issuer}/oauth2/revoke`,
  },
  fetch: localAuthServerFetch(authServer),
});

export const resourceServer = new HonoResourceServer<DemoClient, DemoUser>({
  resolve: () => ({ services: { tokenService } }),
});

/** The BFF's server-side sessions, each holding one browser's tokens. */
export const sessionStore = new MemorySessionStore();

export const bff = new HonoBff({
  client: oauthClient,
  sessionStore,
  authRequestStorage: new MemoryAuthRequestStorageFactory(),
  resourceServer,
  defaultReturnTo: "/",
  scope: "read write admin",
  resolveUser: async (tokens) => {
    const token = await tokenService.getToken(tokens.accessToken);
    if (!token?.user) return null;
    return {
      sub: token.user.id,
      username: token.user.username,
      name: token.user.name,
    };
  },
  cookie: { secure: false },
  csrf: false,
});

/**
 * Signs `userId` out of the app everywhere: revokes the authorization codes
 * and device approvals not yet exchanged, then every access and refresh token
 * issued to them, and destroys their BFF sessions, so a copied
 * `oauth2_session` cookie, refresh token, callback URL or approved device code
 * stops working. Returns the number of BFF sessions destroyed. The IDP login
 * session is `sessions.ts`'s.
 *
 * Codes and approvals go first: the grants claim one and store its tokens in
 * one step (`exchangeCode`, `exchangeDeviceCode`), so an exchange either loses
 * its claim or has stored its tokens before they are revoked.
 */
export async function endAppSessions(userId: string): Promise<number> {
  await authorizationCodeService.revokeAllByUser(userId);
  await deviceService.revokeAllByUser(userId);
  await tokenService.revokeAllByUser(userId);
  return await sessionStore.destroyByLogout({ sub: userId });
}
