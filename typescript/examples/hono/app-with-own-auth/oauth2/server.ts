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
import { Scope, type SecretInput } from "@udibo/oauth2/server";
import {
  type AuthorizationCode,
  AuthorizationCodeGrant,
  type AuthorizationCodeService,
  ClientCredentialsGrant,
  type DeviceAuthorization,
  DeviceAuthorizationGrant,
  type DeviceAuthorizationKey,
  type DeviceAuthorizationService,
  deviceAuthorizationKey,
  defaultTokenPolicy,
  localAuthServerFetch,
  opaqueTokenGenerator,
  RefreshTokenGrant,
  type TokenPolicy,
} from "@udibo/oauth2/server/authorization";
import {
  MemoryAuthorizationCodeService,
  MemoryClientService,
  MemoryDeviceAuthorizationService,
  MemoryTokenStore,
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
const clientService = new MemoryClientService<{
  client: DemoClient;
  user: DemoUser;
}>({
  userService,
});

/**
 * The IDP session the current request runs under. `main.ts` enters it for
 * `/oauth2/authorize` and `/device`, so each code and device approval records
 * the session that granted it.
 */
export const issuerSession = new AsyncLocalStorage<string>();

type DemoAuthorizationCode = AuthorizationCode<{
  client: DemoClient;
  user: DemoUser;
}>;
type DemoDeviceAuthorization = DeviceAuthorization<{
  client: DemoClient;
  user: DemoUser;
}>;

interface PendingCode {
  expiresAt: Date;
  issuerSessionId?: string;
}

/**
 * Wraps a code store with a by-user index of the codes not yet exchanged, so
 * a password reset can end a code minted before it. Each code also exchanges
 * only while the IDP session that granted it is live, so a code an authorize
 * request saves after the reset ended that session is refused too. A
 * database-backed code store keeps the user and IDP session ids on the code
 * row instead.
 */
class SessionBoundCodeService implements AuthorizationCodeService<{
  client: DemoClient;
  user: DemoUser;
}> {
  readonly #codes: AuthorizationCodeService<{
    client: DemoClient;
    user: DemoUser;
  }>;
  readonly #pendingByUser = new Map<string, Map<string, PendingCode>>();

  constructor(
    codes: AuthorizationCodeService<{
      client: DemoClient;
      user: DemoUser;
    }>,
  ) {
    this.#codes = codes;
  }

  generateCode(
    client: DemoClient,
    user: DemoUser,
    scope?: Scope | null,
  ): Promise<SecretInput> {
    return this.#codes.generateCode(client, user, scope);
  }

  expiresAt(
    client: DemoClient,
    user: DemoUser,
    scope?: Scope | null,
  ): Promise<Date> {
    return this.#codes.expiresAt(client, user, scope);
  }

  async save(
    authorizationCode: DemoAuthorizationCode,
  ): Promise<DemoAuthorizationCode> {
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

  async get(code: string): Promise<DemoAuthorizationCode | undefined> {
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

interface IssuedDeviceCode {
  deviceCode: string;
  userCode: string;
  expiresAt: Date;
  issuerSessionId?: string;
}

/**
 * Wraps a device store with a by-user index of the approvals no device has
 * exchanged yet, so a password reset can end an approval given before it. A
 * device's poll also sees its approval only while the IDP session that gave
 * it is live, so an approval stored after the reset ended that session is
 * refused too.
 */
class SessionBoundDeviceService implements DeviceAuthorizationService<{
  client: DemoClient;
  user: DemoUser;
}> {
  readonly #devices: DeviceAuthorizationService<{
    client: DemoClient;
    user: DemoUser;
  }>;
  readonly #approvedByUser = new Map<
    string,
    Map<string, DemoDeviceAuthorization>
  >();
  readonly #issuedByDeviceCode = new Map<string, IssuedDeviceCode>();
  readonly #issuedByUserCode = new Map<string, IssuedDeviceCode>();

  constructor(
    devices: DeviceAuthorizationService<{
      client: DemoClient;
      user: DemoUser;
    }>,
  ) {
    this.#devices = devices;
  }

  get lifetimeSeconds(): number {
    return this.#devices.lifetimeSeconds;
  }

  get intervalSeconds(): number {
    return this.#devices.intervalSeconds;
  }

  generateDeviceCode(
    client: DemoClient,
    scope?: Scope | null,
  ): Promise<SecretInput> {
    return this.#devices.generateDeviceCode(client, scope);
  }

  generateUserCode(
    client: DemoClient,
    scope?: Scope | null,
  ): Promise<SecretInput> {
    return this.#devices.generateUserCode(client, scope);
  }

  expiresAt(client: DemoClient, scope?: Scope | null): Promise<Date> {
    return this.#devices.expiresAt(client, scope);
  }

  async save(
    authorization: DemoDeviceAuthorization,
  ): Promise<DemoDeviceAuthorization> {
    const saved = await this.#devices.save(authorization);
    const now = Date.now();
    for (const [deviceCode, issued] of this.#issuedByDeviceCode) {
      if (issued.expiresAt.getTime() <= now) {
        this.#issuedByDeviceCode.delete(deviceCode);
        this.#issuedByUserCode.delete(issued.userCode);
      }
    }
    const deviceCode = authorization.deviceCode.expose();
    const userCode = authorization.userCode.expose();
    if (deviceCode && userCode) {
      const issued = {
        deviceCode,
        userCode,
        expiresAt: authorization.expiresAt,
      };
      this.#issuedByDeviceCode.set(deviceCode, issued);
      this.#issuedByUserCode.set(userCode, issued);
    }
    return saved;
  }

  async getByDeviceCode(
    deviceCode: string,
  ): Promise<DemoDeviceAuthorization | undefined> {
    const authorization = await this.#devices.getByDeviceCode(deviceCode);
    if (!authorization?.authorized) return authorization;
    const issuerSessionId =
      this.#issuedByDeviceCode.get(deviceCode)?.issuerSessionId;
    if (issuerSessionId === undefined) {
      const { user: _user, ...pending } = authorization;
      return { ...pending, authorized: false };
    }
    if (!isLiveSession(issuerSessionId)) return undefined;
    return authorization;
  }

  getByUserCode(
    userCode: string,
  ): Promise<DemoDeviceAuthorization | undefined> {
    return this.#devices.getByUserCode(userCode);
  }

  async approve(
    key: DeviceAuthorizationKey,
    user: DemoUser,
    scope?: Scope | null,
  ): Promise<DemoDeviceAuthorization> {
    const issued =
      key.kind === "userCode"
        ? this.#issuedByUserCode.get(key.userCode)
        : this.#issuedByDeviceCode.get(key.deviceCode);
    const approvingSessionId = issuerSession.getStore();
    const approved = await this.#devices.approve(key, user, scope);
    if (issued) issued.issuerSessionId = approvingSessionId;
    let pending = this.#approvedByUser.get(user.id);
    if (!pending) {
      pending = new Map();
      this.#approvedByUser.set(user.id, pending);
    }
    const now = Date.now();
    for (const [userCode, entry] of pending) {
      if (entry.expiresAt.getTime() <= now) pending.delete(userCode);
    }
    pending.set(
      approved.userCode.isEmpty
        ? approved.deviceCode.expose()
        : approved.userCode.expose(),
      approved,
    );
    return approved;
  }

  deny(key: DeviceAuthorizationKey): Promise<DemoDeviceAuthorization> {
    return this.#devices.deny(key);
  }

  updateLastPolled(
    key: DeviceAuthorizationKey,
    interval: number,
  ): Promise<DemoDeviceAuthorization> {
    return this.#devices.updateLastPolled(key, interval);
  }

  revoke(key: DeviceAuthorizationKey): Promise<boolean> {
    return this.#devices.revoke(key);
  }

  /** Revokes every approval `userId` gave that no device has exchanged. */
  async revokeAllByUser(userId: string): Promise<void> {
    const pending = this.#approvedByUser.get(userId);
    if (!pending) return;
    for (const [userCode, approved] of pending) {
      pending.delete(userCode);
      await this.#devices.revoke(deviceAuthorizationKey(approved));
    }
  }
}

/**
 * The code and device stores the token store claims from when it exchanges a
 * code or a device's approval, so the claim and the token save happen in one
 * step.
 */
const codeStore = new MemoryAuthorizationCodeService<{
  client: DemoClient;
  user: DemoUser;
}>({
  clientService,
  userService,
});
const deviceStore = new MemoryDeviceAuthorizationService<{
  client: DemoClient;
  user: DemoUser;
}>({
  clientService,
  userService,
});
const authorizationCodeService = new SessionBoundCodeService(codeStore);
/** Device approvals, bound to the IDP session that gave each one. */
export const deviceService = new SessionBoundDeviceService(deviceStore);
const tokenService = new MemoryTokenStore({
  clientService,
  userService,
  authorizationCodeService: codeStore,
  deviceAuthorizationService: deviceStore,
});
const defaultPolicy = defaultTokenPolicy<{
  client: DemoClient;
  user: DemoUser;
}>();
/** The most a client-credentials token may carry. */
const MACHINE_MAX_SCOPE = "read write";
const tokenPolicy: TokenPolicy<{ client: DemoClient; user: DemoUser }> = {
  ...defaultPolicy,
  acceptedScope(client, user, scope) {
    if (!scope) return defaultPolicy.acceptedScope(client, user, scope);
    // A machine client acting for itself never gets `admin`.
    const granted = scope.intersection(
      new Scope(user ? user.maxScope : MACHINE_MAX_SCOPE),
    );
    if (granted.toString() === "") return Promise.resolve({ kind: "reject" });
    return Promise.resolve(
      granted.toString() === scope.toString()
        ? { kind: "accept" }
        : { kind: "grant", scope: granted },
    );
  },
};
/** Mints the server's opaque access and refresh tokens. */
export const tokenGenerator = opaqueTokenGenerator<{
  client: DemoClient;
  user: DemoUser;
}>();

await userService.add(ADMIN_USER, "password");
await userService.add(STANDARD_USER, "password");
await clientService.add(DEMO_CLIENT, DEMO_CLIENT_SECRET);

export const authServer = new HonoAuthorizationServer({
  services: {
    clientService,
    tokenService,
    tokenPolicy,
    tokenGenerator,
    authorizationCodeService,
    deviceAuthorizationService: deviceService,
  },
  issuer,
  tokenEndpoint: `${issuer}/oauth2/token`,
  authorizationEndpoint: `${issuer}/oauth2/authorize`,
  revocationEndpoint: `${issuer}/oauth2/revoke`,
  introspectionEndpoint: `${issuer}/oauth2/introspect`,
  deviceAuthorizationEndpoint: `${issuer}/oauth2/device_authorization`,
  verificationUri: `${issuer}/device`,
  grants: {
    authorizationCode: new AuthorizationCodeGrant({ allowRefreshToken: true }),
    clientCredentials: new ClientCredentialsGrant(),
    refreshToken: new RefreshTokenGrant(),
    deviceCode: new DeviceAuthorizationGrant({ allowRefreshToken: true }),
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
  idTokenKeys: { keys: [] },
  expectedIssuer: issuer,
  fetch: localAuthServerFetch(authServer),
});

export const resourceServer = new HonoResourceServer<{
  client: DemoClient;
  user: DemoUser;
}>({
  services: { tokenService },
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
    const token = await tokenService.getToken(tokens.accessToken.expose());
    if (!token?.user) return null;
    return {
      sub: token.user.id,
      username: token.user.username,
      name: token.user.name,
    };
  },
  cookie: { secure: false },
  csrf: { enabled: false },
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
  await tokenService.revokeByUser(userId);
  return await sessionStore.destroyByLogout({ sub: userId });
}
