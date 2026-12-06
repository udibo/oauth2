/**
 * Runs every contract suite against the `Memory*Service` fixtures and the
 * shipped token readers.
 *
 * Two purposes: (1) ensures the runners themselves work end-to-end, and
 * (2) the `Memory*Service` family is exercised by exactly the checks
 * consumers will run against their own implementations — if a memory
 * fixture quietly drifts from the contract, this catches it.
 */

import { vi } from "vitest";
import {
  MemoryAuthorizationCodeService,
  MemoryClientService,
  MemoryDeviceAuthorizationService,
  MemoryTokenStore,
  MemoryUserService,
} from "../services.ts";
import type { TestClient, TestUser } from "../_test_fixtures.ts";
import { serve } from "../../_test_server.ts";
import { IntrospectionTokenReader } from "../../server/introspection-token-reader.ts";
import { JwksTokenReader } from "../../server/jwks-token-reader.ts";
import { generateSigningKey, signJwt } from "../../server/signing-keys.ts";

import { runUserServiceContractTests } from "./user.ts";
import { runClientServiceContractTests } from "./client.ts";
import { runTokenStoreContractTests } from "./token.ts";
import {
  runTokenGeneratorContractTests,
  runTokenPolicyContractTests,
} from "./token-policy.ts";
import {
  defaultTokenPolicy,
  opaqueTokenGenerator,
} from "../../server/services/token.ts";
import {
  jwtTokenGenerator,
  StaticSigningKeyProvider,
} from "../../server/signing-keys.ts";
import { runTokenRotationContractTests } from "./token-rotation.ts";
import { runTokenExchangeContractTests } from "./token-exchange.ts";
import {
  runDpopReplayStoreContractTests,
  runDpopTokenStorageContractTests,
} from "./dpop.ts";
import { MemoryDpopReplayStore } from "../../server/dpop.ts";
import { ManualClock } from "../clock.ts";
import { runCodeExchangeContractTests } from "./code-exchange.ts";
import { runTokenReaderContractTests } from "./token-reader.ts";
import { runAuthorizationCodeServiceContractTests } from "./authorization-code.ts";
import { runDeviceAuthorizationServiceContractTests } from "./device-authorization.ts";
import { MemoryMfaStore } from "../../identity/mfa/service.ts";
import { MemoryTokenFlowStore } from "../../identity/token-flow.ts";
import { MemoryOtpStore } from "../../identity/otp.ts";
import { MemoryRateLimitStore } from "../../identity/rate-limit.ts";
import { MemoryLockoutStore } from "../../identity/lockout.ts";
import { runMfaStoreContractTests } from "./mfa-store.ts";
import {
  MemoryPasskeyChallengeStore,
  MemoryPasskeyStore,
} from "../../identity/passkeys/service.ts";
import {
  runPasskeyChallengeStoreContractTests,
  runPasskeyStoreContractTests,
} from "./passkey-store.ts";
import { runTokenFlowStoreContractTests } from "./token-flow-store.ts";
import { runOtpStoreContractTests } from "./otp-store.ts";
import { OneCodeOtpStore } from "./_test_otp_store_fixtures.ts";
import { runRateLimitStoreContractTests } from "./rate-limit-store.ts";
import { runLockoutStoreContractTests } from "./lockout-store.ts";
import { runTenantContractTests } from "./tenant.ts";
import { runAuthRequestStorageContractTests } from "./auth-request-storage.ts";
import { handleBackedStorage } from "./_test_handle_auth_request_storage.ts";
import {
  type AuthRequestRecord,
  type AuthRequestStorage,
  MemoryAuthRequestStorage,
} from "../../client/storage.ts";
import { SessionStorageAuthRequestStorage } from "../../client/browser-storage.ts";
import { createFakeTenant } from "../tenant.ts";
import { encodeBasicAuth } from "../../utils/basic-auth.ts";
import {
  generateCodeChallenge,
  generateCodeVerifier,
} from "../../utils/pkce.ts";

runUserServiceContractTests<TestUser>({
  describeName: "MemoryUserService satisfies UserService contract",
  makeService: () => new MemoryUserService<TestUser>(),
  addUser: (svc, user, password) =>
    (svc as MemoryUserService<TestUser>).add(user, password),
});

runClientServiceContractTests<{ client: TestClient; user: TestUser }>({
  describeName: "MemoryClientService satisfies ClientService contract",
  makeServices: () => {
    const userService = new MemoryUserService<TestUser>();
    const clientService = new MemoryClientService<{
      client: TestClient;
      user: TestUser;
    }>({
      userService,
    });
    return { userService, clientService };
  },
  addUser: (svc, user, pw) =>
    (svc as MemoryUserService<TestUser>).add(user, pw),
  addClient: (svc, client, secret, ownerUserId) =>
    (svc as MemoryClientService<{ client: TestClient; user: TestUser }>).add(
      client,
      secret,
      ownerUserId,
    ),
});

runTokenExchangeContractTests<{ client: TestClient; user: TestUser }>({
  describeName:
    "MemoryTokenStore satisfies the token exchange storage contract",
  makeServices: () => {
    const userService = new MemoryUserService<TestUser>();
    const clientService = new MemoryClientService<{
      client: TestClient;
      user: TestUser;
    }>({
      userService,
    });
    const tokenService = new MemoryTokenStore<{
      client: TestClient;
      user: TestUser;
    }>({
      clientService,
      userService,
    });
    return { userService, clientService, tokenService };
  },
  addUser: (svc, user, pw) =>
    (svc as MemoryUserService<TestUser>).add(user, pw),
  addClient: (svc, client, secret) =>
    (svc as MemoryClientService<{ client: TestClient; user: TestUser }>).add(
      client,
      secret,
    ),
});

runDpopReplayStoreContractTests({
  describeName: "MemoryDpopReplayStore satisfies the DpopReplayStore contract",
  makeStore: () => new MemoryDpopReplayStore(),
});

const replayStoreClock = new ManualClock(Date.UTC(2040, 0, 1));
runDpopReplayStoreContractTests({
  describeName:
    "MemoryDpopReplayStore on a manual clock satisfies the contract built from that clock",
  clock: replayStoreClock,
  makeStore: () => new MemoryDpopReplayStore({ clock: replayStoreClock }),
});

runDpopTokenStorageContractTests<{ client: TestClient; user: TestUser }>({
  describeName: "MemoryTokenStore satisfies the DPoP token storage contract",
  makeServices: () => {
    const userService = new MemoryUserService<TestUser>();
    const clientService = new MemoryClientService<{
      client: TestClient;
      user: TestUser;
    }>({
      userService,
    });
    const tokenService = new MemoryTokenStore<{
      client: TestClient;
      user: TestUser;
    }>({
      clientService,
      userService,
    });
    return { userService, clientService, tokenService };
  },
  addUser: (svc, user, pw) =>
    (svc as MemoryUserService<TestUser>).add(user, pw),
  addClient: (svc, client) =>
    (svc as MemoryClientService<{ client: TestClient; user: TestUser }>).add(
      client,
    ),
});

runTokenStoreContractTests<{ client: TestClient; user: TestUser }>({
  describeName: "MemoryTokenStore satisfies TokenStore contract",
  supportedRefreshResource: "https://api.example.com/inventory",
  makeServices: () => {
    const userService = new MemoryUserService<TestUser>();
    const clientService = new MemoryClientService<{
      client: TestClient;
      user: TestUser;
    }>({
      userService,
    });
    const tokenService = new MemoryTokenStore<{
      client: TestClient;
      user: TestUser;
    }>({
      clientService,
      userService,
    });
    return { userService, clientService, tokenService };
  },
  addUser: (svc, user, pw) =>
    (svc as MemoryUserService<TestUser>).add(user, pw),
  addClient: (svc, client, secret, ownerUserId) =>
    (svc as MemoryClientService<{ client: TestClient; user: TestUser }>).add(
      client,
      secret,
      ownerUserId,
    ),
});

const tokenStoreClock = new ManualClock(Date.UTC(2040, 0, 1));
runTokenStoreContractTests<{ client: TestClient; user: TestUser }>({
  describeName:
    "MemoryTokenStore on a manual clock satisfies the contract built from that clock",
  supportedRefreshResource: "https://api.example.com/inventory",
  clock: tokenStoreClock,
  advance: (ms) => tokenStoreClock.advance(ms),
  makeServices: () => {
    const userService = new MemoryUserService<TestUser>();
    const clientService = new MemoryClientService<{
      client: TestClient;
      user: TestUser;
    }>({
      userService,
    });
    const tokenService = new MemoryTokenStore<{
      client: TestClient;
      user: TestUser;
    }>({
      clientService,
      userService,
      clock: tokenStoreClock,
    });
    return { userService, clientService, tokenService };
  },
  addUser: (svc, user, pw) =>
    (svc as MemoryUserService<TestUser>).add(user, pw),
  addClient: (svc, client, secret, ownerUserId) =>
    (svc as MemoryClientService<{ client: TestClient; user: TestUser }>).add(
      client,
      secret,
      ownerUserId,
    ),
});

runTokenPolicyContractTests<{ client: TestClient; user: TestUser }>({
  describeName: "defaultTokenPolicy satisfies TokenPolicy contract",
  makePolicy: () => defaultTokenPolicy({ refreshTokenMaxLifetime: 30 * 86400 }),
});

runTokenGeneratorContractTests<{ client: TestClient; user: TestUser }>({
  describeName: "opaqueTokenGenerator satisfies TokenGenerator contract",
  makeGenerator: () => opaqueTokenGenerator(),
});

runTokenGeneratorContractTests<{ client: TestClient; user: TestUser }>({
  describeName: "jwtTokenGenerator satisfies TokenGenerator contract",
  makeGenerator: async () =>
    jwtTokenGenerator({
      signingKeys: new StaticSigningKeyProvider([await generateSigningKey()]),
      issuer: "https://as.example.com",
    }),
});

runTokenRotationContractTests<{ client: TestClient; user: TestUser }>({
  describeName: "MemoryTokenStore satisfies the rotate contract",
  rotateAwaitsBarrier: false,
  openHandle: (services) => services,
  makeServices: () => {
    const userService = new MemoryUserService<TestUser>();
    const clientService = new MemoryClientService<{
      client: TestClient;
      user: TestUser;
    }>({
      userService,
    });
    const tokenService = new MemoryTokenStore<{
      client: TestClient;
      user: TestUser;
    }>({
      clientService,
      userService,
    });
    return { userService, clientService, tokenService };
  },
  addUser: (svc, user, pw) =>
    (svc as MemoryUserService<TestUser>).add(user, pw),
  addClient: (svc, client) =>
    (svc as MemoryClientService<{ client: TestClient; user: TestUser }>).add(
      client,
    ),
});

runCodeExchangeContractTests<{ client: TestClient; user: TestUser }>({
  describeName:
    "MemoryTokenStore paired with its code store satisfies the exchangeCode contract",
  supportedResource: "https://api.example.com/inventory",
  exchangeAwaitsBarrier: false,
  openHandle: (services) => services,
  makeServices: () => {
    const userService = new MemoryUserService<TestUser>();
    const clientService = new MemoryClientService<{
      client: TestClient;
      user: TestUser;
    }>({
      userService,
    });
    const authorizationCodeService = new MemoryAuthorizationCodeService<{
      client: TestClient;
      user: TestUser;
    }>({ clientService, userService });
    const tokenService = new MemoryTokenStore<{
      client: TestClient;
      user: TestUser;
    }>({
      clientService,
      userService,
      authorizationCodeService,
    });
    return {
      userService,
      clientService,
      authorizationCodeService,
      tokenService,
    };
  },
  addUser: (svc, user, pw) =>
    (svc as MemoryUserService<TestUser>).add(user, pw),
  addClient: (svc, client) =>
    (svc as MemoryClientService<{ client: TestClient; user: TestUser }>).add(
      client,
    ),
});

runAuthorizationCodeServiceContractTests<{
  client: TestClient;
  user: TestUser;
}>({
  describeName:
    "MemoryAuthorizationCodeService satisfies AuthorizationCodeService contract",
  supportedResource: "https://api.example.com/inventory",
  supportsActor: true,
  makeServices: () => {
    const userService = new MemoryUserService<TestUser>();
    const clientService = new MemoryClientService<{
      client: TestClient;
      user: TestUser;
    }>({
      userService,
    });
    const authorizationCodeService = new MemoryAuthorizationCodeService<{
      client: TestClient;
      user: TestUser;
    }>({ clientService, userService });
    return { userService, clientService, authorizationCodeService };
  },
  addUser: (svc, user, pw) =>
    (svc as MemoryUserService<TestUser>).add(user, pw),
  addClient: (svc, client, secret, ownerUserId) =>
    (svc as MemoryClientService<{ client: TestClient; user: TestUser }>).add(
      client,
      secret,
      ownerUserId,
    ),
});

runDeviceAuthorizationServiceContractTests<{
  client: TestClient;
  user: TestUser;
}>({
  describeName:
    "MemoryDeviceAuthorizationService satisfies DeviceAuthorizationService contract",
  makeServices: () => {
    const userService = new MemoryUserService<TestUser>();
    const clientService = new MemoryClientService<{
      client: TestClient;
      user: TestUser;
    }>({
      userService,
    });
    const deviceAuthorizationService = new MemoryDeviceAuthorizationService<{
      client: TestClient;
      user: TestUser;
    }>({ clientService, userService });
    return { userService, clientService, deviceAuthorizationService };
  },
  addUser: (svc, user, pw) =>
    (svc as MemoryUserService<TestUser>).add(user, pw),
  addClient: (svc, client, secret, ownerUserId) =>
    (svc as MemoryClientService<{ client: TestClient; user: TestUser }>).add(
      client,
      secret,
      ownerUserId,
    ),
});

const ISSUER = "https://auth.example.com";
const AUDIENCE = "https://api.example.com";

runTokenReaderContractTests<{ client: TestClient; user: TestUser }>({
  describeName: "IntrospectionTokenReader satisfies TokenReader contract",
  setup: () => ({
    reader: new IntrospectionTokenReader<{
      client: TestClient;
      user: TestUser;
    }>({
      introspectionEndpoint: `${ISSUER}/introspect`,
      clientId: "api",
      clientSecret: "api-secret",
      getClient: (data) => ({ id: String(data.client_id) }),
      getUser: (data) =>
        data.sub ? { id: data.sub, username: "user-1" } : undefined,
      fetch: (_url, init) => {
        const token = new URLSearchParams(String(init?.body)).get("token");
        return Promise.resolve(
          Response.json(
            token === "valid-token"
              ? {
                  active: true,
                  token_type: "Bearer",
                  client_id: "my-client",
                  sub: "u1",
                  scope: "read write",
                  exp: Math.floor(Date.now() / 1000) + 3600,
                }
              : { active: false },
          ),
        );
      },
    }),
    validAccessToken: "valid-token",
    expected: { clientId: "my-client", userId: "u1", scope: "read write" },
    invalidAccessTokens: ["unknown-token"],
  }),
});

runTokenReaderContractTests<{ client: TestClient; user: TestUser }>({
  describeName: "JwksTokenReader satisfies TokenReader contract",
  setup: async () => {
    const key = await generateSigningKey();
    const now = Math.floor(Date.now() / 1000);
    const claims = {
      iss: ISSUER,
      sub: "u1",
      client_id: "my-client",
      aud: AUDIENCE,
      iat: now,
      exp: now + 3600,
      jti: crypto.randomUUID(),
      scope: "read write",
    };
    return {
      reader: new JwksTokenReader<{ client: TestClient; user: TestUser }>({
        issuer: ISSUER,
        audience: AUDIENCE,
        jwksUri: `${ISSUER}/jwks`,
        getClient: (c) => ({ id: String(c.client_id) }),
        getUser: (c) => (c.sub ? { id: c.sub, username: "user-1" } : undefined),
        fetch: () => Promise.resolve(Response.json({ keys: [key.publicJwk] })),
      }),
      validAccessToken: await signJwt(key, claims, { typ: "at+jwt" }),
      expected: { clientId: "my-client", userId: "u1", scope: "read write" },
      invalidAccessTokens: [
        "not-a-jwt",
        await signJwt(
          key,
          { ...claims, iss: "https://evil.example.com" },
          {
            typ: "at+jwt",
          },
        ),
        await signJwt(key, { ...claims, exp: now - 3600 }, { typ: "at+jwt" }),
      ],
    };
  },
});

runAuthRequestStorageContractTests({
  describeName:
    "MemoryAuthRequestStorage satisfies AuthRequestStorage contract",
  makeStore: () => new MemoryAuthRequestStorage(),
});

runAuthRequestStorageContractTests({
  describeName:
    "a store reached through independent handles satisfies AuthRequestStorage contract",
  ...handleBackedStorage(),
});

function memoryStorage(): Storage {
  const backing = new Map<string, string>();
  return {
    get length() {
      return backing.size;
    },
    getItem: (key) => backing.get(key) ?? null,
    setItem: (key, value) => {
      backing.set(key, String(value));
    },
    removeItem: (key) => {
      backing.delete(key);
    },
    clear: () => backing.clear(),
    key: (index) => [...backing.keys()][index] ?? null,
  };
}

vi.stubGlobal("sessionStorage", memoryStorage());

runAuthRequestStorageContractTests({
  describeName:
    "SessionStorageAuthRequestStorage satisfies AuthRequestStorage contract",
  makeStore: () =>
    new SessionStorageAuthRequestStorage({
      keyPrefix: `contract:${crypto.randomUUID()}:`,
    }),
});

class SharedAuthRequestStorage implements AuthRequestStorage {
  static readonly TTL_MS = 10 * 60_000;
  readonly #records = new Map<string, AuthRequestRecord>();
  get(state: string): AuthRequestRecord | null {
    return this.#records.get(state) ?? null;
  }
  set(state: string, value: AuthRequestRecord): void {
    this.#records.set(state, value);
  }
  take(state: string): AuthRequestRecord | null {
    const record = this.#records.get(state) ?? null;
    this.#records.delete(state);
    return record;
  }
  delete(state: string): void {
    this.#records.delete(state);
  }
  clear(): void {
    const cutoff = Date.now() - SharedAuthRequestStorage.TTL_MS;
    for (const [state, record] of this.#records) {
      if (record.createdAt < cutoff) this.#records.delete(state);
    }
  }
}

runAuthRequestStorageContractTests({
  describeName:
    "A store shared between users, whose clear() removes only expired records, satisfies AuthRequestStorage contract",
  makeStore: () => new SharedAuthRequestStorage(),
  clear: "scoped",
});

runMfaStoreContractTests({
  describeName: "MemoryMfaStore satisfies MfaStore contract",
  makeStore: () => new MemoryMfaStore(),
});

runTokenFlowStoreContractTests({
  describeName: "MemoryTokenFlowStore satisfies TokenFlowStore contract",
  makeStore: () => new MemoryTokenFlowStore(),
});

runOtpStoreContractTests({
  describeName: "MemoryOtpStore satisfies OtpStore contract",
  makeStore: () => new MemoryOtpStore(),
});

runOtpStoreContractTests({
  describeName:
    "A store keeping one code per (email, purpose) satisfies OtpStore contract with oneActiveCode",
  makeStore: () => new OneCodeOtpStore(),
  oneActiveCode: true,
});

runRateLimitStoreContractTests({
  describeName: "MemoryRateLimitStore satisfies RateLimitStore contract",
  makeStore: () => new MemoryRateLimitStore(),
});

runLockoutStoreContractTests({
  describeName: "MemoryLockoutStore satisfies LockoutStore contract",
  makeStore: () => new MemoryLockoutStore(),
});

runTenantContractTests({
  describeName: "createFakeTenant satisfies the Udibo Identity tenant contract",
  setup: async () => {
    const client = { id: "contract-app", secret: "contract-secret" };
    const redirectUri = "http://app.localhost/callback";
    const server = await serve((request) => tenant.fetch(request));
    const tenant = await createFakeTenant({ issuer: server.origin });
    await tenant.addClient({ ...client, redirectUris: [redirectUri] });
    let signedIn: string | null = null;
    let browserCookie: string | null = null;
    return {
      issuer: tenant.issuer,
      client,
      addUser: async (permissions, profile = {}) => {
        const id = crypto.randomUUID();
        await tenant.addUser({
          id,
          username: id,
          permissions,
          email: profile.email,
          emailVerified: profile.emailVerified ?? true,
          hasPassword: profile.password ?? true,
        });
        return id;
      },
      linkAccount: (userId, account) =>
        Promise.resolve(tenant.linkAccount(userId, account)),
      addOrganization: () => {
        const id = crypto.randomUUID();
        tenant.addOrganization({ id, slug: `org-${id}` });
        return Promise.resolve(id);
      },
      addMember: (organizationId, userId, permissions) => {
        tenant.addMember(organizationId, userId, {
          roles: ["member"],
          permissions,
        });
        return Promise.resolve();
      },
      removeMember: (organizationId, userId) => {
        tenant.removeMember(organizationId, userId);
        return Promise.resolve();
      },
      addRole: (permissions) =>
        Promise.resolve(
          tenant.defineOrganizationRole({
            slug: `contract-${crypto.randomUUID()}`,
            permissions,
          }),
        ),
      deregisterPermission: (key) => {
        tenant.deregisterPermission(key);
        return Promise.resolve();
      },
      grant: (grant) => {
        tenant.registerResourceType(grant.resource.type);
        tenant.grant(grant);
        return Promise.resolve();
      },
      addMachineClient: async ({
        scopes,
        permissions,
        confidential = true,
      }) => {
        const id = `contract-machine-${crypto.randomUUID().slice(0, 8)}`;
        const secret = confidential ? crypto.randomUUID() : undefined;
        await tenant.addClient({
          id,
          secret,
          grants: ["client_credentials"],
          scopes,
          machinePermissions: permissions,
        });
        return { id, secret };
      },
      signIn: async (userId, organizationId, options = {}) => {
        if (!options.sameBrowser) {
          tenant.signInAs(userId, { organizationId });
          signedIn = userId;
          browserCookie = null;
        } else if (signedIn !== userId) {
          throw new Error("sameBrowser continues only the latest sign-in");
        }
        const verifier = generateCodeVerifier();
        const authorize = new URL("/api/oauth2/authorize", tenant.issuer);
        authorize.search = new URLSearchParams({
          response_type: "code",
          client_id: client.id,
          redirect_uri: redirectUri,
          scope: "openid offline_access",
          state: "contract",
          code_challenge: await generateCodeChallenge(verifier),
          code_challenge_method: "S256",
          ...(options.sameBrowser && organizationId
            ? { organization: organizationId }
            : {}),
        }).toString();
        const redirect = await fetch(authorize, {
          redirect: "manual",
          headers: browserCookie ? { cookie: browserCookie } : {},
        });
        await redirect.body?.cancel();
        browserCookie =
          redirect.headers.get("set-cookie")?.split(";")[0] ?? browserCookie;
        const code = new URL(
          redirect.headers.get("location")!,
        ).searchParams.get("code")!;
        const response = await fetch(
          new URL("/api/oauth2/token", tenant.issuer),
          {
            method: "POST",
            headers: {
              authorization: encodeBasicAuth(client.id, client.secret),
            },
            body: new URLSearchParams({
              grant_type: "authorization_code",
              code,
              redirect_uri: redirectUri,
              code_verifier: verifier,
            }),
          },
        );
        return await response.json();
      },
      cleanup: () => server.shutdown(),
    };
  },
});

runPasskeyStoreContractTests({
  describeName: "MemoryPasskeyStore satisfies PasskeyStore contract",
  makeStore: () => new MemoryPasskeyStore(),
});

runPasskeyChallengeStoreContractTests({
  describeName:
    "MemoryPasskeyChallengeStore satisfies PasskeyChallengeStore contract",
  makeStore: () => new MemoryPasskeyChallengeStore(),
});
