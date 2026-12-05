import { describe, expect, expectTypeOf, it } from "vitest";
import { ExpressAuthorizationServer } from "../adapters/express/authorization-server.ts";
import { HonoAuthorizationServer } from "../adapters/hono/authorization-server.ts";
import type { ClientInterface } from "../models/client.ts";
import type { BasicScope } from "../models/scope.ts";
import {
  MemoryAuthorizationCodeService,
  MemoryClientService,
  MemoryTokenStore,
  MemoryUserService,
} from "../testing/services.ts";
import {
  AuthorizationServer,
  type AuthorizationServerGrants,
} from "./authorization-server.ts";
import { AuthorizationCodeGrant } from "./grants/authorization-code.ts";
import { RefreshTokenGrant } from "./grants/refresh-token.ts";
import { defaultTokenPolicy, opaqueTokenGenerator } from "./services/token.ts";

interface AppUser {
  id: string;
  username: string;
  plan: "free" | "pro";
}

interface AppClient extends ClientInterface {
  tenant: string;
}

interface OtherUser {
  id: string;
  email: string;
}

function appServices() {
  const userService = new MemoryUserService<AppUser>();
  const clientService = new MemoryClientService<AppClient, AppUser>({
    userService,
  });
  const authorizationCodeService = new MemoryAuthorizationCodeService<
    AppClient,
    AppUser
  >({ clientService, userService });
  return {
    clientService,
    tokenService: new MemoryTokenStore<AppClient, AppUser>({
      clientService,
      userService,
      authorizationCodeService,
    }),
    tokenPolicy: defaultTokenPolicy<AppClient, AppUser>(),
    tokenGenerator: opaqueTokenGenerator<AppClient, AppUser>(),
    authorizationCodeService,
  };
}

function withoutCodeService() {
  const { authorizationCodeService: _, ...services } = appServices();
  return services;
}

const issuer = "https://auth.example.com";

describe("AuthorizationServer type inference", () => {
  it("takes the client and user types from the services resolve returns", () => {
    const services = appServices();
    const server = new AuthorizationServer({
      resolve: () => ({ services, issuer }),
      grants: {
        authorizationCode: new AuthorizationCodeGrant(),
        refreshToken: new RefreshTokenGrant(),
      },
    });
    expectTypeOf(server).toEqualTypeOf<
      AuthorizationServer<AppClient, AppUser, BasicScope, typeof services>
    >();
    expectTypeOf(server.grants.authorizationCode).toEqualTypeOf<
      AuthorizationCodeGrant<AppClient, AppUser, BasicScope> | undefined
    >();
    expect(server.grants.refreshToken).toBeInstanceOf(RefreshTokenGrant);
  });

  it("types a grant built before the server from the server's services", () => {
    const services = appServices();
    const authorizationCode = new AuthorizationCodeGrant({
      requirePKCE: false,
    });
    const server = new AuthorizationServer({
      resolve: () => ({ services, issuer }),
      grants: { authorizationCode },
    });
    expectTypeOf(server.grants.authorizationCode).toEqualTypeOf<
      AuthorizationCodeGrant<AppClient, AppUser, BasicScope> | undefined
    >();
    expect(server.grants.authorizationCode).toBe(authorizationCode);
  });

  it("infers through the Hono and Express adapters and an async resolve", () => {
    const services = appServices();
    const hono = new HonoAuthorizationServer({
      resolve: () => Promise.resolve({ services, issuer }),
      grants: { authorizationCode: new AuthorizationCodeGrant() },
      userClaims: (user) => ({ plan: user.plan }),
    });
    const express = new ExpressAuthorizationServer({
      resolve: () => Promise.resolve({ services, issuer }),
      grants: { authorizationCode: new AuthorizationCodeGrant() },
      userClaims: (user) => ({ plan: user.plan }),
    });
    expectTypeOf(hono.grants.authorizationCode).toEqualTypeOf<
      AuthorizationCodeGrant<AppClient, AppUser, BasicScope> | undefined
    >();
    expectTypeOf(express.grants.authorizationCode).toEqualTypeOf<
      AuthorizationCodeGrant<AppClient, AppUser, BasicScope> | undefined
    >();
  });

  it("fails to compile a grant whose services resolve does not return", () => {
    const services = withoutCodeService();
    expect(
      () =>
        new AuthorizationServer({
          resolve: () => ({ services, issuer }),
          grants: {
            // @ts-expect-error resolve returns no authorizationCodeService
            authorizationCode: new AuthorizationCodeGrant(),
          },
        }),
    ).not.toThrow();
    expect(
      () =>
        new HonoAuthorizationServer({
          resolve: () => Promise.resolve({ services, issuer }),
          grants: {
            // @ts-expect-error resolve returns no authorizationCodeService
            authorizationCode: new AuthorizationCodeGrant(),
          },
        }),
    ).not.toThrow();
  });

  it("fails to compile a grant typed for another user", () => {
    const services = appServices();
    new AuthorizationServer({
      resolve: () => ({ services, issuer }),
      grants: {
        // @ts-expect-error the grant's user type is not the services' user type
        authorizationCode: new AuthorizationCodeGrant<AppClient, OtherUser>(),
      },
    });
  });

  it("keeps the slot check when the grants are typed with the services", () => {
    const services = withoutCodeService();
    const grants: AuthorizationServerGrants<
      AppClient,
      AppUser,
      BasicScope,
      typeof services
    > = {
      refreshToken: new RefreshTokenGrant(),
      // @ts-expect-error resolve returns no authorizationCodeService
      authorizationCode: new AuthorizationCodeGrant(),
    };
    expect(grants.refreshToken).toBeInstanceOf(RefreshTokenGrant);
  });

  it("skips the compile-time check when the type arguments are written out", () => {
    const services = withoutCodeService();
    const server = new AuthorizationServer<AppClient, AppUser>({
      resolve: () => ({ services, issuer }),
      grants: { authorizationCode: new AuthorizationCodeGrant() },
    });
    expect(server.grants.authorizationCode).toBeInstanceOf(
      AuthorizationCodeGrant,
    );
  });
});
