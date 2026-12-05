import { describe, expect, expectTypeOf, it } from "vitest";
import { ExpressAuthorizationServer } from "../adapters/express/authorization-server.ts";
import { HonoAuthorizationServer } from "../adapters/hono/authorization-server.ts";
import type { ClientInterface } from "../models/client.ts";
import type { UserInterface } from "../models/user.ts";
import { BasicScope } from "../models/scope.ts";
import {
  MemoryAuthorizationCodeService,
  MemoryClientService,
  MemoryTokenStore,
  MemoryUserService,
  type MemoryUserShape,
} from "../testing/services.ts";
import {
  AuthorizationServer,
  type AuthorizationServerContext,
  type AuthorizationServerGrants,
  type AuthorizationServerOptions,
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

  it("stays assignable to servers and options typed with written-out type arguments", () => {
    const services = appServices();
    const options = {
      resolve: () => ({ services, issuer }),
      grants: { authorizationCode: new AuthorizationCodeGrant() },
    };
    const core: AuthorizationServer<AppClient, AppUser> =
      new AuthorizationServer(options);
    const hono: HonoAuthorizationServer<AppClient, AppUser> =
      new HonoAuthorizationServer(options);
    const express: ExpressAuthorizationServer<AppClient, AppUser> =
      new ExpressAuthorizationServer(options);
    const typedOptions: AuthorizationServerOptions<
      AppClient,
      AppUser,
      BasicScope
    > = options;
    expect([core, hono, express].every(Boolean)).toBe(true);
    expect(typedOptions.grants.authorizationCode).toBeInstanceOf(
      AuthorizationCodeGrant,
    );
  });

  it("fails to compile at the service typed for another client or user", () => {
    const services = appServices();
    const looseUsers = new MemoryUserService();
    const looseTokens = new MemoryTokenStore({
      clientService: new MemoryClientService({ userService: looseUsers }),
      userService: looseUsers,
    });
    new AuthorizationServer({
      resolve: () => ({
        services: {
          ...services,
          // @ts-expect-error the token store is typed for other clients and users
          tokenService: looseTokens,
        },
        issuer,
      }),
      grants: {},
    });
    const looseCodes = new MemoryAuthorizationCodeService({
      clientService: new MemoryClientService({ userService: looseUsers }),
      userService: looseUsers,
    });
    new AuthorizationServer({
      resolve: () => ({
        services: { ...services, authorizationCodeService: looseCodes },
        issuer,
      }),
      grants: {
        // @ts-expect-error the code service is typed for other clients and users
        authorizationCode: new AuthorizationCodeGrant(),
      },
    });
  });

  it("takes the scope type from the token store", () => {
    class AppScope extends BasicScope {
      readonly app = true;
    }
    const userService = new MemoryUserService<AppUser>();
    const clientService = new MemoryClientService<AppClient, AppUser>({
      userService,
    });
    const server = new AuthorizationServer({
      resolve: () => ({
        services: {
          clientService,
          tokenService: new MemoryTokenStore<AppClient, AppUser, AppScope>({
            clientService,
            userService,
          }),
          tokenPolicy: defaultTokenPolicy<AppClient, AppUser, AppScope>(),
          tokenGenerator: opaqueTokenGenerator<AppClient, AppUser, AppScope>(),
        },
        issuer,
      }),
      grants: {},
    });
    expectTypeOf(server).toEqualTypeOf<
      AuthorizationServer<
        AppClient,
        AppUser,
        AppScope,
        ServicesOf<typeof server>
      >
    >();
  });

  it("fails to compile when one branch of resolve lacks a service", () => {
    const full = appServices();
    const partial = withoutCodeService();
    new AuthorizationServer({
      resolve: (request) => ({
        services: request.url.startsWith("https://a.") ? full : partial,
        issuer,
      }),
      grants: {
        // @ts-expect-error one tenant's services have no authorizationCodeService
        authorizationCode: new AuthorizationCodeGrant(),
      },
    });
  });

  it("fails to compile when a service the grant needs is optional", () => {
    const services: ReturnType<typeof withoutCodeService> & {
      authorizationCodeService?: ReturnType<
        typeof appServices
      >["authorizationCodeService"];
    } = appServices();
    new AuthorizationServer({
      resolve: () => ({ services, issuer }),
      grants: {
        // @ts-expect-error authorizationCodeService may be missing
        authorizationCode: new AuthorizationCodeGrant(),
      },
    });
  });

  it("fails to compile a grant built beforehand whose services resolve lacks", () => {
    const services = withoutCodeService();
    const authorizationCode = new AuthorizationCodeGrant();
    new AuthorizationServer({
      resolve: () => ({ services, issuer }),
      grants: {
        // @ts-expect-error resolve returns no authorizationCodeService
        authorizationCode,
      },
    });
  });

  it("keeps the check with typeof services as the fourth type argument", () => {
    const services = withoutCodeService();
    new AuthorizationServer<AppClient, AppUser, BasicScope, typeof services>({
      resolve: () => ({ services, issuer }),
      grants: {
        // @ts-expect-error resolve returns no authorizationCodeService
        authorizationCode: new AuthorizationCodeGrant(),
      },
    });
  });

  it("skips the compile-time check when resolve is annotated with the context type", () => {
    const services = withoutCodeService();
    const server = new AuthorizationServer({
      resolve: (): AuthorizationServerContext<
        AppClient,
        AppUser,
        BasicScope
      > => ({ services, issuer }),
      grants: { authorizationCode: new AuthorizationCodeGrant() },
    });
    expect(server.grants.authorizationCode).toBeInstanceOf(
      AuthorizationCodeGrant,
    );
  });

  it("accepts extra grants and subclasses of a slot's grant", () => {
    const services = appServices();
    class LoggingCodeGrant extends AuthorizationCodeGrant<AppClient, AppUser> {}
    const server = new AuthorizationServer({
      resolve: () => ({ services, issuer }),
      grants: {
        authorizationCode: new LoggingCodeGrant(),
        extra: [
          {
            grantType: "urn:example:grant-type:custom",
            issuesIdToken: false,
            authenticateClient: () =>
              Promise.reject<never>(new Error("unused")),
            token: () => Promise.reject<never>(new Error("unused")),
          },
        ],
      },
    });
    expect(server.grants.extra).toHaveLength(1);
  });

  describe("known limits the compiler does not catch", () => {
    interface OtherUser {
      id: string;
      username: string;
      email: string;
    }

    it("known limit: compiles a token policy or generator typed for another user", () => {
      const services = appServices();
      const server = new AuthorizationServer({
        resolve: () => ({
          services: {
            ...services,
            tokenPolicy: defaultTokenPolicy<AppClient, OtherUser>(),
            tokenGenerator: opaqueTokenGenerator<AppClient, OtherUser>(),
          },
          issuer,
        }),
        grants: {},
      });
      expectTypeOf(server).toEqualTypeOf<
        AuthorizationServer<
          AppClient,
          AppUser,
          BasicScope,
          ServicesOf<typeof server>
        >
      >();
    });

    it("known limit: a client service typed wider than the others widens the whole server", () => {
      const { clientService: _, ...services } = appServices();
      const server = new AuthorizationServer({
        resolve: () => ({
          services: {
            ...services,
            clientService: new MemoryClientService({
              userService: new MemoryUserService(),
            }),
          },
          issuer,
        }),
        grants: {},
      });
      expectTypeOf(server).toEqualTypeOf<
        AuthorizationServer<
          ClientInterface,
          MemoryUserShape,
          BasicScope,
          ServicesOf<typeof server>
        >
      >();
    });

    it("known limit: a client service that does not carry the user type leaves User at UserInterface", () => {
      const services = appServices();
      const clientService = {
        get: (_id: string): Promise<AppClient | undefined> =>
          Promise.resolve(undefined),
        getAuthenticated: (
          _id: string,
          _secret?: string,
        ): Promise<AppClient | undefined> => Promise.resolve(undefined),
        getUser: (_client: AppClient) => Promise.resolve(undefined),
      };
      const server = new AuthorizationServer({
        resolve: () => ({ services: { ...services, clientService }, issuer }),
        grants: {},
      });
      expectTypeOf(server).toEqualTypeOf<
        AuthorizationServer<
          AppClient,
          UserInterface,
          BasicScope,
          ServicesOf<typeof server>
        >
      >();
    });

    it("fails to compile per-tenant services typed for different clients", () => {
      interface PartnerClient extends ClientInterface {
        partner: string;
      }
      const userService = new MemoryUserService<AppUser>();
      const clientService = new MemoryClientService<PartnerClient, AppUser>({
        userService,
      });
      const partner = {
        clientService,
        tokenService: new MemoryTokenStore<PartnerClient, AppUser>({
          clientService,
          userService,
        }),
        tokenPolicy: defaultTokenPolicy<PartnerClient, AppUser>(),
        tokenGenerator: opaqueTokenGenerator<PartnerClient, AppUser>(),
      };
      const services = appServices();
      new AuthorizationServer({
        resolve: (request) => ({
          // @ts-expect-error type per-tenant services for their common client supertype
          services: request.url.startsWith("https://partner.")
            ? partner
            : services,
          issuer,
        }),
        grants: {},
      });
    });
  });
});

type ServicesOf<T> =
  T extends AuthorizationServer<infer _C, infer _U, infer _S, infer X>
    ? X
    : never;
