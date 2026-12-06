import { describe, expect, expectTypeOf, it } from "vitest";
import { ExpressAuthorizationServer } from "../adapters/express/authorization-server.ts";
import { HonoAuthorizationServer } from "../adapters/hono/authorization-server.ts";
import type { Client } from "../models/client.ts";
import {
  MemoryAuthorizationCodeService,
  MemoryClientService,
  MemoryTokenStore,
  MemoryUserService,
} from "../testing/services.ts";
import {
  AuthorizationServer,
  type AuthorizationServerContext,
  type AuthorizationServerGrants,
  type AuthorizationServerOptions,
} from "./authorization-server.ts";
import { AuthorizationCodeGrant } from "./grants/authorization-code.ts";
import type { Grant } from "./grants/grant.ts";
import { ResourceServer } from "./resource-server.ts";
import { RefreshTokenGrant } from "./grants/refresh-token.ts";
import { defaultTokenPolicy, opaqueTokenGenerator } from "./services/token.ts";

interface AppUser {
  id: string;
  username: string;
  plan: "free" | "pro";
}

interface AppClient extends Client {
  tenant: string;
}

interface OtherUser {
  id: string;
  email: string;
}

function appServices() {
  const userService = new MemoryUserService<AppUser>();
  const clientService = new MemoryClientService<{
    client: AppClient;
    user: AppUser;
  }>({
    userService,
  });
  const authorizationCodeService = new MemoryAuthorizationCodeService<{
    client: AppClient;
    user: AppUser;
  }>({ clientService, userService });
  return {
    clientService,
    tokenService: new MemoryTokenStore<{ client: AppClient; user: AppUser }>({
      clientService,
      userService,
      authorizationCodeService,
    }),
    tokenPolicy: defaultTokenPolicy<{ client: AppClient; user: AppUser }>(),
    tokenGenerator: opaqueTokenGenerator<{
      client: AppClient;
      user: AppUser;
    }>(),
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
      AuthorizationServer<{ client: AppClient; user: AppUser }, typeof services>
    >();
    expectTypeOf(server.grants.authorizationCode).toEqualTypeOf<
      AuthorizationCodeGrant<{ client: AppClient; user: AppUser }> | undefined
    >();
    expect(server.grants.refreshToken).toBeInstanceOf(RefreshTokenGrant);
  });

  it("takes the client and user types from services given directly", () => {
    const services = appServices();
    const server = new AuthorizationServer({
      services,
      issuer,
      grants: {
        authorizationCode: new AuthorizationCodeGrant(),
        refreshToken: new RefreshTokenGrant(),
      },
      userClaims: (user) => ({ plan: user.plan }),
    });
    expectTypeOf(server).toEqualTypeOf<
      AuthorizationServer<{ client: AppClient; user: AppUser }, typeof services>
    >();
  });

  it("fails to compile a grant whose services the services option lacks", () => {
    const services = withoutCodeService();
    expect(
      () =>
        new AuthorizationServer({
          services,
          issuer,
          grants: {
            // @ts-expect-error services has no authorizationCodeService
            authorizationCode: new AuthorizationCodeGrant(),
          },
        }),
    ).toThrow(
      new TypeError(
        "the authorization_code grant needs authorizationCodeService, " +
          "which the services do not provide",
      ),
    );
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
      AuthorizationCodeGrant<{ client: AppClient; user: AppUser }> | undefined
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
      AuthorizationCodeGrant<{ client: AppClient; user: AppUser }> | undefined
    >();
    expectTypeOf(express.grants.authorizationCode).toEqualTypeOf<
      AuthorizationCodeGrant<{ client: AppClient; user: AppUser }> | undefined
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
        authorizationCode: new AuthorizationCodeGrant<{
          client: AppClient;
          user: OtherUser;
        }>(),
      },
    });
  });

  it("keeps the slot check when the grants are typed with the services", () => {
    const services = withoutCodeService();
    const grants: AuthorizationServerGrants<
      { client: AppClient; user: AppUser },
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
    const server = new AuthorizationServer<{
      client: AppClient;
      user: AppUser;
    }>({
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
    const core: AuthorizationServer<{ client: AppClient; user: AppUser }> =
      new AuthorizationServer(options);
    const hono: HonoAuthorizationServer<{ client: AppClient; user: AppUser }> =
      new HonoAuthorizationServer(options);
    const express: ExpressAuthorizationServer<{
      client: AppClient;
      user: AppUser;
    }> = new ExpressAuthorizationServer(options);
    const typedOptions: AuthorizationServerOptions<{
      client: AppClient;
      user: AppUser;
    }> = options;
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
      // @ts-expect-error the token store is typed for other clients and users
      resolve: () => ({
        services: {
          ...services,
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

  it("keeps the check with typeof services as the third type argument", () => {
    const services = withoutCodeService();
    new AuthorizationServer<
      { client: AppClient; user: AppUser },
      typeof services
    >({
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
      resolve: (): AuthorizationServerContext<{
        client: AppClient;
        user: AppUser;
      }> => ({
        services,
        issuer,
      }),
      grants: { authorizationCode: new AuthorizationCodeGrant() },
    });
    expect(server.grants.authorizationCode).toBeInstanceOf(
      AuthorizationCodeGrant,
    );
  });

  it("accepts extra grants and subclasses of a slot's grant", () => {
    const services = appServices();
    class LoggingCodeGrant extends AuthorizationCodeGrant<{
      client: AppClient;
      user: AppUser;
    }> {}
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

  describe("services typed for other clients or users", () => {
    interface OtherUser {
      id: string;
      username: string;
      email: string;
    }

    it("fails to compile a token policy typed for another user beside a grant that uses it", () => {
      const services = appServices();
      new AuthorizationServer({
        resolve: () => ({
          services: {
            ...services,
            tokenPolicy: defaultTokenPolicy<{
              client: AppClient;
              user: OtherUser;
            }>(),
          },
          issuer,
        }),
        grants: {
          // @ts-expect-error the token policy is typed for another user
          authorizationCode: new AuthorizationCodeGrant(),
        },
      });
    });

    it("fails to compile a token generator typed for another user beside a grant that uses it", () => {
      const services = appServices();
      new AuthorizationServer({
        resolve: () => ({
          services: {
            ...services,
            tokenGenerator: opaqueTokenGenerator<{
              client: AppClient;
              user: OtherUser;
            }>(),
          },
          issuer,
        }),
        grants: {
          // @ts-expect-error the token generator is typed for another user
          authorizationCode: new AuthorizationCodeGrant(),
        },
      });
    });

    it("known limit: compiles a token policy typed for another user when no grant uses it", () => {
      const services = appServices();
      const server = new AuthorizationServer({
        resolve: () => ({
          services: {
            ...services,
            tokenPolicy: defaultTokenPolicy<{
              client: AppClient;
              user: OtherUser;
            }>(),
          },
          issuer,
        }),
        grants: {},
      });
      expectTypeOf(server).toEqualTypeOf<
        AuthorizationServer<
          { client: AppClient; user: AppUser },
          ServicesOf<typeof server>
        >
      >();
    });

    it("fails to compile an extra grant whose services are typed for another user", () => {
      const services = appServices();
      const otherPolicy = defaultTokenPolicy<{
        client: AppClient;
        user: OtherUser;
      }>();
      const extra: Grant<
        { client: AppClient; user: AppUser },
        {
          clientService: typeof services.clientService;
          tokenPolicy: typeof otherPolicy;
        }
      > = {
        grantType: "urn:example:grant-type:custom",
        issuesIdToken: false,
        authenticateClient: () => Promise.reject<never>(new Error("unused")),
        token: () => Promise.reject<never>(new Error("unused")),
      };
      new AuthorizationServer({
        resolve: () => ({ services, issuer }),
        grants: {
          // @ts-expect-error the extra grant's token policy is typed for another user
          extra: [extra],
        },
      });
    });

    it("fails to compile an extra grant needing a service resolve does not return", () => {
      const services = withoutCodeService();
      const extra: Grant<
        { client: AppClient; user: AppUser },
        ReturnType<typeof appServices>
      > = {
        grantType: "urn:example:grant-type:custom",
        issuesIdToken: false,
        authenticateClient: () => Promise.reject<never>(new Error("unused")),
        token: () => Promise.reject<never>(new Error("unused")),
      };
      new AuthorizationServer({
        resolve: () => ({ services, issuer }),
        grants: {
          // @ts-expect-error resolve returns no authorizationCodeService
          extra: [extra],
        },
      });
    });

    it("fails to compile a client service typed wider than the token store", () => {
      const { clientService: _, ...services } = appServices();
      new AuthorizationServer({
        // @ts-expect-error the token store is typed for AppClient and AppUser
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
    });

    it("fails to compile a client service that does not carry the token store's user type", () => {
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
      new AuthorizationServer({
        // @ts-expect-error the token store is typed for AppUser
        resolve: () => ({ services: { ...services, clientService }, issuer }),
        grants: {},
      });
    });

    it("compiles a client service class whose methods take the server's types", () => {
      const services = appServices();
      class AppClientService {
        get(_id: string): Promise<AppClient | undefined> {
          return Promise.resolve(undefined);
        }
        getAuthenticated(
          _id: string,
          _secret?: string,
        ): Promise<AppClient | undefined> {
          return Promise.resolve(undefined);
        }
        getUser(_client: AppClient): Promise<AppUser | undefined> {
          return Promise.resolve(undefined);
        }
      }
      const server = new AuthorizationServer({
        resolve: () => ({
          services: { ...services, clientService: new AppClientService() },
          issuer,
        }),
        grants: { authorizationCode: new AuthorizationCodeGrant() },
      });
      expectTypeOf(server).toEqualTypeOf<
        AuthorizationServer<
          { client: AppClient; user: AppUser },
          ServicesOf<typeof server>
        >
      >();
    });

    it("fails to compile per-tenant services typed for different clients", () => {
      interface PartnerClient extends Client {
        partner: string;
      }
      const userService = new MemoryUserService<AppUser>();
      const clientService = new MemoryClientService<{
        client: PartnerClient;
        user: AppUser;
      }>({
        userService,
      });
      const partner = {
        clientService,
        tokenService: new MemoryTokenStore<{
          client: PartnerClient;
          user: AppUser;
        }>({
          clientService,
          userService,
        }),
        tokenPolicy: defaultTokenPolicy<{
          client: PartnerClient;
          user: AppUser;
        }>(),
        tokenGenerator: opaqueTokenGenerator<{
          client: PartnerClient;
          user: AppUser;
        }>(),
      };
      const services = appServices();
      new AuthorizationServer({
        // @ts-expect-error type per-tenant services for their common client supertype
        resolve: (request) => ({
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
  // oxlint-disable-next-line typescript/no-explicit-any
  T extends AuthorizationServer<any, infer X> ? X : never;

describe("ResourceServer type inference", () => {
  it("takes the client and user types from services given directly", () => {
    const { tokenService } = appServices();
    const server = new ResourceServer({ services: { tokenService } });
    expectTypeOf(server).toEqualTypeOf<
      ResourceServer<{ client: AppClient; user: AppUser }>
    >();
  });

  it("takes the client and user types from the services resolve returns", () => {
    const { tokenService } = appServices();
    const server = new ResourceServer({
      resolve: () => ({ services: { tokenService } }),
    });
    expectTypeOf(server).toEqualTypeOf<
      ResourceServer<{ client: AppClient; user: AppUser }>
    >();
  });
});
