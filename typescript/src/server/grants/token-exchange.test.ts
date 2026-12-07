import { Secret, SECRET_PLACEHOLDER } from "../../models/secret.ts";
import { describe, expect, it, vi } from "vitest";
import {
  InvalidClientError,
  InvalidGrantError,
  InvalidRequestError,
  InvalidScopeError,
  InvalidTargetError,
  ServerError,
} from "../../errors.ts";
import { Scope } from "../../models/scope.ts";
import type { Token } from "../../models/token.ts";
import {
  basicAuthHeader,
  exchangeToken,
  MemoryClientService,
  MemoryTokenStore,
  MemoryUserService,
  type TestClient,
  type TestUser,
  tokenRequest,
  withServices,
  servicesOf,
} from "../../testing/_test_fixtures.ts";
import { AuthorizationServer } from "../authorization-server.ts";
import { ResourceServer } from "../resource-server.ts";
import {
  jwtTokenGenerator,
  generateSigningKey,
  StaticSigningKeyProvider,
  verifyJwt,
} from "../signing-keys.ts";
import type {
  ResourcePolicy,
  TokenGenerator,
  TokenPolicy,
} from "../services/token.ts";
import { sha256Hash } from "../utils/hash.ts";
import {
  ACCESS_TOKEN_TYPE,
  TOKEN_EXCHANGE_GRANT_TYPE,
  type TokenExchangeEvent,
  TokenExchangeGrant,
  type TokenExchangeGrantOptions,
} from "./token-exchange.ts";
import { defaultTokenPolicy, opaqueTokenGenerator } from "../services/token.ts";

const tokenPolicy = defaultTokenPolicy<{
  client: TestClient;
  user: TestUser;
}>();
const tokenGenerator = opaqueTokenGenerator<{
  client: TestClient;
  user: TestUser;
}>();

const user: TestUser = { id: "user-1", username: "ada" };
const support: TestUser = { id: "support-1", username: "grace" };
const app: TestClient = { id: "app", confidential: true };
const agent: TestClient = {
  id: "agent",
  confidential: true,
  grants: [TOKEN_EXCHANGE_GRANT_TYPE],
};
const other: TestClient = { id: "other", confidential: true };

type Options = Omit<
  TokenExchangeGrantOptions<{ client: TestClient; user: TestUser }>,
  "resolve"
>;

type Overrides = Partial<
  Pick<TokenPolicy<{ client: TestClient; user: TestUser }>, "acceptedScope"> &
    ResourcePolicy<{ client: TestClient; user: TestUser }> &
    Pick<
      TokenGenerator<{ client: TestClient; user: TestUser }>,
      "generateAccessToken"
    >
>;

async function setup(options: Options = {}, overrides: Overrides = {}) {
  const userService = new MemoryUserService();
  const clientService = new MemoryClientService({ userService });
  const tokenService = new MemoryTokenStore<{
    client: TestClient;
    user: TestUser;
  }>({
    clientService,
    userService,
  });
  const { acceptedResource, acceptedScope, generateAccessToken } = overrides;
  const services = {
    tokenPolicy: acceptedScope
      ? { ...tokenPolicy, acceptedScope }
      : tokenPolicy,
    tokenGenerator: generateAccessToken
      ? { ...tokenGenerator, generateAccessToken }
      : tokenGenerator,
  };
  const claimsByToken = new Map<string, Record<string, unknown>>();
  const getToken = tokenService.getToken.bind(tokenService);
  tokenService.getToken = async (accessToken) => {
    const token = await getToken(accessToken);
    const claims = claimsByToken.get(accessToken);
    return token && claims ? { ...token, claims } : token;
  };
  await userService.add(user, "password");
  await userService.add(support, "password");
  await clientService.add(app, "app-secret");
  await clientService.add(agent, "agent-secret");
  await clientService.add(other, "other-secret");
  const grant = withServices(
    new TokenExchangeGrant<{ client: TestClient; user: TestUser }>({
      resourceIndicators: acceptedResource ? { acceptedResource } : undefined,
      ...options,
    }),
    { clientService, tokenService, ...services },
  );

  async function issue(
    fields: Partial<Token<{ client: TestClient; user: TestUser }>> & {
      client: TestClient;
      scope?: Scope | null;
    },
  ): Promise<string> {
    const accessToken = crypto.randomUUID();
    const { claims, ...stored } = fields;
    if (claims) claimsByToken.set(accessToken, claims);
    await tokenService.save({
      accessTokenExpiresAt: new Date(Date.now() + 3_600_000),
      ...stored,
      accessToken: new Secret(accessToken),
    });
    return accessToken;
  }

  async function exchange(
    fields: Record<string, string>,
    client: TestClient = agent,
  ): Promise<Token<{ client: TestClient; user: TestUser }>> {
    return await exchangeToken(
      grant,
      tokenRequest({
        grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
        subject_token_type: ACCESS_TOKEN_TYPE,
        ...fields,
      }),
      client,
    );
  }

  return { grant, clientService, tokenService, issue, exchange };
}

describe("TokenExchangeGrant", () => {
  it("handles the RFC 8693 grant type and never issues a refresh token or id_token", async () => {
    const { grant } = await setup();
    expect(grant.grantType).toBe(
      "urn:ietf:params:oauth:grant-type:token-exchange",
    );
    expect(grant.allowRefreshToken).toBe(false);
    expect(grant.issuesIdToken).toBe(false);
    expect(grant.issuedTokenType).toBe(
      "urn:ietf:params:oauth:token-type:access_token",
    );
    expect(grant.maxActorDepth).toBe(4);
  });

  it.each([0, 9, 1.5])("refuses maxActorDepth %s", (maxActorDepth) => {
    expect(
      () =>
        new TokenExchangeGrant({
          maxActorDepth,
        }),
    ).toThrow(RangeError);
  });

  describe("delegation", () => {
    it("names the authenticated client as the actor when no actor_token is sent", async () => {
      const { issue, exchange, tokenService } = await setup();
      const subjectToken = await issue({
        client: app,
        user,
        scope: new Scope("read write"),
      });

      const token = await exchange({ subject_token: subjectToken });

      expect(token.client.id).toBe("agent");
      expect(token.user?.id).toBe("user-1");
      expect(token.actor).toEqual({ sub: "agent", client_id: "agent" });
      expect(token.scope?.toString()).toBe("read write");
      expect(token.exchangedFrom).toBe(await sha256Hash(subjectToken));
      expect("refreshToken" in token).toBe(false);
      const stored = await tokenService.getToken(token.accessToken.expose());
      expect(stored?.actor).toEqual({ sub: "agent", client_id: "agent" });
    });

    it("names the actor token's subject when it was issued to the authenticated client", async () => {
      const { issue, exchange } = await setup();
      const subjectToken = await issue({ client: app, user });
      const actorToken = await issue({ client: agent, user: support });

      const token = await exchange({
        subject_token: subjectToken,
        actor_token: actorToken,
        actor_token_type: ACCESS_TOKEN_TYPE,
      });

      expect(token.actor).toEqual({ sub: "support-1", client_id: "agent" });
    });

    it("refuses an actor token that was itself issued by token exchange", async () => {
      const { issue, exchange } = await setup();
      const victim = await issue({
        client: app,
        user,
        claims: { may_act: { sub: "support-1" } },
      });
      const seen = await issue({ client: app, user: support });
      const laundered = await exchange({ subject_token: seen });

      await expect(
        exchange({
          subject_token: victim,
          actor_token: laundered.accessToken.expose(),
          actor_token_type: ACCESS_TOKEN_TYPE,
        }),
      ).rejects.toThrow("actor_token was issued by token exchange");
    });

    it("refuses an actor token that carries an act claim", async () => {
      const { issue, exchange } = await setup();
      const subjectToken = await issue({ client: app, user });
      const actorToken = await issue({
        client: agent,
        user: support,
        actor: { sub: "someone", client_id: "someone" },
      });

      await expect(
        exchange({
          subject_token: subjectToken,
          actor_token: actorToken,
          actor_token_type: ACCESS_TOKEN_TYPE,
        }),
      ).rejects.toThrow("actor_token was issued by token exchange");
    });

    it("refuses an impersonated exchange result as an actor token", async () => {
      const { issue, exchange } = await setup({ impersonation: () => true });
      const subjectToken = await issue({ client: app, user });
      const impersonated = await exchange({
        subject_token: await issue({ client: app, user: support }),
      });

      await expect(
        exchange({
          subject_token: subjectToken,
          actor_token: impersonated.accessToken.expose(),
          actor_token_type: ACCESS_TOKEN_TYPE,
        }),
      ).rejects.toThrow(InvalidGrantError);
    });

    it("refuses a subject token with no user", async () => {
      const { issue, exchange } = await setup();
      const machineToken = await issue({
        client: other,
        scope: new Scope("admin"),
      });

      await expect(exchange({ subject_token: machineToken })).rejects.toThrow(
        "subject_token has no user",
      );
    });

    it("names a machine actor token by its client id", async () => {
      const { issue, exchange } = await setup();
      const subjectToken = await issue({ client: app, user });
      const actorToken = await issue({ client: agent });

      const token = await exchange({
        subject_token: subjectToken,
        actor_token: actorToken,
        actor_token_type: ACCESS_TOKEN_TYPE,
      });

      expect(token.actor).toEqual({ sub: "agent", client_id: "agent" });
    });

    it("refuses an actor token issued to another client", async () => {
      const { issue, exchange } = await setup();
      const subjectToken = await issue({ client: app, user });
      const actorToken = await issue({ client: other, user: support });

      await expect(
        exchange({
          subject_token: subjectToken,
          actor_token: actorToken,
          actor_token_type: ACCESS_TOKEN_TYPE,
        }),
      ).rejects.toThrow(InvalidGrantError);
    });

    it("nests an existing act chain with the most recent actor outermost", async () => {
      const { issue, exchange, clientService } = await setup();
      const second: TestClient = { id: "second", confidential: true };
      const third: TestClient = { id: "third", confidential: true };
      await clientService.add(second, "s");
      await clientService.add(third, "t");
      const subjectToken = await issue({ client: app, user });

      const first = await exchange({ subject_token: subjectToken });
      const middle = await exchange(
        { subject_token: first.accessToken.expose() },
        second,
      );
      const last = await exchange(
        { subject_token: middle.accessToken.expose() },
        third,
      );

      expect(last.user?.id).toBe("user-1");
      expect(last.actor).toEqual({
        sub: "third",
        client_id: "third",
        act: {
          sub: "second",
          client_id: "second",
          act: { sub: "agent", client_id: "agent" },
        },
      });
    });

    it("accepts a stored nested actor whose keys come back in another order", async () => {
      const { issue, exchange, tokenService } = await setup();
      type Actor = NonNullable<
        Token<{ client: TestClient; user: TestUser }>["actor"]
      >;
      const reordered = (actor: Actor): Actor => ({
        ...(actor.act ? { act: reordered(actor.act) } : {}),
        client_id: actor.client_id,
        sub: actor.sub,
      });
      for (const method of ["save", "getToken"] as const) {
        const original = tokenService[method].bind(tokenService);
        tokenService[method] = (async (value: never) => {
          const token = await original(value);
          return token?.actor
            ? { ...token, actor: reordered(token.actor) }
            : token;
        }) as never;
      }
      const subjectToken = await issue({
        client: app,
        user,
        actor: { sub: "a", client_id: "a" },
      });

      const delegated = await exchange({ subject_token: subjectToken });

      expect(delegated.actor).toEqual({
        sub: "agent",
        client_id: "agent",
        act: { sub: "a", client_id: "a" },
      });
    });

    it("refuses an exchange that would exceed maxActorDepth", async () => {
      const { issue, exchange } = await setup({ maxActorDepth: 2 });
      const subjectToken = await issue({
        client: app,
        user,
        actor: {
          sub: "b",
          client_id: "b",
          act: { sub: "a", client_id: "a" },
        },
      });

      await expect(exchange({ subject_token: subjectToken })).rejects.toThrow(
        "delegation chain too deep",
      );
    });

    it("refuses an actor that the subject token's may_act does not name", async () => {
      const { issue, exchange } = await setup();
      const subjectToken = await issue({
        client: app,
        user,
        claims: { may_act: { sub: "someone-else" } },
      });

      await expect(exchange({ subject_token: subjectToken })).rejects.toThrow(
        InvalidGrantError,
      );
    });

    it("accepts an actor that matches may_act, including its issuer", async () => {
      const { issue, exchange } = await setup({
        issuer: "https://issuer.example",
      });
      const subjectToken = await issue({
        client: app,
        user,
        claims: {
          may_act: {
            sub: "agent",
            client_id: "agent",
            iss: "https://issuer.example",
          },
        },
      });

      const token = await exchange({ subject_token: subjectToken });

      expect(token.actor?.sub).toBe("agent");
    });

    it("refuses a may_act issuer when the grant has no issuer to compare", async () => {
      const { issue, exchange } = await setup();
      const subjectToken = await issue({
        client: app,
        user,
        claims: { may_act: { sub: "agent", iss: "https://issuer.example" } },
      });

      await expect(exchange({ subject_token: subjectToken })).rejects.toThrow(
        InvalidGrantError,
      );
    });

    it("refuses when the mayAct hook does not return true", async () => {
      const seen: unknown[] = [];
      const { issue, exchange } = await setup({
        mayAct: (context) => {
          seen.push(context.actor);
          return false;
        },
      });
      const subjectToken = await issue({ client: app, user });

      await expect(exchange({ subject_token: subjectToken })).rejects.toThrow(
        InvalidGrantError,
      );
      expect(seen).toEqual([{ sub: "agent", client_id: "agent" }]);
    });

    it("issues a token without a new act only when the impersonation hook allows it", async () => {
      const { issue, exchange } = await setup({ impersonation: () => true });
      const subjectToken = await issue({ client: app, user });

      const token = await exchange({ subject_token: subjectToken });

      expect(token.actor).toBeUndefined();
      expect(token.user?.id).toBe("user-1");
    });

    it("delegates when the impersonation hook returns false", async () => {
      const { issue, exchange } = await setup({ impersonation: () => false });
      const subjectToken = await issue({ client: app, user });

      const token = await exchange({ subject_token: subjectToken });

      expect(token.actor).toEqual({ sub: "agent", client_id: "agent" });
    });

    it("refuses when the mayAct hook returns anything but true", async () => {
      const { issue, exchange } = await setup({
        mayAct: () => undefined as unknown as boolean,
      });
      const subjectToken = await issue({ client: app, user });

      await expect(exchange({ subject_token: subjectToken })).rejects.toThrow(
        InvalidGrantError,
      );
    });

    it("keeps an earlier act chain when impersonating a delegated token", async () => {
      const { issue, exchange } = await setup({ impersonation: () => true });
      const prior = { sub: "a", client_id: "a" };
      const subjectToken = await issue({ client: app, user, actor: prior });

      const token = await exchange({ subject_token: subjectToken });

      expect(token.actor).toEqual(prior);
    });
  });

  describe("token types", () => {
    it.each([
      "urn:ietf:params:oauth:token-type:refresh_token",
      "urn:ietf:params:oauth:token-type:id_token",
      "urn:ietf:params:oauth:token-type:jwt",
      "urn:ietf:params:oauth:token-type:saml2",
    ])("refuses subject_token_type %s", async (subjectTokenType) => {
      const { issue, exchange } = await setup();
      const subjectToken = await issue({ client: app, user });

      await expect(
        exchange({
          subject_token: subjectToken,
          subject_token_type: subjectTokenType,
        }),
      ).rejects.toThrow("unsupported subject_token_type");
    });

    it("refuses an unsupported actor_token_type or requested_token_type", async () => {
      const { issue, exchange } = await setup();
      const subjectToken = await issue({ client: app, user });

      await expect(
        exchange({
          subject_token: subjectToken,
          actor_token: subjectToken,
          actor_token_type: "urn:ietf:params:oauth:token-type:id_token",
        }),
      ).rejects.toThrow("unsupported actor_token_type");
      await expect(
        exchange({
          subject_token: subjectToken,
          requested_token_type: "urn:ietf:params:oauth:token-type:jwt",
        }),
      ).rejects.toThrow("unsupported requested_token_type");
    });

    it("requires subject_token, and actor_token with its type", async () => {
      const { issue, exchange } = await setup();
      const subjectToken = await issue({ client: app, user });

      await expect(exchange({})).rejects.toThrow(InvalidRequestError);
      await expect(
        exchange({ subject_token: subjectToken, actor_token: subjectToken }),
      ).rejects.toThrow(InvalidRequestError);
      await expect(
        exchange({
          subject_token: subjectToken,
          actor_token_type: ACCESS_TOKEN_TYPE,
        }),
      ).rejects.toThrow(InvalidRequestError);
    });

    it("refuses an unknown, expired or revoked subject token", async () => {
      const { issue, exchange, tokenService } = await setup();
      const expired = await issue({
        client: app,
        user,
        accessTokenExpiresAt: new Date(Date.now() - 1000),
      });
      const revoked = await issue({ client: app, user });
      await tokenService.revoke(revoked, "access_token");

      for (const subjectToken of ["unknown", expired, revoked]) {
        await expect(exchange({ subject_token: subjectToken })).rejects.toThrow(
          "subject_token is not active",
        );
      }
    });
  });

  describe("attenuation", () => {
    it("issues a requested scope the subject holds", async () => {
      const { issue, exchange } = await setup();
      const subjectToken = await issue({
        client: app,
        user,
        scope: new Scope("read write"),
      });

      const token = await exchange({
        subject_token: subjectToken,
        scope: "read",
      });

      expect(token.scope?.toString()).toBe("read");
    });

    it("refuses a scope the subject does not hold rather than dropping it", async () => {
      const { issue, exchange } = await setup();
      const subjectToken = await issue({
        client: app,
        user,
        scope: new Scope("read"),
      });

      await expect(
        exchange({ subject_token: subjectToken, scope: "read admin" }),
      ).rejects.toThrow(InvalidScopeError);
    });

    it("refuses a scope the actor token does not hold", async () => {
      const { issue, exchange } = await setup();
      const subjectToken = await issue({
        client: app,
        user,
        scope: new Scope("read write"),
      });
      const actorToken = await issue({
        client: agent,
        scope: new Scope("read"),
      });

      await expect(
        exchange({
          subject_token: subjectToken,
          actor_token: actorToken,
          actor_token_type: ACCESS_TOKEN_TYPE,
          scope: "write",
        }),
      ).rejects.toThrow(InvalidScopeError);
    });

    it("refuses an acceptedScope hook that widens the scope", async () => {
      const { issue, exchange } = await setup(
        {},
        {
          acceptedScope: () =>
            Promise.resolve({
              kind: "grant",
              scope: new Scope("read admin"),
            }),
        },
      );
      const subjectToken = await issue({
        client: app,
        user,
        scope: new Scope("read"),
      });

      await expect(exchange({ subject_token: subjectToken })).rejects.toThrow(
        InvalidScopeError,
      );
    });

    it("keeps the issued scope within the subject's across generated requests", async () => {
      const universe = ["a", "b", "c", "d", "e"];
      let seed = 7;
      const next = (): number => {
        seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648;
        return seed;
      };
      const pick = (): string[] => universe.filter(() => next() % 2 === 0);
      const { issue, exchange } = await setup();

      for (let run = 0; run < 60; run++) {
        const held = pick();
        const requested = pick();
        const subjectToken = await issue({
          client: app,
          user,
          scope: held.length ? new Scope(held.join(" ")) : null,
        });
        const fields: Record<string, string> = { subject_token: subjectToken };
        if (requested.length) fields.scope = requested.join(" ");
        try {
          const token = await exchange(fields);
          for (const value of token.scope ?? []) {
            expect(held).toContain(value);
          }
        } catch (error) {
          expect(error).toBeInstanceOf(InvalidScopeError);
          expect(requested.some((value) => !held.includes(value))).toBe(true);
        }
      }
    });

    it("expires no later than the subject or actor token", async () => {
      const { issue, exchange } = await setup();
      const subjectExpiry = new Date(Date.now() + 60_000);
      const actorExpiry = new Date(Date.now() + 30_000);
      const subjectToken = await issue({
        client: app,
        user,
        accessTokenExpiresAt: subjectExpiry,
      });
      const actorToken = await issue({
        client: agent,
        accessTokenExpiresAt: actorExpiry,
      });

      const unbound = await exchange({ subject_token: subjectToken });
      const withActor = await exchange({
        subject_token: subjectToken,
        actor_token: actorToken,
        actor_token_type: ACCESS_TOKEN_TYPE,
      });

      expect(unbound.accessTokenExpiresAt).toEqual(subjectExpiry);
      expect(withActor.accessTokenExpiresAt).toEqual(actorExpiry);
    });

    it("revokes exchanged tokens, recursively, when the subject is revoked", async () => {
      const { issue, exchange, tokenService } = await setup();
      const subjectToken = await issue({ client: app, user });
      const child = await exchange({ subject_token: subjectToken });
      const grandchild = await exchange({
        subject_token: child.accessToken.expose(),
      });

      await tokenService.revoke(subjectToken, "access_token");

      expect(
        await tokenService.getToken(child.accessToken.expose()),
      ).toBeUndefined();
      expect(
        await tokenService.getToken(grandchild.accessToken.expose()),
      ).toBeUndefined();
    });
  });

  describe("target", () => {
    const api = "https://api.example.com/";

    it("refuses a resource when the token service has no resource policy", async () => {
      const { issue, exchange } = await setup();
      const subjectToken = await issue({ client: app, user });

      await expect(
        exchange({ subject_token: subjectToken, resource: api }),
      ).rejects.toThrow(InvalidTargetError);
    });

    it("binds an accepted resource or audience and tells the policy which grant asks", async () => {
      const contexts: unknown[] = [];
      const { issue, exchange } = await setup(
        {},
        {
          acceptedResource: (_client, _user, resource, _scope, context) => {
            contexts.push(context);
            return Promise.resolve(resource === api);
          },
        },
      );
      const subjectToken = await issue({ client: app, user });

      const byResource = await exchange({
        subject_token: subjectToken,
        resource: api,
      });
      const byAudience = await exchange({
        subject_token: subjectToken,
        audience: api,
      });

      expect(byResource.resource).toBe(api);
      expect(byAudience.resource).toBe(api);
      expect(contexts[0]).toEqual({ grantType: TOKEN_EXCHANGE_GRANT_TYPE });
    });

    it("refuses a resource the policy does not accept", async () => {
      const { issue, exchange } = await setup(
        {},
        { acceptedResource: () => Promise.resolve(false) },
      );
      const subjectToken = await issue({ client: app, user });

      await expect(
        exchange({ subject_token: subjectToken, resource: api }),
      ).rejects.toThrow(InvalidTargetError);
    });

    it("refuses disagreeing, repeated or malformed targets", async () => {
      const { issue, grant } = await setup(
        {},
        { acceptedResource: () => Promise.resolve(true) },
      );
      const subjectToken = await issue({ client: app, user });
      const base: [string, string][] = [
        ["grant_type", TOKEN_EXCHANGE_GRANT_TYPE],
        ["subject_token", subjectToken],
        ["subject_token_type", ACCESS_TOKEN_TYPE],
      ];

      for (const extra of [
        [
          ["resource", api],
          ["audience", "https://other.example/"],
        ],
        [
          ["audience", api],
          ["audience", api],
        ],
        [["audience", "not a uri"]],
        [["resource", "https://api.example.com/#fragment"]],
      ]) {
        await expect(
          exchangeToken(
            grant,
            tokenRequest(new URLSearchParams([...base, ...extra])),
            agent,
          ),
        ).rejects.toThrow(InvalidTargetError);
      }
    });

    it("keeps the subject's resource binding through a resource policy when none is requested", async () => {
      const seen: (string | undefined)[] = [];
      const { issue, exchange } = await setup(
        {},
        {
          acceptedResource: (_client, _user, resource) => {
            seen.push(resource);
            return Promise.resolve(true);
          },
        },
      );
      const subjectToken = await issue({ client: app, user, resource: api });

      const token = await exchange({ subject_token: subjectToken });

      expect(seen).toEqual([api]);
      expect(token.resource).toBe(api);
    });

    it("refuses a resource policy that does not return exactly true", async () => {
      const { issue, exchange } = await setup(
        {},
        {
          acceptedResource: () =>
            Promise.resolve(undefined as unknown as boolean),
        },
      );
      const subjectToken = await issue({ client: app, user });

      await expect(exchange({ subject_token: subjectToken })).rejects.toThrow(
        InvalidTargetError,
      );
    });

    it("inherits the subject's resource when none is requested", async () => {
      const { issue, exchange } = await setup();
      const subjectToken = await issue({ client: app, user, resource: api });

      const token = await exchange({ subject_token: subjectToken });

      expect(token.resource).toBe(api);
    });
  });

  describe("signed subject tokens", () => {
    async function signedSetup(
      options: (signingKeys: StaticSigningKeyProvider) => Options,
    ) {
      const key = await generateSigningKey();
      const signingKeys = new StaticSigningKeyProvider([key]);
      const { generateAccessToken } = jwtTokenGenerator<{
        client: TestClient;
        user: TestUser;
      }>({
        signingKeys,
        issuer: "https://issuer.example",
        userClaims: () => ({ may_act: { sub: "someone-else" } }),
      });
      const context = await setup(options(signingKeys), {
        generateAccessToken,
      });
      const subjectToken = await generateAccessToken({ client: app, user });
      await context.tokenService.save({
        accessToken: Secret.from(subjectToken),
        accessTokenExpiresAt: new Date(Date.now() + 3_600_000),
        client: app,
        user,
      });
      return { ...context, subjectToken };
    }

    it("enforces may_act from a signed subject token the store returns without claims", async () => {
      const { exchange, subjectToken } = await signedSetup((signingKeys) => ({
        signingKeys,
      }));

      await expect(
        exchange({ subject_token: Secret.from(subjectToken).expose() }),
      ).rejects.toThrow("actor may not act for the subject");
    });

    it("refuses a signed subject token when signingKeys is not configured", async () => {
      const { exchange, subjectToken } = await signedSetup(() => ({}));

      await expect(
        exchange({ subject_token: Secret.from(subjectToken).expose() }),
      ).rejects.toThrow(ServerError);
    });

    it("refuses a signed subject token no configured key verifies", async () => {
      const otherKeys = new StaticSigningKeyProvider([
        await generateSigningKey(),
      ]);
      const { exchange, subjectToken } = await signedSetup(() => ({
        signingKeys: otherKeys,
      }));

      await expect(
        exchange({ subject_token: Secret.from(subjectToken).expose() }),
      ).rejects.toThrow("subject_token is not active");
    });
  });

  describe("audit", () => {
    it("reports issued and refused exchanges with what was resolved", async () => {
      const events: TokenExchangeEvent<{
        client: TestClient;
        user: TestUser;
      }>[] = [];
      const { issue, exchange } = await setup({
        onExchange: (event) => {
          events.push(event);
        },
      });
      const subjectToken = await issue({
        client: app,
        user,
        scope: new Scope("read"),
      });

      const token = await exchange({ subject_token: subjectToken });
      await expect(
        exchange({ subject_token: subjectToken, scope: "admin" }),
      ).rejects.toThrow(InvalidScopeError);

      expect(events[0]?.outcome).toBe("issued");
      expect(events[0]?.expiresAt).toEqual(token.accessTokenExpiresAt);
      expect(events[0]?.exchangedFrom).toBe(await sha256Hash(subjectToken));
      expect(events[0]?.subjectClientId).toBe("app");
      expect(JSON.stringify(events)).not.toContain(subjectToken);
      expect(JSON.stringify(events)).not.toContain(token.accessToken);
      expect(events[0]?.actor).toEqual({ sub: "agent", client_id: "agent" });
      expect(events[0]?.user?.id).toBe("user-1");
      expect(events[0]?.scope?.toString()).toBe("read");
      expect(events[1]?.outcome).toBe("refused");
      expect(events[1]?.error).toBeInstanceOf(InvalidScopeError);
      expect(events[1]?.client.id).toBe("agent");
    });

    it("reports an impersonation with the actor the token carries", async () => {
      const events: TokenExchangeEvent<{
        client: TestClient;
        user: TestUser;
      }>[] = [];
      const { issue, exchange } = await setup({
        impersonation: () => true,
        onExchange: (event) => {
          events.push(event);
        },
      });
      const subjectToken = await issue({ client: app, user });

      await exchange({ subject_token: subjectToken });

      expect(events[0]?.outcome).toBe("issued");
      expect(events[0]?.actor).toBeUndefined();
    });

    it("logs a failing audit hook without changing the outcome", async () => {
      const { issue, exchange } = await setup({
        onExchange: () => Promise.reject(new Error("audit down")),
      });
      const subjectToken = await issue({ client: app, user });
      using errors = vi.spyOn(console, "error").mockImplementation(() => {});

      const token = await exchange({ subject_token: subjectToken });

      expect(token.actor?.sub).toBe("agent");
      expect(errors).toHaveBeenCalledWith(
        "[@udibo/oauth2] token exchange audit hook failed:",
        "audit down",
      );
    });
  });

  describe("storage", () => {
    it("refuses and revokes a token whose store drops the actor", async () => {
      const { issue, exchange, tokenService } = await setup();
      const getToken = tokenService.getToken.bind(tokenService);
      const subjectToken = await issue({ client: app, user });
      const revoked: string[] = [];
      const revoke = tokenService.revoke.bind(tokenService);
      tokenService.revoke = (value, tokenType) => {
        revoked.push(value);
        return revoke(value, tokenType);
      };

      tokenService.getToken = async (accessToken) => {
        const token = await getToken(accessToken);
        if (token && accessToken !== subjectToken) delete token.actor;
        return token;
      };

      await expect(exchange({ subject_token: subjectToken })).rejects.toThrow(
        ServerError,
      );
      expect(revoked).toHaveLength(1);
    });
  });

  describe("storage read-back", () => {
    async function dropping(
      field: "actor" | "exchangedFrom" | "resource",
      where: "save" | "read",
    ) {
      const context = await setup(
        {},
        { acceptedResource: () => Promise.resolve(true) },
      );
      const { tokenService } = context;
      const subjectToken = await context.issue({ client: app, user });
      const save = tokenService.save.bind(tokenService);
      const getToken = tokenService.getToken.bind(tokenService);
      const revoked: string[] = [];
      const revoke = tokenService.revoke.bind(tokenService);
      tokenService.revoke = (value, tokenType) => {
        revoked.push(value);
        return revoke(value, tokenType);
      };
      if (where === "save") {
        tokenService.save = (async (
          token: Token<{ client: TestClient; user: TestUser }>,
        ) => {
          const saved = await save(token);
          return token.exchangedFrom ? { ...saved, [field]: undefined } : saved;
        }) as typeof tokenService.save;
      } else {
        tokenService.getToken = async (accessToken) => {
          const token = await getToken(accessToken);
          return token?.exchangedFrom
            ? { ...token, [field]: undefined }
            : token;
        };
      }
      await expect(
        context.exchange({
          subject_token: subjectToken,
          resource: "https://api.example.com/",
        }),
      ).rejects.toThrow(ServerError);
      expect(revoked).toHaveLength(1);
    }

    for (const field of ["actor", "exchangedFrom", "resource"] as const) {
      for (const where of ["save", "read"] as const) {
        it(`refuses and revokes a token whose store drops ${field} on ${where}`, async () => {
          await dropping(field, where);
        });
      }
    }
  });

  describe("edge cases", () => {
    it("refuses an empty subject_token", async () => {
      const { exchange } = await setup();

      await expect(exchange({ subject_token: "" })).rejects.toThrow(
        "invalid subject_token",
      );
    });

    it("refuses the placeholder as a subject or actor token without asking the token store", async () => {
      const { issue, exchange, tokenService } = await setup();
      const subjectToken = await issue({ client: app, user });
      const getToken = vi.spyOn(tokenService, "getToken");

      await expect(
        exchange({ subject_token: SECRET_PLACEHOLDER }),
      ).rejects.toThrow("subject_token is not active");
      expect(getToken).not.toHaveBeenCalled();

      await expect(
        exchange({
          subject_token: subjectToken,
          actor_token: SECRET_PLACEHOLDER,
          actor_token_type: ACCESS_TOKEN_TYPE,
        }),
      ).rejects.toThrow("actor_token is not active");
      expect(getToken).toHaveBeenCalledTimes(1);
      expect(getToken).toHaveBeenCalledWith(subjectToken);
    });

    it("refuses an expired actor token", async () => {
      const { issue, exchange } = await setup();
      const subjectToken = await issue({ client: app, user });
      const actorToken = await issue({
        client: agent,
        user: support,
        accessTokenExpiresAt: new Date(Date.now() - 1000),
      });

      await expect(
        exchange({
          subject_token: subjectToken,
          actor_token: actorToken,
          actor_token_type: ACCESS_TOKEN_TYPE,
        }),
      ).rejects.toThrow("actor_token is not active");
    });

    it("refuses the removed subjectOf option instead of ignoring it", () => {
      expect(
        () =>
          new TokenExchangeGrant({
            subjectOf: () => "mapped",
          } as never),
      ).toThrow("TokenExchangeGrant no longer takes subjectOf");
    });

    it("refuses an actor whose user has no id to name", async () => {
      const { issue, exchange, tokenService } = await setup();
      const subjectToken = await issue({ client: app, user });
      const actorToken = await issue({ client: agent, user: support });
      const getToken = tokenService.getToken.bind(tokenService);
      tokenService.getToken = async (accessToken) => {
        const token = await getToken(accessToken);
        return token && accessToken === actorToken
          ? { ...token, user: { username: "nameless" } as TestUser }
          : token;
      };

      await expect(
        exchange({
          subject_token: subjectToken,
          actor_token: actorToken,
          actor_token_type: ACCESS_TOKEN_TYPE,
        }),
      ).rejects.toThrow(ServerError);
    });

    it.each([
      ["a non-object may_act", "agent"],
      ["a may_act with an unknown member", { sub: "agent", aud: "x" }],
    ])("refuses %s", async (_name, mayAct) => {
      const { issue, exchange } = await setup();
      const subjectToken = await issue({
        client: app,
        user,
        claims: { may_act: mayAct },
      });

      await expect(exchange({ subject_token: subjectToken })).rejects.toThrow(
        "actor may not act for the subject",
      );
    });

    it("answers invalid_grant when the issued token is revoked before its read-back", async () => {
      const { issue, exchange, tokenService } = await setup();
      const subjectToken = await issue({ client: app, user });
      const getToken = tokenService.getToken.bind(tokenService);
      tokenService.getToken = async (accessToken) =>
        accessToken === subjectToken ? await getToken(accessToken) : undefined;

      await expect(exchange({ subject_token: subjectToken })).rejects.toThrow(
        "grant was revoked",
      );
    });

    it("logs a revocation failure at the read-back and still refuses", async () => {
      const { issue, exchange, tokenService } = await setup();
      const subjectToken = await issue({ client: app, user });
      const getToken = tokenService.getToken.bind(tokenService);
      tokenService.getToken = async (accessToken) => {
        const token = await getToken(accessToken);
        return token?.exchangedFrom ? { ...token, actor: undefined } : token;
      };
      tokenService.revoke = (() =>
        Promise.reject(new Error("store down"))) as typeof tokenService.revoke;
      using errors = vi.spyOn(console, "error").mockImplementation(() => {});

      await expect(exchange({ subject_token: subjectToken })).rejects.toThrow(
        ServerError,
      );
      expect(errors).toHaveBeenCalledWith(
        "[@udibo/oauth2] could not revoke a token refused at its exchange read-back:",
        "store down",
      );
    });
  });

  describe("clients", () => {
    it("refuses a public client unless allowPublicClient admits it", async () => {
      const publicAgent: TestClient = {
        id: "public-agent",
        grants: [TOKEN_EXCHANGE_GRANT_TYPE],
      };
      const request = () =>
        tokenRequest({
          grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
          client_id: publicAgent.id,
        });

      const refusing = await setup();
      await refusing.clientService.add(publicAgent);
      await expect(
        refusing.grant.authenticateClient(
          { request: request(), body: await request().formData() },
          servicesOf(refusing.grant),
        ),
      ).rejects.toThrow(InvalidClientError);

      const admitting = await setup({ allowPublicClient: () => true });
      await admitting.clientService.add(publicAgent);
      const authenticated = await admitting.grant.authenticateClient(
        { request: request(), body: await request().formData() },
        servicesOf(admitting.grant),
      );
      expect(authenticated).toEqual({
        client: expect.objectContaining({ id: "public-agent" }),
        method: "none",
      });
    });
  });

  describe("token endpoint", () => {
    it("states issued_token_type and returns no refresh_token or id_token", async () => {
      const { grant, issue } = await setup();
      const server = new AuthorizationServer<{
        client: TestClient;
        user: TestUser;
      }>({
        resolve: () => ({ services: servicesOf(grant) }),
        grants: { tokenExchange: grant },
      });
      const subjectToken = await issue({
        client: app,
        user,
        scope: new Scope("openid read"),
      });

      const response = await server.handleTokenRequest(
        tokenRequest(
          {
            grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
            subject_token: subjectToken,
            subject_token_type: ACCESS_TOKEN_TYPE,
          },
          basicAuthHeader("agent", "agent-secret"),
        ),
      );
      const body = await response.json();

      expect(response.status, JSON.stringify(body)).toBe(200);
      expect(body.issued_token_type).toBe(ACCESS_TOKEN_TYPE);
      expect(body.token_type).toBe("Bearer");
      expect(body.refresh_token).toBeUndefined();
      expect(body.id_token).toBeUndefined();
    });

    it("refuses a repeated subject_token as invalid_request", async () => {
      const { grant } = await setup();
      const server = new AuthorizationServer<{
        client: TestClient;
        user: TestUser;
      }>({
        resolve: () => ({ services: servicesOf(grant) }),
        grants: { tokenExchange: grant },
      });

      const response = await server.handleTokenRequest(
        tokenRequest(
          new URLSearchParams([
            ["grant_type", TOKEN_EXCHANGE_GRANT_TYPE],
            ["subject_token", "a"],
            ["subject_token", "b"],
            ["subject_token_type", ACCESS_TOKEN_TYPE],
          ]),
          basicAuthHeader("agent", "agent-secret"),
        ),
      );

      expect(response.status).toBe(400);
      expect((await response.json()).error).toBe("invalid_request");
    });
  });

  describe("readers", () => {
    it("reports act at the introspection endpoint and drops a forged one", async () => {
      const { grant, issue, exchange } = await setup();
      const server = new AuthorizationServer<{
        client: TestClient;
        user: TestUser;
      }>({
        resolve: () => ({ services: servicesOf(grant) }),
        grants: { tokenExchange: grant },
        introspectionClaims: () => ({ act: { sub: "forged", client_id: "x" } }),
      });
      const subjectToken = await issue({ client: app, user });
      const exchanged = await exchange({ subject_token: subjectToken });
      const introspect = async (token: string) =>
        await (
          await server.handleIntrospectionRequest(
            tokenRequest({ token }, basicAuthHeader("agent", "agent-secret")),
          )
        ).json();

      expect((await introspect(exchanged.accessToken.expose())).act).toEqual({
        sub: "agent",
        client_id: "agent",
      });
      expect((await introspect(subjectToken)).act).toBeUndefined();
    });

    it("exposes the actor on the resource server's authenticated context", async () => {
      const { tokenService, issue, exchange } = await setup();
      const resourceServer = new ResourceServer<{
        client: TestClient;
        user: TestUser;
      }>({
        resolve: () => ({ services: { tokenService } }),
      });
      const subjectToken = await issue({ client: app, user });
      const exchanged = await exchange({ subject_token: subjectToken });
      const authenticate = async (token: string) =>
        await resourceServer.authenticate(
          new Request("https://api.example/", {
            headers: { authorization: `Bearer ${token}` },
          }),
        );

      expect(
        (await authenticate(exchanged.accessToken.expose())).actor,
      ).toEqual({
        sub: "agent",
        client_id: "agent",
      });
      expect((await authenticate(subjectToken)).actor).toBeUndefined();
    });
  });

  describe("signed tokens", () => {
    it("emits act as a protocol claim that userClaims cannot override", async () => {
      const key = await generateSigningKey();
      const { generateAccessToken } = jwtTokenGenerator<{
        client: TestClient;
        user: TestUser;
      }>({
        signingKeys: new StaticSigningKeyProvider([key]),
        issuer: "https://issuer.example",
        userClaims: () => ({ act: { sub: "forged" } }),
      });
      const actor = { sub: "agent", client_id: "agent" };

      const delegated = await generateAccessToken({
        client: { id: "agent" },
        user,
        extensions: { actor },
      });
      const plain = await generateAccessToken({ client: { id: "app" }, user });

      const verify = async (jwt: string) => await verifyJwt(jwt, key.publicJwk);
      expect((await verify(Secret.from(delegated).expose()))?.act).toEqual(
        actor,
      );
      expect((await verify(Secret.from(plain).expose()))?.act).toBeUndefined();
    });
  });
});
