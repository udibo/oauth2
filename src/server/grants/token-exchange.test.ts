import { describe, expect, it } from "vitest";
import {
  InvalidClientError,
  InvalidGrantError,
  InvalidRequestError,
  InvalidScopeError,
  InvalidTargetError,
  ServerError,
} from "../../errors.ts";
import { BasicScope } from "../../models/scope.ts";
import type { Token } from "../../models/token.ts";
import {
  basicAuthHeader,
  exchangeToken,
  MemoryClientService,
  MemoryTokenService,
  MemoryUserService,
  type TestClient,
  type TestUser,
  tokenRequest,
} from "../../testing/_test_fixtures.ts";
import { AuthorizationServer } from "../authorization-server.ts";
import {
  createJwtAccessTokenGenerator,
  generateSigningKey,
  StaticSigningKeyProvider,
  verifyJwt,
} from "../signing-keys.ts";
import type { TokenServiceInterface } from "../services/token.ts";
import { sha256Hash } from "../utils/hash.ts";
import {
  ACCESS_TOKEN_TYPE,
  TOKEN_EXCHANGE_GRANT_TYPE,
  TokenExchangeGrant,
  type TokenExchangeGrantOptions,
} from "./token-exchange.ts";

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
  TokenExchangeGrantOptions<TestClient, TestUser, BasicScope>,
  "resolve"
>;

async function setup(
  options: Options = {},
  tokenServiceOverrides: Partial<
    TokenServiceInterface<TestClient, TestUser, BasicScope>
  > = {},
) {
  const userService = new MemoryUserService();
  const clientService = new MemoryClientService(userService);
  const tokenService = Object.assign(
    new MemoryTokenService<TestClient, TestUser, BasicScope>({
      clientService,
      userService,
    }),
    tokenServiceOverrides,
  );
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
  const grant = new TokenExchangeGrant<TestClient, TestUser, BasicScope>({
    resolve: () => ({ clientService, tokenService }),
    ...options,
  });

  async function issue(
    fields: Partial<Token<TestClient, TestUser, BasicScope>> & {
      client: TestClient;
      scope?: BasicScope | null;
    },
  ): Promise<string> {
    const accessToken = crypto.randomUUID();
    const { claims, ...stored } = fields;
    if (claims) claimsByToken.set(accessToken, claims);
    await tokenService.save({
      accessToken,
      accessTokenExpiresAt: new Date(Date.now() + 3_600_000),
      ...stored,
    });
    return accessToken;
  }

  async function exchange(
    fields: Record<string, string>,
    client: TestClient = agent,
  ): Promise<Token<TestClient, TestUser, BasicScope>> {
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
          resolve: () => {
            throw new Error("unused");
          },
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
        scope: new BasicScope("read write"),
      });

      const token = await exchange({ subject_token: subjectToken });

      expect(token.client.id).toBe("agent");
      expect(token.user?.id).toBe("user-1");
      expect(token.actor).toEqual({ sub: "agent", client_id: "agent" });
      expect(token.scope?.toString()).toBe("read write");
      expect(token.exchangedFrom).toBe(await sha256Hash(subjectToken));
      expect("refreshToken" in token).toBe(false);
      const stored = await tokenService.getToken(token.accessToken);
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
        { subject_token: first.accessToken },
        second,
      );
      const last = await exchange({ subject_token: middle.accessToken }, third);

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
      await tokenService.revoke(revoked);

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
        scope: new BasicScope("read write"),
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
        scope: new BasicScope("read"),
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
        scope: new BasicScope("read write"),
      });
      const actorToken = await issue({
        client: agent,
        scope: new BasicScope("read"),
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
        { acceptedScope: () => Promise.resolve(new BasicScope("read admin")) },
      );
      const subjectToken = await issue({
        client: app,
        user,
        scope: new BasicScope("read"),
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
          scope: held.length ? new BasicScope(held.join(" ")) : null,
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
      const grandchild = await exchange({ subject_token: child.accessToken });

      await tokenService.revoke(subjectToken);

      expect(await tokenService.getToken(child.accessToken)).toBeUndefined();
      expect(
        await tokenService.getToken(grandchild.accessToken),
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

    it("inherits the subject's resource when none is requested", async () => {
      const { issue, exchange } = await setup();
      const subjectToken = await issue({ client: app, user, resource: api });

      const token = await exchange({ subject_token: subjectToken });

      expect(token.resource).toBe(api);
    });
  });

  describe("storage", () => {
    it("refuses and revokes a token whose store drops the actor", async () => {
      const { issue, exchange, tokenService } = await setup();
      const getToken = tokenService.getToken.bind(tokenService);
      const subjectToken = await issue({ client: app, user });
      const revoked: string[] = [];
      const revoke = tokenService.revoke.bind(tokenService);
      tokenService.revoke = ((
        token: Token<TestClient, TestUser, BasicScope>,
      ) => {
        revoked.push(token.accessToken);
        return revoke(token);
      }) as typeof tokenService.revoke;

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
        refusing.grant.getAuthenticatedClient(
          request(),
          await request().formData(),
        ),
      ).rejects.toThrow(InvalidClientError);

      const admitting = await setup({ allowPublicClient: () => true });
      await admitting.clientService.add(publicAgent);
      const client = await admitting.grant.getAuthenticatedClient(
        request(),
        await request().formData(),
      );
      expect(client.id).toBe("public-agent");
    });
  });

  describe("token endpoint", () => {
    it("states issued_token_type and returns no refresh_token or id_token", async () => {
      const { grant, clientService, tokenService, issue } = await setup();
      const server = new AuthorizationServer<TestClient, TestUser, BasicScope>({
        resolve: () => ({ services: { clientService, tokenService } }),
        grants: { [TOKEN_EXCHANGE_GRANT_TYPE]: grant },
      });
      const subjectToken = await issue({
        client: app,
        user,
        scope: new BasicScope("openid read"),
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
      const { grant, clientService, tokenService } = await setup();
      const server = new AuthorizationServer<TestClient, TestUser, BasicScope>({
        resolve: () => ({ services: { clientService, tokenService } }),
        grants: { [TOKEN_EXCHANGE_GRANT_TYPE]: grant },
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

  describe("signed tokens", () => {
    it("emits act as a protocol claim that userClaims cannot override", async () => {
      const key = await generateSigningKey();
      const generate = createJwtAccessTokenGenerator({
        signingKeys: new StaticSigningKeyProvider(key),
        issuer: "https://issuer.example",
        userClaims: () => ({ act: { sub: "forged" } }),
      });
      const actor = { sub: "agent", client_id: "agent" };

      const delegated = await generate(
        { id: "agent" },
        user,
        null,
        undefined,
        undefined,
        undefined,
        { actor },
      );
      const plain = await generate({ id: "app" }, user);

      const verify = async (jwt: string) => await verifyJwt(jwt, key.publicJwk);
      expect((await verify(delegated))?.act).toEqual(actor);
      expect((await verify(plain))?.act).toBeUndefined();
    });
  });
});
