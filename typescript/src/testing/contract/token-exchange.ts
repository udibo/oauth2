/**
 * Contract test suite for the storage a {@link TokenStore} must
 * provide before it backs the token exchange grant (RFC 8693): the issued
 * token's `actor` chain and `exchangedFrom` link survive the save and read
 * round trip, and revoking a subject token ends every token exchanged from
 * it, recursively.
 *
 * @module
 */

import "../_secret-equality.ts";
import { Secret } from "../../models/secret.ts";
import { type Clock, systemClock } from "../../utils/clock.ts";
import type { OAuth2Types } from "../../models/types.ts";
import { beforeEach, describe, expect, it } from "vitest";
import type { ActorClaim, Token } from "../../models/token.ts";
import type { ClientService } from "../../server/services/client.ts";
import type { TokenStore } from "../../server/services/token.ts";
import type { UserService } from "../../server/services/user.ts";
import { sha256Hash } from "../../server/utils/hash.ts";
import type { MemoryUserShape } from "../services.ts";

/** Options for {@link runTokenExchangeContractTests}. */
export interface TokenExchangeContractOptions<
  App extends OAuth2Types<MemoryUserShape>,
> {
  /** Returns fresh services for each test. */
  makeServices():
    | Promise<{
        userService: UserService<App["user"]>;
        clientService: ClientService<App>;
        tokenService: TokenStore<App>;
      }>
    | {
        userService: UserService<App["user"]>;
        clientService: ClientService<App>;
        tokenService: TokenStore<App>;
      };
  /** Persists a user with the given password into the user service under test. */
  addUser(
    service: UserService<App["user"]>,
    user: App["user"],
    password: string,
  ): Promise<void>;
  /** Persists a client with the given secret into the client service under test. */
  addClient(
    service: ClientService<App>,
    client: App["client"],
    secret?: string,
  ): Promise<void>;
  /** Builds the user fixture. Defaults to `{ id: "exchange-user", username: "exchange-user" }`. */
  makeUser?(): App["user"];
  /** Builds a client fixture with the given id. Defaults to `{ id }`. */
  makeClient?(id: string): App["client"];
  /** Overrides the name passed to the outer `describe` block. */
  describeName?: string;
  /**
   * The clock the suite builds its fixture times from. Pass the store's own
   * clock, such as a `ManualClock`, so fixtures agree with it. Defaults to
   * {@linkcode systemClock}.
   */
  clock?: Clock;
}

/**
 * Registers the token exchange storage contract against a token service.
 *
 * @example
 * ```ts
 * import {
 *   MemoryClientService,
 *   MemoryTokenStore,
 *   MemoryUserService,
 * } from "@udibo/oauth2/testing";
 * import { runTokenExchangeContractTests } from "@udibo/oauth2/testing/contract";
 * import type { Client } from "@udibo/oauth2/server";
 *
 * type User = { id: string; username: string };
 *
 * runTokenExchangeContractTests<{ client: Client; user: User }>({
 *   makeServices: () => {
 *     const userService = new MemoryUserService<User>();
 *     const clientService = new MemoryClientService<{ client: Client; user: User }>({
 *       userService,
 *     });
 *     const tokenService = new MemoryTokenStore<{ client: Client; user: User }>({
 *       clientService,
 *       userService,
 *     });
 *     return { userService, clientService, tokenService };
 *   },
 *   addUser: (service, user, password) =>
 *     (service as MemoryUserService<User>).add(user, password),
 *   addClient: (service, client, secret) =>
 *     (service as MemoryClientService<{ client: Client; user: User }>).add(client, secret),
 * });
 * ```
 */
export function runTokenExchangeContractTests<
  App extends OAuth2Types<MemoryUserShape>,
>(options: TokenExchangeContractOptions<App>): void {
  const clock = options.clock ?? systemClock;
  const makeUser =
    options.makeUser ??
    (() => ({ id: "exchange-user", username: "exchange-user" }) as App["user"]);
  const makeClient =
    options.makeClient ?? ((id: string) => ({ id }) as App["client"]);

  describe(options.describeName ?? "token exchange storage contract", () => {
    let tokenService: TokenStore<App>;
    let user: App["user"];
    let subjectClient: App["client"];
    let agentClient: App["client"];

    beforeEach(async () => {
      const services = await options.makeServices();
      tokenService = services.tokenService;
      user = makeUser();
      subjectClient = makeClient("exchange-subject-client");
      agentClient = makeClient("exchange-agent-client");
      await options.addUser(services.userService, user, "password");
      await options.addClient(
        services.clientService,
        subjectClient,
        "subject-secret",
      );
      await options.addClient(
        services.clientService,
        agentClient,
        "agent-secret",
      );
    });

    async function save(
      client: App["client"],
      fields: { actor?: ActorClaim; exchangedFrom?: string } = {},
    ): Promise<string> {
      const accessToken = crypto.randomUUID();
      const token: Token<App> = {
        accessToken: new Secret(accessToken),
        accessTokenExpiresAt: new Date(clock.now() + 3_600_000),
        client,
        user,
        ...fields,
      };
      await tokenService.save(token);
      return accessToken;
    }

    async function exchangeFrom(
      subject: string,
      actor: ActorClaim,
    ): Promise<string> {
      return await save(agentClient, {
        actor,
        exchangedFrom: await sha256Hash(subject),
      });
    }

    it("round-trips a nested actor chain and the exchange link [contract:token-exchange/round-trips-nested-actor-chain]", async () => {
      const subject = await save(subjectClient);
      const actor: ActorClaim = {
        sub: agentClient.id,
        client_id: agentClient.id,
        act: { sub: "earlier", client_id: "earlier-client" },
      };

      const exchanged = await exchangeFrom(subject, actor);
      const read = await tokenService.getToken(exchanged);

      expect(read?.actor).toEqual(actor);
      expect(read?.exchangedFrom).toBe(await sha256Hash(subject));
    });

    it("leaves a token saved without an actor without one [contract:token-exchange/leaves-token-saved-without-actor]", async () => {
      const subject = await save(subjectClient);
      const read = await tokenService.getToken(subject);

      expect(read?.actor).toBeUndefined();
      expect(read?.exchangedFrom).toBeUndefined();
    });

    it("ends exchanged tokens, recursively, when the subject is revoked [contract:token-exchange/ends-exchanged-tokens-recursively-subject]", async () => {
      const actor = { sub: agentClient.id, client_id: agentClient.id };
      const subject = await save(subjectClient);
      const child = await exchangeFrom(subject, actor);
      const grandchild = await exchangeFrom(child, actor);
      const greatGrandchild = await exchangeFrom(grandchild, actor);

      await tokenService.revoke(subject, "access_token");

      expect(await tokenService.getToken(child)).toBeUndefined();
      expect(await tokenService.getToken(grandchild)).toBeUndefined();
      expect(await tokenService.getToken(greatGrandchild)).toBeUndefined();
    });

    it("keeps the subject when an exchanged token is revoked [contract:token-exchange/keeps-subject-exchanged-token-revoked]", async () => {
      const subject = await save(subjectClient);
      const child = await exchangeFrom(subject, {
        sub: agentClient.id,
        client_id: agentClient.id,
      });

      await tokenService.revoke(child, "access_token");

      expect(await tokenService.getToken(child)).toBeUndefined();
      expect(
        (await tokenService.getToken(subject))?.accessToken?.expose(),
      ).toBe(subject);
    });
  });
}
