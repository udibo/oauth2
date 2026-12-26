/**
 * Contract test suite for {@link AuthorizationCodeService}
 * implementations.
 *
 * @module
 */

import "../_secret-equality.ts";
import { Secret, SECRET_PLACEHOLDER } from "../../models/secret.ts";
import { type Clock, systemClock } from "../../utils/clock.ts";
import type { OAuth2Types } from "../../models/types.ts";
import { beforeEach, describe, expect, it } from "vitest";
import type { Client } from "../../models/client.ts";
import type { AuthorizationCode } from "../../models/authorization-code.ts";
import type { AuthorizationCodeService } from "../../server/services/authorization-code.ts";
import type { ClientService } from "../../server/services/client.ts";
import type { UserService } from "../../server/services/user.ts";
import type { MemoryUserShape } from "../services.ts";
import { CONCURRENT_CALLERS, race } from "./_race.ts";

/** Options for {@link runAuthorizationCodeServiceContractTests}. */
export interface AuthorizationCodeServiceContractOptions<
  App extends OAuth2Types<MemoryUserShape>,
> {
  /** Returns fresh services for each test. */
  makeServices():
    | Promise<{
        userService: UserService<App["user"]>;
        clientService: ClientService<App>;
        authorizationCodeService: AuthorizationCodeService<App>;
      }>
    | {
        userService: UserService<App["user"]>;
        clientService: ClientService<App>;
        authorizationCodeService: AuthorizationCodeService<App>;
      };
  /** Persists a user with the given password into the user service under test. */
  addUser(
    service: UserService<App["user"]>,
    user: App["user"],
    password: string,
  ): Promise<void>;
  /** Persists a client (optionally with a secret and owning user) into the client service under test. */
  addClient(
    service: ClientService<App>,
    client: App["client"],
    secret?: string,
    ownerUserId?: string,
  ): Promise<void>;
  /** Builds a distinct user fixture for the given sequence number. Defaults to a minimal `{ id, username }` shape. */
  makeUser?(seq: number): App["user"];
  /** Builds a distinct client fixture for the given sequence number. Defaults to a client granting `authorization_code`. */
  makeClient?(seq: number): App["client"];
  /** Overrides the name passed to the outer `describe` block. */
  describeName?: string;
  /**
   * A resource URI whose exact save/get round trip to check. Supply it when
   * this store backs an authorization code grant with `resourceIndicators`
   * enabled; leave absent for stores that only support codes without a
   * resource.
   */
  supportedResource?: string;
  /**
   * Check that an RFC 8693 actor survives save and get. Set it when this
   * store backs an authorization server whose `authenticateUser` returns an
   * `actor`; leave it unset for stores that never see one.
   */
  supportsActor?: boolean;
  /** Check the thumbprint round trip for a store used with DPoP. */
  supportsDpopJkt?: boolean;
  /**
   * The clock the suite builds its fixture times from. Pass the store's own
   * clock, such as a `ManualClock`, so fixtures agree with it. Defaults to
   * {@linkcode systemClock}.
   */
  clock?: Clock;
}

const defaultMakeUser = <U extends MemoryUserShape>(seq: number): U =>
  ({ id: `u${seq}`, username: `user${seq}` }) as U;
const defaultMakeClient = <C extends Client>(seq: number): C =>
  ({ id: `client-${seq}`, grants: ["authorization_code"] }) as C;

/** Runs the {@link AuthorizationCodeService} contract suite. */
export function runAuthorizationCodeServiceContractTests<
  App extends OAuth2Types<MemoryUserShape>,
>(options: AuthorizationCodeServiceContractOptions<App>): void {
  const clock = options.clock ?? systemClock;
  const makeUser = options.makeUser ?? defaultMakeUser<App["user"]>;
  const makeClient = options.makeClient ?? defaultMakeClient<App["client"]>;

  describe(options.describeName ?? "AuthorizationCodeService contract", () => {
    let userService: UserService<App["user"]>;
    let clientService: ClientService<App>;
    let codeService: AuthorizationCodeService<App>;
    let user: App["user"];
    let client: App["client"];

    beforeEach(async () => {
      const services = await options.makeServices();
      userService = services.userService;
      clientService = services.clientService;
      codeService = services.authorizationCodeService;
      user = makeUser(1);
      client = makeClient(1);
      await options.addUser(userService, user, "pw");
      await options.addClient(clientService, client);
    });

    it("generateCode returns unique strings [contract:authorization-code-service/generatecode-returns-unique-strings]", async () => {
      const a = await codeService.generateCode(client, user);
      const b = await codeService.generateCode(client, user);
      expect(a !== b).toStrictEqual(true);
    });

    it("expiresAt returns a future date [contract:authorization-code-service/expiresat-returns-future-date]", async () => {
      const expires = await codeService.expiresAt(client, user);
      expect(expires.getTime() > clock.now()).toStrictEqual(true);
    });

    it("save + get round-trips an authorization code [contract:authorization-code-service/save-get-round-trips-authorization]", async () => {
      const code = Secret.from(await codeService.generateCode(client, user));
      const expiresAt = await codeService.expiresAt(client, user);
      const ac: AuthorizationCode<App> = {
        code: code,
        expiresAt,
        client,
        user,
        redirectUri: "http://app/cb",
        challenge: "abc",
        challengeMethod: "S256",
        nonce: "nonce-1",
      };
      await codeService.save(ac);
      const fetched = await codeService.get(code.expose());
      expect(fetched?.code).toStrictEqual(code);
      expect(fetched?.client.id).toStrictEqual(client.id);
      expect(fetched?.redirectUri).toStrictEqual("http://app/cb");
      expect(fetched?.challenge).toStrictEqual("abc");
      expect(fetched?.nonce).toStrictEqual("nonce-1");
    });

    if (options.supportedResource !== undefined) {
      it("preserves the exact resource through save and get [contract:authorization-code-service/preserves-exact-resource-through-save]", async () => {
        const resource = options.supportedResource!;
        const code = Secret.from(await codeService.generateCode(client, user));
        const saved = await codeService.save({
          code: code,
          expiresAt: await codeService.expiresAt(client, user),
          client,
          user,
          resource,
        });
        expect(saved.resource).toBe(resource);
        expect(
          (await codeService.get(code.expose()))?.resource,
          "a store must retain the accepted resource, not just return its input from save",
        ).toBe(resource);
      });
    }

    if (options.supportsDpopJkt) {
      it("preserves the DPoP thumbprint through save and get [contract:authorization-code-service/preserves-dpop-jkt-through-save]", async () => {
        const dpopJkt = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";
        const code = Secret.from(await codeService.generateCode(client, user));
        const saved = await codeService.save({
          code,
          expiresAt: await codeService.expiresAt(client, user),
          client,
          user,
          dpopJkt,
        });
        expect(saved.dpopJkt).toBe(dpopJkt);
        expect((await codeService.get(code.expose()))?.dpopJkt).toBe(dpopJkt);
      });
    }

    if (options.supportsActor) {
      it("preserves the actor through save and get [contract:authorization-code-service/preserves-actor-through-save]", async () => {
        const actor = {
          sub: "support-7",
          client_id: "support-console",
          act: { sub: "agent", client_id: "agent-client" },
        };
        const code = Secret.from(await codeService.generateCode(client, user));
        const saved = await codeService.save({
          code: code,
          expiresAt: await codeService.expiresAt(client, user),
          client,
          user,
          actor,
        });
        expect(saved.actor).toStrictEqual(actor);
        expect(
          (await codeService.get(code.expose()))?.actor,
          "a store must retain the actor, not just return its input from save",
        ).toStrictEqual(actor);
      });
    }

    it("get returns undefined for an unknown code [contract:authorization-code-service/get-returns-undefined-unknown-code]", async () => {
      expect(await codeService.get("missing")).toBe(undefined);
    });

    it("get finds nothing for the placeholder a secret prints, with a code saved [contract:authorization-code-service/get-finds-nothing-by-placeholder-code]", async () => {
      await codeService.save({
        code: Secret.from(await codeService.generateCode(client, user)),
        expiresAt: await codeService.expiresAt(client, user),
        client,
        user,
      });
      expect(
        await codeService.get(SECRET_PLACEHOLDER),
        "a store that saved String(code) instead of code.expose() keys every code by the placeholder",
      ).toBe(undefined);
    });

    it("revoke deletes the code by string [contract:authorization-code-service/revoke-deletes-code-string]", async () => {
      const code = Secret.from(await codeService.generateCode(client, user));
      await codeService.save({
        code: code,
        expiresAt: await codeService.expiresAt(client, user),
        client,
        user,
      });
      const ok = await codeService.revoke(code.expose());
      expect(ok).toBe(true);
      expect(await codeService.get(code.expose())).toBe(undefined);
    });

    it("revoke returns false for an unknown code [contract:authorization-code-service/revoke-returns-false-unknown-code]", async () => {
      expect(await codeService.revoke("missing")).toBe(false);
    });

    it("revoke answers false for a code it already revoked [contract:authorization-code-service/revoke-answers-false-code-already]", async () => {
      const code = Secret.from(await codeService.generateCode(client, user));
      await codeService.save({
        code: code,
        expiresAt: await codeService.expiresAt(client, user),
        client,
        user,
      });
      const saved = await codeService.get(code.expose());
      expect(saved).not.toBe(undefined);
      expect(await codeService.revoke(saved!.code.expose())).toBe(true);
      expect(
        await codeService.revoke(saved!.code.expose()),
        "a token request without exchangeCode claims the code by revoking " +
          "it; a second true lets a replay mint another token",
      ).toBe(false);
    });

    it(`revoke claims a saved code for exactly one of ${CONCURRENT_CALLERS} concurrent callers [contract:authorization-code-service/revoke-claims-saved-code-exactly]`, async () => {
      const code = Secret.from(await codeService.generateCode(client, user));
      await codeService.save({
        code: code,
        expiresAt: await codeService.expiresAt(client, user),
        client,
        user,
      });
      const saved = await codeService.get(code.expose());
      expect(saved).not.toBe(undefined);
      const claims = await race(() => codeService.revoke(saved!.code.expose()));
      expect(
        claims.filter(Boolean).length,
        "overlapping exchanges of one code must not each be told they " +
          "claimed it; a revoke that reads then deletes answers true to " +
          "every caller and each mints a live access token",
      ).toBe(1);
      expect(await codeService.get(code.expose())).toBe(undefined);
    });
  });
}
