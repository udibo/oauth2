/**
 * Contract test suite for {@link AuthorizationCodeServiceInterface}
 * implementations.
 *
 * @module
 */

import { beforeEach, describe, expect, it } from "vitest";
import type { ClientInterface } from "../../models/client.ts";
import type { AuthorizationCode } from "../../models/authorization-code.ts";
import type { AbstractScope, BasicScope } from "../../models/scope.ts";
import type { AuthorizationCodeServiceInterface } from "../../server/services/authorization-code.ts";
import type { ClientServiceInterface } from "../../server/services/client.ts";
import type { UserServiceInterface } from "../../server/services/user.ts";
import type { MemoryUserShape } from "../services.ts";
import { CONCURRENT_CALLERS, race } from "./_race.ts";

/** Options for {@link runAuthorizationCodeServiceContractTests}. */
export interface AuthorizationCodeServiceContractOptions<
  C extends ClientInterface,
  U extends MemoryUserShape,
  S extends AbstractScope = BasicScope,
> {
  /** Returns fresh services for each test. */
  makeServices():
    | Promise<{
        userService: UserServiceInterface<U>;
        clientService: ClientServiceInterface<C, U>;
        authorizationCodeService: AuthorizationCodeServiceInterface<C, U, S>;
      }>
    | {
        userService: UserServiceInterface<U>;
        clientService: ClientServiceInterface<C, U>;
        authorizationCodeService: AuthorizationCodeServiceInterface<C, U, S>;
      };
  /** Persists a user with the given password into the user service under test. */
  addUser(
    service: UserServiceInterface<U>,
    user: U,
    password: string,
  ): Promise<void>;
  /** Persists a client (optionally with a secret and owning user) into the client service under test. */
  addClient(
    service: ClientServiceInterface<C, U>,
    client: C,
    secret?: string,
    ownerUserId?: string,
  ): Promise<void>;
  /** Builds a distinct user fixture for the given sequence number. Defaults to a minimal `{ id, username }` shape. */
  makeUser?(seq: number): U;
  /** Builds a distinct client fixture for the given sequence number. Defaults to a client granting `authorization_code`. */
  makeClient?(seq: number): C;
  /** Overrides the name passed to the outer `describe` block. */
  describeName?: string;
  /**
   * A resource URI whose exact save/get round trip to check. Supply it when
   * this store backs an authorization code grant with `resourceIndicators`
   * enabled; leave absent for stores that only support codes without a
   * resource.
   */
  supportedResource?: string;
}

const defaultMakeUser = <U extends MemoryUserShape>(seq: number): U =>
  ({ id: `u${seq}`, username: `user${seq}` }) as U;
const defaultMakeClient = <C extends ClientInterface>(seq: number): C =>
  ({ id: `client-${seq}`, grants: ["authorization_code"] }) as C;

/** Runs the {@link AuthorizationCodeServiceInterface} contract suite. */
export function runAuthorizationCodeServiceContractTests<
  C extends ClientInterface,
  U extends MemoryUserShape,
  S extends AbstractScope = BasicScope,
>(options: AuthorizationCodeServiceContractOptions<C, U, S>): void {
  const makeUser = options.makeUser ?? defaultMakeUser<U>;
  const makeClient = options.makeClient ?? defaultMakeClient<C>;

  describe(
    options.describeName ?? "AuthorizationCodeServiceInterface contract",
    () => {
      let userService: UserServiceInterface<U>;
      let clientService: ClientServiceInterface<C, U>;
      let codeService: AuthorizationCodeServiceInterface<C, U, S>;
      let user: U;
      let client: C;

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
        expect(expires.getTime() > Date.now()).toStrictEqual(true);
      });

      it("save + get round-trips an authorization code [contract:authorization-code-service/save-get-round-trips-authorization]", async () => {
        const code = await codeService.generateCode(client, user);
        const expiresAt = await codeService.expiresAt(client, user);
        const ac: AuthorizationCode<C, U, S> = {
          code,
          expiresAt,
          client,
          user,
          redirectUri: "http://app/cb",
          challenge: "abc",
          challengeMethod: "S256",
          nonce: "nonce-1",
        };
        await codeService.save(ac);
        const fetched = await codeService.get(code);
        expect(fetched?.code).toStrictEqual(code);
        expect(fetched?.client.id).toStrictEqual(client.id);
        expect(fetched?.redirectUri).toStrictEqual("http://app/cb");
        expect(fetched?.challenge).toStrictEqual("abc");
        expect(fetched?.nonce).toStrictEqual("nonce-1");
      });

      if (options.supportedResource !== undefined) {
        it("preserves the exact resource through save and get [contract:authorization-code-service/preserves-exact-resource-through-save]", async () => {
          const resource = options.supportedResource!;
          const code = await codeService.generateCode(client, user);
          const saved = await codeService.save({
            code,
            expiresAt: await codeService.expiresAt(client, user),
            client,
            user,
            resource,
          });
          expect(saved.resource).toBe(resource);
          expect(
            (await codeService.get(code))?.resource,
            "a store must retain the accepted resource, not just return its input from save",
          ).toBe(resource);
        });
      }

      it("get returns undefined for an unknown code [contract:authorization-code-service/get-returns-undefined-unknown-code]", async () => {
        expect(await codeService.get("missing")).toBe(undefined);
      });

      it("revoke deletes the code by string [contract:authorization-code-service/revoke-deletes-code-string]", async () => {
        const code = await codeService.generateCode(client, user);
        await codeService.save({
          code,
          expiresAt: await codeService.expiresAt(client, user),
          client,
          user,
        });
        const ok = await codeService.revoke(code);
        expect(ok).toBe(true);
        expect(await codeService.get(code)).toBe(undefined);
      });

      it("revoke deletes the code by object [contract:authorization-code-service/revoke-deletes-code-object]", async () => {
        const code = await codeService.generateCode(client, user);
        const ac: AuthorizationCode<C, U, S> = {
          code,
          expiresAt: await codeService.expiresAt(client, user),
          client,
          user,
        };
        await codeService.save(ac);
        const ok = await codeService.revoke(ac);
        expect(ok).toBe(true);
        expect(await codeService.get(code)).toBe(undefined);
      });

      it("revoke returns false for an unknown code [contract:authorization-code-service/revoke-returns-false-unknown-code]", async () => {
        expect(await codeService.revoke("missing")).toBe(false);
      });

      it("revoke answers false for a code it already revoked [contract:authorization-code-service/revoke-answers-false-code-already]", async () => {
        const code = await codeService.generateCode(client, user);
        await codeService.save({
          code,
          expiresAt: await codeService.expiresAt(client, user),
          client,
          user,
        });
        const saved = await codeService.get(code);
        expect(saved).not.toBe(undefined);
        expect(await codeService.revoke(saved!)).toBe(true);
        expect(
          await codeService.revoke(saved!),
          "a token request without exchangeCode claims the code by revoking " +
            "it; a second true lets a replay mint another token",
        ).toBe(false);
      });

      it(`revoke claims a saved code for exactly one of ${CONCURRENT_CALLERS} concurrent callers [contract:authorization-code-service/revoke-claims-saved-code-exactly]`, async () => {
        const code = await codeService.generateCode(client, user);
        await codeService.save({
          code,
          expiresAt: await codeService.expiresAt(client, user),
          client,
          user,
        });
        const saved = await codeService.get(code);
        expect(saved).not.toBe(undefined);
        const claims = await race(() => codeService.revoke({ ...saved! }));
        expect(
          claims.filter(Boolean).length,
          "overlapping exchanges of one code must not each be told they " +
            "claimed it; a revoke that reads then deletes answers true to " +
            "every caller and each mints a live access token",
        ).toBe(1);
        expect(await codeService.get(code)).toBe(undefined);
      });
    },
  );
}
