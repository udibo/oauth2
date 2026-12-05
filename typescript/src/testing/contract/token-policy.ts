/**
 * Contract test suites for {@link TokenPolicy} and {@link TokenGenerator}
 * implementations: the decisions and strings a grant asks for before it saves
 * a token.
 *
 * Both a client with a user and one without are exercised. The client
 * credentials grant (RFC 6749 §4.4) has no resource owner, so the grants call
 * `acceptedScope`, `accessTokenExpiresAt` and `generateAccessToken` with no
 * user.
 *
 * @module
 */

import { assert, describe, expect, it } from "vitest";
import type { ClientInterface } from "../../models/client.ts";
import { BasicScope } from "../../models/scope.ts";
import type { ScopeInterface } from "../../models/scope.ts";
import type {
  TokenGenerator,
  TokenPolicy,
} from "../../server/services/token.ts";
import { type Clock, systemClock } from "../../utils/clock.ts";
import type { MemoryUserShape } from "../services.ts";

/** Options for {@link runTokenPolicyContractTests}. */
export interface TokenPolicyContractOptions<
  C extends ClientInterface,
  U extends MemoryUserShape,
  S extends ScopeInterface = BasicScope,
> {
  /** Returns the policy under test, fresh for each test. */
  makePolicy(): TokenPolicy<C, U, S> | Promise<TokenPolicy<C, U, S>>;
  /** Builds the fixture user. Defaults to `{ id: "u1", username: "user1" }`. */
  makeUser?(): U;
  /** Builds the fixture client. Defaults to `{ id: "client-1" }`. */
  makeClient?(): C;
  /** Builds a scope from its string value. Defaults to a {@linkcode BasicScope}. */
  makeScope?(value: string): S;
  /**
   * A scope value the policy grants the fixture client. Set it when
   * `acceptedScope` refuses scopes outside a fixed vocabulary, for example
   * `"openid"`. Defaults to `"read"`.
   */
  supportedScope?: string;
  /** The clock the policy reads. Defaults to {@linkcode systemClock}. */
  clock?: Clock;
  /** Overrides the name passed to the outer `describe` block. */
  describeName?: string;
}

/** Options for {@link runTokenGeneratorContractTests}. */
export interface TokenGeneratorContractOptions<
  C extends ClientInterface,
  U extends MemoryUserShape,
  S extends ScopeInterface = BasicScope,
> {
  /** Returns the generator under test, fresh for each test. */
  makeGenerator(): TokenGenerator<C, U, S> | Promise<TokenGenerator<C, U, S>>;
  /** Builds the fixture user. Defaults to `{ id: "u1", username: "user1" }`. */
  makeUser?(): U;
  /** Builds the fixture client. Defaults to `{ id: "client-1" }`. */
  makeClient?(): C;
  /** Overrides the name passed to the outer `describe` block. */
  describeName?: string;
}

const defaultMakeUser = <U extends MemoryUserShape>(): U =>
  ({ id: "u1", username: "user1" }) as U;
const defaultMakeClient = <C extends ClientInterface>(): C =>
  ({ id: "client-1" }) as C;
const defaultMakeScope = <S extends ScopeInterface>(value: string): S =>
  new BasicScope(value) as unknown as S;

/** Runs the {@link TokenPolicy} contract suite. */
export function runTokenPolicyContractTests<
  C extends ClientInterface,
  U extends MemoryUserShape,
  S extends ScopeInterface = BasicScope,
>(options: TokenPolicyContractOptions<C, U, S>): void {
  const makeUser = options.makeUser ?? defaultMakeUser<U>;
  const makeClient = options.makeClient ?? defaultMakeClient<C>;
  const makeScope = options.makeScope ?? defaultMakeScope<S>;
  const supportedScope = options.supportedScope ?? "read";
  const clock = options.clock ?? systemClock;

  describe(options.describeName ?? "TokenPolicy contract", () => {
    it("grants a supported scope to a client and user [contract:token-policy/grants-supported-scope-client-user]", async () => {
      const policy = await options.makePolicy();
      const decision = await policy.acceptedScope(
        makeClient(),
        makeUser(),
        makeScope(supportedScope),
      );
      expect(
        decision.kind === "grant" ? decision.scope.toString() : decision.kind,
      ).toBe(decision.kind === "grant" ? supportedScope : "accept");
    });

    it("does not refuse a supported scope for a client with no user [contract:token-policy/accepts-scope-client-no-user]", async () => {
      const policy = await options.makePolicy();
      const decision = await policy.acceptedScope(
        makeClient(),
        undefined,
        makeScope(supportedScope),
      );
      assert(
        decision.kind !== "reject",
        "scope must not be rejected for lack of a user",
      );
    });

    for (const withUser of [true, false]) {
      it(`dates an access token's expiry after now with${withUser ? "" : "out"} a user [contract:token-policy/dates-access-expiry-after-now]`, async () => {
        const policy = await options.makePolicy();
        const before = clock.now();
        const expiresAt = await policy.accessTokenExpiresAt(
          makeClient(),
          withUser ? makeUser() : undefined,
          makeScope(supportedScope),
        );
        if (expiresAt) expect(expiresAt.getTime()).toBeGreaterThan(before);
      });
    }

    it("dates a refresh token's expiry after now [contract:token-policy/dates-refresh-expiry-after-now]", async () => {
      const policy = await options.makePolicy();
      const before = clock.now();
      const expiresAt = await policy.refreshTokenExpiresAt(
        makeClient(),
        makeUser(),
        makeScope(supportedScope),
      );
      if (expiresAt) expect(expiresAt.getTime()).toBeGreaterThan(before);
    });

    it("ends a family no earlier than its anchor [contract:token-policy/ends-family-after-anchor]", async () => {
      const policy = await options.makePolicy();
      const anchor = new Date(clock.now());
      const expiresAt = await policy.refreshTokenFamilyExpiresAt(
        makeClient(),
        makeUser(),
        anchor,
        makeScope(supportedScope),
      );
      if (expiresAt) {
        expect(expiresAt.getTime()).toBeGreaterThan(anchor.getTime());
      }
    });
  });
}

/** Runs the {@link TokenGenerator} contract suite. */
export function runTokenGeneratorContractTests<
  C extends ClientInterface,
  U extends MemoryUserShape,
  S extends ScopeInterface = BasicScope,
>(options: TokenGeneratorContractOptions<C, U, S>): void {
  const makeUser = options.makeUser ?? defaultMakeUser<U>;
  const makeClient = options.makeClient ?? defaultMakeClient<C>;

  describe(options.describeName ?? "TokenGenerator contract", () => {
    it("produces unique access tokens [contract:token-generator/produces-unique-access-tokens]", async () => {
      const generator = await options.makeGenerator();
      const request = { client: makeClient(), user: makeUser() };
      const a = await generator.generateAccessToken(request);
      const b = await generator.generateAccessToken(request);
      expect(typeof a).toBe("string");
      expect(a).not.toBe(b);
    });

    it("produces unique refresh tokens [contract:token-generator/produces-unique-refresh-tokens]", async () => {
      const generator = await options.makeGenerator();
      const request = { client: makeClient(), user: makeUser() };
      const a = await generator.generateRefreshToken(request);
      const b = await generator.generateRefreshToken(request);
      expect(typeof a).toBe("string");
      expect(a).not.toBe(b);
    });

    it("generates an access token for a client with no user [contract:token-generator/generates-access-token-client-no-user]", async () => {
      const generator = await options.makeGenerator();
      const accessToken = await generator.generateAccessToken({
        client: makeClient(),
      });
      expect(typeof accessToken).toBe("string");
      expect(accessToken).not.toBe("");
    });
  });
}
