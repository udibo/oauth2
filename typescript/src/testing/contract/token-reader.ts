/**
 * Contract test suite for {@link TokenReader} implementations.
 *
 * A resource server only ever calls `getToken`, so the contract is small
 * and strict: an accepted token comes back with the same access-token
 * string and a projected client, and anything the reader cannot validate
 * resolves to `undefined` rather than throwing — `undefined` is what the
 * resource server turns into `invalid_token`. Thrown errors are reserved
 * for transport and misconfiguration.
 *
 * Run it against the shipped readers, or against your own reader when your
 * API validates tokens out of a shared database.
 *
 * @example
 * ```ts
 * import { runTokenReaderContractTests } from "@udibo/oauth2/testing/contract";
 * import type { Client, TokenReader } from "@udibo/oauth2/server";
 *
 * interface AppUser {
 *   id: string;
 *   username: string;
 * }
 * declare function freshTokenReader(): Promise<
 *   TokenReader<{ client: Client; user: AppUser }>
 * >;
 *
 * runTokenReaderContractTests<{ client: Client; user: AppUser }>({
 *   setup: async () => ({
 *     reader: await freshTokenReader(),
 *     validAccessToken: "seeded-token",
 *     expected: { clientId: "my-client", userId: "u1", scope: "read" },
 *     invalidAccessTokens: ["unknown-token", "revoked-token"],
 *   }),
 * });
 * ```
 *
 * @module
 */

import "../_secret-equality.ts";
import { afterEach, assert, beforeEach, describe, expect, it } from "vitest";
import type { OAuth2Types } from "../../models/types.ts";
import type { TokenReader } from "../../server/services/token.ts";

/** The reader under test plus the tokens the suite exercises it with. */
export interface TokenReaderContractFixture<App extends OAuth2Types> {
  /** The reader under test. */
  reader: TokenReader<App>;
  /** An access token the reader must accept. */
  validAccessToken: string;
  /** What the accepted token must project. */
  expected: {
    /** `client.id` the reader must report for {@linkcode validAccessToken}. */
    clientId: string;
    /** `user.id` the reader must report, when the token represents a user. */
    userId?: string;
    /** Granted scope, as its string form, when the token carries one. */
    scope?: string;
  };
  /**
   * Access tokens the reader must reject with `undefined` — at minimum one
   * it has never seen. Add the rejection paths specific to your reader
   * (revoked, expired, wrong audience) to widen the coverage.
   */
  invalidAccessTokens: string[];
  /** Releases anything `setup` allocated (a mock server, a database). */
  cleanup?(): Promise<void> | void;
}

/** Options for {@link runTokenReaderContractTests}. */
export interface TokenReaderContractOptions<App extends OAuth2Types> {
  /**
   * Builds a fresh fixture for each test. Must be isolated — one test
   * leaking state into another defeats the contract guarantees.
   */
  setup():
    | Promise<TokenReaderContractFixture<App>>
    | TokenReaderContractFixture<App>;
  /** Overrides the name passed to the outer `describe` block. */
  describeName?: string;
}

/** Runs the {@link TokenReader} contract suite. */
export function runTokenReaderContractTests<App extends OAuth2Types>(
  options: TokenReaderContractOptions<App>,
): void {
  describe(options.describeName ?? "TokenReader contract", () => {
    let fixture: TokenReaderContractFixture<App>;

    beforeEach(async () => {
      fixture = await options.setup();
    });

    afterEach(async () => {
      await fixture.cleanup?.();
    });

    it("echoes back the access token it was given [contract:token-reader/echoes-back-access-token-was]", async () => {
      const token = await fixture.reader.getToken(fixture.validAccessToken);
      expect(token?.accessToken?.expose()).toBe(fixture.validAccessToken);
    });

    it("projects the client the token was issued to [contract:token-reader/projects-client-token-was-issued]", async () => {
      const token = await fixture.reader.getToken(fixture.validAccessToken);
      expect(token?.client.id).toBe(fixture.expected.clientId);
    });

    it("projects the user the token was issued for [contract:token-reader/projects-user-token-was-issued]", async () => {
      const token = await fixture.reader.getToken(fixture.validAccessToken);
      expect((token?.user as { id?: string } | undefined)?.id).toBe(
        fixture.expected.userId,
      );
    });

    it("exposes the granted scope [contract:token-reader/exposes-granted-scope]", async () => {
      const token = await fixture.reader.getToken(fixture.validAccessToken);
      expect(token?.scope?.toString()).toBe(fixture.expected.scope);
    });

    it("exposes an expiry as a Date when the token carries one [contract:token-reader/exposes-expiry-date-token-carries]", async () => {
      const token = await fixture.reader.getToken(fixture.validAccessToken);
      assert(
        token?.accessTokenExpiresAt === undefined ||
          token.accessTokenExpiresAt instanceof Date,
      );
    });

    it("resolves undefined for tokens it cannot validate [contract:token-reader/resolves-undefined-tokens-cannot-validate]", async () => {
      for (const accessToken of fixture.invalidAccessTokens) {
        expect(
          await fixture.reader.getToken(accessToken),
          `expected ${accessToken} to be rejected with undefined`,
        ).toBe(undefined);
      }
    });
  });
}
