import { Secret } from "../models/secret.ts";
import { describe, expect, it } from "vitest";
import { rejection } from "../_test_assert.ts";
import { ServerError } from "../errors.ts";
import { MemoryAuthRequestStorage } from "./storage.ts";
import { DirectClient } from "./direct-client.ts";
import { ID_TOKEN_CLOCK_TOLERANCE_SECONDS } from "./_id-token.ts";

const ISSUER = "https://auth.example.com";
const NOW_MS = 1_800_000_000_000;
const NOW = NOW_MS / 1000;

function jwt(claims: Record<string, unknown>): string {
  const segment = (value: unknown) =>
    Buffer.from(JSON.stringify(value)).toString("base64url");
  return `${segment({ alg: "ES256" })}.${segment(claims)}.sig`;
}

const valid = { iss: ISSUER, aud: "app", sub: "user-1", exp: NOW + 60 };

function clientAnswering(
  idToken: string,
  options: { issuer?: boolean } = {},
): { client: DirectClient; storage: MemoryAuthRequestStorage } {
  const storage = new MemoryAuthRequestStorage();
  const client = new DirectClient({
    clientId: "app",
    redirectUri: "https://app.example.com/callback",
    authRequestStorage: storage,
    clock: { now: () => NOW_MS },
    ...(options.issuer === false
      ? {
          endpoints: {
            authorization: `${ISSUER}/authorize`,
            token: `${ISSUER}/token`,
          },
        }
      : { issuer: ISSUER }),
    fetch: (input) => {
      const url = input instanceof Request ? input.url : String(input);
      if (url.includes("/.well-known/")) {
        return Promise.resolve(
          Response.json({
            issuer: ISSUER,
            authorization_endpoint: `${ISSUER}/authorize`,
            token_endpoint: `${ISSUER}/token`,
          }),
        );
      }
      return Promise.resolve(
        Response.json({
          access_token: "at",
          token_type: "Bearer",
          expires_in: 3600,
          id_token: idToken,
        }),
      );
    },
  });
  return { client, storage };
}

async function exchange(
  idToken: string,
  options: { issuer?: boolean; origin?: string } = {},
) {
  const { client, storage } = clientAnswering(idToken, options);
  await storage.set("s-1", {
    codeVerifier: new Secret("v".repeat(43)),
    createdAt: NOW_MS,
  });
  return await client.exchangeAuthorizationCode("code", "s-1", {
    ...(options.origin ? { origin: options.origin } : {}),
  });
}

describe("ID token claims from the token endpoint (OIDC Core §3.1.3.7)", () => {
  it("accepts an ID token for this client from the issuer that has not expired", async () => {
    const { tokens } = await exchange(jwt(valid));
    expect(tokens.idToken?.expose()).toBe(jwt(valid));
  });

  it("accepts an aud list that includes this client", async () => {
    await exchange(jwt({ ...valid, aud: ["api", "app"] }));
  });

  it("refuses an ID token whose aud does not include this client", async () => {
    await rejection(
      () => exchange(jwt({ ...valid, aud: ["api", "other"] })),
      ServerError,
      "aud does not include this client",
    );
  });

  it("refuses an ID token from another issuer", async () => {
    await rejection(
      () => exchange(jwt({ ...valid, iss: "https://evil.example" })),
      ServerError,
      "iss is not the issuer",
    );
  });

  it("accepts the issuer moved to the origin the login was retargeted at", async () => {
    await exchange(jwt({ ...valid, iss: "https://preview.example.com" }), {
      origin: "https://preview.example.com",
    });
  });

  it("checks no iss when the client knows no issuer", async () => {
    await exchange(jwt({ ...valid, iss: "https://elsewhere.example" }), {
      issuer: false,
    });
  });

  it("refuses an ID token whose exp plus the clock tolerance has been reached", async () => {
    await rejection(
      () =>
        exchange(
          jwt({ ...valid, exp: NOW - ID_TOKEN_CLOCK_TOLERANCE_SECONDS }),
        ),
      ServerError,
      "has expired",
    );
  });

  it("accepts an ID token expired by less than the clock tolerance", async () => {
    await exchange(
      jwt({ ...valid, exp: NOW - ID_TOKEN_CLOCK_TOLERANCE_SECONDS + 1 }),
    );
  });

  it("refuses an ID token without exp", async () => {
    const { exp: _, ...withoutExp } = valid;
    await rejection(
      () => exchange(jwt(withoutExp)),
      ServerError,
      "has expired",
    );
  });

  it("refuses an ID token that is not a JWT", async () => {
    await rejection(
      () => exchange("not-a-jwt"),
      ServerError,
      "not a JWT with a JSON object payload",
    );
  });

  it.each([
    ["a number", 42],
    [
      "a JSON array payload",
      `e30.${Buffer.from("[1]").toString("base64url")}.sig`,
    ],
    [
      "a payload that is not JSON",
      `e30.${Buffer.from("{").toString("base64url")}.sig`,
    ],
    [
      "a payload that is not UTF-8",
      `e30.${Buffer.from([0xff]).toString("base64url")}.sig`,
    ],
  ])("refuses an id_token that is %s", async (_, idToken) => {
    await rejection(
      () => exchange(idToken as string),
      ServerError,
      "not a JWT with a JSON object payload",
    );
  });

  it("refuses a refreshed ID token for another client", async () => {
    const { client } = clientAnswering(jwt({ ...valid, aud: "other" }));
    await rejection(
      () => client.exchangeRefreshToken("rt"),
      ServerError,
      "aud does not include this client",
    );
  });

  it("refuses a refreshed ID token from another issuer even at the session's origin", async () => {
    const { client } = clientAnswering(
      jwt({ ...valid, iss: "https://evil.example" }),
    );
    await rejection(
      () =>
        client.exchangeRefreshToken("rt", {
          origin: "https://preview.example.com",
        }),
      ServerError,
      "iss is not the issuer",
    );
  });
});
