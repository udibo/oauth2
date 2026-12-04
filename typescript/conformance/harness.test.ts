import { readFileSync } from "node:fs";

import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { startHarness } from "./harness.ts";

const seed = JSON.parse(
  readFileSync(
    new URL("../../conformance/fixtures/seeds/default.json", import.meta.url),
    "utf8",
  ),
) as Record<string, unknown>;

let harness: { url: string; close(): Promise<void> };

beforeAll(async () => {
  harness = await startHarness();
});

afterAll(async () => {
  await harness.close();
});

function control(path: string, body: unknown): Promise<Response> {
  return fetch(`${harness.url}/__conformance/${path}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
}

describe("the conformance harness", () => {
  it("answers not_seeded before the first reset", async () => {
    const response = await fetch(`${harness.url}/token`, { method: "POST" });
    expect(response.status).toBe(503);
    expect(await response.json()).toEqual({ error: "not_seeded" });
  });

  it("refuses a seed it cannot honour instead of ignoring part of it", async () => {
    const response = await control("reset", {
      ...seed,
      options: { dpop: true },
    });
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({
      error_description: "option dpop is not supported by this harness yet",
    });
  });

  it("serves the seeded server at its own origin as the issuer", async () => {
    expect((await control("reset", seed)).status).toBe(204);
    const metadata = (await (
      await fetch(`${harness.url}/.well-known/openid-configuration`)
    ).json()) as Record<string, unknown>;
    expect(metadata.issuer).toBe(harness.url);
    expect(metadata.token_endpoint).toBe(`${harness.url}/token`);
  });

  it("signs the user in from the login block, and a login change applies to the next request", async () => {
    expect((await control("reset", seed)).status).toBe(204);
    const authorize = (): Promise<Response> =>
      fetch(
        `${harness.url}/authorize?${new URLSearchParams({
          response_type: "code",
          client_id: "web-app",
          redirect_uri: "https://rp.example/callback",
          scope: "openid",
          state: "s",
          code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
          code_challenge_method: "S256",
        })}`,
        { redirect: "manual" },
      );
    const approved = new URL((await authorize()).headers.get("location")!);
    expect(approved.searchParams.get("code")).toBeTruthy();
    expect(
      (await control("login", { user: "user-alice", approve: "deny" })).status,
    ).toBe(204);
    const denied = new URL((await authorize()).headers.get("location")!);
    expect(denied.searchParams.get("error")).toBe("access_denied");
  });

  it("refuses a clock change until the package has an injectable clock", async () => {
    const response = await control("clock", { advance: 60 });
    expect(response.status).toBe(400);
  });
});
