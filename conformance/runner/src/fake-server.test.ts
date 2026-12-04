import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { FakeServer } from "./fake-server.ts";

const fake = new FakeServer();

beforeAll(async () => {
  await fake.start();
});

afterAll(async () => {
  await fake.close();
});

describe("FakeServer", () => {
  it("publishes metadata for its own URL until a scenario scripts discovery", async () => {
    fake.reset();
    const metadata = (await (await fetch(`${fake.url}/.well-known/oauth-authorization-server`)).json()) as Record<string, unknown>;
    expect(metadata.issuer).toBe(fake.url);
    expect(metadata.token_endpoint).toBe(`${fake.url}/token`);
    fake.script({ "GET /.well-known/oauth-authorization-server": { json: { issuer: "https://other.example" } } });
    expect(await (await fetch(`${fake.url}/.well-known/oauth-authorization-server`)).json()).toEqual({
      issuer: "https://other.example",
    });
  });

  it("answers a route's script in order, repeats the last response, and 404s anything unscripted", async () => {
    fake.reset();
    fake.script({
      "POST /token": [{ status: 400, headers: { "dpop-nonce": "n" }, json: { error: "use_dpop_nonce" } }, { json: { access_token: "a" } }],
    });
    const post = (): Promise<Response> => fetch(`${fake.url}/token`, { method: "POST", body: new URLSearchParams({ a: "1" }) });
    const first = await post();
    expect(first.status).toBe(400);
    expect(first.headers.get("dpop-nonce")).toBe("n");
    expect(await (await post()).json()).toEqual({ access_token: "a" });
    expect(await (await post()).json()).toEqual({ access_token: "a" });
    expect((await fetch(`${fake.url}/elsewhere`)).status).toBe(404);
  });

  it("records each request's query, headers and repeated form fields by route", async () => {
    fake.reset();
    await fetch(`${fake.url}/token?x=1`, {
      method: "POST",
      headers: { authorization: "Basic abc" },
      body: new URLSearchParams([["scope", "a"], ["scope", "b"], ["code", "c"]]),
    });
    expect(fake.received("POST /token")).toEqual([
      expect.objectContaining({
        method: "POST",
        path: "/token",
        query: { x: "1" },
        form: { scope: ["a", "b"], code: "c" },
        headers: expect.objectContaining({ authorization: "Basic abc" }),
      }),
    ]);
    expect(fake.received("GET /token")).toEqual([]);
  });
});
