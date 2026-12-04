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

function authorize(): Promise<Response> {
  return fetch(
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
      options: { introspection_clients: ["service"] },
    });
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({
      error_description:
        "option introspection_clients is not supported by this harness yet",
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
    const approved = new URL((await authorize()).headers.get("location")!);
    expect(approved.searchParams.get("code")).toBeTruthy();
    expect(
      (await control("login", { user: "user-alice", approve: "deny" })).status,
    ).toBe(204);
    const denied = new URL((await authorize()).headers.get("location")!);
    expect(denied.searchParams.get("error")).toBe("access_denied");
  });

  it("answers login_required with the state and issuer when nobody is signed in", async () => {
    expect(
      (await control("reset", { ...seed, login: { user: null } })).status,
    ).toBe(204);
    const location = new URL((await authorize()).headers.get("location")!);
    expect(location.origin + location.pathname).toBe(
      "https://rp.example/callback",
    );
    expect(Object.fromEntries(location.searchParams)).toEqual({
      error: "login_required",
      state: "s",
      iss: harness.url,
    });
  });

  it("signs the user out on an RP-initiated logout", async () => {
    expect((await control("reset", seed)).status).toBe(204);
    const logout = await fetch(`${harness.url}/end_session`, {
      redirect: "manual",
    });
    expect(logout.status).toBe(204);
    const location = new URL((await authorize()).headers.get("location")!);
    expect(location.searchParams.get("error")).toBe("login_required");
  });

  it("issues JWT access tokens only to clients registered for them", async () => {
    const clients = (seed.clients as Record<string, unknown>[]).map((client) =>
      client.id === "service"
        ? { ...client, access_token_format: "jwt" }
        : client,
    );
    expect((await control("reset", { ...seed, clients })).status).toBe(204);
    const token = async (id: string, secret: string): Promise<string> => {
      const response = await fetch(`${harness.url}/token`, {
        method: "POST",
        headers: { authorization: `Basic ${btoa(`${id}:${secret}`)}` },
        body: new URLSearchParams({ grant_type: "client_credentials" }),
      });
      return ((await response.json()) as { access_token: string }).access_token;
    };
    expect((await token("service", "service-secret")).split(".")).toHaveLength(
      3,
    );
    const opaque = clients.map((client) =>
      client.id === "service"
        ? { ...client, access_token_format: undefined }
        : client,
    );
    expect((await control("reset", { ...seed, clients: opaque })).status).toBe(
      204,
    );
    expect((await token("service", "service-secret")).split(".")).toHaveLength(
      1,
    );
  });

  it("accepts DPoP-bound clients only when the seed turns DPoP on", async () => {
    const clients = (seed.clients as Record<string, unknown>[]).map((client) =>
      client.id === "service"
        ? { ...client, dpop_bound_access_tokens: true }
        : client,
    );
    const without = await control("reset", { ...seed, clients });
    expect(without.status).toBe(400);
    expect(await without.json()).toMatchObject({
      error_description: "dpop_bound_access_tokens needs options.dpop",
    });
    const withDpop = await control("reset", {
      ...seed,
      clients,
      options: { dpop: true },
    });
    expect(withDpop.status).toBe(204);
    const response = await fetch(`${harness.url}/token`, {
      method: "POST",
      headers: { authorization: `Basic ${btoa("service:service-secret")}` },
      body: new URLSearchParams({ grant_type: "client_credentials" }),
    });
    expect(response.status).toBe(400);
  });

  it("records a device decision by user code and refuses an unknown one", async () => {
    const clients = [
      {
        id: "tv-app",
        grant_types: ["urn:ietf:params:oauth:grant-type:device_code"],
        token_endpoint_auth_method: "none",
      },
    ];
    expect((await control("reset", { ...seed, clients })).status).toBe(204);
    const authorization = (await (
      await fetch(`${harness.url}/device_authorization`, {
        method: "POST",
        body: new URLSearchParams({ client_id: "tv-app", scope: "read" }),
      })
    ).json()) as { device_code: string; user_code: string };
    expect((await control("device", { user_code: "not-a-code" })).status).toBe(
      400,
    );
    expect(
      (await control("device", { user_code: authorization.user_code })).status,
    ).toBe(204);
    const token = await fetch(`${harness.url}/token`, {
      method: "POST",
      body: new URLSearchParams({
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        client_id: "tv-app",
        device_code: authorization.device_code,
      }),
    });
    expect(token.status).toBe(200);
  });

  it("accepts only the seed's resource indicators", async () => {
    expect(
      (
        await control("reset", {
          ...seed,
          options: { resource_indicators: ["https://api.example/"] },
        })
      ).status,
    ).toBe(204);
    const token = (resource: string): Promise<Response> =>
      fetch(`${harness.url}/token`, {
        method: "POST",
        headers: { authorization: `Basic ${btoa("service:service-secret")}` },
        body: new URLSearchParams({
          grant_type: "client_credentials",
          resource,
        }),
      });
    expect((await token("https://api.example/")).status).toBe(200);
    const refused = await token("https://other.example/");
    expect(refused.status).toBe(400);
    expect(await refused.json()).toMatchObject({ error: "invalid_target" });
  });

  it("starts the server's clock at the seed's time and moves it only on a clock request", async () => {
    const clients = (seed.clients as Record<string, unknown>[]).map((client) =>
      client.id === "service"
        ? { ...client, access_token_format: "jwt" }
        : client,
    );
    expect(
      (await control("reset", { ...seed, clients, clock: 1_800_000_000 }))
        .status,
    ).toBe(204);
    const issuedAt = async (): Promise<unknown> => {
      const response = await fetch(`${harness.url}/token`, {
        method: "POST",
        headers: { authorization: `Basic ${btoa("service:service-secret")}` },
        body: new URLSearchParams({ grant_type: "client_credentials" }),
      });
      const { access_token } = (await response.json()) as {
        access_token: string;
      };
      return JSON.parse(atob(access_token.split(".")[1]!)).iat;
    };
    expect(await issuedAt()).toBe(1_800_000_000);
    const advanced = await control("clock", { advance: 60 });
    expect(advanced.status).toBe(200);
    expect(await advanced.json()).toEqual({ now: 1_800_000_060 });
    expect(await issuedAt()).toBe(1_800_000_060);
    const set = await control("clock", { set: 1_700_000_000 });
    expect(await set.json()).toEqual({ now: 1_700_000_000 });
    expect(await issuedAt()).toBe(1_700_000_000);
  });

  it("defaults the clock to 2026-01-01 and refuses a clock body it cannot apply", async () => {
    expect((await control("reset", seed)).status).toBe(204);
    expect(await (await control("clock", { advance: 1 })).json()).toEqual({
      now: 1767225601,
    });
    for (const body of [{ advance: 0 }, { advance: 1.5 }, { set: "now" }, {}]) {
      const refused = await control("clock", body);
      expect(refused.status).toBe(400);
      expect(await refused.json()).toMatchObject({ error: "invalid_request" });
    }
  });
});
