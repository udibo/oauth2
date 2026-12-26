import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";

import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { startClientHarness } from "./client-harness.ts";

let harness: { url: string; close(): Promise<void> };
let issuer: Server;
let issuerUrl: string;
const tokenRequests: string[] = [];

beforeAll(async () => {
  issuer = createServer((request, response) => {
    if (
      request.url === "/.well-known/oauth-authorization-server" ||
      request.url === "/.well-known/openid-configuration"
    ) {
      response.writeHead(200, { "content-type": "application/json" }).end(
        JSON.stringify({
          issuer: issuerUrl,
          authorization_endpoint: `${issuerUrl}/authorize`,
          token_endpoint: `${issuerUrl}/token`,
          revocation_endpoint: `${issuerUrl}/revoke`,
          authorization_response_iss_parameter_supported: true,
        }),
      );
      return;
    }
    let body = "";
    request.on("data", (chunk: Buffer) => (body += chunk.toString()));
    request.on("end", () => {
      tokenRequests.push(body);
      response.writeHead(200, { "content-type": "application/json" }).end(
        JSON.stringify({
          access_token: "at-1",
          token_type: "Bearer",
          expires_in: 60,
          refresh_token: "rt-1",
        }),
      );
    });
  });
  await new Promise<void>((resolve) => issuer.listen(0, "127.0.0.1", resolve));
  issuerUrl = `http://127.0.0.1:${(issuer.address() as AddressInfo).port}`;
  harness = await startClientHarness();
});

afterAll(async () => {
  await harness.close();
  await new Promise((resolve) => issuer.close(resolve));
});

async function command(
  name: string,
  body: unknown = {},
): Promise<{ status: number; json: Record<string, unknown> }> {
  const response = await fetch(`${harness.url}/__conformance/client/${name}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  return {
    status: response.status,
    json: (await response.json()) as Record<string, unknown>,
  };
}

describe("the client harness", () => {
  it("drives DirectClient from authorize to the token response, secrets included", async () => {
    expect((await command("reset")).status).toBe(200);
    await command("configure", {
      issuer: issuerUrl,
      client_id: "rp",
      client_secret: "rp-secret",
      redirect_uri: "https://rp.example/callback",
    });
    const authorize = await command("authorize", { scope: "openid" });
    const state = new URL(String(authorize.json.url)).searchParams.get("state");
    const callback = await command("callback", {
      url: `https://rp.example/callback?code=c-1&state=${state}&iss=${encodeURIComponent(issuerUrl)}`,
    });
    expect(callback).toEqual({
      status: 200,
      json: expect.objectContaining({
        access_token: "at-1",
        refresh_token: "rt-1",
        token_type: "Bearer",
      }),
    });
    expect(new URLSearchParams(tokenRequests.at(-1)).get("code")).toBe("c-1");
  });

  it("answers 400 with the OAuth2 error code, or client_error for a local failure", async () => {
    await command("reset");
    expect(await command("authorize", { scope: "openid" })).toEqual({
      status: 400,
      json: { error: "client_error", error_description: "configure first" },
    });
    await command("configure", {
      issuer: issuerUrl,
      client_id: "rp",
      redirect_uri: "https://rp.example/callback",
    });
    const authorize = await command("authorize", { scope: "openid" });
    const state = new URL(String(authorize.json.url)).searchParams.get("state");
    const denied = await command("callback", {
      url: `https://rp.example/callback?error=access_denied&state=${state}&iss=${encodeURIComponent(issuerUrl)}`,
    });
    expect(denied.status).toBe(400);
    expect(denied.json.error).toBe("access_denied");
  });

  it("refreshes, calls a resource with the token, and revokes what it holds", async () => {
    await command("reset");
    await command("configure", {
      issuer: issuerUrl,
      client_id: "rp",
      client_secret: "rp-secret",
      redirect_uri: "https://rp.example/callback",
    });
    const authorize = await command("authorize", {
      scope: "openid",
      extra: { prompt_hint: "x" },
    });
    expect(String(authorize.json.url)).toContain("prompt_hint=x");
    const state = new URL(String(authorize.json.url)).searchParams.get("state");
    await command("callback", {
      url: `https://rp.example/callback?code=c-1&state=${state}&iss=${encodeURIComponent(issuerUrl)}`,
    });
    expect((await command("refresh")).json.access_token).toBe("at-1");
    expect(new URLSearchParams(tokenRequests.at(-1)).get("grant_type")).toBe(
      "refresh_token",
    );
    const resource = await command("request", {
      method: "POST",
      url: `${issuerUrl}/resource`,
      body: { a: 1 },
    });
    expect(resource.json).toMatchObject({
      status: 200,
      body: { access_token: "at-1" },
    });
    expect(tokenRequests.at(-1)).toBe('{"a":1}');
    expect(
      (await command("revoke", { token_type_hint: "refresh_token" })).status,
    ).toBe(200);
    expect(new URLSearchParams(tokenRequests.at(-1)).get("token")).toBe("rt-1");
    expect((await command("revoke")).status).toBe(200);
    expect((await command("logout")).status).toBe(200);
  });

  it("moves the clock, reports it in epoch seconds and starts it over on reset", async () => {
    const clock = (body: unknown): Promise<Response> =>
      fetch(`${harness.url}/__conformance/clock`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
    expect(await (await clock({ advance: 60 })).json()).toEqual({
      now: 1767225660,
    });
    expect(await (await clock({ set: 1800000000 })).json()).toEqual({
      now: 1800000000,
    });
    expect((await clock({ advance: -5 })).status).toBe(400);
    await command("reset");
    expect(await (await clock({ advance: 1 })).json()).toEqual({
      now: 1767225601,
    });
  });

  it("reads token expiry from the harness clock", async () => {
    await command("reset");
    await command("configure", {
      issuer: issuerUrl,
      client_id: "rp",
      client_secret: "secret",
      redirect_uri: "https://rp.example/callback",
    });
    const authorize = await command("authorize");
    const state = new URL(String(authorize.json.url)).searchParams.get("state");
    const tokens = await command("callback", {
      url: `https://rp.example/callback?code=c&state=${state}&iss=${encodeURIComponent(issuerUrl)}`,
    });
    expect(tokens.json.expires_at).toBe(1767225600 + 60);
  });

  it("answers info, and refuses unknown commands and non-POST controls", async () => {
    expect(
      await (await fetch(`${harness.url}/__conformance/info`)).json(),
    ).toEqual({ language: "typescript", role: "client" });
    expect(
      (await fetch(`${harness.url}/__conformance/client/reset`)).status,
    ).toBe(405);
    const clock = await fetch(`${harness.url}/__conformance/clock`, {
      method: "POST",
      body: "{}",
    });
    expect(clock.status).toBe(400);
    expect(
      (
        await fetch(`${harness.url}/__conformance/elsewhere`, {
          method: "POST",
        })
      ).status,
    ).toBe(404);
    await command("configure", { issuer: issuerUrl, client_id: "rp" });
    expect((await command("launch")).json.error_description).toBe(
      "no client command launch",
    );
    expect((await command("revoke")).json.error_description).toBe(
      "no access_token held",
    );
    expect(
      (
        await command("configure", {
          issuer: issuerUrl,
          client_id: "rp",
          timeout_ms: 5,
        })
      ).status,
    ).toBe(200);
  });

  it("refuses a configuration DirectClient cannot honour instead of ignoring it", async () => {
    const response = await command("configure", {
      issuer: issuerUrl,
      client_id: "rp",
      client_secret: "s",
      token_endpoint_auth_method: "private_key_jwt",
    });
    expect(response.status).toBe(400);
    expect(response.json.error_description).toMatch(/private_key_jwt/);
  });

  it("passes client_secret_post and allow_private_network through", async () => {
    for (const body of [
      { token_endpoint_auth_method: "client_secret_post", client_secret: "s" },
      { allow_private_network: false },
      { allow_private_network: true },
    ]) {
      expect(
        (
          await command("configure", {
            issuer: issuerUrl,
            client_id: "rp",
            ...body,
          })
        ).status,
      ).toBe(200);
    }
  });
});
