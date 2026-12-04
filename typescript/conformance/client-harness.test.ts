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

  it("refuses a configuration DirectClient cannot honour instead of ignoring it", async () => {
    const response = await command("configure", {
      issuer: issuerUrl,
      client_id: "rp",
      token_endpoint_auth_method: "client_secret_post",
    });
    expect(response.status).toBe(400);
    expect(response.json.error_description).toMatch(/client_secret_post/);
  });
});
