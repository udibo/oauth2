import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";

import { FakeServer } from "../../conformance/runner/src/fake-server.ts";
import {
  CookieJar,
  type RequestContext,
} from "../../conformance/runner/src/jar.ts";
import { BffClient } from "../src/client/bff-client.ts";
import type { OAuth2ClientEvent } from "../src/client/events.ts";
import { DEFAULT_CLOCK_SECONDS } from "./clock.ts";

const target = process.env.UDIBO_OAUTH2_BFF_TARGET;

describe.skipIf(!target)("BffClient against a BFF harness", () => {
  const origin = new URL(target ?? "http://127.0.0.1").origin;
  const issuer = new FakeServer();
  const upstream = new FakeServer();
  let jar: CookieJar;
  let signIdToken: (claims: Record<string, unknown>) => Promise<string>;

  async function control(path: string, body: unknown): Promise<void> {
    const response = await fetch(`${origin}/__conformance/${path}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
    expect(response.status, await response.text()).toBe(204);
  }

  async function request(
    url: string,
    context: RequestContext,
    init: RequestInit = {},
    fetchSite = context.crossSite ? "cross-site" : "same-origin",
  ): Promise<Response> {
    const parsed = new URL(url);
    const headers = new Headers(init.headers);
    const cookie = jar.header(parsed, DEFAULT_CLOCK_SECONDS, context);
    if (cookie !== undefined) headers.set("cookie", cookie);
    headers.set("sec-fetch-site", fetchSite);
    headers.set("sec-fetch-mode", context.navigation ? "navigate" : "cors");
    const response = await fetch(parsed, {
      ...init,
      headers,
      redirect: "manual",
    });
    jar.store(
      response.headers.getSetCookie(),
      parsed,
      DEFAULT_CLOCK_SECONDS,
      context,
    );
    return response;
  }

  const browserFetch: typeof fetch = (input, init) => {
    const url = input instanceof Request ? input.url : String(input);
    return request(
      new URL(url, origin).toString(),
      {
        crossSite: false,
        navigation: false,
        method: init?.method ?? "GET",
      },
      init,
    );
  };

  async function navigate(url: string, crossSite: boolean): Promise<Response> {
    const response = await request(
      url,
      { crossSite, navigation: true, method: "GET" },
      {},
      crossSite ? "cross-site" : "none",
    );
    await response.body?.cancel();
    return response;
  }

  async function signIn(client: BffClient): Promise<void> {
    issuer.script({
      "POST /token": {
        json: {
          access_token: "at-1",
          token_type: "Bearer",
          expires_in: 3600,
          refresh_token: "rt-1",
          id_token: await signIdToken({
            iss: issuer.url,
            aud: "bff",
            sub: "user-1",
            name: "Ada",
            iat: DEFAULT_CLOCK_SECONDS,
            exp: DEFAULT_CLOCK_SECONDS + 3600,
          }),
        },
      },
      "POST /revoke": { status: 200 },
    });
    const { url } = await client.login({ returnTo: "/dashboard" });
    const authorize = await navigate(url, false);
    expect(authorize.status).toBe(302);
    const state = new URL(authorize.headers.get("location")!).searchParams.get(
      "state",
    );
    const callback = await navigate(
      `${origin}/auth/callback?code=c-1&state=${state}&iss=${encodeURIComponent(issuer.url)}`,
      true,
    );
    expect(callback.status).toBe(302);
  }

  beforeAll(async () => {
    await issuer.start();
    await upstream.start();
    const { privateKey, publicKey } = await generateKeyPair("ES256");
    issuer.serveJwks({
      keys: [{ ...(await exportJWK(publicKey)), kid: "k1", alg: "ES256" }],
    });
    signIdToken = (claims) =>
      new SignJWT(claims)
        .setProtectedHeader({ alg: "ES256", kid: "k1", typ: "JWT" })
        .sign(privateKey);
  });

  afterAll(async () => {
    await issuer.close();
    await upstream.close();
  });

  beforeEach(async () => {
    issuer.reset();
    upstream.reset();
    jar = new CookieJar();
    await control("bff/reset", {});
    await control("bff/configure", {
      issuer: issuer.url,
      client_id: "bff",
      client_secret: "bff-secret",
      scope: "openid profile",
      api_upstream: `${upstream.url}/v1`,
    });
  });

  function client(): BffClient {
    return new BffClient({
      endpoints: { baseUrl: origin },
      fetch: browserFetch,
    });
  }

  it("reads a signed-out session from the BFF without an error", async () => {
    const bff = client();
    const events: OAuth2ClientEvent[] = [];
    bff.subscribe((event) => events.push(event));
    expect(await bff.getSession()).toMatchObject({
      isAuthenticated: false,
      user: null,
    });
    expect(events).toEqual([]);
  });

  it("builds a login URL the BFF redirects to the issuer from", async () => {
    const { url } = await client().login({ returnTo: "/dashboard" });
    expect(url).toBe(`${origin}/auth/login?return_to=%2Fdashboard`);
    const response = await navigate(url, false);
    expect(response.headers.get("location")).toMatch(
      new RegExp(`^${issuer.url}/authorize\\?`),
    );
  });

  it("reads the session and user after sign-in", async () => {
    const bff = client();
    await signIn(bff);
    const session = await bff.getSession();
    expect(session).toMatchObject({
      isAuthenticated: true,
      user: { sub: "user-1", name: "Ada" },
      sessionExpiresInSeconds: 3600,
    });
    expect(await bff.getUser()).toMatchObject({ sub: "user-1" });
    expect(await bff.renewSession()).toMatchObject({ isAuthenticated: true });
  });

  it("calls the upstream API through the BFF proxy with the CSRF header", async () => {
    const bff = client();
    await signIn(bff);
    upstream.script({ "POST /v1/items": { status: 201, json: { id: 3 } } });
    const response = await bff.fetch(`${origin}/api/items`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ name: "three" }),
    });
    expect(response.status).toBe(201);
    expect(await response.json()).toEqual({ id: 3 });
    expect(upstream.received("POST /v1/items")[0]).toMatchObject({
      headers: { authorization: "Bearer at-1" },
      body: '{"name":"three"}',
    });
  });

  it("signs out through the logout URL and then reports the 401 as session_expired", async () => {
    const bff = client();
    const events: OAuth2ClientEvent[] = [];
    bff.subscribe((event) => events.push(event));
    await signIn(bff);
    const { url = "" } = await bff.logout({ returnTo: "/" });
    expect(url).toBe(`${origin}/auth/logout?return_to=%2F`);
    const response = await navigate(url, false);
    expect(response.status).toBe(302);
    expect(issuer.received("POST /revoke")).toHaveLength(1);
    expect(await bff.getSession()).toMatchObject({ isAuthenticated: false });
    expect(events).toEqual([{ type: "logged_out", reason: "user" }]);
    upstream.script({ "GET /v1/items": { json: {} } });
    expect((await bff.fetch(`${origin}/api/items`)).status).toBe(401);
    expect(events).toEqual([
      { type: "logged_out", reason: "user" },
      { type: "logged_out", reason: "session_expired" },
    ]);
  });
});
