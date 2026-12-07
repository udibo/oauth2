import { connect } from "node:net";
import { networkInterfaces } from "node:os";

import { assert, describe, expect, it, vi } from "vitest";
import { rejection } from "../../_test_assert.ts";
import { DirectClient } from "../../client/direct-client.ts";
import { JwksTokenReader } from "../../server/jwks-token-reader.ts";
import {
  exportSigningKeyJwk,
  generateSigningKey,
  importSigningKeyJwk,
  type SigningKey,
  verifyJwt,
} from "../../server/signing-keys.ts";
import {
  generateCodeChallenge,
  generateCodeVerifier,
} from "../../utils/pkce.ts";

import { defaultDevIdpConfig, type DevIdpConfig } from "./config.ts";
import {
  ADMIN_TOKEN_HEADER,
  type DevIdentityProvider,
  isLoopbackHostname,
  startDevIdentityProvider,
} from "./server.ts";

const mlDsaSupported = await crypto.subtle
  .generateKey({ name: "ML-DSA-44" }, false, ["sign", "verify"])
  .then(
    () => true,
    () => false,
  );

const REDIRECT_URI = "http://localhost:3000/callback";
const USERNAME = "alice@example.com";
const PASSWORD = "password";

function testConfig(overrides: Partial<DevIdpConfig> = {}): DevIdpConfig {
  return {
    ...defaultDevIdpConfig(),
    hostname: "127.0.0.1",
    port: 0,
    ...overrides,
  };
}

async function withIdp(
  options: {
    config?: Partial<DevIdpConfig>;
    signingKey?: SigningKey;
    allowRemoteAccess?: boolean;
  },
  fn: (idp: DevIdentityProvider) => Promise<void>,
): Promise<void> {
  const idp = await startDevIdentityProvider({
    config: testConfig(options.config),
    signingKeys: [options.signingKey ?? (await generateSigningKey())],
    ...(options.allowRemoteAccess ? { allowRemoteAccess: true } : {}),
  });
  try {
    await fn(idp);
  } finally {
    await idp.shutdown();
    await idp.finished;
  }
}

async function rawExchange(
  idp: DevIdentityProvider,
  request: string,
): Promise<string> {
  const socket = connect({ host: idp.hostname, port: idp.port });
  const chunks: Buffer[] = [];
  const closed = new Promise<void>((resolve, reject) => {
    socket.on("data", (chunk: Buffer) => chunks.push(chunk));
    socket.once("error", reject);
    socket.once("close", () => resolve());
  });
  socket.write(request);
  await closed;
  return Buffer.concat(chunks).toString("utf8");
}

function adminInit(idp: DevIdentityProvider, body?: unknown): RequestInit {
  const headers: Record<string, string> = {
    [ADMIN_TOKEN_HEADER]: idp.adminToken,
  };
  if (body === undefined) return { headers };
  return {
    method: "POST",
    headers: { ...headers, "content-type": "application/json" },
    body: JSON.stringify(body),
  };
}

class Browser {
  #cookies = new Map<string, string>();

  async fetch(url: string | URL, init: RequestInit = {}): Promise<Response> {
    const headers = new Headers(init.headers);
    const cookie = [...this.#cookies]
      .map(([name, value]) => `${name}=${value}`)
      .join("; ");
    if (cookie) headers.set("cookie", cookie);
    const response = await fetch(url, {
      ...init,
      headers,
      redirect: "manual",
    });
    for (const entry of response.headers.getSetCookie()) {
      const [pair] = entry.split(";");
      const separator = pair.indexOf("=");
      const name = pair.slice(0, separator).trim();
      const value = pair.slice(separator + 1).trim();
      if (value === "") this.#cookies.delete(name);
      else this.#cookies.set(name, value);
    }
    return response;
  }
}

function authorizeUrl(
  idp: DevIdentityProvider,
  challenge: string,
  overrides: Record<string, string> = {},
): string {
  const url = new URL("/authorize", idp.url);
  url.search = new URLSearchParams({
    response_type: "code",
    client_id: "dev-client",
    redirect_uri: REDIRECT_URI,
    scope: "openid profile email",
    state: "test-state",
    code_challenge: challenge,
    code_challenge_method: "S256",
    ...overrides,
  }).toString();
  return url.toString();
}

function pathOf(url: string): string {
  const { pathname, search } = new URL(url);
  return `${pathname}${search}`;
}

async function signIn(
  browser: Browser,
  idp: DevIdentityProvider,
  returnTo: string,
  credentials: Record<string, string> = {
    username: USERNAME,
    password: PASSWORD,
  },
): Promise<Response> {
  const path = returnTo.startsWith("/") ? returnTo : pathOf(returnTo);
  const page = await browser.fetch(
    `${idp.url}/login?${new URLSearchParams({ return_to: path })}`,
  );
  return await browser.fetch(`${idp.url}/login`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      return_to: path,
      form_token: formTokenOf(await page.text()),
      ...credentials,
    }),
  });
}

function formTokenOf(html: string): string {
  const token = html.match(/name="form_token" value="([^"]+)"/)?.[1];
  assert.exists(token, "the page has no form_token");
  return token;
}

async function exchangeCode(
  idp: DevIdentityProvider,
  code: string,
  verifier: string,
): Promise<Record<string, string>> {
  const response = await fetch(`${idp.url}/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: REDIRECT_URI,
      client_id: "dev-client",
      client_secret: "dev-secret",
      code_verifier: verifier,
    }),
  });
  expect(response.status).toStrictEqual(200);
  return await response.json();
}

async function firstJwk(
  idp: DevIdentityProvider,
): Promise<JsonWebKey & { kid?: string }> {
  const response = await fetch(`${idp.url}/jwks`);
  expect(response.status).toStrictEqual(200);
  const { keys } = await response.json();
  return keys[0];
}

describe("dev identity provider", () => {
  it("completes the authorization code flow with PKCE over a socket", async () => {
    await withIdp({}, async (idp) => {
      const browser = new Browser();
      const verifier = generateCodeVerifier();
      const begin = authorizeUrl(idp, await generateCodeChallenge(verifier));

      const loginPage = await browser.fetch(begin);
      expect(loginPage.status).toStrictEqual(200);
      expect(loginPage.headers.get("content-type")!).toMatch(/text\/html/);
      const html = await loginPage.text();
      assert(html.includes('id="sign-in-form"'));

      const signedIn = await signIn(browser, idp, begin);
      expect(signedIn.status).toStrictEqual(303);
      await signedIn.body?.cancel();

      const authorized = await browser.fetch(
        new URL(signedIn.headers.get("location")!, idp.url),
      );
      expect(authorized.status).toStrictEqual(302);
      await authorized.body?.cancel();

      const redirect = new URL(authorized.headers.get("location")!);
      expect(redirect.origin + redirect.pathname).toStrictEqual(REDIRECT_URI);
      expect(redirect.searchParams.get("state")).toStrictEqual("test-state");
      const code = redirect.searchParams.get("code");
      assert.exists(code);

      const tokens = await exchangeCode(idp, code, verifier);
      assert.exists(tokens.access_token);
      assert.exists(tokens.refresh_token);
      assert.exists(tokens.id_token);

      const claims = await verifyJwt(tokens.id_token, await firstJwk(idp));
      expect(claims?.sub).toStrictEqual("user-alice");
      expect(claims?.iss).toStrictEqual(idp.url);
      expect(claims?.aud).toStrictEqual("dev-client");
      expect(claims?.email).toStrictEqual(USERNAME);

      const userinfo = await fetch(`${idp.url}/userinfo`, {
        headers: { authorization: `Bearer ${tokens.access_token}` },
      });
      expect(userinfo.status).toStrictEqual(200);
      expect((await userinfo.json()).preferred_username).toStrictEqual(
        USERNAME,
      );
    });
  });

  it("refuses an authorization request without a code_challenge by default", async () => {
    await withIdp({}, async (idp) => {
      const browser = new Browser();
      const begin = new URL(authorizeUrl(idp, "unused"));
      begin.searchParams.delete("code_challenge");
      begin.searchParams.delete("code_challenge_method");
      const signedIn = await signIn(browser, idp, pathOf(begin.toString()));
      await signedIn.body?.cancel();

      const authorized = await browser.fetch(begin);
      expect(authorized.status).toStrictEqual(302);
      await authorized.body?.cancel();
      const redirect = new URL(authorized.headers.get("location")!);
      expect(redirect.searchParams.get("error")).toStrictEqual(
        "invalid_request",
      );
      expect(redirect.searchParams.get("code")).toBeNull();
    });
  });

  it("completes the code flow without PKCE when requirePKCE is false", async () => {
    await withIdp({ config: { requirePKCE: false } }, async (idp) => {
      const browser = new Browser();
      const begin = new URL(authorizeUrl(idp, "unused"));
      begin.searchParams.delete("code_challenge");
      begin.searchParams.delete("code_challenge_method");
      const signedIn = await signIn(browser, idp, pathOf(begin.toString()));
      await signedIn.body?.cancel();

      const authorized = await browser.fetch(begin);
      expect(authorized.status).toStrictEqual(302);
      await authorized.body?.cancel();
      const code = new URL(
        authorized.headers.get("location")!,
      ).searchParams.get("code");
      assert.exists(code);

      const response = await fetch(`${idp.url}/token`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          redirect_uri: REDIRECT_URI,
          client_id: "dev-client",
          client_secret: "dev-secret",
        }),
      });
      expect(response.status).toStrictEqual(200);
      assert.exists((await response.json()).id_token);
    });
  });

  it("signs in from the seeded-user button without a password", async () => {
    await withIdp({}, async (idp) => {
      const browser = new Browser();
      const verifier = generateCodeVerifier();
      const begin = authorizeUrl(idp, await generateCodeChallenge(verifier));

      const signedIn = await signIn(browser, idp, begin, { as: USERNAME });
      expect(signedIn.status).toStrictEqual(303);
      await signedIn.body?.cancel();

      const authorized = await browser.fetch(
        new URL(signedIn.headers.get("location")!, idp.url),
      );
      expect(authorized.status).toStrictEqual(302);
      await authorized.body?.cancel();
      assert.exists(
        new URL(authorized.headers.get("location")!).searchParams.get("code"),
      );
    });
  });

  it("re-renders the sign-in page with an error on a bad password", async () => {
    await withIdp({}, async (idp) => {
      const browser = new Browser();
      const response = await signIn(browser, idp, "/", {
        username: USERNAME,
        password: "wrong",
      });

      expect(response.status).toStrictEqual(401);
      const html = await response.text();
      assert(html.includes('id="sign-in-error"'));
      expect(html).toMatch(/Unknown username or password/);
    });
  });

  it("drops the session on logout", async () => {
    await withIdp({}, async (idp) => {
      const browser = new Browser();
      const signedIn = await signIn(browser, idp, "/");
      await signedIn.body?.cancel();

      const loggedOut = await browser.fetch(`${idp.url}/logout`);
      expect(loggedOut.status).toStrictEqual(200);
      await loggedOut.text();

      const verifier = generateCodeVerifier();
      const retry = await browser.fetch(
        authorizeUrl(idp, await generateCodeChallenge(verifier)),
      );
      expect(retry.status).toStrictEqual(200);
      assert((await retry.text()).includes('id="sign-in-form"'));
    });
  });

  it("serves discovery and JWKS for the origin the request arrived on", async () => {
    await withIdp({}, async (idp) => {
      const response = await fetch(
        `${idp.url}/.well-known/openid-configuration`,
      );
      expect(response.status).toStrictEqual(200);
      const metadata = await response.json();

      expect(metadata.issuer).toStrictEqual(idp.url);
      expect(metadata.authorization_endpoint).toStrictEqual(
        `${idp.url}/authorize`,
      );
      expect(metadata.token_endpoint).toStrictEqual(`${idp.url}/token`);
      expect(metadata.jwks_uri).toStrictEqual(`${idp.url}/jwks`);
      expect(metadata.userinfo_endpoint).toStrictEqual(`${idp.url}/userinfo`);
      expect(metadata.id_token_signing_alg_values_supported).toStrictEqual([
        "ES256",
      ]);

      const jwk = await firstJwk(idp);
      expect(jwk.alg).toStrictEqual("ES256");
      expect(jwk.use).toStrictEqual("sig");
      expect("d" in jwk).toStrictEqual(false);
    });
  });

  it("ignores a forged Host header when stamping the issuer", async () => {
    await withIdp(
      { config: { hostname: "0.0.0.0" }, allowRemoteAccess: true },
      async (idp) => {
        const raw = await rawExchange(
          { ...idp, hostname: "127.0.0.1" },
          "GET /.well-known/openid-configuration HTTP/1.1\r\n" +
            "Host: evil.example\r\nConnection: close\r\n\r\n",
        );

        assert(raw.includes(`"issuer":"${idp.issuer}"`));
        expect(raw.includes("evil.example")).toStrictEqual(false);
      },
    );
  });

  it("refuses a Host that is not this server while bound to loopback (DNS rebinding)", async () => {
    await withIdp({}, async (idp) => {
      for (const path of ["/", "/token", "/.well-known/openid-configuration"]) {
        const raw = await rawExchange(
          idp,
          `GET ${path} HTTP/1.1\r\nHost: evil.example:${idp.port}\r\nConnection: close\r\n\r\n`,
        );
        expect(raw.split("\r\n")[0]).toStrictEqual(
          "HTTP/1.1 421 Misdirected Request",
        );
      }
    });
  });

  it("answers its loopback names and its issuer as Host", async () => {
    await withIdp(
      { config: { issuer: "http://idp.test:9000" } },
      async (idp) => {
        for (const host of [
          `127.0.0.1:${idp.port}`,
          `localhost:${idp.port}`,
          `LOCALHOST:${idp.port}`,
          `[::1]:${idp.port}`,
          "idp.test:9000",
        ]) {
          const raw = await rawExchange(
            idp,
            `GET /jwks HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\n\r\n`,
          );
          expect(raw.split("\r\n")[0], host).toStrictEqual("HTTP/1.1 200 OK");
        }
      },
    );
  });

  it("sends the page security headers on HTML and nosniff on everything", async () => {
    await withIdp({}, async (idp) => {
      const page = await fetch(`${idp.url}/`);
      await page.body?.cancel();
      expect(page.headers.get("content-security-policy")).toStrictEqual(
        "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
      );
      expect(page.headers.get("x-frame-options")).toStrictEqual("DENY");
      expect(page.headers.get("referrer-policy")).toStrictEqual("no-referrer");
      expect(page.headers.get("content-security-policy")).not.toContain(
        "form-action",
      );
      for (const path of ["/jwks", "/token", "/nowhere"]) {
        const response = await fetch(`${idp.url}${path}`);
        await response.body?.cancel();
        expect(
          response.headers.get("x-content-type-options"),
          path,
        ).toStrictEqual("nosniff");
      }
    });
  });

  it("pins the issuer when the config sets one", async () => {
    await withIdp({ config: { issuer: "https://idp.test" } }, async (idp) => {
      const metadata = await (
        await fetch(`${idp.url}/.well-known/openid-configuration`)
      ).json();

      expect(metadata.issuer).toStrictEqual("https://idp.test");
      expect(metadata.token_endpoint).toStrictEqual("https://idp.test/token");
    });
  });

  it("keeps the published JWKS stable across restarts with a pinned key", async () => {
    const key = await generateSigningKey();
    const jwk = await exportSigningKeyJwk(key);
    let first: (JsonWebKey & { kid?: string }) | undefined;
    let idToken: string | undefined;

    await withIdp(
      { signingKey: await importSigningKeyJwk(jwk) },
      async (idp) => {
        first = await firstJwk(idp);
        const tokens = await mintTokens(idp, { clientId: "dev-client" });
        idToken = tokens.id_token;
      },
    );

    await withIdp(
      { signingKey: await importSigningKeyJwk(jwk) },
      async (idp) => {
        const second = await firstJwk(idp);
        expect(second.kid).toStrictEqual(first!.kid);
        expect(second.x).toStrictEqual(first!.x);
        expect(second.y).toStrictEqual(first!.y);

        const claims = await verifyJwt(idToken!, second);
        expect(claims?.sub).toStrictEqual("user-alice");
      },
    );
  });
});

describe("dev identity provider RS256 ID tokens", () => {
  it("signs an RS256 client's ID tokens with its RS256 key", async () => {
    const ec = await generateSigningKey();
    const rsa = await generateSigningKey({ alg: "RS256" });
    const idp = await startDevIdentityProvider({
      config: testConfig({
        clients: defaultDevIdpConfig().clients.map((client) =>
          client.id === "dev-client"
            ? { ...client, idTokenSignedResponseAlg: "RS256" as const }
            : client,
        ),
      }),
      signingKeys: [ec, rsa],
    });
    try {
      const rsTokens = await mintTokens(idp, { clientId: "dev-client" });
      const esTokens = await mintTokens(idp, { clientId: "dev-public-client" });

      expect(
        (await verifyJwt(rsTokens.id_token, rsa.publicJwk))?.sub,
      ).toStrictEqual("user-alice");
      expect(
        (await verifyJwt(esTokens.id_token, ec.publicJwk))?.sub,
      ).toStrictEqual("user-alice");
    } finally {
      await idp.shutdown();
      await idp.finished;
    }
  });

  it("signs a JWT client's access tokens with its accessTokenSignedResponseAlg", async () => {
    const ec = await generateSigningKey();
    const rsa = await generateSigningKey({ alg: "RS256" });
    const idp = await startDevIdentityProvider({
      config: testConfig({
        clients: [
          ...defaultDevIdpConfig().clients,
          {
            id: "rs256-api-client",
            secret: "api-secret",
            redirectUris: [],
            grants: ["client_credentials"],
            accessTokenFormat: "jwt",
            audience: "https://api.example.com",
            accessTokenSignedResponseAlg: "RS256",
          },
        ],
      }),
      signingKeys: [ec, rsa],
    });
    try {
      const response = await fetch(`${idp.url}/token`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "client_credentials",
          client_id: "rs256-api-client",
          client_secret: "api-secret",
        }),
      });
      const { access_token } = await response.json();

      expect(
        (await verifyJwt(access_token, rsa.publicJwk))?.client_id,
      ).toStrictEqual("rs256-api-client");
    } finally {
      await idp.shutdown();
      await idp.finished;
    }
  });

  it("refuses to start when a client asks for an access token algorithm it has no key for", async () => {
    await expect(
      startDevIdentityProvider({
        config: testConfig({
          clients: [
            {
              id: "rs256-api-client",
              redirectUris: [],
              grants: ["client_credentials"],
              accessTokenFormat: "jwt",
              audience: "rs256-api-client",
              accessTokenSignedResponseAlg: "RS256",
            },
          ],
        }),
        signingKeys: [await generateSigningKey()],
      }),
    ).rejects.toThrow(
      "client rs256-api-client asks for RS256 access tokens, but the provider has no RS256 signing key",
    );
  });

  it.runIf(mlDsaSupported)(
    "starts a machine-only client on an ML-DSA-65 default key, which never issues it an ID token",
    async () => {
      const idp = await startDevIdentityProvider({
        config: testConfig({
          clients: [
            {
              id: "machine",
              secret: "machine-secret",
              redirectUris: [],
              grants: ["client_credentials"],
              accessTokenFormat: "jwt",
              audience: "machine",
            },
          ],
        }),
        signingKeys: [await generateSigningKey({ alg: "ML-DSA-65" })],
      });
      await idp.shutdown();
      await idp.finished;
    },
  );

  it.runIf(mlDsaSupported)(
    "refuses to start when a client's access tokens would not fit the size budget, without counting user claims they never carry",
    async () => {
      const client = {
        id: "pq-api",
        secret: "api-secret",
        redirectUris: [],
        grants: ["client_credentials"],
        accessTokenFormat: "jwt" as const,
        accessTokenSignedResponseAlg: "ML-DSA-87" as const,
      };
      const signingKey = (): Promise<SigningKey[]> =>
        Promise.all([
          generateSigningKey(),
          generateSigningKey({ alg: "ML-DSA-87" }),
        ]);
      const users = [
        {
          id: "user-alice",
          username: USERNAME,
          password: PASSWORD,
          claims: { profile: "x".repeat(1800) },
        },
      ];

      const idp = await startDevIdentityProvider({
        config: testConfig({
          users,
          clients: [{ ...client, audience: "https://api.example.com" }],
        }),
        signingKeys: await signingKey(),
      });
      await idp.shutdown();
      await idp.finished;
      await expect(
        startDevIdentityProvider({
          config: testConfig({
            users,
            clients: [
              {
                ...client,
                audience: `https://api.example.com/${"a".repeat(1500)}`,
              },
            ],
          }),
          signingKeys: await signingKey(),
        }),
      ).rejects.toThrow(
        /^the ML-DSA-87 access token for client pq-api would be about \d+ bytes, over the 7900-byte maxAccessTokenBytes budget for user user-alice$/,
      );
    },
  );

  it.runIf(mlDsaSupported)(
    "refuses to start when a client's ID tokens would not fit the size budget",
    async () => {
      await expect(
        startDevIdentityProvider({
          config: testConfig({
            clients: [
              {
                ...defaultDevIdpConfig().clients[0],
                idTokenSignedResponseAlg: "ML-DSA-65",
              },
            ],
          }),
          signingKeys: [
            await generateSigningKey(),
            await generateSigningKey({ alg: "ML-DSA-65" }),
          ],
        }),
      ).rejects.toThrow(
        /^the ML-DSA-65 ID token for client dev-client would be about \d+ bytes, over the 3900-byte maxIdTokenBytes budget for user user-alice$/,
      );
    },
  );

  it("refuses to start when a client asks for an algorithm it has no key for", async () => {
    await expect(
      startDevIdentityProvider({
        config: testConfig({
          clients: [
            {
              ...defaultDevIdpConfig().clients[0],
              idTokenSignedResponseAlg: "RS256",
            },
          ],
        }),
        signingKeys: [await generateSigningKey()],
      }),
    ).rejects.toThrow(
      "client dev-client asks for RS256 ID tokens, but the provider has no RS256 signing key",
    );
  });
});

async function mintTokens(
  idp: DevIdentityProvider,
  body: Record<string, unknown>,
): Promise<Record<string, string>> {
  const response = await fetch(
    `${idp.url}/__admin/tokens`,
    adminInit(idp, { username: USERNAME, ...body }),
  );
  expect(response.status).toStrictEqual(200);
  return await response.json();
}

describe("dev identity provider OpenID Connect requests", () => {
  function hiddenReturnTo(begin: string): string {
    return `name="return_to" value="${pathOf(begin).replaceAll("&", "&amp;")}"`;
  }

  async function postAuthorize(
    browser: Browser,
    begin: string,
  ): Promise<Response> {
    return await browser.fetch(new URL("/authorize", begin), {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URL(begin).searchParams,
    });
  }

  async function idTokenAndUserInfo(
    idp: DevIdentityProvider,
    scope: string,
  ): Promise<{
    idToken: Record<string, unknown>;
    userInfo: Record<string, unknown>;
  }> {
    const browser = new Browser();
    const verifier = generateCodeVerifier();
    const begin = authorizeUrl(idp, await generateCodeChallenge(verifier), {
      scope,
    });
    const signedIn = await signIn(browser, idp, begin);
    await signedIn.body?.cancel();
    const authorized = await browser.fetch(
      new URL(signedIn.headers.get("location")!, idp.url),
    );
    await authorized.body?.cancel();
    const code = new URL(authorized.headers.get("location")!).searchParams.get(
      "code",
    );
    assert.exists(code);
    const tokens = await exchangeCode(idp, code, verifier);
    const idToken = await verifyJwt(tokens.id_token, await firstJwk(idp));
    assert.exists(idToken);
    const userInfo = await fetch(`${idp.url}/userinfo`, {
      headers: { authorization: `Bearer ${tokens.access_token}` },
    });
    expect(userInfo.status).toStrictEqual(200);
    return { idToken, userInfo: await userInfo.json() };
  }

  it("accepts the authorization request as a form POST and returns to it after sign-in", async () => {
    await withIdp({}, async (idp) => {
      const browser = new Browser();
      const verifier = generateCodeVerifier();
      const begin = authorizeUrl(idp, await generateCodeChallenge(verifier));

      const loginPage = await postAuthorize(browser, begin);
      expect(loginPage.status).toStrictEqual(200);
      expect(await loginPage.text()).toContain(hiddenReturnTo(begin));

      const signedIn = await signIn(browser, idp, begin);
      expect(signedIn.status).toStrictEqual(303);
      await signedIn.body?.cancel();

      const authorized = await postAuthorize(browser, begin);
      expect(authorized.status).toStrictEqual(302);
      const redirect = new URL(authorized.headers.get("location")!);
      expect(redirect.origin + redirect.pathname).toStrictEqual(REDIRECT_URI);
      expect(redirect.searchParams.get("state")).toStrictEqual("test-state");
      const code = redirect.searchParams.get("code");
      assert.exists(code);
      assert.exists((await exchangeCode(idp, code, verifier)).id_token);
    });
  });

  it("returns the consent page to the POSTed request's parameters", async () => {
    await withIdp({ config: { consent: "prompt" } }, async (idp) => {
      const browser = new Browser();
      const begin = authorizeUrl(
        idp,
        await generateCodeChallenge(generateCodeVerifier()),
      );
      const signedIn = await signIn(browser, idp, begin);
      await signedIn.body?.cancel();

      const consentPage = await postAuthorize(browser, begin);
      expect(consentPage.status).toStrictEqual(200);
      const html = await consentPage.text();
      assert(html.includes('id="consent-form"'));
      expect(html).toContain(hiddenReturnTo(begin));
    });
  });

  it("answers an authorization POST whose body is not a form with 400 invalid_request", async () => {
    await withIdp({}, async (idp) => {
      const response = await fetch(`${idp.url}/authorize`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ client_id: "dev-client" }),
      });

      expect(response.status).toStrictEqual(400);
      expect((await response.json()).error).toStrictEqual("invalid_request");
    });
  });

  it("refuses a request object at the redirect URI with request_not_supported", async () => {
    await withIdp({}, async (idp) => {
      const begin = authorizeUrl(
        idp,
        await generateCodeChallenge(generateCodeVerifier()),
        { request: "eyJhbGciOiJub25lIn0.e30." },
      );

      const response = await fetch(begin, { redirect: "manual" });

      expect(response.status).toStrictEqual(302);
      const redirect = new URL(response.headers.get("location")!);
      expect(redirect.origin + redirect.pathname).toStrictEqual(REDIRECT_URI);
      expect(redirect.searchParams.get("error")).toStrictEqual(
        "request_not_supported",
      );
    });
  });

  it("releases no profile or email claim for scope=openid", async () => {
    await withIdp({}, async (idp) => {
      const { idToken, userInfo } = await idTokenAndUserInfo(idp, "openid");

      for (const claims of [idToken, userInfo]) {
        expect(claims.sub).toStrictEqual("user-alice");
        expect(claims).not.toHaveProperty("name");
        expect(claims).not.toHaveProperty("preferred_username");
        expect(claims).not.toHaveProperty("email");
        expect(claims).not.toHaveProperty("email_verified");
      }
    });
  });

  it("releases the email claims, and no name, for scope=openid email", async () => {
    await withIdp({}, async (idp) => {
      const { idToken, userInfo } = await idTokenAndUserInfo(
        idp,
        "openid email",
      );

      for (const claims of [idToken, userInfo]) {
        expect(claims.email).toStrictEqual(USERNAME);
        expect(claims.email_verified).toStrictEqual(true);
        expect(claims).not.toHaveProperty("name");
        expect(claims).not.toHaveProperty("preferred_username");
      }
    });
  });

  it("releases the profile claims, and no email, for scope=openid profile", async () => {
    await withIdp({}, async (idp) => {
      const { idToken, userInfo } = await idTokenAndUserInfo(
        idp,
        "openid profile",
      );

      for (const claims of [idToken, userInfo]) {
        expect(claims.name).toStrictEqual("Alice Example");
        expect(claims.preferred_username).toStrictEqual(USERNAME);
        expect(claims).not.toHaveProperty("email");
      }
    });
  });

  it("releases a non-standard seeded claim whatever the scope", async () => {
    const config = defaultDevIdpConfig();
    const users = config.users.map((user) => ({
      ...user,
      claims: { ...user.claims, roles: ["admin"] },
    }));
    await withIdp({ config: { users } }, async (idp) => {
      const { idToken, userInfo } = await idTokenAndUserInfo(idp, "openid");

      expect(idToken.roles).toStrictEqual(["admin"]);
      expect(userInfo.roles).toStrictEqual(["admin"]);
    });
  });

  it("advertises claims_supported and that request objects are refused", async () => {
    await withIdp({}, async (idp) => {
      const response = await fetch(
        `${idp.url}/.well-known/openid-configuration`,
      );
      const discovery = await response.json();

      expect(discovery.claims_supported).toStrictEqual([
        "email",
        "email_verified",
        "name",
        "preferred_username",
        "sub",
      ]);
      expect(discovery.request_parameter_supported).toStrictEqual(false);
      expect(discovery.request_uri_parameter_supported).toStrictEqual(false);
    });
  });
});

describe("dev identity provider authentication controls", () => {
  async function signedInBrowser(
    idp: DevIdentityProvider,
    begin: string,
  ): Promise<Browser> {
    const browser = new Browser();
    const signedIn = await signIn(browser, idp, begin);
    expect(signedIn.status).toStrictEqual(303);
    await signedIn.body?.cancel();
    return browser;
  }

  it("shows the sign-in page again for prompt=login, then issues a code with a fresh auth_time", async () => {
    await withIdp({}, async (idp) => {
      const challenge = await generateCodeChallenge(generateCodeVerifier());
      const browser = await signedInBrowser(idp, authorizeUrl(idp, challenge));
      const verifier = generateCodeVerifier();
      const begin = authorizeUrl(idp, await generateCodeChallenge(verifier), {
        prompt: "login",
        state: "login-state",
      });

      const again = await browser.fetch(begin);
      expect(again.status).toStrictEqual(200);
      assert((await again.text()).includes('id="sign-in-form"'));

      const signedIn = await signIn(browser, idp, begin);
      await signedIn.body?.cancel();
      const authorized = await browser.fetch(
        new URL(signedIn.headers.get("location")!, idp.url),
      );
      expect(authorized.status).toStrictEqual(302);
      const code = new URL(
        authorized.headers.get("location")!,
      ).searchParams.get("code");
      assert.exists(code);
      const tokens = await exchangeCode(idp, code, verifier);
      const claims = await verifyJwt(tokens.id_token, await firstJwk(idp));
      expect(typeof claims?.auth_time).toStrictEqual("number");
      expect(
        Math.abs(Math.floor(Date.now() / 1000) - Number(claims?.auth_time)),
      ).toBeLessThan(5);
    });
  });

  it("asks again when a prompt=login URL is revisited more than ten minutes after its sign-in", async () => {
    await withIdp({}, async (idp) => {
      const challenge = await generateCodeChallenge(generateCodeVerifier());
      const browser = await signedInBrowser(idp, authorizeUrl(idp, challenge));
      const begin = authorizeUrl(idp, challenge, {
        prompt: "login",
        state: "fixed-state",
      });
      const signedIn = await signIn(browser, idp, begin);
      await signedIn.body?.cancel();
      const first = await browser.fetch(begin);
      expect(first.status).toStrictEqual(302);
      await first.body?.cancel();

      vi.useFakeTimers({ toFake: ["Date"] });
      try {
        vi.setSystemTime(Date.now() + 11 * 60 * 1000);
        const revisit = await browser.fetch(begin);
        expect(revisit.status).toStrictEqual(200);
        assert((await revisit.text()).includes('id="sign-in-form"'));
      } finally {
        vi.useRealTimers();
      }
    });
  });

  it("shows the sign-in page for a session older than max_age", async () => {
    await withIdp({}, async (idp) => {
      const challenge = await generateCodeChallenge(generateCodeVerifier());
      const browser = await signedInBrowser(idp, authorizeUrl(idp, challenge));
      const response = await browser.fetch(
        authorizeUrl(idp, challenge, { max_age: "0", state: "other" }),
      );
      expect(response.status).toStrictEqual(200);
      assert((await response.text()).includes('id="sign-in-form"'));
    });
  });

  it("answers prompt=none for a signed-out browser with login_required", async () => {
    await withIdp({}, async (idp) => {
      const challenge = await generateCodeChallenge(generateCodeVerifier());
      const response = await new Browser().fetch(
        authorizeUrl(idp, challenge, { prompt: "none" }),
      );
      expect(response.status).toStrictEqual(302);
      const redirect = new URL(response.headers.get("location")!);
      expect(redirect.origin + redirect.pathname).toStrictEqual(REDIRECT_URI);
      expect(redirect.searchParams.get("error")).toStrictEqual(
        "login_required",
      );
    });
  });
});

describe("dev identity provider status page", () => {
  it("lists the seeded users and clients, escaping their text", async () => {
    await withIdp(
      {
        config: {
          users: [
            {
              id: "u-1",
              username: "<b>dev</b>",
              password: "p&w",
              claims: {},
            },
          ],
          clients: [
            {
              id: "web",
              redirectUris: ["http://localhost:4000/cb"],
              grants: ["authorization_code"],
            },
            {
              id: "api",
              secret: "shh",
              redirectUris: [],
              grants: ["client_credentials"],
            },
          ],
        },
      },
      async (idp) => {
        const response = await fetch(`${idp.url}/`);
        const html = await response.text();

        expect(response.status).toStrictEqual(200);
        expect(response.headers.get("content-type")!).toMatch(/text\/html/);
        expect(html).toContain("&lt;b&gt;dev&lt;/b&gt;");
        expect(html).not.toContain("p&amp;w");
        expect(html).not.toContain("<b>dev</b>");
        expect(html).toContain("public client");
        expect(html).toContain("confidential client");
        expect(html).not.toContain("shh");
        expect(html).toContain("http://localhost:4000/cb");
        expect(html).toContain("(none)");
      },
    );
  });
});

describe("dev identity provider admin surface", () => {
  it("mints tokens that validate without touching the sign-in page", async () => {
    await withIdp({}, async (idp) => {
      const tokens = await mintTokens(idp, { clientId: "dev-client" });

      assert.exists(tokens.access_token);
      assert.exists(tokens.id_token);
      const claims = await verifyJwt(tokens.id_token, await firstJwk(idp));
      expect(claims?.sub).toStrictEqual("user-alice");
      expect(claims?.iss).toStrictEqual(idp.url);

      const userinfo = await fetch(`${idp.url}/userinfo`, {
        headers: { authorization: `Bearer ${tokens.access_token}` },
      });
      expect(userinfo.status).toStrictEqual(200);
      expect((await userinfo.json()).sub).toStrictEqual("user-alice");
    });
  });

  it("mints tokens for a public client with no secret", async () => {
    await withIdp({}, async (idp) => {
      const tokens = await mintTokens(idp, { clientId: "dev-public-client" });
      assert.exists(tokens.access_token);
    });
  });

  it("reports the seeded users and clients", async () => {
    await withIdp({}, async (idp) => {
      const state = await (
        await fetch(`${idp.url}/__admin/state`, adminInit(idp))
      ).json();

      expect(state.users).toStrictEqual([
        { id: "user-alice", username: USERNAME },
      ]);
      expect(state.clients[0].id).toStrictEqual("dev-client");
      expect(state.clients[0].confidential).toStrictEqual(true);
      expect(state.clients[1].confidential).toStrictEqual(false);
      expect(state.sessions).toStrictEqual(0);
    });
  });

  it("signs a user in so the authorize leg skips the form", async () => {
    await withIdp({}, async (idp) => {
      const browser = new Browser();
      const created = await browser.fetch(
        `${idp.url}/__admin/session`,
        adminInit(idp, { username: USERNAME }),
      );
      expect(created.status).toStrictEqual(200);
      expect((await created.json()).user.id).toStrictEqual("user-alice");

      const verifier = generateCodeVerifier();
      const authorized = await browser.fetch(
        authorizeUrl(idp, await generateCodeChallenge(verifier)),
      );
      expect(authorized.status).toStrictEqual(302);
      await authorized.body?.cancel();
      assert.exists(
        new URL(authorized.headers.get("location")!).searchParams.get("code"),
      );
    });
  });

  it("rejects a session request for an unknown user", async () => {
    await withIdp({}, async (idp) => {
      const response = await fetch(
        `${idp.url}/__admin/session`,
        adminInit(idp, { username: "nobody@example.com" }),
      );

      expect(response.status).toStrictEqual(400);
      expect((await response.json()).error).toMatch(/no seeded user/);
    });
  });

  it("resets every session and token", async () => {
    await withIdp({}, async (idp) => {
      const browser = new Browser();
      const tokens = await mintTokens(idp, { clientId: "dev-client" });
      await (
        await browser.fetch(
          `${idp.url}/__admin/session`,
          adminInit(idp, { username: USERNAME }),
        )
      ).json();

      const before = await fetch(`${idp.url}/userinfo`, {
        headers: { authorization: `Bearer ${tokens.access_token}` },
      });
      expect(before.status).toStrictEqual(200);
      await before.json();

      const reset = await fetch(`${idp.url}/__admin/reset`, adminInit(idp, {}));
      expect(reset.status).toStrictEqual(200);
      expect((await reset.json()).reset).toStrictEqual(true);

      const after = await fetch(`${idp.url}/userinfo`, {
        headers: { authorization: `Bearer ${tokens.access_token}` },
      });
      expect(after.status).toStrictEqual(401);
      await after.body?.cancel();

      const state = await (
        await fetch(`${idp.url}/__admin/state`, adminInit(idp))
      ).json();
      expect(state.sessions).toStrictEqual(0);

      const verifier = generateCodeVerifier();
      const authorize = await browser.fetch(
        authorizeUrl(idp, await generateCodeChallenge(verifier)),
      );
      expect(authorize.status).toStrictEqual(200);
      assert((await authorize.text()).includes('id="sign-in-form"'));
    });
  });
});

describe("dev identity provider admin authentication", () => {
  it("refuses every admin route without the token header", async () => {
    await withIdp({}, async (idp) => {
      for (const [path, init] of [
        ["/__admin/state", {}],
        [
          "/__admin/reset",
          {
            method: "POST",
            headers: { "content-type": "application/json" },
          },
        ],
        [
          "/__admin/session",
          {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ username: USERNAME }),
          },
        ],
        [
          "/__admin/tokens",
          {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({
              username: USERNAME,
              clientId: "dev-client",
            }),
          },
        ],
      ] as const) {
        const response = await fetch(`${idp.url}${path}`, init);
        expect(
          response.status,
          `${path} should require the token`,
        ).toStrictEqual(401);
        expect((await response.json()).error).toMatch(/x-admin-token/);
      }
    });
  });

  it("refuses a wrong token", async () => {
    await withIdp({}, async (idp) => {
      const response = await fetch(`${idp.url}/__admin/state`, {
        headers: { [ADMIN_TOKEN_HEADER]: crypto.randomUUID() },
      });

      expect(response.status).toStrictEqual(401);
      await response.body?.cancel();
    });
  });

  it("leaves state untouched when an unauthenticated reset is attempted", async () => {
    await withIdp({}, async (idp) => {
      const tokens = await mintTokens(idp, { clientId: "dev-client" });

      const reset = await fetch(`${idp.url}/__admin/reset`, {
        method: "POST",
        headers: { "content-type": "application/json" },
      });
      expect(reset.status).toStrictEqual(401);
      await reset.body?.cancel();

      const userinfo = await fetch(`${idp.url}/userinfo`, {
        headers: { authorization: `Bearer ${tokens.access_token}` },
      });
      expect(userinfo.status).toStrictEqual(200);
      await userinfo.json();
    });
  });

  it("rejects the CORS-simple content types a drive-by page could send", async () => {
    await withIdp({}, async (idp) => {
      for (const contentType of [
        "text/plain;charset=UTF-8",
        "application/x-www-form-urlencoded",
        "multipart/form-data",
      ]) {
        const response = await fetch(`${idp.url}/__admin/tokens`, {
          method: "POST",
          headers: {
            [ADMIN_TOKEN_HEADER]: idp.adminToken,
            "content-type": contentType,
          },
          body: JSON.stringify({
            username: USERNAME,
            clientId: "dev-client",
          }),
        });

        expect(response.status, contentType).toStrictEqual(415);
        expect((await response.json()).error).toMatch(/application\/json/);
      }
    });
  });

  it("rejects an admin request carrying a browser Origin", async () => {
    await withIdp({}, async (idp) => {
      const response = await fetch(`${idp.url}/__admin/tokens`, {
        method: "POST",
        headers: {
          [ADMIN_TOKEN_HEADER]: idp.adminToken,
          "content-type": "application/json",
          origin: "http://evil.example",
        },
        body: JSON.stringify({ username: USERNAME, clientId: "dev-client" }),
      });

      expect(response.status).toStrictEqual(403);
      expect((await response.json()).error).toMatch(/cross-origin/);
    });
  });

  it("accepts a caller-supplied admin token so CI can hold it up front", async () => {
    const adminToken = "ci-token-value-0123";
    const idp = await startDevIdentityProvider({
      config: testConfig(),
      signingKeys: [await generateSigningKey()],
      adminToken,
    });
    try {
      expect(idp.adminToken).toStrictEqual(adminToken);
      const response = await fetch(`${idp.url}/__admin/state`, {
        headers: { [ADMIN_TOKEN_HEADER]: adminToken },
      });
      expect(response.status).toStrictEqual(200);
      await response.json();
    } finally {
      await idp.shutdown();
      await idp.finished;
    }
  });
});

describe("dev identity provider bind address", () => {
  it("refuses a non-loopback bind without the explicit opt-in", async () => {
    const signingKey = await generateSigningKey();
    await rejection(
      () =>
        startDevIdentityProvider({
          config: testConfig({ hostname: "0.0.0.0" }),
          signingKeys: [signingKey],
        }),
      Error,
      "refusing to bind 0.0.0.0",
    );
  });

  it("binds a non-loopback address when the opt-in is given", async () => {
    const idp = await startDevIdentityProvider({
      config: testConfig({ hostname: "0.0.0.0" }),
      signingKeys: [await generateSigningKey()],
      allowRemoteAccess: true,
    });
    try {
      expect(isLoopbackHostname(idp.hostname)).toStrictEqual(false);
      expect(idp.issuer).toStrictEqual(`http://localhost:${idp.port}`);
    } finally {
      await idp.shutdown();
      await idp.finished;
    }
  });

  it("recognizes loopback bind addresses", () => {
    expect(isLoopbackHostname("127.0.0.1")).toStrictEqual(true);
    expect(isLoopbackHostname("localhost")).toStrictEqual(true);
    expect(isLoopbackHostname("::1")).toStrictEqual(true);
    expect(isLoopbackHostname("0.0.0.0")).toStrictEqual(false);
    expect(isLoopbackHostname("192.168.1.10")).toStrictEqual(false);
    expect(isLoopbackHostname("127.0.0.2")).toStrictEqual(true);
  });

  it("does not treat a DNS name that starts with 127. as loopback", () => {
    expect(isLoopbackHostname("127.example.net")).toStrictEqual(false);
    expect(isLoopbackHostname("127.0.0.1.attacker.example")).toStrictEqual(
      false,
    );
  });
});

describe("dev identity provider logout", () => {
  it("redirects only to a registered redirect URI", async () => {
    await withIdp({}, async (idp) => {
      const browser = new Browser();
      const signedIn = await signIn(browser, idp, "/");
      await signedIn.body?.cancel();

      const response = await browser.fetch(
        `${idp.url}/logout?post_logout_redirect_uri=${encodeURIComponent(
          REDIRECT_URI,
        )}`,
      );

      expect(response.status).toStrictEqual(303);
      expect(response.headers.get("location")).toStrictEqual(REDIRECT_URI);
      await response.body?.cancel();
    });
  });

  it("refuses an unregistered post_logout_redirect_uri", async () => {
    await withIdp({}, async (idp) => {
      const response = await fetch(
        `${idp.url}/logout?post_logout_redirect_uri=${encodeURIComponent(
          "https://evil.example/steal",
        )}`,
        { redirect: "manual" },
      );

      expect(response.status).toStrictEqual(400);
      expect(response.headers.get("location")).toStrictEqual(null);
      expect(await response.text()).toMatch(
        /must exactly match a redirect URI/,
      );
    });
  });
});

describe("dev identity provider automatic consent", () => {
  it("issues a code for prompt=consent without showing a consent page", async () => {
    await withIdp({}, async (idp) => {
      const browser = new Browser();
      const verifier = generateCodeVerifier();
      const begin = authorizeUrl(idp, await generateCodeChallenge(verifier), {
        prompt: "consent",
      });

      const signedIn = await signIn(browser, idp, begin);
      await signedIn.body?.cancel();
      const authorized = await browser.fetch(
        new URL(signedIn.headers.get("location")!, idp.url),
      );
      expect(authorized.status).toStrictEqual(302);
      await authorized.body?.cancel();
      const code = new URL(
        authorized.headers.get("location")!,
      ).searchParams.get("code");
      assert.exists(code);
      assert.exists((await exchangeCode(idp, code, verifier)).id_token);
    });
  });
});

describe("dev identity provider consent prompt", () => {
  it("issues a code once the user approves", async () => {
    await withIdp({ config: { consent: "prompt" } }, async (idp) => {
      const browser = new Browser();
      const verifier = generateCodeVerifier();
      const begin = authorizeUrl(idp, await generateCodeChallenge(verifier));

      const signedIn = await signIn(browser, idp, begin);
      await signedIn.body?.cancel();
      const consent = await browser.fetch(
        new URL(signedIn.headers.get("location")!, idp.url),
      );
      expect(consent.status).toStrictEqual(200);
      const html = await consent.text();
      assert(html.includes('id="consent-form"'));
      expect(html).toMatch(/openid profile email/);

      const decision = await browser.fetch(`${idp.url}/consent`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          return_to: pathOf(begin),
          form_token: formTokenOf(html),
          decision: "approve",
        }),
      });
      expect(decision.status).toStrictEqual(303);
      await decision.body?.cancel();

      const authorized = await browser.fetch(
        new URL(decision.headers.get("location")!, idp.url),
      );
      expect(authorized.status).toStrictEqual(302);
      await authorized.body?.cancel();
      const code = new URL(
        authorized.headers.get("location")!,
      ).searchParams.get("code");
      assert.exists(code);
      assert.exists((await exchangeCode(idp, code, verifier)).id_token);
    });
  });

  it("redirects with access_denied when the user denies", async () => {
    await withIdp({ config: { consent: "prompt" } }, async (idp) => {
      const browser = new Browser();
      const verifier = generateCodeVerifier();
      const begin = authorizeUrl(idp, await generateCodeChallenge(verifier));

      const signedIn = await signIn(browser, idp, begin);
      await signedIn.body?.cancel();
      const html = await (
        await browser.fetch(new URL(signedIn.headers.get("location")!, idp.url))
      ).text();

      const decision = await browser.fetch(`${idp.url}/consent`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          return_to: pathOf(begin),
          form_token: formTokenOf(html),
          decision: "deny",
        }),
      });
      await decision.body?.cancel();

      const denied = await browser.fetch(
        new URL(decision.headers.get("location")!, idp.url),
      );
      expect(denied.status).toStrictEqual(302);
      await denied.body?.cancel();
      expect(
        new URL(denied.headers.get("location")!).searchParams.get("error"),
      ).toStrictEqual("access_denied");
    });
  });
});

describe("dev identity provider JWT access tokens", () => {
  const API_AUDIENCE = "https://api.example.com";
  const OTHER_AUDIENCE = "https://other-api.example.com";
  const LIFETIME = 120;
  const jwtConfig: Partial<DevIdpConfig> = {
    accessTokenLifetime: LIFETIME,
    clients: [
      ...defaultDevIdpConfig().clients,
      {
        id: "api-client",
        secret: "api-secret",
        redirectUris: [REDIRECT_URI],
        grants: ["authorization_code", "refresh_token", "client_credentials"],
        accessTokenFormat: "jwt",
        audience: API_AUDIENCE,
      },
      {
        id: "other-api-client",
        secret: "other-secret",
        redirectUris: [],
        grants: ["client_credentials"],
        accessTokenFormat: "jwt",
        audience: OTHER_AUDIENCE,
      },
      {
        id: "default-audience-client",
        secret: "default-secret",
        redirectUris: [],
        grants: ["client_credentials"],
        accessTokenFormat: "jwt",
      },
    ],
  };

  function readerFor(
    idp: DevIdentityProvider,
    audience: string,
  ): JwksTokenReader<{ client: { id: string }; user: { id: string } }> {
    return new JwksTokenReader<{
      client: { id: string };
      user: { id: string };
    }>({
      issuer: idp.issuer,
      audience,
      getClient: (claims) => ({ id: String(claims.client_id) }),
      getUser: (claims) =>
        claims.sub && claims.sub !== claims.client_id
          ? { id: claims.sub }
          : undefined,
    });
  }

  async function tokenRequest(
    idp: DevIdentityProvider,
    form: Record<string, string>,
  ): Promise<Record<string, string>> {
    const response = await fetch(`${idp.url}/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams(form),
    });
    expect(response.status).toStrictEqual(200);
    return await response.json();
  }

  async function clientCredentials(
    idp: DevIdentityProvider,
    clientId: string,
    clientSecret: string,
  ): Promise<string> {
    const tokens = await tokenRequest(idp, {
      grant_type: "client_credentials",
      client_id: clientId,
      client_secret: clientSecret,
    });
    return tokens.access_token;
  }

  async function authorizationCode(
    idp: DevIdentityProvider,
  ): Promise<Record<string, string>> {
    const browser = new Browser();
    const verifier = generateCodeVerifier();
    const begin = authorizeUrl(idp, await generateCodeChallenge(verifier), {
      client_id: "api-client",
      scope: "openid offline_access",
    });
    const signedIn = await signIn(browser, idp, begin);
    expect(signedIn.status).toStrictEqual(303);
    await signedIn.body?.cancel();
    const authorized = await browser.fetch(
      new URL(signedIn.headers.get("location")!, idp.url),
    );
    expect(authorized.status).toStrictEqual(302);
    await authorized.body?.cancel();
    const code = new URL(authorized.headers.get("location")!).searchParams.get(
      "code",
    );
    assert.exists(code);
    return await tokenRequest(idp, {
      grant_type: "authorization_code",
      code,
      redirect_uri: REDIRECT_URI,
      client_id: "api-client",
      client_secret: "api-secret",
      code_verifier: verifier,
    });
  }

  async function introspect(
    idp: DevIdentityProvider,
    token: string,
  ): Promise<Record<string, unknown>> {
    const response = await fetch(`${idp.url}/introspect`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        token,
        client_id: "api-client",
        client_secret: "api-secret",
      }),
    });
    expect(response.status).toStrictEqual(200);
    return await response.json();
  }

  function decodeSegment(token: string, index: 0 | 1): Record<string, unknown> {
    return JSON.parse(
      Buffer.from(token.split(".")[index], "base64url").toString("utf8"),
    );
  }

  async function expectJwtFor(
    idp: DevIdentityProvider,
    token: string,
    expected: { clientId: string; userId?: string },
  ): Promise<void> {
    const accepted = await readerFor(idp, API_AUDIENCE).getToken(token);
    assert.exists(accepted);
    expect(accepted.client.id).toStrictEqual(expected.clientId);
    expect(accepted.user?.id).toStrictEqual(expected.userId);
    expect(
      await readerFor(idp, OTHER_AUDIENCE).getToken(token),
    ).toBeUndefined();
    expect(await readerFor(idp, expected.clientId).getToken(token)).toBe(
      undefined,
    );

    expect(decodeSegment(token, 0).typ).toStrictEqual("at+jwt");
    const claims = decodeSegment(token, 1);
    expect(claims.iss).toStrictEqual(idp.issuer);
    expect(claims.aud).toStrictEqual(API_AUDIENCE);
    const exp = claims.exp as number;
    const iat = claims.iat as number;
    expect(exp - iat).toBeLessThanOrEqual(LIFETIME);

    const introspection = await introspect(idp, token);
    expect(introspection.active).toStrictEqual(true);
    expect(introspection.client_id).toStrictEqual(expected.clientId);
    expect(exp).toBeLessThanOrEqual(introspection.exp as number);
  }

  it("issues an authorization code token the client's audience accepts and no other", async () => {
    await withIdp({ config: jwtConfig }, async (idp) => {
      const tokens = await authorizationCode(idp);
      await expectJwtFor(idp, tokens.access_token, {
        clientId: "api-client",
        userId: "user-alice",
      });
    });
  });

  it("issues a refreshed token the client's audience accepts and no other", async () => {
    await withIdp({ config: jwtConfig }, async (idp) => {
      const first = await authorizationCode(idp);
      assert.exists(first.refresh_token);
      const refreshed = await tokenRequest(idp, {
        grant_type: "refresh_token",
        refresh_token: first.refresh_token,
        client_id: "api-client",
        client_secret: "api-secret",
      });
      expect(refreshed.access_token).not.toStrictEqual(first.access_token);
      await expectJwtFor(idp, refreshed.access_token, {
        clientId: "api-client",
        userId: "user-alice",
      });
    });
  });

  it("issues a client credentials token the client's audience accepts and no other", async () => {
    await withIdp({ config: jwtConfig }, async (idp) => {
      const token = await clientCredentials(idp, "api-client", "api-secret");
      await expectJwtFor(idp, token, { clientId: "api-client" });
      expect(decodeSegment(token, 1).sub).toStrictEqual("api-client");
    });
  });

  it("issues an admin-minted token the client's audience accepts and no other", async () => {
    await withIdp({ config: jwtConfig }, async (idp) => {
      const tokens = await mintTokens(idp, { clientId: "api-client" });
      await expectJwtFor(idp, tokens.access_token, {
        clientId: "api-client",
        userId: "user-alice",
      });
    });
  });

  it("gives each client its own audience, so another API's token is refused", async () => {
    await withIdp({ config: jwtConfig }, async (idp) => {
      const otherToken = await clientCredentials(
        idp,
        "other-api-client",
        "other-secret",
      );
      expect(
        await readerFor(idp, API_AUDIENCE).getToken(otherToken),
      ).toBeUndefined();
      const accepted = await readerFor(idp, OTHER_AUDIENCE).getToken(
        otherToken,
      );
      expect(accepted?.client.id).toStrictEqual("other-api-client");
    });
  });

  it("defaults the audience to the client id", async () => {
    await withIdp({ config: jwtConfig }, async (idp) => {
      const token = await clientCredentials(
        idp,
        "default-audience-client",
        "default-secret",
      );
      expect(decodeSegment(token, 1).aud).toStrictEqual(
        "default-audience-client",
      );
      const accepted = await readerFor(idp, "default-audience-client").getToken(
        token,
      );
      expect(accepted?.client.id).toStrictEqual("default-audience-client");
    });
  });

  it("refuses a token signed by another provider's key at the same issuer", async () => {
    const issuer = "http://127.0.0.1:1";
    let forged = "";
    await withIdp({ config: { ...jwtConfig, issuer } }, async (other) => {
      forged = await clientCredentials(other, "api-client", "api-secret");
    });
    await withIdp({ config: { ...jwtConfig, issuer } }, async (idp) => {
      const reader = new JwksTokenReader<{
        client: { id: string };
        user: { id: string };
      }>({
        issuer,
        audience: API_AUDIENCE,
        jwksUri: `${idp.url}/jwks`,
        getClient: (claims) => ({ id: String(claims.client_id) }),
      });
      expect(decodeSegment(forged, 1).iss).toStrictEqual(issuer);
      expect(await reader.getToken(forged)).toBeUndefined();
      const genuine = await clientCredentials(idp, "api-client", "api-secret");
      expect((await reader.getToken(genuine))?.client.id).toStrictEqual(
        "api-client",
      );
    });
  });

  it("keeps opaque tokens for a client without the field, alongside JWT clients", async () => {
    await withIdp({ config: jwtConfig }, async (idp) => {
      const tokens = await mintTokens(idp, { clientId: "dev-client" });
      expect(tokens.access_token).toMatch(
        /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
      );
      expect(
        await readerFor(idp, "dev-client").getToken(tokens.access_token),
      ).toBeUndefined();
      const introspection = await introspect(idp, tokens.access_token);
      expect(introspection.active).toStrictEqual(true);
      expect(introspection.client_id).toStrictEqual("dev-client");

      const machine = await clientCredentials(idp, "dev-client", "dev-secret");
      expect(machine.split(".")).toHaveLength(1);
    });
  });

  it("answers UserInfo, revocation and introspection for a JWT access token", async () => {
    await withIdp({ config: jwtConfig }, async (idp) => {
      const tokens = await mintTokens(idp, { clientId: "api-client" });
      const userinfo = await fetch(`${idp.url}/userinfo`, {
        headers: { authorization: `Bearer ${tokens.access_token}` },
      });
      expect(userinfo.status).toStrictEqual(200);
      expect((await userinfo.json()).sub).toStrictEqual("user-alice");

      const revoked = await fetch(`${idp.url}/revoke`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          token: tokens.access_token,
          token_type_hint: "access_token",
          client_id: "api-client",
          client_secret: "api-secret",
        }),
      });
      expect(revoked.status).toStrictEqual(200);
      await revoked.body?.cancel();
      expect((await introspect(idp, tokens.access_token)).active).toBe(false);
    });
  });
});

describe("dev identity provider request body limit", () => {
  const LIMIT = 64 * 1024;

  function sized(prefix: string, bytes: number): string {
    return `${prefix}${"x".repeat(bytes - prefix.length)}`;
  }

  function bodyInit(text: string, transfer: "length" | "chunked"): RequestInit {
    if (transfer === "length") return { body: text };
    const bytes = new TextEncoder().encode(text);
    return {
      body: new ReadableStream<Uint8Array>({
        start(controller) {
          for (let offset = 0; offset < bytes.byteLength; offset += 1024) {
            controller.enqueue(bytes.subarray(offset, offset + 1024));
          }
          controller.close();
        },
      }),
      duplex: "half",
    } as RequestInit;
  }

  async function sessionCookie(idp: DevIdentityProvider): Promise<string> {
    const response = await fetch(
      `${idp.url}/__admin/session`,
      adminInit(idp, { username: USERNAME }),
    );
    expect(response.status).toStrictEqual(200);
    const { cookie, sessionId } = (await response.json()) as {
      cookie: string;
      sessionId: string;
    };
    return `${cookie}=${sessionId}`;
  }

  for (const transfer of ["length", "chunked"] as const) {
    it(`answers 413 to a sign-in form over 64 KiB (${transfer})`, async () => {
      await withIdp({}, async (idp) => {
        const response = await fetch(`${idp.url}/login`, {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          ...bodyInit(
            sized(`return_to=%2F&username=${USERNAME}&password=`, LIMIT + 1),
            transfer,
          ),
        });

        expect(response.status).toStrictEqual(413);
        expect(await response.json()).toStrictEqual({
          error: `request body exceeds ${LIMIT} bytes`,
        });
      });
    });

    it(`answers 413 to a consent form over 64 KiB (${transfer})`, async () => {
      await withIdp({ config: { consent: "prompt" } }, async (idp) => {
        const response = await fetch(`${idp.url}/consent`, {
          method: "POST",
          headers: {
            "content-type": "application/x-www-form-urlencoded",
            cookie: await sessionCookie(idp),
          },
          redirect: "manual",
          ...bodyInit(
            sized("decision=approve&return_to=%2Fauthorize&pad=", LIMIT + 1),
            transfer,
          ),
        });

        expect(response.status).toStrictEqual(413);
      });
    });

    it(`answers 413 to an admin JSON body over 64 KiB (${transfer})`, async () => {
      await withIdp({}, async (idp) => {
        const response = await fetch(`${idp.url}/__admin/session`, {
          method: "POST",
          headers: {
            [ADMIN_TOKEN_HEADER]: idp.adminToken,
            "content-type": "application/json",
          },
          ...bodyInit(
            `${sized(`{"username":"${USERNAME}","pad":"`, LIMIT - 1)}"}`,
            transfer,
          ),
        });

        expect(response.status).toStrictEqual(413);
      });
    });
  }

  it("signs in with a form of exactly 64 KiB", async () => {
    await withIdp({}, async (idp) => {
      const token = formTokenOf(await (await fetch(`${idp.url}/login`)).text());
      const response = await fetch(`${idp.url}/login`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        redirect: "manual",
        body: sized(
          `return_to=%2F&form_token=${token}&username=${encodeURIComponent(USERNAME)}&password=${PASSWORD}&pad=`,
          LIMIT,
        ),
      });

      expect(response.status).toStrictEqual(303);
    });
  });
});

const POST_LOGOUT_URI = "http://localhost:3000/signed-out";
const OTHER_POST_LOGOUT_URI = "http://localhost:4100/bye";

function endSessionClients(): DevIdpConfig["clients"] {
  return [
    {
      id: "spa",
      redirectUris: [REDIRECT_URI],
      postLogoutRedirectUris: [POST_LOGOUT_URI],
      grants: ["authorization_code", "refresh_token"],
    },
    {
      id: "other",
      redirectUris: ["http://localhost:4100/callback"],
      postLogoutRedirectUris: [OTHER_POST_LOGOUT_URI],
      grants: ["authorization_code"],
    },
  ];
}

async function signInForIdToken(
  browser: Browser,
  idp: DevIdentityProvider,
  clientId: string,
  field: "id_token" | "access_token" = "id_token",
): Promise<string> {
  const verifier = generateCodeVerifier();
  const begin = authorizeUrl(idp, await generateCodeChallenge(verifier), {
    client_id: clientId,
  });
  const signedIn = await signIn(browser, idp, pathOf(begin));
  await signedIn.body?.cancel();
  const authorized = await browser.fetch(begin);
  await authorized.body?.cancel();
  const code = new URL(authorized.headers.get("location")!).searchParams.get(
    "code",
  )!;
  const response = await fetch(`${idp.url}/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: REDIRECT_URI,
      client_id: clientId,
      code_verifier: verifier,
    }),
  });
  expect(response.status).toStrictEqual(200);
  return (await response.json())[field];
}

async function showsSignInPage(
  browser: Browser,
  idp: DevIdentityProvider,
): Promise<boolean> {
  const response = await browser.fetch(
    authorizeUrl(idp, await generateCodeChallenge(generateCodeVerifier()), {
      client_id: "spa",
    }),
  );
  return (
    response.status === 200 &&
    (await response.text()).includes('id="sign-in-form"')
  );
}

function endSessionUrl(
  idp: DevIdentityProvider,
  params: Record<string, string>,
  path = "/end_session",
): string {
  return `${idp.url}${path}?${new URLSearchParams(params)}`;
}

describe("dev identity provider RP-initiated logout", () => {
  it("advertises end_session_endpoint in both discovery documents", async () => {
    await withIdp({}, async (idp) => {
      for (const path of [
        "/.well-known/openid-configuration",
        "/.well-known/oauth-authorization-server",
      ]) {
        const metadata = await (await fetch(`${idp.url}${path}`)).json();
        expect(metadata.end_session_endpoint).toStrictEqual(
          `${idp.url}/end_session`,
        );
      }
    });
  });

  it("lets DirectClient resolve the end-session endpoint from discovery", async () => {
    await withIdp({}, async (idp) => {
      const client = new DirectClient({
        clientId: "dev-public-client",
        issuer: idp.url,
      });
      await client.discover();

      expect(client.endSessionEndpoint).toStrictEqual(`${idp.url}/end_session`);
    });
  });

  for (const path of ["/end_session", "/logout"]) {
    it(`ends the session and returns state to a registered post_logout_redirect_uri (${path})`, async () => {
      await withIdp(
        { config: { clients: endSessionClients() } },
        async (idp) => {
          const browser = new Browser();
          const idToken = await signInForIdToken(browser, idp, "spa");
          expect(await showsSignInPage(browser, idp)).toStrictEqual(false);

          const response = await browser.fetch(
            endSessionUrl(
              idp,
              {
                id_token_hint: idToken,
                client_id: "spa",
                post_logout_redirect_uri: POST_LOGOUT_URI,
                state: "logout state&1",
              },
              path,
            ),
          );
          await response.body?.cancel();

          expect(response.status).toStrictEqual(303);
          const location = new URL(response.headers.get("location")!);
          expect(location.origin + location.pathname).toStrictEqual(
            POST_LOGOUT_URI,
          );
          expect([...location.searchParams]).toStrictEqual([
            ["state", "logout state&1"],
          ]);
          expect(await showsSignInPage(browser, idp)).toStrictEqual(true);
        },
      );
    });
  }

  it("identifies the client from id_token_hint alone, as DirectClient sends it", async () => {
    await withIdp({ config: { clients: endSessionClients() } }, async (idp) => {
      const browser = new Browser();
      const idToken = await signInForIdToken(browser, idp, "spa");

      const response = await browser.fetch(
        endSessionUrl(idp, {
          id_token_hint: idToken,
          post_logout_redirect_uri: POST_LOGOUT_URI,
        }),
      );
      await response.body?.cancel();

      expect(response.status).toStrictEqual(303);
      expect(response.headers.get("location")).toStrictEqual(POST_LOGOUT_URI);
    });
  });

  it("accepts the logout parameters in a POST form body", async () => {
    await withIdp({ config: { clients: endSessionClients() } }, async (idp) => {
      const browser = new Browser();
      const idToken = await signInForIdToken(browser, idp, "spa");

      const response = await browser.fetch(`${idp.url}/end_session`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          id_token_hint: idToken,
          post_logout_redirect_uri: POST_LOGOUT_URI,
          state: "s1",
        }),
      });
      await response.body?.cancel();

      expect(response.status).toStrictEqual(303);
      expect(response.headers.get("location")).toStrictEqual(
        `${POST_LOGOUT_URI}?state=s1`,
      );
      expect(await showsSignInPage(browser, idp)).toStrictEqual(true);
    });
  });

  it("honours a registered post_logout_redirect_uri when the request names no client", async () => {
    await withIdp({ config: { clients: endSessionClients() } }, async (idp) => {
      for (const params of [
        { post_logout_redirect_uri: OTHER_POST_LOGOUT_URI, state: "abc" },
        {
          post_logout_redirect_uri: OTHER_POST_LOGOUT_URI,
          state: "abc",
          id_token_hint: "not.a.token",
        },
      ] as Record<string, string>[]) {
        const response = await fetch(endSessionUrl(idp, params), {
          redirect: "manual",
        });
        await response.body?.cancel();

        expect(response.status).toStrictEqual(303);
        expect(response.headers.get("location")).toStrictEqual(
          `${OTHER_POST_LOGOUT_URI}?state=abc`,
        );
      }
    });
  });

  it("honours a registered post_logout_redirect_uri when the only hint is an access token", async () => {
    const clients = endSessionClients().map((client) =>
      client.id === "spa"
        ? { ...client, accessTokenFormat: "jwt" as const }
        : client,
    );
    await withIdp({ config: { clients } }, async (idp) => {
      const accessToken = await signInForIdToken(
        new Browser(),
        idp,
        "spa",
        "access_token",
      );

      const response = await fetch(
        endSessionUrl(idp, {
          id_token_hint: accessToken,
          post_logout_redirect_uri: OTHER_POST_LOGOUT_URI,
        }),
        { redirect: "manual" },
      );
      await response.body?.cancel();

      expect(
        response.status,
        "an access token is not a hint that names a client, as the server reads it",
      ).toStrictEqual(303);
      expect(response.headers.get("location")).toStrictEqual(
        OTHER_POST_LOGOUT_URI,
      );
    });
  });

  it("still accepts a client's redirect URI as its post_logout_redirect_uri", async () => {
    await withIdp({ config: { clients: endSessionClients() } }, async (idp) => {
      const response = await fetch(
        endSessionUrl(idp, {
          client_id: "spa",
          post_logout_redirect_uri: REDIRECT_URI,
        }),
        { redirect: "manual" },
      );
      await response.body?.cancel();

      expect(response.status).toStrictEqual(303);
      expect(response.headers.get("location")).toStrictEqual(REDIRECT_URI);
    });
  });

  for (const path of ["/end_session", "/logout"]) {
    it(`refuses a post_logout_redirect_uri no client registered, without redirecting (${path})`, async () => {
      await withIdp(
        { config: { clients: endSessionClients() } },
        async (idp) => {
          for (const target of [
            "https://evil.example/steal",
            `${POST_LOGOUT_URI}/`,
            `${POST_LOGOUT_URI}?next=https://evil.example`,
            `${POST_LOGOUT_URI}#fragment`,
            POST_LOGOUT_URI.replace("localhost", "LOCALHOST"),
            "http://localhost:3000.evil.example/signed-out",
            "http://localhost:3000@evil.example/signed-out",
            "//evil.example/signed-out",
            "/signed-out",
          ]) {
            for (const identity of [{}, { client_id: "spa" }] as Record<
              string,
              string
            >[]) {
              const browser = new Browser();
              const signedIn = await signIn(browser, idp, "/");
              await signedIn.body?.cancel();

              const response = await browser.fetch(
                endSessionUrl(
                  idp,
                  { ...identity, post_logout_redirect_uri: target, state: "x" },
                  path,
                ),
              );

              expect(response.status).toStrictEqual(400);
              expect(response.headers.get("location")).toStrictEqual(null);
              expect(await response.text()).toMatch(
                /post_logout_redirect_uri must exactly match/,
              );
              expect(await showsSignInPage(browser, idp)).toStrictEqual(true);
            }
          }
        },
      );
    });
  }

  it("refuses a post_logout_redirect_uri registered by a client other than the one named", async () => {
    await withIdp({ config: { clients: endSessionClients() } }, async (idp) => {
      const browser = new Browser();
      const idToken = await signInForIdToken(browser, idp, "spa");

      for (const identity of [
        { client_id: "spa" },
        { id_token_hint: idToken },
      ] as Record<string, string>[]) {
        const signedIn = new Browser();
        await (await signIn(signedIn, idp, "/")).body?.cancel();

        const response = await signedIn.fetch(
          endSessionUrl(idp, {
            ...identity,
            post_logout_redirect_uri: OTHER_POST_LOGOUT_URI,
          }),
        );

        expect([identity, response.status]).toStrictEqual([identity, 400]);
        expect(response.headers.get("location")).toStrictEqual(null);
        expect(await response.text()).toMatch(
          /post_logout_redirect_uri must exactly match/,
        );
        expect(await showsSignInPage(signedIn, idp)).toStrictEqual(true);
      }
    });
  });

  it("honours a registered post_logout_redirect_uri when the id_token_hint was signed by another key", async () => {
    await withIdp({ config: { clients: endSessionClients() } }, async (idp) => {
      let foreignIdToken = "";
      await withIdp(
        { config: { clients: endSessionClients() } },
        async (restarted) => {
          foreignIdToken = await signInForIdToken(
            new Browser(),
            restarted,
            "spa",
          );
        },
      );
      const browser = new Browser();
      await (await signIn(browser, idp, "/")).body?.cancel();

      const response = await browser.fetch(
        endSessionUrl(idp, {
          id_token_hint: foreignIdToken,
          post_logout_redirect_uri: OTHER_POST_LOGOUT_URI,
          state: "abc",
        }),
      );
      await response.body?.cancel();

      expect(response.status).toStrictEqual(303);
      expect(response.headers.get("location")).toStrictEqual(
        `${OTHER_POST_LOGOUT_URI}?state=abc`,
      );
      expect(await showsSignInPage(browser, idp)).toStrictEqual(true);
    });
  });

  for (const path of ["/end_session", "/logout"]) {
    it(`answers 413 to a logout form over 64 KiB and keeps the session (${path})`, async () => {
      await withIdp(
        { config: { clients: endSessionClients() } },
        async (idp) => {
          const browser = new Browser();
          await (await signIn(browser, idp, "/")).body?.cancel();
          const prefix = `post_logout_redirect_uri=${encodeURIComponent(POST_LOGOUT_URI)}&client_id=spa&pad=`;

          const response = await browser.fetch(`${idp.url}${path}`, {
            method: "POST",
            headers: { "content-type": "application/x-www-form-urlencoded" },
            body: `${prefix}${"x".repeat(64 * 1024 + 1 - prefix.length)}`,
          });
          await response.body?.cancel();

          expect(response.status).toStrictEqual(413);
          expect(response.headers.get("location")).toStrictEqual(null);
          expect(await showsSignInPage(browser, idp)).toStrictEqual(false);
        },
      );
    });
  }

  it("refuses a client_id that contradicts the id_token_hint and keeps the session", async () => {
    await withIdp({ config: { clients: endSessionClients() } }, async (idp) => {
      const browser = new Browser();
      const idToken = await signInForIdToken(browser, idp, "spa");

      const response = await browser.fetch(
        endSessionUrl(idp, {
          id_token_hint: idToken,
          client_id: "other",
          post_logout_redirect_uri: OTHER_POST_LOGOUT_URI,
        }),
      );

      expect(response.status).toStrictEqual(400);
      expect(response.headers.get("location")).toStrictEqual(null);
      expect((await response.json()).error).toStrictEqual("invalid_request");
      expect(await showsSignInPage(browser, idp)).toStrictEqual(false);
    });
  });

  it("ends the session with no id_token_hint and no redirect target", async () => {
    await withIdp({}, async (idp) => {
      const browser = new Browser();
      const signedIn = await signIn(browser, idp, "/");
      await signedIn.body?.cancel();

      const response = await browser.fetch(`${idp.url}/end_session`);

      expect(response.status).toStrictEqual(200);
      expect(response.headers.get("location")).toStrictEqual(null);
      expect(await response.text()).toMatch(/Signed out/);
      const retry = await browser.fetch(
        authorizeUrl(idp, await generateCodeChallenge(generateCodeVerifier())),
      );
      assert((await retry.text()).includes('id="sign-in-form"'));
    });
  });

  it("keeps ending sessions through the end-session endpoint after an admin reset", async () => {
    await withIdp({}, async (idp) => {
      await (
        await fetch(`${idp.url}/__admin/reset`, adminInit(idp, {}))
      ).body?.cancel();
      const browser = new Browser();
      const signedIn = await signIn(browser, idp, "/");
      await signedIn.body?.cancel();

      await (await browser.fetch(`${idp.url}/end_session`)).body?.cancel();

      const state = await (
        await fetch(`${idp.url}/__admin/state`, adminInit(idp))
      ).json();
      expect(state.sessions).toStrictEqual(0);
    });
  });
});

const APP_ORIGIN = "http://localhost:3000";
const BROWSER_ENDPOINTS: [path: string, method: string][] = [
  ["/.well-known/openid-configuration", "GET"],
  ["/.well-known/oauth-authorization-server", "GET"],
  ["/jwks", "GET"],
  ["/userinfo", "GET"],
  ["/token", "POST"],
  ["/revoke", "POST"],
];
const COOKIE_AND_SERVER_SIDE_PATHS = [
  "/",
  "/authorize",
  "/login",
  "/consent",
  "/logout",
  "/end_session",
  "/introspect",
];
const CORS_RESPONSE_HEADERS = [
  "access-control-allow-origin",
  "access-control-allow-methods",
  "access-control-allow-headers",
  "access-control-allow-credentials",
  "access-control-expose-headers",
  "access-control-max-age",
];

function corsHeaders(response: Response): Record<string, string> {
  const found: Record<string, string> = {};
  for (const name of CORS_RESPONSE_HEADERS) {
    const value = response.headers.get(name);
    if (value !== null) found[name] = value;
  }
  return found;
}

function crossOriginRequest(
  idp: DevIdentityProvider,
  path: string,
  method: string,
  origin: string,
): Promise<Response> {
  return fetch(`${idp.url}${path}`, {
    method,
    redirect: "manual",
    headers: {
      origin,
      ...(method === "POST"
        ? { "content-type": "application/x-www-form-urlencoded" }
        : {}),
    },
    ...(method === "POST" ? { body: "token=unknown&client_id=spa" } : {}),
  });
}

function preflight(
  idp: DevIdentityProvider,
  path: string,
  origin: string,
  method = "POST",
): Promise<Response> {
  return fetch(`${idp.url}${path}`, {
    method: "OPTIONS",
    headers: {
      origin,
      "access-control-request-method": method,
      "access-control-request-headers": "authorization,content-type",
    },
  });
}

function varies(response: Response): string[] {
  return (response.headers.get("vary") ?? "")
    .split(",")
    .map((name) => name.trim().toLowerCase())
    .filter((name) => name.length > 0);
}

describe("dev identity provider password grant", () => {
  for (const refreshToken of [true, false]) {
    it(`issues a refresh token only with the refresh grant (${refreshToken})`, async () => {
      const config = defaultDevIdpConfig();
      await withIdp(
        {
          config: {
            grants: {
              ...config.grants,
              password: true,
              refresh_token: refreshToken,
            },
            clients: config.clients.map((client) =>
              client.id === "dev-client"
                ? { ...client, grants: [...client.grants, "password"] }
                : client,
            ),
          },
        },
        async (idp) => {
          const response = await fetch(`${idp.url}/token`, {
            method: "POST",
            headers: { "content-type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({
              grant_type: "password",
              username: USERNAME,
              password: PASSWORD,
              client_id: "dev-client",
              client_secret: "dev-secret",
              scope: "openid",
            }),
          });
          expect(response.status).toStrictEqual(200);
          const body = await response.json();
          expect(typeof body.refresh_token === "string").toStrictEqual(
            refreshToken,
          );
        },
      );
    });
  }
});

describe("dev identity provider CORS", () => {
  it("allows a configured client's redirect URI origin on each endpoint a browser calls", async () => {
    await withIdp({}, async (idp) => {
      for (const [path, method] of BROWSER_ENDPOINTS) {
        const response = await crossOriginRequest(
          idp,
          path,
          method,
          APP_ORIGIN,
        );
        await response.body?.cancel();

        expect([path, corsHeaders(response)]).toStrictEqual([
          path,
          { "access-control-allow-origin": APP_ORIGIN },
        ]);
        expect(varies(response)).toContain("origin");
      }
    });
  });

  it("answers the preflight for an allowed origin on each endpoint a browser calls", async () => {
    await withIdp({}, async (idp) => {
      for (const [path, method] of BROWSER_ENDPOINTS) {
        const response = await preflight(idp, path, APP_ORIGIN, method);
        await response.body?.cancel();

        expect([path, response.status]).toStrictEqual([path, 204]);
        expect(corsHeaders(response)).toStrictEqual({
          "access-control-allow-origin": APP_ORIGIN,
          "access-control-allow-methods": "GET, POST",
          "access-control-allow-headers": "authorization, content-type",
          "access-control-max-age": "600",
        });
        expect(varies(response)).toContain("origin");
      }
    });
  });

  it("sends no CORS header to an origin that is not configured", async () => {
    await withIdp({}, async (idp) => {
      for (const origin of [
        "http://evil.example",
        "https://localhost:3000",
        "http://localhost:30000",
        "http://localhost:300",
        "http://localhost:3000.evil.example",
        "http://evil.example.localhost:3000",
        "http://sub.localhost:3000",
        "http://LOCALHOST:3000",
        "http://localhost:3000/",
        "http://localhost",
        "null",
        "*",
        idp.url,
      ]) {
        for (const [path, method] of BROWSER_ENDPOINTS) {
          const response = await crossOriginRequest(idp, path, method, origin);
          await response.body?.cancel();
          expect([origin, path, corsHeaders(response)]).toStrictEqual([
            origin,
            path,
            {},
          ]);
          expect(varies(response)).toContain("origin");

          const preflighted = await preflight(idp, path, origin, method);
          await preflighted.body?.cancel();
          expect([origin, path, corsHeaders(preflighted)]).toStrictEqual([
            origin,
            path,
            {},
          ]);
          expect(preflighted.status).toStrictEqual(403);
          expect(varies(preflighted)).toContain("origin");
        }
      }
    });
  });

  it("never allows the null origin, even when a client registers a custom-scheme redirect URI", async () => {
    await withIdp(
      {
        config: {
          clients: [
            {
              id: "native",
              redirectUris: ["com.example.app:/callback"],
              postLogoutRedirectUris: ["com.example.app:/signed-out"],
              grants: ["authorization_code"],
            },
          ],
          corsOrigins: ["null", "*", "http://localhost:3000/app"],
        },
      },
      async (idp) => {
        for (const origin of ["null", "*", "http://localhost:3000"]) {
          const response = await crossOriginRequest(
            idp,
            "/.well-known/openid-configuration",
            "GET",
            origin,
          );
          await response.body?.cancel();
          expect([origin, corsHeaders(response)]).toStrictEqual([origin, {}]);
        }
      },
    );
  });

  it("allows the origins of post-logout redirect URIs and of corsOrigins", async () => {
    await withIdp(
      {
        config: {
          clients: endSessionClients(),
          corsOrigins: ["http://localhost:5199"],
        },
      },
      async (idp) => {
        for (const origin of [
          "http://localhost:3000",
          "http://localhost:4100",
          "http://localhost:5199",
        ]) {
          const response = await crossOriginRequest(
            idp,
            "/token",
            "POST",
            origin,
          );
          await response.body?.cancel();
          expect(corsHeaders(response)).toStrictEqual({
            "access-control-allow-origin": origin,
          });
        }
      },
    );
  });

  it("keeps CORS off the cookie-authenticated and server-side endpoints", async () => {
    await withIdp({}, async (idp) => {
      for (const path of COOKIE_AND_SERVER_SIDE_PATHS) {
        const response = await crossOriginRequest(idp, path, "GET", APP_ORIGIN);
        await response.body?.cancel();
        expect([path, corsHeaders(response)]).toStrictEqual([path, {}]);

        const preflighted = await preflight(idp, path, APP_ORIGIN);
        await preflighted.body?.cancel();
        expect([path, corsHeaders(preflighted)]).toStrictEqual([path, {}]);
      }
    });
  });

  it("refuses every admin request that carries an Origin, with no CORS headers", async () => {
    await withIdp({ config: { corsOrigins: [APP_ORIGIN] } }, async (idp) => {
      for (const path of [
        "/__admin/state",
        "/__admin/reset",
        "/__admin/session",
        "/__admin/tokens",
        "/__admin/unknown",
      ]) {
        const requests: RequestInit[] = [
          { method: "OPTIONS" },
          { method: "GET" },
          { method: "POST", body: "{}" },
        ];
        for (const init of requests) {
          const response = await fetch(`${idp.url}${path}`, {
            ...init,
            headers: {
              origin: APP_ORIGIN,
              "access-control-request-method": "POST",
              "access-control-request-headers": `${ADMIN_TOKEN_HEADER},content-type`,
              [ADMIN_TOKEN_HEADER]: idp.adminToken,
              "content-type": "application/json",
            },
          });
          await response.body?.cancel();

          expect([path, init.method, response.status]).toStrictEqual([
            path,
            init.method,
            403,
          ]);
          expect(corsHeaders(response)).toStrictEqual({});
        }
      }
      const state = await (
        await fetch(`${idp.url}/__admin/state`, adminInit(idp))
      ).json();
      expect(state.sessions).toStrictEqual(0);
    });
  });

  it("lets a browser page on a redirect URI origin discover, exchange a code and revoke", async () => {
    await withIdp({}, async (idp) => {
      const discovery = await crossOriginRequest(
        idp,
        "/.well-known/openid-configuration",
        "GET",
        APP_ORIGIN,
      );
      expect(
        discovery.headers.get("access-control-allow-origin"),
      ).toStrictEqual(APP_ORIGIN);
      const metadata = await discovery.json();

      const browser = new Browser();
      const verifier = generateCodeVerifier();
      const begin = authorizeUrl(idp, await generateCodeChallenge(verifier), {
        client_id: "dev-public-client",
      });
      await (await signIn(browser, idp, pathOf(begin))).body?.cancel();
      const authorized = await browser.fetch(begin);
      await authorized.body?.cancel();
      const code = new URL(
        authorized.headers.get("location")!,
      ).searchParams.get("code")!;

      const exchanged = await fetch(metadata.token_endpoint, {
        method: "POST",
        headers: {
          origin: APP_ORIGIN,
          "content-type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          redirect_uri: REDIRECT_URI,
          client_id: "dev-public-client",
          code_verifier: verifier,
        }),
      });
      expect(exchanged.status).toStrictEqual(200);
      expect(
        exchanged.headers.get("access-control-allow-origin"),
      ).toStrictEqual(APP_ORIGIN);
      const tokens = await exchanged.json();

      const userinfo = await fetch(metadata.userinfo_endpoint, {
        headers: {
          origin: APP_ORIGIN,
          authorization: `Bearer ${tokens.access_token}`,
        },
      });
      expect(userinfo.status).toStrictEqual(200);
      expect(userinfo.headers.get("access-control-allow-origin")).toStrictEqual(
        APP_ORIGIN,
      );
      await userinfo.body?.cancel();

      const revoked = await fetch(metadata.revocation_endpoint, {
        method: "POST",
        headers: {
          origin: APP_ORIGIN,
          "content-type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({
          token: tokens.refresh_token,
          client_id: "dev-public-client",
        }),
      });
      expect(revoked.status).toStrictEqual(200);
      expect(revoked.headers.get("access-control-allow-origin")).toStrictEqual(
        APP_ORIGIN,
      );
      await revoked.body?.cancel();
    });
  });
});

describe("dev identity provider form tokens", () => {
  async function consentHtml(
    browser: Browser,
    idp: DevIdentityProvider,
    begin: string,
  ): Promise<string> {
    const signedIn = await signIn(browser, idp, begin);
    await signedIn.body?.cancel();
    const consent = await browser.fetch(
      new URL(signedIn.headers.get("location")!, idp.url),
    );
    return await consent.text();
  }

  async function decide(
    browser: Browser,
    idp: DevIdentityProvider,
    fields: Record<string, string>,
  ): Promise<Response> {
    return await browser.fetch(`${idp.url}/consent`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ decision: "approve", ...fields }),
    });
  }

  it("refuses a sign-in post without a form token the server issued (login CSRF)", async () => {
    await withIdp({}, async (idp) => {
      for (const token of [undefined, "forged"]) {
        const response = await fetch(`${idp.url}/login`, {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          redirect: "manual",
          body: new URLSearchParams({
            return_to: "/",
            as: USERNAME,
            ...(token === undefined ? {} : { form_token: token }),
          }),
        });

        expect(response.status).toStrictEqual(403);
        expect(response.headers.getSetCookie()).toStrictEqual([]);
        expect(await response.text()).toContain("This sign-in form expired");
      }
    });
  });

  it("accepts a sign-in form token once", async () => {
    await withIdp({}, async (idp) => {
      const token = formTokenOf(await (await fetch(`${idp.url}/login`)).text());
      const post = async (): Promise<Response> =>
        await fetch(`${idp.url}/login`, {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          redirect: "manual",
          body: new URLSearchParams({
            return_to: "/",
            form_token: token,
            username: USERNAME,
            password: PASSWORD,
          }),
        });

      expect((await post()).status).toStrictEqual(303);
      expect((await post()).status).toStrictEqual(403);
    });
  });

  it("expires a sign-in form token after ten minutes", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      await withIdp({}, async (idp) => {
        const token = formTokenOf(
          await (await fetch(`${idp.url}/login`)).text(),
        );
        vi.setSystemTime(Date.now() + 601_000);
        const response = await fetch(`${idp.url}/login`, {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          redirect: "manual",
          body: new URLSearchParams({
            return_to: "/",
            form_token: token,
            username: USERNAME,
            password: PASSWORD,
          }),
        });

        expect(response.status).toStrictEqual(403);
      });
    } finally {
      vi.useRealTimers();
    }
  });

  it("turns one-click sign-in off when bound beyond loopback", async () => {
    await withIdp(
      { config: { hostname: "0.0.0.0" }, allowRemoteAccess: true },
      async (idp) => {
        const base = `http://127.0.0.1:${idp.port}`;
        const page = await (await fetch(`${base}/login`)).text();
        expect(page).not.toContain('name="as"');

        const response = await fetch(`${base}/login`, {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          redirect: "manual",
          body: new URLSearchParams({
            return_to: "/",
            form_token: formTokenOf(page),
            as: USERNAME,
          }),
        });

        expect(response.status).toStrictEqual(401);
        expect(response.headers.getSetCookie()).toStrictEqual([]);
        expect(await response.text()).toContain("One-click sign-in is off");
      },
    );
  });

  it("refuses a consent post without the token from this user's consent page", async () => {
    await withIdp({ config: { consent: "prompt" } }, async (idp) => {
      const verifier = generateCodeVerifier();
      const begin = authorizeUrl(idp, await generateCodeChallenge(verifier));
      const browser = new Browser();
      await consentHtml(browser, idp, begin);
      const other = new Browser();
      const othersToken = formTokenOf(await consentHtml(other, idp, begin));

      for (const token of [undefined, "forged", othersToken]) {
        const response = await decide(browser, idp, {
          return_to: pathOf(begin),
          ...(token === undefined ? {} : { form_token: token }),
        });
        expect(response.status, String(token)).toStrictEqual(403);
        expect(response.headers.getSetCookie()).toStrictEqual([]);
      }
    });
  });

  it("refuses a consent token presented for another authorization request", async () => {
    await withIdp({ config: { consent: "prompt" } }, async (idp) => {
      const browser = new Browser();
      const begin = authorizeUrl(
        idp,
        await generateCodeChallenge(generateCodeVerifier()),
      );
      const token = formTokenOf(await consentHtml(browser, idp, begin));
      const other = authorizeUrl(
        idp,
        await generateCodeChallenge(generateCodeVerifier()),
        { scope: "openid offline_access" },
      );

      const response = await decide(browser, idp, {
        return_to: pathOf(other),
        form_token: token,
      });

      expect(response.status).toStrictEqual(403);
    });
  });

  it("applies a consent decision only to the request it was made for, within two minutes", async () => {
    await withIdp({ config: { consent: "prompt" } }, async (idp) => {
      const browser = new Browser();
      const begin = authorizeUrl(
        idp,
        await generateCodeChallenge(generateCodeVerifier()),
      );
      const token = formTokenOf(await consentHtml(browser, idp, begin));
      const decision = await decide(browser, idp, {
        return_to: pathOf(begin),
        form_token: token,
      });
      expect(decision.status).toStrictEqual(303);
      await decision.body?.cancel();

      const other = authorizeUrl(
        idp,
        await generateCodeChallenge(generateCodeVerifier()),
        { state: "other-state" },
      );
      const shown = await browser.fetch(other);
      expect(shown.status).toStrictEqual(200);
      expect(await shown.text()).toContain('id="consent-form"');
    });
  });

  it("expires a consent decision after two minutes", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      await withIdp({ config: { consent: "prompt" } }, async (idp) => {
        const browser = new Browser();
        const begin = authorizeUrl(
          idp,
          await generateCodeChallenge(generateCodeVerifier()),
        );
        const token = formTokenOf(await consentHtml(browser, idp, begin));
        const decision = await decide(browser, idp, {
          return_to: pathOf(begin),
          form_token: token,
        });
        await decision.body?.cancel();
        vi.setSystemTime(Date.now() + 121_000);

        const shown = await browser.fetch(begin);
        expect(shown.status).toStrictEqual(200);
        expect(await shown.text()).toContain('id="consent-form"');
      });
    } finally {
      vi.useRealTimers();
    }
  });

  it("refuses a caller-chosen admin token shorter than 16 characters", async () => {
    await expect(
      startDevIdentityProvider({
        config: testConfig(),
        signingKeys: [await generateSigningKey()],
        adminToken: "short-token",
      }),
    ).rejects.toThrow("the admin token must be at least 16 characters");
  });

  it("treats a malformed session cookie as no session", async () => {
    await withIdp({}, async (idp) => {
      const response = await fetch(
        authorizeUrl(idp, await generateCodeChallenge(generateCodeVerifier())),
        { headers: { cookie: "dev_idp_session=%" }, redirect: "manual" },
      );

      expect(response.status).toStrictEqual(200);
      expect(await response.text()).toContain('id="sign-in-form"');
    });
  });
});

describe("dev identity provider Host check beyond loopback", () => {
  const lanAddress = Object.values(networkInterfaces())
    .flat()
    .find((entry) => entry?.family === "IPv4" && !entry.internal)?.address;

  it.skipIf(lanAddress === undefined)(
    "answers only its bound address and issuer when bound to a specific address",
    async () => {
      await withIdp(
        {
          config: { hostname: lanAddress!, issuer: "http://idp.test:9000" },
          allowRemoteAccess: true,
        },
        async (idp) => {
          for (const [host, status] of [
            [`${lanAddress}:${idp.port}`, "200 OK"],
            ["idp.test:9000", "200 OK"],
            [`evil.example:${idp.port}`, "421 Misdirected Request"],
            [`localhost:${idp.port}`, "421 Misdirected Request"],
          ] as const) {
            const raw = await rawExchange(
              idp,
              `GET /jwks HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\n\r\n`,
            );
            expect(raw.split("\r\n")[0], host).toStrictEqual(
              `HTTP/1.1 ${status}`,
            );
          }
        },
      );
    },
  );

  it("refuses a consent post without a session cookie", async () => {
    await withIdp({ config: { consent: "prompt" } }, async (idp) => {
      const response = await fetch(`${idp.url}/consent`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        redirect: "manual",
        body: new URLSearchParams({
          return_to: "/authorize?client_id=dev-client",
          decision: "approve",
          form_token: "",
        }),
      });

      expect(response.status).toStrictEqual(303);
      expect(response.headers.get("location")).toStrictEqual("/login");
      expect(response.headers.getSetCookie()).toStrictEqual([]);
    });
  });
});
