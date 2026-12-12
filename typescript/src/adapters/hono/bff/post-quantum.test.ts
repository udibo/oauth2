import { Hono } from "hono";
import { assert, describe, expect, it, vi } from "vitest";

import { DirectClient } from "../../../client/direct-client.ts";
import { defaultDevIdpConfig } from "../../../cli/idp/config.ts";
import { startDevIdentityProvider } from "../../../cli/idp/server.ts";
import { generateSigningKey } from "../../../server/signing-keys.ts";
import { HonoBff } from "./bff.ts";
import { MemoryAuthRequestStorageFactory } from "./auth-request-store.ts";
import { EncryptedCookieSessionStore } from "./session-store.ts";

const mlDsaSupported = await crypto.subtle
  .generateKey({ name: "ML-DSA-44" }, false, ["sign", "verify"])
  .then(
    () => true,
    () => false,
  );

const APP = "http://localhost:3000";
const COOKIE_LIMIT = 3900;

class Jar {
  readonly cookies = new Map<string, string>();

  header(): string {
    return [...this.cookies]
      .map(([name, value]) => `${name}=${value}`)
      .join("; ");
  }

  keep(response: Response): Response {
    for (const entry of response.headers.getSetCookie()) {
      const [pair] = entry.split(";");
      const separator = pair.indexOf("=");
      const name = pair.slice(0, separator).trim();
      const value = pair.slice(separator + 1).trim();
      const expired = /max-age=0/i.test(entry);
      if (value === "" || expired) this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
    return response;
  }
}

function sessionCookieBytes(jar: Jar): number {
  const value = jar.cookies.get("oauth2_session");
  assert.exists(value, "no session cookie");
  return Buffer.byteLength(`oauth2_session=${value}`);
}

describe.runIf(mlDsaSupported)(
  "a cookie-session BFF against an issuer signing ML-DSA-44 ID tokens",
  () => {
    it("signs in, refreshes and signs out with the session in one cookie", async () => {
      const defaults = defaultDevIdpConfig();
      const idp = await startDevIdentityProvider({
        config: {
          ...defaults,
          hostname: "127.0.0.1",
          port: 0,
          clients: [
            {
              id: "pq-web",
              secret: "pq-secret",
              redirectUris: [`${APP}/auth/callback`],
              postLogoutRedirectUris: [`${APP}/`],
              grants: ["authorization_code", "refresh_token"],
              accessTokenFormat: "opaque",
              idTokenSignedResponseAlg: "ML-DSA-44",
            },
          ],
        },
        signingKeys: [
          await generateSigningKey(),
          await generateSigningKey({ alg: "ML-DSA-44" }),
        ],
      });
      try {
        const client = new DirectClient({
          clientId: "pq-web",
          clientSecret: "pq-secret",
          issuer: idp.url,
          redirectUri: `${APP}/auth/callback`,
          scope: "openid profile email offline_access",
          idTokenAlgorithms: ["ML-DSA-44"],
        });
        const refreshedIdTokens: (string | undefined)[] = [];
        const exchangeRefreshToken = client.exchangeRefreshToken.bind(client);
        using _refresh = vi
          .spyOn(client, "exchangeRefreshToken")
          .mockImplementation(async (...args) => {
            const result = await exchangeRefreshToken(...args);
            refreshedIdTokens.push(result.tokens.idToken?.expose());
            return result;
          });
        const bff = new HonoBff({
          client,
          sessionStore: new EncryptedCookieSessionStore({
            secret: "s".repeat(32),
          }),
          authRequestStorage: new MemoryAuthRequestStorageFactory(),
          cookie: { secure: false },
          refreshSkewSeconds: 24 * 60 * 60,
          rpInitiatedLogout: true,
          defaultReturnTo: "/",
        });
        const app = new Hono();
        app.route("/auth", bff.routes());
        app.use("/api/*", bff.attachToken());
        app.get("/api/me", (c) =>
          c.text(c.req.header("authorization") ?? "none"),
        );

        const appJar = new Jar();
        const idpJar = new Jar();
        const atApp = async (path: string, init: RequestInit = {}) => {
          const headers = new Headers(init.headers);
          if (appJar.cookies.size > 0) headers.set("cookie", appJar.header());
          return appJar.keep(
            await app.request(`${APP}${path}`, { ...init, headers }),
          );
        };
        const atIdp = async (url: string, init: RequestInit = {}) => {
          const headers = new Headers(init.headers);
          if (idpJar.cookies.size > 0) headers.set("cookie", idpJar.header());
          return idpJar.keep(
            await fetch(url, { ...init, headers, redirect: "manual" }),
          );
        };

        let location = (await atApp("/auth/login")).headers.get("location");
        assert.exists(location);
        const loginPage = await atIdp(location);
        expect(loginPage.status).toBe(200);
        const html = await loginPage.text();
        const returnTo = html.match(/name="return_to" value="([^"]+)"/)?.[1];
        const formToken = html.match(/name="form_token" value="([^"]+)"/)?.[1];
        assert.exists(returnTo);
        assert.exists(formToken);
        let page = await atIdp(`${idp.url}/login`, {
          method: "POST",
          headers: { "content-type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({
            return_to: returnTo.replaceAll("&amp;", "&"),
            form_token: formToken,
            username: "alice@example.com",
            password: "password",
          }),
        });
        location = page.headers.get("location");
        assert.exists(location);
        while (!location.startsWith(`${APP}/auth/callback`)) {
          page = await atIdp(new URL(location, idp.url).toString());
          location = page.headers.get("location");
          assert.exists(location, `stopped at HTTP ${page.status}`);
        }

        const callback = await atApp(location.slice(APP.length));
        expect(callback.status).toBe(302);
        const signedIn = sessionCookieBytes(appJar);
        expect(signedIn).toBeLessThanOrEqual(COOKIE_LIMIT);

        const before = appJar.cookies.get("oauth2_session");
        const me = await atApp("/api/me", { headers: { "x-csrf": "1" } });
        expect(await me.text()).toMatch(/^Bearer /);
        expect(appJar.cookies.get("oauth2_session")).not.toBe(before);
        expect(refreshedIdTokens).toHaveLength(1);
        expect(
          JSON.parse(
            Buffer.from(
              refreshedIdTokens[0]!.split(".")[0],
              "base64url",
            ).toString(),
          ).alg,
        ).toBe("ML-DSA-44");
        expect(sessionCookieBytes(appJar)).toBeLessThanOrEqual(COOKIE_LIMIT);

        const logout = await atApp("/auth/logout", {
          method: "POST",
          headers: { "x-csrf": "1" },
        });
        expect(logout.status).toBe(303);
        const endSession = new URL(logout.headers.get("location")!);
        expect(endSession.origin).toBe(idp.url);
        expect(endSession.searchParams.get("client_id")).toBe("pq-web");
        expect(appJar.cookies.has("oauth2_session")).toBe(false);
        const signedOut = await atIdp(endSession.toString());
        expect(signedOut.headers.get("location")).toBe(`${APP}/`);
      } finally {
        await idp.shutdown();
        await idp.finished;
      }
    });
  },
);
