import { config } from "./providers.mjs";
import { probe, refused } from "./probe.mjs";
import { rotate } from "./rotate.mjs";
import {
  DirectClient,
  MemoryAuthRequestStorage,
  MemoryRefreshTokenStorage,
  MemoryTokenStorage,
} from "@udibo/oauth2/client";
import { IntrospectionTokenReader } from "@udibo/oauth2/server/resource";
import { decodeProtectedHeader } from "jose";
import { CookieJar } from "tough-cookie";
import assert from "node:assert/strict";
import { flow } from "./flow.mjs";
const jar = new CookieJar();
async function run(name) {
  const { issuer, scope } = config(name),
    rt = new MemoryRefreshTokenStorage(),
    ts = new MemoryTokenStorage();
  const clientId = "lab",
    clientSecret = "lab-secret";
  const c = new DirectClient({
    timeoutMs: 20000,
    issuer,
    clientId,
    clientSecret,
    redirectUri: "http://127.0.0.1:9100/cb",
    scope,
    allowPrivateNetwork: true,
    allowInsecureEndpoints: true,
    authRequestStorage: new MemoryAuthRequestStorage(),
    refreshTokenStorage: rt,
    tokenStorage: ts,
  });
  const m = await c.discover();
  console.log(name, "discovered", m.introspection_endpoint, m.end_session_endpoint);
  async function login() {
    const { url } = await c.login(name === "op" ? { prompt: "consent" } : {});
    const cb = await flow(url, jar);
    if (!cb.searchParams.has("code"))
      throw Error(cb.searchParams.get("error_description") || cb.searchParams.get("error"));
    await c.handleAuthorizationCallback(cb.searchParams);
    const id = ts.get().idToken.expose(),
      claims = await c.verifyIdToken(id);
    assert(claims.sub);
    console.log(name, "PKCE signed ID OK");
    assert.equal((await c.getUserInfo()).sub, claims.sub);
    console.log(name, "userinfo OK");
    return decodeProtectedHeader(id).kid;
  }
  const kid = await login();
  async function check(label, fn) {
    await fn();
    console.log(name, label, "OK");
  }
  await check("refresh twice", async () => {
    for (let i = 0; i < 2; i++) {
      const before = rt.get()?.expose();
      assert(before);
      await c.refresh();
      assert(rt.get()?.expose() !== before && rt.get());
    }
  });
  const access = ts.get().accessToken.expose();
  await check("api", async () => {
    const reader = new IntrospectionTokenReader({
      fetchTimeoutMs: 20000,
      introspectionEndpoint:
        m.introspection_endpoint || "http://127.0.0.1:4445/admin/oauth2/introspect",
      clientId,
      clientSecret,
      getClient: (d) => ({ id: d.client_id }),
      getUser: (d) => ({ id: d.sub }),
    });
    await probe(name, access);
    assert(await reader.getToken(ts.get().accessToken.expose()));
    assert(!(await reader.getToken("invalid")));
  });
  await check("logout", async () => {
    const { url } = await c.logout({ returnTo: "http://127.0.0.1:9100/done" });
    assert(url);
    assert.equal((await flow(url, jar)).pathname, "/done");
  });
  if (process.env.INTEROP_MODE === "switch") {
    assert(!ts.get() && !rt.get());
    return refused(name, access);
  }
  await check("rotate", async () => {
    await rotate(name);
    await new Promise((r) => setTimeout(r, 31000));
    assert((await login()) !== kid);
  });
}
for (const name of process.argv.slice(2)) await run(name);
