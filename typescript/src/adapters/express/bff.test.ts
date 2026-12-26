import { afterEach, describe, expect, expectTypeOf, it, vi } from "vitest";
import { Hono } from "hono";
import { DirectClient, MemoryAuthRequestStorage } from "../../client/mod.ts";
import { Secret } from "../../models/secret.ts";
import {
  type AuthRequestStorageFactory as HonoFactory,
  EncryptedCookieAuthRequestStorage as HonoStorage,
} from "../hono/bff/mod.ts";
import {
  type AuthRequestStorageFactory,
  ExpressBff,
  EncryptedCookieAuthRequestStorage,
  MemoryAuthRequestStorageFactory,
  MemorySessionStore,
  type ExpressBffOptions,
} from "./bff.ts";
import {
  EXPRESS_VERSIONS,
  listen,
  type Listening,
  recordErrors,
} from "./_test_express.ts";

it("accepts a context-independent storage factory on both adapters", () => {
  const storage = new MemoryAuthRequestStorage();
  const factory = { forRequest: () => storage };
  expectTypeOf(factory).toExtend<AuthRequestStorageFactory>();
  expectTypeOf(factory).toExtend<HonoFactory>();
});

function options(): ExpressBffOptions {
  return {
    client: new DirectClient({
      clientId: "web",
      clientSecret: "web-secret",
      redirectUri: "https://app.example/auth/callback",
      endpoints: {
        authorization: "https://issuer.example/authorize",
        token: "https://issuer.example/token",
      },
      idTokenKeys: { keys: [] },
      expectedIssuer: "https://issuer.example",
    }),
    authRequestStorage: new MemoryAuthRequestStorageFactory(),
    sessionStore: new MemorySessionStore(),
  };
}

describe.each(EXPRESS_VERSIONS)("ExpressBff on %s", (_, express) => {
  let listening: Listening | undefined;
  afterEach(async () => {
    await listening?.close();
    listening = undefined;
  });

  it("checks the forwarded host before hooks, keeps every cookie and shares pending sign-ins with Hono", async () => {
    const app = express();
    app.set("trust proxy", "loopback");
    const config = {
      secret: "a secret shared across the adapters",
      keyContext: "https://app.example",
    };
    const storage = new EncryptedCookieAuthRequestStorage(config);
    const factory = vi.spyOn(storage, "forRequest");
    const bff = new ExpressBff({
      ...options(),
      authRequestStorage: storage,
      deriveRedirectUri: true,
      paths: {
        basePath: "/shop/auth",
        login: "/shop/auth/login",
        session: "/shop/auth/session",
        logout: "/shop/auth/logout",
        callback: "/shop/auth/callback",
      },
    });
    app.use((_, res, next) => {
      res.setHeader("Set-Cookie", "earlier=yes");
      next();
    });
    app.use("/shop/auth", bff.routes());
    listening = await listen(app);
    const url = listening.origin + "/shop/auth/login";
    const refused = await fetch(url, {
      headers: { "x-forwarded-host": "wrong.example" },
      redirect: "manual",
    });
    expect(refused.status).toBe(400);
    expect(factory).not.toHaveBeenCalled();
    const response = await fetch(url, {
      headers: { "x-forwarded-proto": "https" },
      redirect: "manual",
    });
    expect(response.status).toBe(302);
    const authorize = new URL(response.headers.get("location")!);
    expect(authorize.searchParams.get("redirect_uri")).toBe(
      listening.origin.replace("http:", "https:") + "/shop/auth/callback",
    );
    const cookies = response.headers.getSetCookie();
    expect(cookies).toHaveLength(3);
    expect(cookies[0]).toBe("earlier=yes");
    expect(cookies[2]).toContain(bff.loginStateCookieName + "=");
    const hono = new Hono();
    const reader = new HonoStorage(config);
    hono.get("/", async (c) => {
      const pending = await reader
        .forRequest(c)
        .get(authorize.searchParams.get("state")!);
      return c.json({ found: !!pending });
    });
    expect(
      await (
        await hono.request("/", {
          headers: { cookie: cookies[1].split(";")[0] },
        })
      ).json(),
    ).toEqual({ found: true });
  });

  it("keeps page state token-free and redirects signed-out pages with the full return path", async () => {
    const app = express();
    const opts = options();
    const bff = new ExpressBff(opts);
    const other = new ExpressBff(options());
    app.use("/shop", bff.readSession());
    app.get("/shop/other", (_, res) => {
      res.json(other.getSession(res));
    });
    const errors = recordErrors();
    app.use(errors.handler);
    app.get("/shop/public", (_, res) => res.json(bff.getSession(res)));
    app.get("/shop/private", bff.requireSession(), (_, res) =>
      res.json(bff.getSession(res)),
    );
    listening = await listen(app);
    const url = listening.origin + "/shop/private?q=1";
    const response = await fetch(url, { redirect: "manual" });
    expect(response.headers.get("location")).toBe(
      "/auth/login?return_to=%2Fshop%2Fprivate%3Fq%3D1",
    );
    const guest = await fetch(listening.origin + "/shop/public", {
      headers: { cookie: bff.cookieName + "=%E0%A4%A" },
    });
    expect(await guest.json()).toMatchObject({ isAuthenticated: false });
    const now = Date.now();
    const id = await opts.sessionStore.create({
      tokens: { accessToken: new Secret("private-token"), tokenType: "Bearer" },
      user: { sub: "person" },
      createdAt: now,
      updatedAt: now,
    });
    const headers = { cookie: bff.cookieName + "=" + id };
    const write = await fetch(url, { method: "POST", headers });
    expect(write.status).toBe(405);
    expect(write.headers.get("allow")).toBe("GET, HEAD");
    const isolated = await fetch(listening.origin + "/shop/other", { headers });
    expect(isolated.status).toBe(500);
    expect(errors.errors).toHaveLength(1);
    const page = await fetch(url, {
      headers: { cookie: bff.cookieName + "=" + id },
      redirect: "manual",
    });
    expect(page.headers.get("cache-control")).toContain("no-store");
    expect(await page.json()).toEqual({
      isAuthenticated: true,
      user: { sub: "person" },
      sessionExpiresIn: null,
      logoutUrl: "/auth/logout",
    });
  });

  it("passes async store failures to the app's error handler", async () => {
    const app = express();
    const opts = options();
    const error = new Error("session storage offline");
    vi.spyOn(opts.sessionStore, "read").mockRejectedValue(error);
    const bff = new ExpressBff(opts);
    const errors = recordErrors();
    app.use("/auth", bff.routes());
    app.use(errors.handler);
    listening = await listen(app);
    const response = await fetch(listening.origin + "/auth/session", {
      headers: { cookie: bff.cookieName + "=id", "x-csrf": "1" },
    });
    expect(response.status).toBe(500);
    expect(errors.errors).toEqual([error]);
    await response.body?.cancel();
  });

  it("encodes Unicode in a local logout redirect", async () => {
    const app = express();
    app.use("/auth", new ExpressBff(options()).routes());
    listening = await listen(app);
    const response = await fetch(
      listening.origin +
        "/auth/logout?return_to=" +
        encodeURIComponent("/東京"),
      { redirect: "manual" },
    );
    expect(response.headers.get("location")).toBe(encodeURI("/東京"));
  });

  it("uses a parsed logout form and refuses duplicate tokens", async () => {
    const app = express();
    const verifyLogoutToken = vi.fn(async () => ({ sub: "person" }));
    const bff = new ExpressBff({
      ...options(),
      backchannelLogout: { verifyLogoutToken },
    });
    app.use(express.urlencoded({ extended: false }));
    app.use("/auth", bff.routes());
    listening = await listen(app);
    const send = (form: string) =>
      fetch(listening!.origin + "/auth/backchannel", {
        method: "POST",
        body: new URLSearchParams(form),
      });
    expect((await send("logout_token=a&logout_token=b")).status).toBe(400);
    expect(verifyLogoutToken).not.toHaveBeenCalled();
    expect((await send("logout_token=token")).status).toBe(200);
    expect(verifyLogoutToken).toHaveBeenCalledWith("token");
  });
});
