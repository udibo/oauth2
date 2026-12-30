import { InvalidRequestError, ServerError } from "../../errors.ts";
import { ExpressResourceServer } from "./resource-server.ts";
import { Scope } from "../../models/scope.ts";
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

async function pageCookie(
  opts: ExpressBffOptions,
  bff: ExpressBff,
): Promise<string> {
  const now = Date.now();
  const id = await opts.sessionStore.create({
    tokens: { accessToken: new Secret("private-token"), tokenType: "Bearer" },
    user: { sub: "person" },
    createdAtMs: now,
    updatedAtMs: now,
  });
  return bff.cookieName + "=" + id;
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
    const headers = { cookie: await pageCookie(opts, bff) };
    const write = await fetch(url, { method: "POST", headers });
    expect(write.status).toBe(405);
    expect(write.headers.get("allow")).toBe("GET, HEAD");
    const isolated = await fetch(listening.origin + "/shop/other", { headers });
    expect(isolated.status).toBe(500);
    expect(errors.errors).toHaveLength(1);
    const page = await fetch(url, {
      headers,
      redirect: "manual",
    });
    expect(page.headers.get("cache-control")).toContain("no-store");
    expect(await page.json()).toEqual({
      isAuthenticated: true,
      user: { sub: "person" },
      sessionExpiresInSeconds: null,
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
  it("uses Express hooks and lets unmatched routes fall through", async () => {
    const app = express();
    const bff = new ExpressBff({
      ...options(),
      resolveOrigin: (req) =>
        req.headers["x-site"] === "shop"
          ? "https://shop.example"
          : "https://app.example",
      onCallbackError: (req, error) =>
        new Response(req.method + " " + error.error, { status: 422 }),
    });
    app.use("/auth", bff.routes());
    app.get("/auth/other", (_, res) => res.sendStatus(204));
    listening = await listen(app);
    const base = listening.origin + "/auth";
    const login = await fetch(base + "/login", {
      headers: { "x-site": "shop" },
      redirect: "manual",
    });
    expect(
      new URL(login.headers.get("location")!).searchParams.get("redirect_uri"),
    ).toBe("https://shop.example/auth/callback");
    expect(await (await fetch(base + "/callback")).text()).toBe(
      "GET invalid_request",
    );
    expect((await fetch(base + "/other")).status).toBe(204);
  });

  it("refuses missing middleware dependencies at construction or mount", () => {
    const opts = options();
    expect(
      // @ts-expect-error JavaScript callers can omit the pending sign-in store.
      () => new ExpressBff({ ...opts, authRequestStorage: undefined }),
    ).toThrow(/authRequestStorage/);
    const bff = new ExpressBff(opts);
    expect(() => bff.protect()).toThrow(/resourceServer/);
    expect(() => bff.requireScope("write")).toThrow(/resourceServer/);
  });

  it("passes only authenticated context to the resource server's scope middleware", async () => {
    const getToken = vi.fn(async (value: string) =>
      value === "private-token"
        ? {
            accessToken: new Secret(value),
            accessTokenExpiresAt: new Date(Date.now() + 60000),
            client: { id: "web" },
            user: { id: "user" },
            scope: new Scope("read"),
          }
        : undefined,
    );
    const resourceServer = new ExpressResourceServer({
      services: { tokenService: { getToken } },
    });
    const opts = options();
    const bff = new ExpressBff({ ...opts, resourceServer });
    const app = express();
    app.get("/user", bff.protect("read"), bff.requireScope("read"), (_, res) =>
      res.json(resourceServer.getContext(res).user),
    );
    app.get("/write", bff.protect(), bff.requireScope("write"), (_, res) =>
      res.sendStatus(204),
    );
    listening = await listen(app);
    const cookie = await pageCookie(opts, bff);
    const headers = { cookie, [bff.csrfHeaderName!]: "1" };
    const user = listening.origin + "/user";
    expect((await fetch(user, { headers: { cookie } })).status).toBe(403);
    expect(getToken).not.toHaveBeenCalled();
    expect(await (await fetch(user, { headers })).json()).toEqual({
      id: "user",
    });
    expect((await fetch(listening.origin + "/write", { headers })).status).toBe(
      403,
    );
    expect(
      (
        await fetch(user, {
          headers: { ...headers, authorization: "Bearer wrong" },
        })
      ).status,
    ).toBe(401);
  });

  it("streams a proxy request and response and refuses a consumed stream", async () => {
    const opts = options();
    const bff = new ExpressBff(opts);
    const upstream = vi.fn(async (url: URL, init: RequestInit) => {
      const request = new Request(url, init);
      return new Response(request.body, {
        status: 201,
        headers: { "x-path": url.pathname },
      });
    });
    const proxy = bff.proxy("https://upstream.example/v1", {
      stripPrefix: "/api",
      fetch: upstream,
    });
    const app = express();
    app.use("/parsed", express.text(), proxy);
    app.use("/api", proxy);
    listening = await listen(app);
    const headers = { cookie: await pageCookie(opts, bff), "x-csrf": "1" };
    const init = { headers, method: "POST", body: "request body" };
    expect((await fetch(listening.origin + "/parsed", init)).status).toBe(400);
    expect(upstream).not.toHaveBeenCalled();
    const response = await fetch(listening.origin + "/api/items", init);
    expect(response.status).toBe(201);
    expect(response.headers.get("x-path")).toBe("/v1/items");
    expect(await response.text()).toBe(init.body);
  });

  it("clears the configured cookie when the app signs out behind a mount", async () => {
    const opts = options();
    const bff = new ExpressBff({
      ...opts,
      cookie: { domain: "example.com", path: "/shop", secure: false },
    });
    const app = express();
    app.use("/shop/auth", bff.routes());
    listening = await listen(app);
    const response = await fetch(listening.origin + "/shop/auth/logout", {
      headers: {
        cookie: await pageCookie(opts, bff),
        "sec-fetch-site": "same-origin",
      },
      redirect: "manual",
    });
    expect(response.headers.getSetCookie()).toContain(
      bff.cookieName +
        "=; Max-Age=0; Domain=example.com; Path=/shop; HttpOnly; SameSite=Lax",
    );
  });

  it("returns a refusal after cancelling an oversized back-channel request", async () => {
    const app = express();
    const verifyLogoutToken = vi.fn(async () => ({ sub: "person" }));
    const bff = new ExpressBff({
      ...options(),
      backchannelLogout: { maxBodyBytes: 32, verifyLogoutToken },
    });
    app.use("/auth", bff.routes());
    listening = await listen(app);
    const url = listening.origin + "/auth/backchannel";
    for (const [size, status] of [
      [100000, 400],
      [4, 200],
    ]) {
      const response = await fetch(url, {
        method: "POST",
        body: new URLSearchParams({ logout_token: "a".repeat(size) }),
      });
      expect(response.status).toBe(status);
      await response.body?.cancel();
    }
    expect(verifyLogoutToken).toHaveBeenCalledExactlyOnceWith("aaaa");
  });

  it("keeps a callback hook's internal errors private and renders a local refusal", async () => {
    const app = express();
    const bff = new ExpressBff({
      ...options(),
      onCallbackError: (req) => {
        if (req.headers["x-refuse"])
          throw new InvalidRequestError("local refusal");
        throw new ServerError("private failure");
      },
    });
    app.use("/auth", bff.routes());
    listening = await listen(app);
    const url = listening.origin + "/auth/callback";
    const failure = await fetch(url);
    expect(failure.status).toBe(500);
    expect(await failure.json()).toEqual({ error: "server_error" });
    const refusal = await fetch(url, { headers: { "x-refuse": "1" } });
    expect(refusal.status).toBe(400);
    expect(await refusal.json()).toMatchObject({ error: "invalid_request" });
  });
});
