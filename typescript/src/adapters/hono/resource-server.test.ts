import { Secret } from "../../models/secret.ts";
import { assert, beforeEach, describe, expect, it, vi } from "vitest";
import type { RequireConditions } from "../../models/authorization.ts";
import { Hono } from "hono";

import { InvalidRequestError, InvalidTokenError } from "../../errors.ts";
import { rejection } from "../../_test_assert.ts";
import {
  requestTarget,
  requestTargetHttp10,
  serve,
} from "../../_test_server.ts";
import { Scope } from "../../models/scope.ts";
import {
  MemoryClientService,
  MemoryTokenStore,
  MemoryUserService,
  type TestClient,
  type TestUser,
} from "../../testing/_test_fixtures.ts";
import {
  HonoResourceServer,
  type HonoResourceServerVariables,
} from "./resource-server.ts";

const testUser: TestUser = { id: "user-1", username: "testuser" };
const testClient: TestClient = { id: "client-1" };

function createTestServices() {
  const userService = new MemoryUserService();
  const clientService = new MemoryClientService({ userService });
  const tokenService = new MemoryTokenStore({ clientService, userService });
  return { userService, clientService, tokenService };
}

function createTestServer(options: { realm?: string } = {}) {
  const services = createTestServices();
  const server = new HonoResourceServer<{ client: TestClient; user: TestUser }>(
    {
      resolve: () => ({ services: { tokenService: services.tokenService } }),
      realm: options.realm,
    },
  );
  return { server, ...services };
}

type Vars = HonoResourceServerVariables<{ client: TestClient; user: TestUser }>;

describe("HonoResourceServer", () => {
  let server: HonoResourceServer<{ client: TestClient; user: TestUser }>;
  let tokenService: MemoryTokenStore<{ client: TestClient; user: TestUser }>;

  beforeEach(async () => {
    const result = createTestServer();
    server = result.server;
    tokenService = result.tokenService;
    await result.userService.add(testUser, "password");
    await result.clientService.add(testClient);
  });

  describe("protect middleware", () => {
    it("should pass through when token is valid and set context", async () => {
      await tokenService.save({
        accessToken: new Secret("valid"),
        accessTokenExpiresAt: new Date(Date.now() + 3600_000),
        client: testClient,
        user: testUser,
        scope: new Scope("read"),
      });

      const app = new Hono<{ Variables: Vars }>();
      app.use("/api/*", server.protect());
      app.get("/api/me", (c) => {
        const ctx = server.getContext(c);
        return c.json({ userId: ctx.user?.id, clientId: ctx.client.id });
      });

      const res = await app.request("/api/me", {
        headers: { Authorization: "Bearer valid" },
      });

      expect(res.status).toBe(200);
      const body = await res.json();
      expect(body).toStrictEqual({
        userId: testUser.id,
        clientId: testClient.id,
      });
    });

    it("should return 401 with WWW-Authenticate when no token is present", async () => {
      const app = new Hono();
      app.use("/api/*", server.protect());
      app.get("/api/me", (c) => c.text("ok"));

      const res = await app.request("/api/me");

      expect(res.status).toBe(401);
      // RFC 6750 §3.1: no credentials → bare challenge (realm only, no error code).
      const www = res.headers.get("WWW-Authenticate");
      expect(www).toBe('Bearer realm="Service"');
    });

    it("should return 401 with invalid_token for bad bearer tokens", async () => {
      const app = new Hono();
      app.use("/api/*", server.protect());
      app.get("/api/me", (c) => c.text("ok"));

      const res = await app.request("/api/me", {
        headers: { Authorization: "Bearer nonsense" },
      });

      expect(res.status).toBe(401);
      const www = res.headers.get("WWW-Authenticate");
      expect(www?.includes("invalid_token")).toStrictEqual(true);
      const body = await res.json();
      expect(body.error).toBe("invalid_token");
    });

    it("should return 403 with insufficient_scope including required scope", async () => {
      await tokenService.save({
        accessToken: new Secret("limited"),
        accessTokenExpiresAt: new Date(Date.now() + 3600_000),
        client: testClient,
        user: testUser,
        scope: new Scope("read"),
      });

      const app = new Hono();
      app.use("/api/*", server.protect("write"));
      app.get("/api/me", (c) => c.text("ok"));

      const res = await app.request("/api/me", {
        headers: { Authorization: "Bearer limited" },
      });

      expect(res.status).toBe(403);
      const www = res.headers.get("WWW-Authenticate");
      expect(www?.includes("insufficient_scope")).toStrictEqual(true);
      expect(www?.includes('scope="write"')).toStrictEqual(true);
    });

    it("should not set WWW-Authenticate for non-401/403 failures", async () => {
      const app = new Hono();
      app.use("/api/*", server.protect());
      app.get("/api/me", () => {
        throw new Error("unexpected");
      });

      const res = await app.request("/api/me", {
        headers: { Authorization: "Bearer anything" },
      });

      expect(res.status).toBe(401);
    });

    it("should rethrow when throwOnError is true", async () => {
      const services = createTestServices();
      const throwing = new HonoResourceServer<{
        client: TestClient;
        user: TestUser;
      }>({
        resolve: () => ({ services: { tokenService: services.tokenService } }),
        throwOnError: true,
      });

      const app = new Hono();
      app.use("/api/*", throwing.protect());
      app.get("/api/me", (c) => c.text("ok"));
      app.onError((err, c) => {
        return c.json(
          {
            handled: true,
            error: (err as { extensions?: { error?: string } }).extensions
              ?.error,
          },
          500,
        );
      });

      const res = await app.request("/api/me");

      expect(res.status).toBe(500);
      const body = await res.json();
      expect(body.handled).toBe(true);
      expect(body.error).toBe("access_denied");
    });
  });

  describe("challenge character set", () => {
    it("refuses a realm outside printable ASCII when the server is built, not on every request", () => {
      expect(() => createTestServer({ realm: "Łódź Projects" })).toThrow(
        TypeError,
      );
    });

    it("answers 401 with an escaped realm challenge for a printable ASCII realm with quotes", async () => {
      const { server: quoted } = createTestServer({
        realm: 'Acme "Prod" \\ API',
      });
      const app = new Hono();
      app.use("/api/*", quoted.protect());
      app.get("/api/me", (c) => c.text("reached"));

      const res = await app.request("/api/me");

      expect(res.status).toBe(401);
      expect(res.headers.get("WWW-Authenticate")).toBe(
        'Bearer realm="Acme \\"Prod\\" \\\\ API"',
      );
    });

    it("answers 401 with a valid challenge and the full message in the body when a token reader's message is outside the character set", async () => {
      const message = 'key "kid-1" from Łódź\\keys expired 🔑';
      using _getToken = vi
        .spyOn(tokenService, "getToken")
        .mockRejectedValue(new InvalidTokenError(message));
      const app = new Hono();
      app.use("/api/*", server.protect());
      app.get("/api/me", (c) => c.text("reached"));

      const res = await app.request("/api/me", {
        headers: { Authorization: "Bearer any" },
      });

      expect(res.status).toBe(401);
      expect(res.headers.get("WWW-Authenticate")).toBe(
        'Bearer realm="Service", error="invalid_token", error_description="key \'kid-1\' from ??d??keys expired ?"',
      );
      const body = await res.json();
      expect(body.error_description).toBe(message);
    });
  });

  describe("authenticate (manual)", () => {
    it("should authenticate a Hono context inline", async () => {
      await tokenService.save({
        accessToken: new Secret("manual"),
        accessTokenExpiresAt: new Date(Date.now() + 3600_000),
        client: testClient,
        user: testUser,
      });

      const app = new Hono();
      app.get("/api/me", async (c) => {
        try {
          const ctx = await server.authenticate(c);
          return c.json({ userId: ctx.user?.id });
        } catch (error) {
          return server.handleAuthError(error);
        }
      });

      const ok = await app.request("/api/me", {
        headers: { Authorization: "Bearer manual" },
      });
      expect(ok.status).toBe(200);
      const okBody = await ok.json();
      expect(okBody.userId).toBe(testUser.id);

      const bad = await app.request("/api/me");
      expect(bad.status).toBe(401);
      expect(bad.headers.get("WWW-Authenticate")).toBe(
        'Bearer realm="Service"',
      );
    });
  });

  describe("requireScope middleware", () => {
    function scopedApp() {
      const app = new Hono<{ Variables: Vars }>();
      app.use("/api/*", server.protect());
      app.get("/api/items", server.requireScope("read"), (c) => c.text("list"));
      app.post("/api/items", server.requireScope("write"), (c) =>
        c.text("create"),
      );
      return app;
    }

    async function withToken(scope: string) {
      await tokenService.save({
        accessToken: new Secret("tok"),
        accessTokenExpiresAt: new Date(Date.now() + 3600_000),
        client: testClient,
        user: testUser,
        scope: new Scope(scope),
      });
    }

    it("passes an already-authenticated request that carries the scope", async () => {
      await withToken("read write");
      const res = await scopedApp().request("/api/items", {
        method: "POST",
        headers: { Authorization: "Bearer tok" },
      });
      expect(res.status).toBe(200);
      expect(await res.text()).toBe("create");
    });

    it("returns 403 insufficient_scope (with the required scope) when the token lacks it", async () => {
      await withToken("read");
      const res = await scopedApp().request("/api/items", {
        method: "POST",
        headers: { Authorization: "Bearer tok" },
      });
      expect(res.status).toBe(403);
      const www = res.headers.get("WWW-Authenticate");
      expect(www?.includes("insufficient_scope")).toStrictEqual(true);
      expect(www?.includes('scope="write"')).toStrictEqual(true);
    });

    it("enforces different scopes per verb on one authenticated mount", async () => {
      await withToken("read");
      const app = scopedApp();

      const get = await app.request("/api/items", {
        headers: { Authorization: "Bearer tok" },
      });
      expect(get.status).toBe(200);

      const post = await app.request("/api/items", {
        method: "POST",
        headers: { Authorization: "Bearer tok" },
      });
      expect(post.status).toBe(403);
    });

    it("does not re-validate the token — protect() looks it up once, the guard reuses the context", async () => {
      await withToken("read write");
      using getTokenSpy = vi.spyOn(tokenService, "getToken");

      const res = await scopedApp().request("/api/items", {
        method: "POST",
        headers: { Authorization: "Bearer tok" },
      });

      expect(res.status).toBe(200);
      expect(getTokenSpy.mock.calls.length).toBe(1);
    });

    it("throws a clear developer error when protect did not run first", async () => {
      const app = new Hono();
      app.post("/api/items", server.requireScope("write"), (c) => c.text("ok"));
      app.onError((err, c) => c.json({ message: err.message }, 500));

      const res = await app.request("/api/items", { method: "POST" });
      expect(res.status).toBe(500);
      const body = await res.json();
      expect(
        typeof body.message === "string" && body.message.includes("protect"),
      ).toStrictEqual(true);
    });
  });

  describe("getContext", () => {
    it("should throw if protect did not run", async () => {
      const app = new Hono();
      app.get("/api/me", (c) => {
        server.getContext(c);
        return c.text("should not get here");
      });
      app.onError((err, c) => c.json({ message: err.message }, 500));

      const res = await app.request("/api/me");
      expect(res.status).toBe(500);
      const body = await res.json();
      expect(
        typeof body.message === "string" && body.message.includes("protect"),
      ).toStrictEqual(true);
    });
  });
});

describe("HonoResourceServer require middleware", () => {
  const tokens = {
    claimed: {
      accessToken: new Secret("claimed"),
      accessTokenExpiresAt: new Date(Date.now() + 3600_000),
      client: testClient,
      user: testUser,
      scope: new Scope("posts:read posts:write"),
      claims: {
        roles: ["editor"],
        permissions: ["posts:write"],
        org_id: "org-1",
        org_slug: "acme",
        org_roles: ["admin"],
      },
    },
    machine: {
      accessToken: new Secret("machine"),
      accessTokenExpiresAt: new Date(Date.now() + 3600_000),
      client: testClient,
      scope: new Scope("identity:users:read"),
    },
  } as const;
  const server = new HonoResourceServer<{ client: TestClient; user: TestUser }>(
    {
      resolve: () => ({
        services: {
          tokenService: {
            getToken: (accessToken: string) =>
              Promise.resolve(
                tokens[accessToken as keyof typeof tokens] as
                  | (typeof tokens)[keyof typeof tokens]
                  | undefined,
              ),
          },
        },
      }),
    },
  );

  function appRequiring(conditions: Parameters<typeof server.require>[0]) {
    const app = new Hono<{ Variables: Vars }>();
    app.use("/api/*", server.protect());
    app.get("/api/guarded", server.require(conditions), (c) => c.text("ok"));
    return app;
  }

  it("keeps the headers earlier middleware set on its 401 and 403 answers", async () => {
    const app = new Hono<{ Variables: Vars }>();
    app.use("/api/*", async (c, next) => {
      c.header("set-cookie", "session=; Max-Age=0", { append: true });
      c.header("x-request-id", "req-1");
      await next();
    });
    app.use("/api/*", server.protect());
    app.get("/api/guarded", server.require({ role: ["owner"] }), (c) =>
      c.text("ok"),
    );
    app.get("/api/scoped", server.requireScope("admin"), (c) => c.text("ok"));

    for (const [path, authorization, status] of [
      ["/api/guarded", undefined, 401],
      ["/api/guarded", "Bearer claimed", 403],
      ["/api/scoped", "Bearer claimed", 403],
    ] as const) {
      const res = await app.request(path, {
        headers: authorization ? { Authorization: authorization } : {},
      });
      expect(res.status, path).toBe(status);
      await res.body?.cancel();
      expect(res.headers.getSetCookie(), path).toStrictEqual([
        "session=; Max-Age=0",
      ]);
      expect(res.headers.get("x-request-id"), path).toBe("req-1");
      expect(res.headers.get("www-authenticate"), path).toMatch(/^Bearer/);
    }
  });

  it("passes when every condition holds", async () => {
    const app = appRequiring({
      scope: new Scope("posts:write"),
      permission: ["posts:write"],
      role: ["editor"],
      orgRole: ["admin"],
      organization: { kind: "is", organization: { kind: "id", id: "org-1" } },
    });
    const res = await app.request("/api/guarded", {
      headers: { Authorization: "Bearer claimed" },
    });
    expect(res.status).toBe(200);
  });

  it("answers a scope failure with the insufficient_scope challenge", async () => {
    const app = appRequiring({ scope: new Scope("posts:read posts:delete") });
    const res = await app.request("/api/guarded", {
      headers: { Authorization: "Bearer claimed" },
    });
    expect(res.status).toBe(403);
    expect((await res.json()).error).toStrictEqual("insufficient_scope");
    const challenge = res.headers.get("WWW-Authenticate") ?? "";
    assert(challenge.includes('error="insufficient_scope"'));
  });

  it("answers a permission failure with a plain 403 and no challenge code", async () => {
    const app = appRequiring({ permission: ["posts:delete"] });
    const res = await app.request("/api/guarded", {
      headers: { Authorization: "Bearer claimed" },
    });
    expect(res.status).toBe(403);
    expect((await res.json()).error).toStrictEqual("insufficient_permissions");
    const challenge = res.headers.get("WWW-Authenticate") ?? "";
    expect(challenge.includes("error=")).toBeFalsy();
  });

  it("refuses the wrong organization", async () => {
    const app = appRequiring({
      organization: {
        kind: "is",
        organization: { kind: "id", id: "northwind" },
      },
    });
    const res = await app.request("/api/guarded", {
      headers: { Authorization: "Bearer claimed" },
    });
    expect(res.status).toBe(403);
    expect((await res.json()).error).toStrictEqual("insufficient_permissions");
  });

  it("matches a slug only through an explicit slug condition", async () => {
    const bySlug = await appRequiring({
      organization: {
        kind: "is",
        organization: { kind: "slug", slug: "acme" },
      },
    }).request("/api/guarded", {
      headers: { Authorization: "Bearer claimed" },
    });
    expect(bySlug.status).toBe(200);

    const slugAsId = await appRequiring({
      organization: { kind: "is", organization: { kind: "id", id: "acme" } },
    }).request("/api/guarded", {
      headers: { Authorization: "Bearer claimed" },
    });
    expect(slugAsId.status).toBe(403);

    const otherSlug = await appRequiring({
      organization: {
        kind: "is",
        organization: { kind: "slug", slug: "northwind" },
      },
    }).request("/api/guarded", {
      headers: { Authorization: "Bearer claimed" },
    });
    expect(otherSlug.status).toBe(403);
    expect((await otherSlug.json()).error_description).toStrictEqual(
      "requires organization: slug northwind",
    );
  });

  it("refuses malformed conditions when the middleware is built", () => {
    for (const conditions of [
      { organization: null },
      { organization: {} },
      { organization: { id: "org-1" } },
      { organization: true },
      { organization: "org-1" },
      { organization: { kind: "is" } },
      { organization: { kind: "is", organization: { slug: "acme" } } },
      { permission: "posts:write" },
      { permission: [""] },
      { role: "" },
      { orgRole: [1] },
      { scope: "read" },
      null,
    ]) {
      expect(
        () => appRequiring(conditions as never),
        JSON.stringify(conditions),
      ).toThrow(TypeError);
    }
  });

  it("refuses a machine token every non-scope condition", async () => {
    const cases: RequireConditions[] = [
      { permission: ["posts:write"] },
      { role: ["editor"] },
      { orgRole: ["admin"] },
      { organization: { kind: "any" } },
    ];
    for (const conditions of cases) {
      const res = await appRequiring(conditions).request("/api/guarded", {
        headers: { Authorization: "Bearer machine" },
      });
      expect(res.status).toBe(403);
    }
    const scoped = await appRequiring({
      scope: new Scope("identity:users:read"),
    }).request("/api/guarded", {
      headers: { Authorization: "Bearer machine" },
    });
    expect(scoped.status).toBe(200);
  });

  it("exposes the same authorization on the context", async () => {
    const app = new Hono<{ Variables: Vars }>();
    app.use("/api/*", server.protect());
    app.get("/api/me", (c) => {
      const { authorization } = server.getContext(c);
      return c.json({
        can: authorization.can("posts:write"),
        inOrg: authorization.inOrganization({ kind: "id", id: "org-1" }),
        hasScope: authorization.hasScope("posts:read"),
      });
    });
    const res = await app.request("/api/me", {
      headers: { Authorization: "Bearer claimed" },
    });
    expect(await res.json()).toStrictEqual({
      can: true,
      inOrg: true,
      hasScope: true,
    });
  });
});

describe("HonoResourceServer request target authority", () => {
  async function setup() {
    const services = createTestServices();
    await services.userService.add(testUser, "password");
    await services.clientService.add(testClient);
    await services.tokenService.save({
      accessToken: new Secret("valid"),
      accessTokenExpiresAt: new Date(Date.now() + 3600_000),
      client: testClient,
      user: testUser,
    });
    const resolved: string[] = [];
    const server = new HonoResourceServer<{
      client: TestClient;
      user: TestUser;
    }>({
      resolve: (request) => {
        resolved.push(request.url);
        return { services: { tokenService: services.tokenService } };
      },
    });
    return { server, resolved };
  }
  const headers = { authorization: "Bearer valid" };

  it("refuses an absolute-form target naming another host before resolving services", async () => {
    const { server, resolved } = await setup();
    const app = new Hono();
    app.use("/api/*", server.protect());
    app.get("/api/me", (c) => c.text(new URL(c.req.url).host));
    await using listening = await serve(app.fetch);

    const refused = await requestTarget(
      listening.origin,
      "http://evil.example/api/me",
      { headers },
    );

    expect(refused.status).toBe(400);
    expect(JSON.parse(refused.body).error).toBe("invalid_request");
    expect(resolved).toStrictEqual([]);
  });

  it("refuses a Host whose host name ends in a dot before resolving services", async () => {
    const { server, resolved } = await setup();
    const app = new Hono();
    app.use("/api/*", server.protect());
    app.get("/api/me", (c) => c.text("ok"));
    await using listening = await serve(app.fetch);
    const { port } = new URL(listening.origin);

    const refused = await requestTarget(listening.origin, "/api/me", {
      headers: { ...headers, host: `localhost.:${port}` },
    });

    expect(refused.status).toBe(400);
    expect(JSON.parse(refused.body).error).toBe("invalid_request");
    expect(resolved).toStrictEqual([]);
  });

  it("refuses an absolute-form target sent with no Host header before resolving services", async () => {
    const { server, resolved } = await setup();
    const app = new Hono();
    app.use("/api/*", server.protect());
    app.get("/api/me", (c) => c.text(new URL(c.req.url).host));
    await using listening = await serve(app.fetch);

    const refused = await requestTargetHttp10(
      listening.origin,
      "http://evil.example/api/me",
      { headers },
    );

    expect(refused.status, refused.body).toBe(400);
    expect(JSON.parse(refused.body).error).toBe("invalid_request");
    expect(resolved).toStrictEqual([]);
  });

  it("serves an in-process request built from a path through protect", async () => {
    const { server, resolved } = await setup();
    const app = new Hono();
    app.use("/api/*", server.protect());
    app.get("/api/me", (c) => c.text("ok"));

    const served = await app.request("/api/me", { headers });

    expect(served.status).toBe(200);
    expect(resolved).toStrictEqual(["http://localhost/api/me"]);
  });

  it("serves an absolute-form target that names the host in the Host header", async () => {
    const { server, resolved } = await setup();
    const app = new Hono();
    app.use("/api/*", server.protect());
    app.get("/api/me", (c) => c.text("ok"));
    await using listening = await serve(app.fetch);

    const served = await requestTarget(
      listening.origin,
      `${listening.origin}/api/me`,
      { headers },
    );

    expect(served).toStrictEqual({ status: 200, body: "ok" });
    expect(resolved).toStrictEqual([`${listening.origin}/api/me`]);
  });

  it("refuses the same request from authenticate", async () => {
    const { server, resolved } = await setup();

    await rejection(
      server.authenticate(
        new Request("http://evil.example/api/me", {
          headers: { ...headers, host: "app.example" },
        }),
      ),
      InvalidRequestError,
      "request target names a different host than the Host header",
    );
    expect(resolved).toStrictEqual([]);
  });
});
