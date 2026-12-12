import { describe, expect, it, vi } from "vitest";
import { SECRET_PLACEHOLDER } from "../models/secret.ts";
import { rejection } from "../_test_assert.ts";
import { serve } from "../_test_server.ts";
import { ServerError, TemporarilyUnavailableError } from "../errors.ts";
import { IntrospectionTokenReader } from "./introspection-token-reader.ts";
import { encodeBasicAuth, parseBasicAuth } from "../utils/basic-auth.ts";
import { hangUntilAborted, stubDenoRuntime } from "../_test_deno-runtime.ts";
import { FakeTime } from "../_test_fake-time.ts";
import type { Clock } from "../utils/clock.ts";

interface TestClient {
  id: string;
}

interface TestUser {
  id: string;
  username?: string;
}

const getClient = (data: { client_id?: string }): TestClient => ({
  id: data.client_id ?? "",
});

const getUser = (data: {
  sub?: string;
  username?: string;
}): TestUser | undefined =>
  data.sub ? { id: data.sub, username: data.username } : undefined;

async function withMockServer(
  responses: Map<string, Record<string, unknown>>,
  fn: (baseUrl: string) => Promise<void>,
): Promise<void> {
  const server = await serve(async (request) => {
    const authorization = request.headers.get("authorization");
    if (!authorization?.startsWith("Basic ")) {
      return Response.json({ error: "invalid_client" }, { status: 401 });
    }

    const body = await request.formData();
    const token = body.get("token") as string;
    const responseData = responses.get(token) ?? { active: false };
    return Response.json(responseData);
  });

  try {
    await fn(server.origin);
  } finally {
    await server.shutdown();
  }
}

describe("IntrospectionTokenReader", () => {
  it("treats the placeholder a secret prints as no token without introspecting it", async () => {
    const fetchImpl = vi.fn<typeof fetch>();
    const reader = new IntrospectionTokenReader<{
      client: TestClient;
      user: TestUser;
    }>({
      introspectionEndpoint: "https://as.example/introspect",
      clientId: "test-client",
      clientSecret: "test-secret",
      getClient,
      getUser,
      fetch: fetchImpl,
    });
    expect(await reader.getToken(SECRET_PLACEHOLDER)).toBeUndefined();
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it("should return token for active introspection response", async () => {
    const responses = new Map([
      [
        "valid-token",
        {
          active: true,
          token_type: "Bearer",
          client_id: "my-client",
          sub: "user-1",
          username: "testuser",
          scope: "read write",
          exp: Math.floor(Date.now() / 1000) + 3600,
        },
      ],
    ]);

    await withMockServer(responses, async (baseUrl) => {
      const reader = new IntrospectionTokenReader<{
        client: TestClient;
        user: TestUser;
      }>({
        introspectionEndpoint: `${baseUrl}/introspect`,
        clientId: "test-client",
        clientSecret: "test-secret",
        getClient,
        getUser,
      });
      const token = await reader.getToken("valid-token");

      expect(token?.accessToken?.expose()).toBe("valid-token");
      expect(token?.client.id).toBe("my-client");
      expect(token?.user?.id).toBe("user-1");
      expect(token?.user?.username).toBe("testuser");
      expect(token?.scope?.toString()).toBe("read write");
      expect(token?.accessTokenExpiresAt instanceof Date).toStrictEqual(true);
    });
  });

  it("reads a DPoP-bound token's key and refuses an unbound or malformed DPoP response", async () => {
    const exp = Math.floor(Date.now() / 1000) + 3600;
    const base = { active: true, client_id: "c", sub: "u", exp };
    const responses = new Map<string, Record<string, unknown>>([
      ["bound", { ...base, token_type: "DPoP", cnf: { jkt: "thumbprint" } }],
      ["unbound-dpop", { ...base, token_type: "DPoP" }],
      ["bad-cnf", { ...base, token_type: "DPoP", cnf: { jkt: 7 } }],
      ["bearer-cnf", { ...base, token_type: "Bearer", cnf: { jkt: "k" } }],
    ]);

    await withMockServer(responses, async (baseUrl) => {
      const reader = new IntrospectionTokenReader<{
        client: TestClient;
        user: TestUser;
      }>({
        introspectionEndpoint: `${baseUrl}/introspect`,
        clientId: "test-client",
        clientSecret: "test-secret",
        getClient,
        getUser,
      });

      expect((await reader.getToken("bound"))?.confirmation).toEqual({
        jkt: "thumbprint",
      });
      expect(await reader.getToken("unbound-dpop")).toBeUndefined();
      expect(await reader.getToken("bad-cnf")).toBeUndefined();
      expect((await reader.getToken("bearer-cnf"))?.confirmation).toEqual({
        jkt: "k",
      });
    });
  });

  it("reads an act chain into the token's actor and refuses a malformed one", async () => {
    const exp = Math.floor(Date.now() / 1000) + 3600;
    const act = { sub: "agent", client_id: "agent" };
    let depth: Record<string, unknown> = { sub: "a", client_id: "a" };
    for (let level = 0; level < 8; level++) {
      depth = { sub: "a", client_id: "a", act: depth };
    }
    const responses = new Map<string, Record<string, unknown>>([
      [
        "delegated",
        {
          active: true,
          token_type: "Bearer",
          client_id: "c",
          sub: "u",
          exp,
          act,
        },
      ],
      [
        "malformed",
        {
          active: true,
          token_type: "Bearer",
          client_id: "c",
          sub: "u",
          exp,
          act: { sub: "x" },
        },
      ],
      [
        "too-deep",
        {
          active: true,
          token_type: "Bearer",
          client_id: "c",
          sub: "u",
          exp,
          act: depth,
        },
      ],
    ]);

    await withMockServer(responses, async (baseUrl) => {
      const reader = new IntrospectionTokenReader<{
        client: TestClient;
        user: TestUser;
      }>({
        introspectionEndpoint: `${baseUrl}/introspect`,
        clientId: "test-client",
        clientSecret: "test-secret",
        getClient,
        getUser,
      });

      expect((await reader.getToken("delegated"))?.actor).toEqual(act);
      expect(await reader.getToken("malformed")).toBeUndefined();
      expect(await reader.getToken("too-deep")).toBeUndefined();
    });
  });

  it("surfaces the introspection response as the token's claims", async () => {
    const responses = new Map([
      [
        "valid-token",
        {
          active: true,
          token_type: "Bearer",
          client_id: "my-client",
          sub: "user-1",
          scope: "read",
          exp: Math.floor(Date.now() / 1000) + 3600,
          permissions: ["posts:write"],
          org_id: "org-1",
          org_roles: ["admin"],
        },
      ],
    ]);

    await withMockServer(responses, async (baseUrl) => {
      const reader = new IntrospectionTokenReader<{
        client: TestClient;
        user: TestUser;
      }>({
        introspectionEndpoint: `${baseUrl}/introspect`,
        clientId: "test-client",
        clientSecret: "test-secret",
        getClient,
        getUser,
      });
      const token = await reader.getToken("valid-token");

      expect(token?.claims?.permissions).toStrictEqual(["posts:write"]);
      expect(token?.claims?.org_id).toStrictEqual("org-1");
      expect(token?.claims?.org_roles).toStrictEqual(["admin"]);
      expect(token?.claims?.sub).toStrictEqual("user-1");
    });
  });

  it("should return undefined for inactive token", async () => {
    const responses = new Map([
      ["expired-token", { active: false } as Record<string, unknown>],
    ]);

    await withMockServer(responses, async (baseUrl) => {
      const reader = new IntrospectionTokenReader<{
        client: TestClient;
        user: TestUser;
      }>({
        introspectionEndpoint: `${baseUrl}/introspect`,
        clientId: "test-client",
        clientSecret: "test-secret",
        getClient,
        getUser,
      });
      const token = await reader.getToken("expired-token");

      expect(token).toBe(undefined);
    });
  });

  it("should return undefined for unknown token", async () => {
    await withMockServer(new Map(), async (baseUrl) => {
      const reader = new IntrospectionTokenReader<{
        client: TestClient;
        user: TestUser;
      }>({
        introspectionEndpoint: `${baseUrl}/introspect`,
        clientId: "test-client",
        clientSecret: "test-secret",
        getClient,
        getUser,
      });
      const token = await reader.getToken("unknown-token");

      expect(token).toBe(undefined);
    });
  });

  it("should handle response without optional fields", async () => {
    const responses = new Map([
      [
        "minimal-token",
        {
          active: true,
          token_type: "Bearer",
          client_id: "my-client",
        },
      ],
    ]);

    await withMockServer(responses, async (baseUrl) => {
      const reader = new IntrospectionTokenReader<{
        client: TestClient;
        user: TestUser;
      }>({
        introspectionEndpoint: `${baseUrl}/introspect`,
        clientId: "test-client",
        clientSecret: "test-secret",
        getClient,
        getUser,
      });
      const token = await reader.getToken("minimal-token");

      expect(token?.accessToken?.expose()).toBe("minimal-token");
      expect(token?.client.id).toBe("my-client");
      expect(token?.user).toBe(undefined);
      expect(token?.scope).toBe(undefined);
      expect(token?.accessTokenExpiresAt).toBe(undefined);
    });
  });

  it("should omit user when getUser is not provided", async () => {
    const responses = new Map([
      [
        "user-token",
        {
          active: true,
          token_type: "Bearer",
          client_id: "my-client",
          sub: "user-1",
        },
      ],
    ]);

    await withMockServer(responses, async (baseUrl) => {
      const reader = new IntrospectionTokenReader<{
        client: TestClient;
        user: never;
      }>({
        introspectionEndpoint: `${baseUrl}/introspect`,
        clientId: "test-client",
        clientSecret: "test-secret",
        getClient,
      });
      const token = await reader.getToken("user-token");

      expect(token?.client.id).toBe("my-client");
      expect(token?.user).toBe(undefined);
    });
  });

  it("should project extension fields via getUser", async () => {
    interface RichUser {
      id: string;
      email: string;
      roles: string[];
    }

    const responses = new Map([
      [
        "rich-token",
        {
          active: true,
          token_type: "Bearer",
          client_id: "my-client",
          sub: "user-1",
          email: "alice@example.com",
          roles: ["admin", "editor"],
        },
      ],
    ]);

    await withMockServer(responses, async (baseUrl) => {
      const reader = new IntrospectionTokenReader<{
        client: TestClient;
        user: RichUser;
      }>({
        introspectionEndpoint: `${baseUrl}/introspect`,
        clientId: "test-client",
        clientSecret: "test-secret",
        getClient,
        getUser: (data) => ({
          id: data.sub as string,
          email: data.email as string,
          roles: data.roles as string[],
        }),
      });
      const token = await reader.getToken("rich-token");

      expect(token?.user?.id).toBe("user-1");
      expect(token?.user?.email).toBe("alice@example.com");
      expect(token?.user?.roles).toStrictEqual(["admin", "editor"]);
    });
  });

  it("should await async mappers", async () => {
    interface EnrichedUser {
      id: string;
      email: string;
    }

    const userDb = new Map([["user-1", { email: "alice@example.com" }]]);

    const responses = new Map([
      [
        "enrich-token",
        {
          active: true,
          token_type: "Bearer",
          client_id: "my-client",
          sub: "user-1",
        },
      ],
    ]);

    await withMockServer(responses, async (baseUrl) => {
      const reader = new IntrospectionTokenReader<{
        client: TestClient;
        user: EnrichedUser;
      }>({
        introspectionEndpoint: `${baseUrl}/introspect`,
        clientId: "test-client",
        clientSecret: "test-secret",
        getClient: (data) => Promise.resolve({ id: data.client_id ?? "" }),
        getUser: async (data) => {
          if (!data.sub) return undefined;
          const record = await Promise.resolve(userDb.get(data.sub));
          return record ? { id: data.sub, email: record.email } : undefined;
        },
      });
      const token = await reader.getToken("enrich-token");

      expect(token?.client.id).toBe("my-client");
      expect(token?.user?.id).toBe("user-1");
      expect(token?.user?.email).toBe("alice@example.com");
    });
  });

  it("parses the introspected scope", async () => {
    const responses = new Map([
      [
        "scoped-token",
        {
          active: true,
          token_type: "Bearer",
          client_id: "c",
          scope: "admin",
        },
      ],
    ]);

    await withMockServer(responses, async (baseUrl) => {
      const reader = new IntrospectionTokenReader<{
        client: TestClient;
        user: TestUser;
      }>({
        introspectionEndpoint: `${baseUrl}/introspect`,
        clientId: "test-client",
        clientSecret: "test-secret",
        getClient,
        getUser,
      });
      const token = await reader.getToken("scoped-token");

      expect(token?.scope?.toString()).toBe("admin");
    });
  });

  describe("injected fetch + transport vs inactive", () => {
    const baseOptions = {
      introspectionEndpoint: "https://auth.example.com/introspect",
      clientId: "rs",
      clientSecret: "rs-secret",
      getClient,
      getUser,
    };

    it("refuses an active value that is not the boolean true", async () => {
      for (const active of ["false", "true", 1]) {
        const reader = new IntrospectionTokenReader<{
          client: TestClient;
          user: TestUser;
        }>({
          ...baseOptions,
          fetch: () =>
            Promise.resolve(
              Response.json({ active, token_type: "Bearer", client_id: "c" }),
            ),
        });
        expect(
          await reader.getToken("t"),
          `RFC 7662 active is a boolean; ${JSON.stringify(active)} is not active`,
        ).toBe(undefined);
      }
    });

    it("refuses an active response whose exp is not a number", async () => {
      for (const exp of ["soon", "1e99999", null]) {
        const reader = new IntrospectionTokenReader<{
          client: TestClient;
          user: TestUser;
        }>({
          ...baseOptions,
          fetch: () =>
            Promise.resolve(
              Response.json({
                active: true,
                token_type: "Bearer",
                client_id: "c",
                exp,
              }),
            ),
        });
        expect(
          await reader.getToken("t"),
          `an exp of ${JSON.stringify(exp)} gives no expiry to enforce`,
        ).toBe(undefined);
      }
    });

    it("refuses an exp that parses as an infinite number", async () => {
      const reader = new IntrospectionTokenReader<{
        client: TestClient;
        user: TestUser;
      }>({
        ...baseOptions,
        fetch: () =>
          Promise.resolve(
            new Response(
              '{"active":true,"token_type":"Bearer","client_id":"c","exp":1e400}',
              { headers: { "content-type": "application/json" } },
            ),
          ),
      });
      expect(await reader.getToken("t")).toBe(undefined);
    });

    it("keeps an exp of 0 as an expiry rather than none", async () => {
      const reader = new IntrospectionTokenReader<{
        client: TestClient;
        user: TestUser;
      }>({
        ...baseOptions,
        fetch: () =>
          Promise.resolve(
            Response.json({
              active: true,
              token_type: "Bearer",
              client_id: "c",
              exp: 0,
            }),
          ),
      });
      expect(
        (await reader.getToken("t"))?.accessTokenExpiresAt?.getTime(),
        "exp 0 is the epoch, long past, not a token that never expires",
      ).toBe(0);
    });

    it("refuses an answer an injected fetch reached by following a redirect", async () => {
      await using elsewhere = await serve(() =>
        Response.json({
          active: true,
          token_type: "Bearer",
          client_id: "attacker-chosen",
        }),
      );
      await using redirecting = await serve(
        () =>
          new Response(null, {
            status: 307,
            headers: { location: `${elsewhere.origin}/introspect` },
          }),
      );
      const reader = new IntrospectionTokenReader<{
        client: TestClient;
        user: TestUser;
      }>({
        ...baseOptions,
        introspectionEndpoint: `${redirecting.origin}/introspect`,
        fetch: (input, init) =>
          fetch(input, {
            method: init?.method,
            headers: init?.headers,
            body: init?.body,
          }),
      });

      await rejection(() => reader.getToken("t"), ServerError);
    });

    it("does not follow a redirect, so the token is never re-sent elsewhere", async () => {
      const received: string[] = [];
      await using elsewhere = await serve(async (request) => {
        received.push(await request.text());
        return Response.json({
          active: true,
          token_type: "Bearer",
          client_id: "c",
        });
      });
      await using redirecting = await serve(
        () =>
          new Response(null, {
            status: 307,
            headers: { location: `${elsewhere.origin}/introspect` },
          }),
      );
      const reader = new IntrospectionTokenReader<{
        client: TestClient;
        user: TestUser;
      }>({
        ...baseOptions,
        introspectionEndpoint: `${redirecting.origin}/introspect`,
      });

      await rejection(() => reader.getToken("the-token"), ServerError);
      expect(
        received,
        "a 307 must not carry the introspected token to the Location host",
      ).toStrictEqual([]);
    });

    it("refuses an active response that names no token_type, as an introspected refresh token does", async () => {
      const reader = new IntrospectionTokenReader<{
        client: TestClient;
        user: TestUser;
      }>({
        ...baseOptions,
        fetch: () =>
          Promise.resolve(
            Response.json({
              active: true,
              client_id: "c",
              sub: "u1",
              scope: "read write",
              exp: Math.floor(Date.now() / 1000) + 86_400,
            }),
          ),
      });

      expect(await reader.getToken("a-refresh-token")).toBe(undefined);
    });

    it("refuses an active response whose token_type is not a bearer token", async () => {
      const reader = new IntrospectionTokenReader<{
        client: TestClient;
        user: TestUser;
      }>({
        ...baseOptions,
        fetch: () =>
          Promise.resolve(
            Response.json({ active: true, token_type: "mac", client_id: "c" }),
          ),
      });

      expect(await reader.getToken("t")).toBe(undefined);
    });

    it("accepts a lowercase token_type, since RFC 6750 makes the scheme case-insensitive", async () => {
      const reader = new IntrospectionTokenReader<{
        client: TestClient;
        user: TestUser;
      }>({
        ...baseOptions,
        fetch: () =>
          Promise.resolve(
            Response.json({
              active: true,
              token_type: "bearer",
              client_id: "c",
              sub: "u1",
            }),
          ),
      });

      expect((await reader.getToken("t"))?.user?.id).toBe("u1");
    });

    it("uses the injected fetch instead of the global", async () => {
      let called = 0;
      const reader = new IntrospectionTokenReader<{
        client: TestClient;
        user: TestUser;
      }>({
        ...baseOptions,
        fetch: () => {
          called++;
          return Promise.resolve(
            Response.json({
              active: true,
              token_type: "Bearer",
              client_id: "c",
              sub: "u1",
            }),
          );
        },
      });
      const token = await reader.getToken("t");
      expect(called).toBe(1);
      expect(token?.user?.id).toBe("u1");
    });

    it("authenticates with the shared basic-auth encoding, so a reserved or non-ASCII secret survives", async () => {
      const clientId = "rs:1";
      const clientSecret = "s3cr3t \u20ac+ ";
      const captured: (string | null)[] = [];
      const reader = new IntrospectionTokenReader<{
        client: TestClient;
        user: TestUser;
      }>({
        ...baseOptions,
        clientId,
        clientSecret,
        fetch: (_input, init) => {
          captured.push(new Headers(init?.headers).get("authorization"));
          return Promise.resolve(
            Response.json({
              active: true,
              token_type: "Bearer",
              client_id: "c",
            }),
          );
        },
      });

      await reader.getToken("t");

      expect(captured[0]).toBe(encodeBasicAuth(clientId, clientSecret));
      expect(parseBasicAuth(captured[0]!)).toStrictEqual({
        name: clientId,
        pass: clientSecret,
      });
    });

    it("returns undefined for a 200 inactive response (invalid token)", async () => {
      const reader = new IntrospectionTokenReader<{
        client: TestClient;
        user: TestUser;
      }>({
        ...baseOptions,
        fetch: () => Promise.resolve(Response.json({ active: false })),
      });
      expect(await reader.getToken("t")).toBe(undefined);
    });

    it("abandons a request the endpoint never answers, at the configured deadline", async () => {
      const reader = new IntrospectionTokenReader<{
        client: TestClient;
        user: TestUser;
      }>({
        ...baseOptions,
        fetchTimeoutMs: 10,
        fetch: (_input, init) =>
          new Promise<Response>((_resolve, reject) => {
            init?.signal?.addEventListener("abort", () =>
              reject(new DOMException("request aborted", "AbortError")),
            );
          }),
      });

      await rejection(
        () => reader.getToken("t"),
        TemporarilyUnavailableError,
        "token introspection request failed",
      );
    });

    it("abandons a response whose body stops arriving, at the same deadline", async () => {
      let failBody!: () => void;
      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new TextEncoder().encode('{"active":true,'));
          failBody = () => controller.error(new Error("body abandoned"));
        },
      });
      const reader = new IntrospectionTokenReader<{
        client: TestClient;
        user: TestUser;
      }>({
        ...baseOptions,
        fetchTimeoutMs: 10,
        fetch: (_input, init) => {
          init?.signal?.addEventListener("abort", () => failBody());
          return Promise.resolve(
            new Response(body, {
              status: 200,
              headers: { "content-type": "application/json" },
            }),
          );
        },
      });

      await rejection(
        () => reader.getToken("t"),
        TemporarilyUnavailableError,
        "token introspection request failed",
      );
    });

    it("throws temporarily_unavailable when the endpoint is unreachable", async () => {
      const reader = new IntrospectionTokenReader<{
        client: TestClient;
        user: TestUser;
      }>({
        ...baseOptions,
        fetch: () => Promise.reject(new TypeError("network down")),
      });
      await rejection(() => reader.getToken("t"), TemporarilyUnavailableError);
    });

    it("throws temporarily_unavailable on a 5xx from the endpoint", async () => {
      const reader = new IntrospectionTokenReader<{
        client: TestClient;
        user: TestUser;
      }>({
        ...baseOptions,
        fetch: () => Promise.resolve(new Response("boom", { status: 503 })),
      });
      await rejection(() => reader.getToken("t"), TemporarilyUnavailableError);
    });

    it("throws server_error on a 4xx (reader misconfiguration)", async () => {
      const reader = new IntrospectionTokenReader<{
        client: TestClient;
        user: TestUser;
      }>({
        ...baseOptions,
        fetch: () => Promise.resolve(new Response("nope", { status: 401 })),
      });
      await rejection(() => reader.getToken("t"), ServerError);
    });
  });

  it("sends the request after a timed-out one on a new connection", async () => {
    const reader = new IntrospectionTokenReader<{
      client: TestClient;
      user: TestUser;
    }>({
      introspectionEndpoint:
        "https://introspect-reconnect.example.com/introspect",
      clientId: "rs",
      clientSecret: "rs-secret",
      getClient,
      getUser,
    });
    const introspect = () =>
      reader.getToken("token-1").then(
        (found) => (found ? "active" : "inactive"),
        (error: unknown) =>
          error instanceof TemporarilyUnavailableError
            ? "unavailable"
            : String(error),
      );
    using runtime = stubDenoRuntime((_input, init) =>
      runtime.requests.length === 2
        ? hangUntilAborted(init?.signal)
        : Promise.resolve(
            Response.json({
              active: true,
              token_type: "Bearer",
              client_id: "my-client",
            }),
          ),
    );
    using time = new FakeTime();

    const outcomes = [await introspect()];
    const stalled = introspect();
    await time.tickAsync(5_000);
    outcomes.push(await stalled, await introspect());

    expect(outcomes).toStrictEqual(["active", "unavailable", "active"]);
    expect(runtime.clients).toHaveLength(1);
    expect(runtime.requests[2]?.init).toHaveProperty(
      "client",
      runtime.clients[0],
    );
  });
});

describe("IntrospectionTokenReader cache", () => {
  const NOW = Date.UTC(2026, 0, 1);
  const active = (token: string, extra: Record<string, unknown> = {}) => ({
    active: true,
    token_type: "Bearer",
    client_id: "app",
    sub: `user-of-${token}`,
    exp: NOW / 1000 + 3600,
    ...extra,
  });

  function counted(answer: (token: string, call: number) => Response): {
    fetch: typeof fetch;
    calls: string[];
  } {
    const calls: string[] = [];
    const fetchImpl: typeof fetch = async (_input, init) => {
      const token = new URLSearchParams(String(init?.body)).get("token")!;
      calls.push(token);
      return answer(token, calls.length);
    };
    return { fetch: fetchImpl, calls };
  }

  function reader(
    fetchImpl: typeof fetch,
    options: {
      cacheTtlMs?: number;
      cacheMaxEntries?: number;
      clock?: Clock;
    } = {},
    mappers: {
      getClient?: (data: { client_id?: string }) => TestClient;
      getUser?: (data: { sub?: string }) => TestUser | undefined;
    } = {},
  ) {
    return new IntrospectionTokenReader<{ client: TestClient; user: TestUser }>(
      {
        introspectionEndpoint: "https://as.example/introspect",
        clientId: "api",
        clientSecret: "api-secret",
        getClient: mappers.getClient ?? getClient,
        getUser: mappers.getUser ?? getUser,
        fetch: fetchImpl,
        ...options,
      },
    );
  }

  it("introspects every request by default", async () => {
    const { fetch, calls } = counted((token) => Response.json(active(token)));
    const tokens = reader(fetch);
    await tokens.getToken("at-1");
    await tokens.getToken("at-1");
    expect(calls).toStrictEqual(["at-1", "at-1"]);
  });

  it("reuses an active answer for the same token until the window ends", async () => {
    using time = new FakeTime(NOW, { performance: true });
    const { fetch, calls } = counted((token) => Response.json(active(token)));
    const tokens = reader(fetch, { cacheTtlMs: 60_000 });
    expect((await tokens.getToken("at-1"))?.user).toStrictEqual({
      id: "user-of-at-1",
      username: undefined,
    });
    time.tick(59_999);
    expect((await tokens.getToken("at-1"))?.user?.id).toBe("user-of-at-1");
    expect((await tokens.getToken("at-2"))?.user?.id).toBe("user-of-at-2");
    expect(calls).toStrictEqual(["at-1", "at-2"]);
    time.tick(1);
    await tokens.getToken("at-1");
    expect(calls).toStrictEqual(["at-1", "at-2", "at-1"]);
  });

  it("keeps an answer without exp for the window alone", async () => {
    using time = new FakeTime(NOW, { performance: true });
    const { fetch, calls } = counted((token) =>
      Response.json(active(token, { exp: undefined })),
    );
    const tokens = reader(fetch, { cacheTtlMs: 60_000 });
    await tokens.getToken("at-1");
    time.tick(59_999);
    await tokens.getToken("at-1");
    expect(calls).toHaveLength(1);
    time.tick(1);
    await tokens.getToken("at-1");
    expect(calls).toHaveLength(2);
  });

  it("never keeps an answer past the token's exp", async () => {
    using time = new FakeTime(NOW, { performance: true });
    const { fetch, calls } = counted((token) =>
      Response.json(active(token, { exp: NOW / 1000 + 10 })),
    );
    const tokens = reader(fetch, { cacheTtlMs: 300_000 });
    await tokens.getToken("at-1");
    time.tick(9_999);
    await tokens.getToken("at-1");
    expect(calls).toHaveLength(1);
    time.tick(1);
    await tokens.getToken("at-1");
    expect(calls).toHaveLength(2);
  });

  it("does not keep inactive answers or failures", async () => {
    using _time = new FakeTime(NOW, { performance: true });
    const { fetch, calls } = counted((token, call) =>
      token === "revoked"
        ? Response.json({ active: false })
        : call === 3
          ? new Response("down", { status: 503 })
          : Response.json(active(token)),
    );
    const tokens = reader(fetch, { cacheTtlMs: 60_000 });
    expect(await tokens.getToken("revoked")).toBeUndefined();
    expect(await tokens.getToken("revoked")).toBeUndefined();
    await expect(tokens.getToken("at-1")).rejects.toBeInstanceOf(
      TemporarilyUnavailableError,
    );
    expect(await tokens.getToken("at-1")).toBeDefined();
    expect(await tokens.getToken("at-1")).toBeDefined();
    expect(calls).toStrictEqual(["revoked", "revoked", "at-1", "at-1"]);
  });

  it("checks a reused answer again and maps it afresh on every request", async () => {
    using _time = new FakeTime(NOW, { performance: true });
    const { fetch } = counted(() =>
      Response.json(active("refresh", { token_type: "refresh_token" })),
    );
    const refused = reader(fetch, { cacheTtlMs: 60_000 });
    expect(await refused.getToken("rt-1")).toBeUndefined();
    expect(await refused.getToken("rt-1")).toBeUndefined();

    const { fetch: activeFetch, calls } = counted((token) =>
      Response.json(active(token)),
    );
    let users = 0;
    const tokens = reader(
      activeFetch,
      { cacheTtlMs: 60_000 },
      {
        getUser: (data) => ({ id: `${data.sub}#${++users}` }),
      },
    );
    const first = await tokens.getToken("at-1");
    (first!.claims as Record<string, unknown>).sub = "tampered";
    const second = await tokens.getToken("at-1");
    (second!.claims as Record<string, unknown>).sub = "tampered";
    const third = await tokens.getToken("at-1");
    expect(
      [first, second, third].map((token) => token?.user?.id),
    ).toStrictEqual(["user-of-at-1#1", "user-of-at-1#2", "user-of-at-1#3"]);
    expect(third?.claims?.sub).toBe("user-of-at-1");
    expect(calls).toHaveLength(1);
  });

  it("does not stretch the window when the wall clock steps back", async () => {
    using time = new FakeTime(NOW, { performance: true });
    const { fetch, calls } = counted((token) => Response.json(active(token)));
    const tokens = reader(fetch, { cacheTtlMs: 300_000 });
    await tokens.getToken("at-1");
    vi.setSystemTime(NOW - 3_600_000);
    time.tick(300_000);
    await tokens.getToken("at-1");
    expect(calls).toStrictEqual(["at-1", "at-1"]);
  });

  it("ends the window by the wall clock too, as after a suspended host", async () => {
    using _time = new FakeTime(NOW, { performance: true });
    const { fetch, calls } = counted((token) => Response.json(active(token)));
    const tokens = reader(fetch, { cacheTtlMs: 60_000 });
    await tokens.getToken("at-1");
    vi.setSystemTime(NOW + 60_000);
    await tokens.getToken("at-1");
    expect(calls).toStrictEqual(["at-1", "at-1"]);
  });

  it("reads the wall clock from an injected clock", async () => {
    using _time = new FakeTime(NOW, { performance: true });
    let wall = NOW;
    const { fetch, calls } = counted((token) => Response.json(active(token)));
    const tokens = reader(fetch, {
      cacheTtlMs: 60_000,
      clock: { now: () => wall },
    });
    await tokens.getToken("at-1");
    await tokens.getToken("at-1");
    wall = NOW + 60_000;
    await tokens.getToken("at-1");
    expect(calls).toStrictEqual(["at-1", "at-1"]);
  });

  it("starts the monotonic window before the introspection call", async () => {
    using time = new FakeTime(NOW, { performance: true });
    const { fetch, calls } = counted((token, call) => {
      if (call === 1) {
        time.tick(30_000);
        vi.setSystemTime(NOW);
      }
      return Response.json(active(token));
    });
    const tokens = reader(fetch, { cacheTtlMs: 60_000 });
    await tokens.getToken("at-1");
    time.tick(30_000);
    await tokens.getToken("at-1");
    expect(calls).toStrictEqual(["at-1", "at-1"]);
  });

  it("starts the wall-clock window before the introspection call", async () => {
    using _time = new FakeTime(NOW, { performance: true });
    const { fetch, calls } = counted((token, call) => {
      if (call === 1) vi.setSystemTime(NOW + 30_000);
      return Response.json(active(token));
    });
    const tokens = reader(fetch, { cacheTtlMs: 60_000 });
    await tokens.getToken("at-1");
    vi.setSystemTime(NOW + 60_000);
    await tokens.getToken("at-1");
    expect(calls).toStrictEqual(["at-1", "at-1"]);
  });

  it("does not keep an answer whose JSON text outgrows maxResponseBytes", async () => {
    using _time = new FakeTime(NOW, { performance: true });
    const { fetch, calls } = counted(
      (token) =>
        new Response(
          JSON.stringify(active(token)).replace(
            /}$/,
            `,"x":[${Array(1_000).fill("1e20").join(",")}]}`,
          ),
          { headers: { "content-type": "application/json" } },
        ),
    );
    const tokens = new IntrospectionTokenReader<{
      client: TestClient;
      user: TestUser;
    }>({
      introspectionEndpoint: "https://as.example/introspect",
      clientId: "api",
      clientSecret: "api-secret",
      getClient,
      getUser,
      fetch,
      cacheTtlMs: 60_000,
      maxResponseBytes: 8_000,
    });
    expect(await tokens.getToken("at-1")).toBeDefined();
    expect(await tokens.getToken("at-1")).toBeDefined();
    expect(calls).toStrictEqual(["at-1", "at-1"]);
  });

  it("does not let an answer that has already expired push out a live one", async () => {
    using _time = new FakeTime(NOW, { performance: true });
    const { fetch, calls } = counted((token) =>
      Response.json(
        active(token, token === "late" ? { exp: NOW / 1000 - 1 } : {}),
      ),
    );
    const tokens = reader(fetch, { cacheTtlMs: 60_000, cacheMaxEntries: 1 });
    await tokens.getToken("at-1");
    await tokens.getToken("late");
    await tokens.getToken("at-1");
    expect(calls).toStrictEqual(["at-1", "late"]);
  });

  it("refuses a reused DPoP answer without cnf.jkt and a reused malformed act", async () => {
    using _time = new FakeTime(NOW, { performance: true });
    for (const answer of [{ token_type: "DPoP" }, { act: "not-an-object" }]) {
      const { fetch, calls } = counted((token) =>
        Response.json(active(token, answer)),
      );
      const tokens = reader(fetch, { cacheTtlMs: 60_000 });
      expect(await tokens.getToken("at-1")).toBeUndefined();
      expect(await tokens.getToken("at-1")).toBeUndefined();
      expect(calls).toHaveLength(1);
    }
  });

  it("drops the oldest answer past cacheMaxEntries", async () => {
    using _time = new FakeTime(NOW, { performance: true });
    const { fetch, calls } = counted((token) => Response.json(active(token)));
    const tokens = reader(fetch, { cacheTtlMs: 60_000, cacheMaxEntries: 2 });
    for (const token of ["at-1", "at-2", "at-3", "at-3", "at-2", "at-1"]) {
      await tokens.getToken(token);
    }
    expect(calls).toStrictEqual(["at-1", "at-2", "at-3", "at-1"]);
  });

  it("refuses a window over five minutes and other invalid settings", () => {
    const { fetch } = counted(() => Response.json({ active: false }));
    for (const options of [
      { cacheTtlMs: 300_001 },
      { cacheTtlMs: -1 },
      { cacheTtlMs: 1.5 },
      { cacheTtlMs: Number.NaN },
      { cacheMaxEntries: 0 },
      { cacheMaxEntries: 2.5 },
    ]) {
      expect(() => reader(fetch, options)).toThrow(RangeError);
    }
    expect(() => reader(fetch, { cacheTtlMs: 300_000 })).not.toThrow();
  });
});
