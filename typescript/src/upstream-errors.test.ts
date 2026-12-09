import { describe, expect, it } from "vitest";
import { DirectClient } from "./client/direct-client.ts";
import {
  MemoryAuthRequestStorage,
  MemoryRefreshTokenStorage,
} from "./client/storage.ts";
import {
  InvalidGrantError,
  InvalidScopeError,
  isLocalOAuth2Error,
  isOAuth2Error,
  isUpstreamOAuth2Error,
  type OAuth2Error,
  toOAuth2Error,
} from "./errors.ts";
import { AuthorizationServer } from "./server/authorization-server.ts";
import { ClientCredentialsGrant } from "./server/grants/client-credentials.ts";
import { parseScope, settleCodeExchange } from "./server/grants/grant.ts";
import {
  defaultTokenPolicy,
  opaqueTokenGenerator,
  type TokenGenerator,
} from "./server/services/token.ts";
import {
  basicAuthHeader,
  MemoryClientService,
  MemoryTokenStore,
  MemoryUserService,
  type TestClient,
  type TestUser,
  tokenRequest,
  withServices,
} from "./testing/_test_fixtures.ts";

type App = { client: TestClient; user: TestUser };

const UPSTREAM_TOKEN_URL = "https://upstream.example/token";

function upstreamClient(response: () => Response): DirectClient {
  return new DirectClient({
    clientId: "upstream-client",
    clientSecret: "upstream-secret",
    endpoints: { token: UPSTREAM_TOKEN_URL },
    fetch: () => Promise.resolve(response()),
  });
}

function upstreamRefusal(): Response {
  return Response.json(
    {
      error: "invalid_client",
      error_description: "upstream says no",
      error_uri: "https://upstream.example/errors/invalid_client",
    },
    {
      status: 401,
      headers: { "www-authenticate": 'Basic realm="upstream"' },
    },
  );
}

async function upstreamError(response: () => Response): Promise<OAuth2Error> {
  try {
    await upstreamClient(response).getClientCredentialsToken();
  } catch (error) {
    if (isOAuth2Error(error)) return error;
    throw error;
  }
  throw new Error("the upstream call did not fail");
}

async function serverWhoseGeneratorThrows(error: unknown) {
  const userService = new MemoryUserService<TestUser>();
  const clientService = new MemoryClientService<App>({ userService });
  const tokenService = new MemoryTokenStore<App>({
    clientService,
    userService,
  });
  const tokenPolicy = defaultTokenPolicy<App>();
  const tokenGenerator: TokenGenerator<App> = {
    ...opaqueTokenGenerator<App>(),
    generateAccessToken: () => Promise.reject(error),
  };
  const services = { clientService, tokenService, tokenPolicy, tokenGenerator };
  await clientService.add(
    { id: "client-1", confidential: true, grants: ["client_credentials"] },
    "secret",
  );
  return new AuthorizationServer({
    resolve: () => ({ services, issuer: "https://auth.example.com" }),
    grants: {
      clientCredentials: withServices(new ClientCredentialsGrant(), services),
    },
  });
}

function clientCredentialsRequest(): Request {
  return tokenRequest(
    { grant_type: "client_credentials" },
    basicAuthHeader("client-1", "secret"),
  );
}

describe("errors the client raises are upstream", () => {
  it("marks an error response from another server", async () => {
    const error = await upstreamError(upstreamRefusal);
    expect(error.extensions.error).toBe("invalid_client");
    expect(isUpstreamOAuth2Error(error)).toBe(true);
    expect(isLocalOAuth2Error(error)).toBe(false);
  });

  it("marks an error the client raises about a malformed response", async () => {
    const error = await upstreamError(() => Response.json({ ok: true }));
    expect(isUpstreamOAuth2Error(error)).toBe(true);
  });

  it("does not mark an error the application constructs", () => {
    const error = new InvalidGrantError("code expired");
    expect(isUpstreamOAuth2Error(error)).toBe(false);
    expect(isLocalOAuth2Error(error)).toBe(true);
  });

  it("passes a non-error value thrown by a client method through unmarked", async () => {
    const client = upstreamClient(() => {
      throw "network down";
    });
    await expect(client.getClientCredentialsToken()).rejects.toBeDefined();
    expect(isUpstreamOAuth2Error("network down")).toBe(false);
  });

  it("does not mark a value that is not an OAuth2 error", () => {
    expect(isUpstreamOAuth2Error(new Error("boom"))).toBe(false);
    expect(isLocalOAuth2Error(new Error("boom"))).toBe(false);
  });
});

describe("toOAuth2Error answers an upstream error as server_error", () => {
  it("keeps the upstream error only as the unexposed cause", async () => {
    const upstream = await upstreamError(upstreamRefusal);
    const converted = toOAuth2Error(upstream);
    expect(converted).not.toBe(upstream);
    expect(converted.extensions.error).toBe("server_error");
    expect(converted.status).toBe(500);
    expect(converted.cause).toBe(upstream);
    expect(isUpstreamOAuth2Error(converted)).toBe(false);
  });

  it("looks only at the outermost value, never through cause", async () => {
    const upstream = await upstreamError(upstreamRefusal);
    const local = new InvalidGrantError("refused", { cause: upstream });
    expect(toOAuth2Error(local)).toBe(local);
  });
});

describe("a server boundary never relays an upstream error", () => {
  it("answers server_error with none of the upstream's text or headers", async () => {
    const upstream = await upstreamError(upstreamRefusal);
    const server = await serverWhoseGeneratorThrows(upstream);
    const response = await server.handleTokenRequest(
      clientCredentialsRequest(),
    );
    expect(response.status).toBe(500);
    expect(response.headers.get("www-authenticate")).toBeNull();
    const body = (await response.json()) as Record<string, unknown>;
    expect(body.error).toBe("server_error");
    expect(JSON.stringify(body)).not.toContain("upstream");
  });

  it("answers a local OAuth2 error thrown by application code as itself", async () => {
    const server = await serverWhoseGeneratorThrows(
      new InvalidGrantError("local refusal"),
    );
    const response = await server.handleTokenRequest(
      clientCredentialsRequest(),
    );
    expect(response.status).toBe(400);
    const body = (await response.json()) as Record<string, unknown>;
    expect(body.error).toBe("invalid_grant");
  });
});

describe("a code exchange never reads an upstream error as a refusal", () => {
  it("treats a store failing with an upstream 4xx as a failure that spends nothing", async () => {
    const upstream = await upstreamError(upstreamRefusal);
    expect(upstream.status).toBeLessThan(500);
    await expect(
      settleCodeExchange(() => Promise.reject(upstream)),
    ).rejects.toBe(upstream);
  });

  it("does not answer a refused result carrying an upstream error as itself", async () => {
    const upstream = await upstreamError(upstreamRefusal);
    await expect(
      settleCodeExchange(() =>
        Promise.resolve({ kind: "refused", error: upstream }),
      ),
    ).rejects.not.toBe(upstream);
  });
});

describe("every client operation marks the errors it builds", () => {
  const failures: Record<string, () => Response | Promise<Response>> = {
    "an error response": () =>
      Response.json({ error: "invalid_grant" }, { status: 400 }),
    "a server error response": () => new Response("down", { status: 503 }),
    "a malformed response": () =>
      new Response("not json", {
        status: 200,
        headers: { "content-type": "application/json" },
      }),
    "a network failure": () => Promise.reject(new TypeError("fetch failed")),
  };

  const operations: Record<string, (client: DirectClient) => Promise<unknown>> =
    {
      getClientCredentialsToken: (client) => client.getClientCredentialsToken(),
      exchangeRefreshToken: (client) => client.exchangeRefreshToken("rt"),
      exchangeAuthorizationCode: async (client) => {
        const { state } = await client.login({
          redirectUri: "https://app.example/callback",
        });
        return client.exchangeAuthorizationCode("code", state);
      },
      startDeviceAuthorization: (client) => client.startDeviceAuthorization(),
      pollDeviceToken: (client) =>
        client.pollDeviceToken("device-code", { interval: 1 }),
      introspect: (client) => client.introspect("token"),
      revoke: (client) => client.revoke("token"),
    };

  function clientFailingWith(
    respond: () => Response | Promise<Response>,
  ): DirectClient {
    return new DirectClient({
      clientId: "upstream-client",
      clientSecret: "upstream-secret",
      endpoints: {
        authorization: "https://upstream.example/authorize",
        token: UPSTREAM_TOKEN_URL,
        revocation: "https://upstream.example/revoke",
        introspection: "https://upstream.example/introspect",
        deviceAuthorization: "https://upstream.example/device",
      },
      idTokenKeys: { keys: [] },
      expectedIssuer: "https://auth.example.com",
      refreshTokenStorage: new MemoryRefreshTokenStorage(),
      authRequestStorage: new MemoryAuthRequestStorage(),
      fetch: async () => respond(),
    });
  }

  for (const [operation, run] of Object.entries(operations)) {
    for (const [failure, respond] of Object.entries(failures)) {
      if (operation === "revoke" && failure === "a malformed response") {
        continue;
      }
      it(`${operation} after ${failure}`, async () => {
        const error = await run(clientFailingWith(respond)).then(
          () => {
            throw new Error(`${operation} did not fail`);
          },
          (error: unknown) => error,
        );
        expect(isOAuth2Error(error)).toBe(true);
        expect(isUpstreamOAuth2Error(error)).toBe(true);
      });
    }
  }

  it("marks a callback error before any listener sees it", async () => {
    const client = clientFailingWith(upstreamRefusal);
    const seen: boolean[] = [];
    client.subscribe((event) => {
      if (event.type === "error") seen.push(isUpstreamOAuth2Error(event.error));
    });
    const { state } = await client.login({
      redirectUri: "https://app.example/callback",
    });
    await expect(
      client.handleAuthorizationCallback(
        new URLSearchParams({ error: "access_denied", state }),
      ),
    ).rejects.toBeDefined();
    expect(seen).toEqual([true]);
  });

  it("builds every OAuth error in the client module through markUpstream", async () => {
    const { readdir, readFile } = await import("node:fs/promises");
    const directory = new URL("./client/", import.meta.url);
    const unmarked: string[] = [];
    for (const name of await readdir(directory)) {
      if (!name.endsWith(".ts") || name.includes("test")) continue;
      const source = await readFile(new URL(name, directory), "utf8");
      for (const match of source.matchAll(
        /new ([A-Z][A-Za-z]*Error|ErrorClass)\(/g,
      )) {
        if (
          /^(Type|Range|Syntax|PrivateNetworkRefused)?Error$/.test(match[1]!)
        ) {
          continue;
        }
        const before = source.slice(0, match.index).trimEnd();
        if (!before.endsWith("markUpstream(")) {
          unmarked.push(`${name}: ${match[0]}`);
        }
      }
    }
    expect(unmarked).toEqual([]);
  });
});

describe("the upstream mark survives a second copy of the library", () => {
  it("is a non-enumerable property under a registered symbol", async () => {
    const error = await upstreamError(upstreamRefusal);
    const key = Symbol.for("@udibo/oauth2.upstream");
    expect(Object.getOwnPropertyDescriptor(error, key)).toMatchObject({
      value: true,
      enumerable: false,
    });
    expect(Object.keys(error)).not.toContain(key);
  });

  it("reads a mark another copy set", () => {
    const error = new InvalidGrantError("from another copy");
    Object.defineProperty(error, Symbol.for("@udibo/oauth2.upstream"), {
      value: true,
    });
    expect(isUpstreamOAuth2Error(error)).toBe(true);
    expect(toOAuth2Error(error).extensions.error).toBe("server_error");
  });
});

describe("a cancelled request propagates as cancellation", () => {
  it("rethrows an AbortError instead of answering server_error", async () => {
    const abort = new DOMException("client went away", "AbortError");
    const server = await serverWhoseGeneratorThrows(abort);
    await expect(
      server.handleTokenRequest(clientCredentialsRequest()),
    ).rejects.toBe(abort);
  });

  it("answers a timeout as server_error", async () => {
    const server = await serverWhoseGeneratorThrows(
      new DOMException("store timed out", "TimeoutError"),
    );
    const response = await server.handleTokenRequest(
      clientCredentialsRequest(),
    );
    expect(response.status).toBe(500);
  });
});

describe("device polling stops before asking the upstream", () => {
  function deviceClient(): DirectClient {
    return new DirectClient({
      clientId: "upstream-client",
      endpoints: { token: UPSTREAM_TOKEN_URL },
      refreshTokenStorage: new MemoryRefreshTokenStorage(),
      fetch: () => Promise.reject(new Error("must not fetch")),
    });
  }

  it("rejects with the reason of an already aborted signal", async () => {
    const reason = new DOMException("stop", "AbortError");
    await expect(
      deviceClient().pollDeviceToken("device-code", {
        signal: AbortSignal.abort(reason),
      }),
    ).rejects.toBe(reason);
  });

  it("marks the expiry error it raises as upstream", async () => {
    const error = await deviceClient()
      .pollDeviceToken("device-code", { expiresAt: 0 })
      .catch((error: unknown) => error);
    expect(error).toBeInstanceOf(InvalidGrantError);
    expect(isUpstreamOAuth2Error(error)).toBe(true);
  });
});

describe("parseScope", () => {
  it("answers malformed request scope text with invalid_scope", () => {
    expect(() => parseScope('read "write"')).toThrow(InvalidScopeError);
  });
});
