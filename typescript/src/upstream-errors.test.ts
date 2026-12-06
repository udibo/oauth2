import { describe, expect, it } from "vitest";
import { DirectClient } from "./client/direct-client.ts";
import {
  InvalidGrantError,
  isLocalOAuth2Error,
  isOAuth2Error,
  isUpstreamOAuth2Error,
  type OAuth2Error,
  toOAuth2Error,
} from "./errors.ts";
import { AuthorizationServer } from "./server/authorization-server.ts";
import { ClientCredentialsGrant } from "./server/grants/client-credentials.ts";
import { settleCodeExchange } from "./server/grants/grant.ts";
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
