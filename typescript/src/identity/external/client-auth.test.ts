import { inspect } from "node:util";
import { describe, expect, it } from "vitest";
import { rejection, thrown } from "../../_test_assert.ts";
import { Secret } from "../../models/secret.ts";
import { signTestIdToken, testJwks } from "./_test_id_token.ts";
import { ExternalAuthError } from "./errors.ts";
import { ExternalAuthFlow } from "./flow.ts";
import { githubProvider } from "./github.ts";
import { oauth2Provider } from "./oauth2.ts";
import { oidcProvider } from "./oidc.ts";
import type { ExternalConnectionProvider } from "./provider.ts";

const ISSUER = "https://acme.example";
const clientId = "client id";
const clientSecret = "hush+hush/secret";
const BASIC = `Basic ${btoa("client+id:hush%2Bhush%2Fsecret")}`;
const redirectUri = "https://app.example/callback";

type Method = "client_secret_basic" | "client_secret_post";

interface Sent {
  authorization: string | null;
  body: URLSearchParams;
}

function harness(
  connector: "oauth2" | "oidc",
  tokenEndpointAuthMethod?: Method,
  refusal?: (sent: Sent) => Response,
): {
  provider: ExternalConnectionProvider;
  sent: Sent[];
  signIn: () => Promise<unknown>;
} {
  const sent: Sent[] = [];
  let nonce: string | undefined;
  const fakeFetch: typeof fetch = async (input, init) => {
    const request = new Request(input, init);
    const { pathname } = new URL(request.url);
    if (pathname === "/jwks") return Response.json(await testJwks());
    if (pathname === "/me") return Response.json({ sub: "person-1" });
    if (pathname === "/.well-known/openid-configuration") {
      return Response.json({
        issuer: ISSUER,
        authorization_endpoint: `${ISSUER}/authorize`,
        token_endpoint: `${ISSUER}/token`,
        revocation_endpoint: `${ISSUER}/revoke`,
        jwks_uri: `${ISSUER}/jwks`,
      });
    }
    if (pathname !== "/token" && pathname !== "/revoke") {
      return new Response(null, { status: 404 });
    }
    const call = {
      authorization: request.headers.get("authorization"),
      body: new URLSearchParams(await request.text()),
    };
    sent.push(call);
    if (refusal) return refusal(call);
    if (pathname === "/revoke") return new Response(null);
    const now = Math.floor(Date.now() / 1000);
    return Response.json({
      token_type: "Bearer",
      access_token: "at-1",
      id_token: await signTestIdToken({
        iss: ISSUER,
        aud: clientId,
        sub: "person-1",
        iat: now,
        exp: now + 3600,
        nonce,
      }),
    });
  };
  const shared = {
    clientId,
    clientSecret,
    fetch: fakeFetch,
    ...(tokenEndpointAuthMethod ? { tokenEndpointAuthMethod } : {}),
  };
  const provider =
    connector === "oidc"
      ? oidcProvider({ ...shared, issuer: ISSUER })
      : oauth2Provider({
          ...shared,
          id: "acme",
          displayName: "Acme",
          authorizationEndpoint: `${ISSUER}/authorize`,
          tokenEndpoint: `${ISSUER}/token`,
          revocationEndpoint: `${ISSUER}/revoke`,
          userInfoEndpoint: `${ISSUER}/me`,
          defaultScopes: ["profile"],
          mapProfile: ({ profile }) => ({ subject: String(profile.sub) }),
        });
  const flow = new ExternalAuthFlow({ provider });
  const signIn = async () => {
    const { transient } = await flow.start({ redirectUri });
    nonce = transient.nonce;
    return await flow.finish({
      params: new URLSearchParams({ code: "code-1", state: transient.state }),
      transient,
    });
  };
  return { provider, sent, signIn };
}

describe.each([
  ["oauth2", undefined, "client_secret_post"],
  ["oauth2", "client_secret_basic", "client_secret_basic"],
  ["oidc", undefined, "client_secret_basic"],
  ["oidc", "client_secret_post", "client_secret_post"],
] as const)(
  "the %s connector with tokenEndpointAuthMethod %s",
  (connector, method, used) => {
    it(`sends the secret by ${used} alone when it signs in, refreshes and revokes`, async () => {
      const { provider, sent, signIn } = harness(connector, method);

      await signIn();
      await provider.refreshTokens(new Secret("rt-1"));
      await provider.revokeTokens({ accessToken: new Secret("at-1") });

      expect(sent).toHaveLength(3);
      for (const { authorization, body } of sent) {
        expect(authorization).toBe(
          used === "client_secret_basic" ? BASIC : null,
        );
        expect(body.get("client_secret")).toBe(
          used === "client_secret_post" ? clientSecret : null,
        );
      }
    });
  },
);

describe("a provider that echoes the client secret in its refusal", () => {
  it.each([
    ["oauth2", "client_secret_basic"],
    ["oauth2", "client_secret_post"],
    ["oidc", "client_secret_basic"],
    ["oidc", "client_secret_post"],
  ] as const)(
    "never puts it in the %s connector's error or its cause when sent by %s",
    async (connector, method) => {
      const { provider, signIn } = harness(
        connector,
        method,
        ({ authorization }) =>
          Response.json(
            {
              error: "invalid_client",
              error_description: `no client has ${clientSecret}, sent ${authorization ?? "in the body"}`,
            },
            { status: 400 },
          ),
      );

      for (const attempt of [
        signIn,
        () => provider.refreshTokens(new Secret("rt-1")),
        () => provider.revokeTokens({ accessToken: new Secret("at-1") }),
      ]) {
        const error = await rejection(attempt, ExternalAuthError);
        expect(error.message).toContain("no client has [REDACTED]");
        const logged = inspect(error, { depth: null });
        expect(logged).not.toContain(clientSecret);
        expect(logged).not.toContain(BASIC.slice("Basic ".length));
      }
    },
  );
});

describe("a provider error that quotes the client secret past the length cap", () => {
  const padding = "x".repeat(300);
  it.each([
    ["cut short", { error_description: `${"x".repeat(185)}${clientSecret}` }],
    ["in error_uri", { error_uri: `https://idp.test/e?s=${clientSecret}` }],
    ["beyond the cap", { error_description: `${padding}${clientSecret}` }],
  ])("keeps it out of the error and its cause when %s", async (_, answer) => {
    const { signIn } = harness("oidc", undefined, () =>
      Response.json({ error: "invalid_client", ...answer }, { status: 401 }),
    );

    const error = await rejection(signIn, ExternalAuthError);

    expect(inspect(error, { depth: null })).not.toContain(
      clientSecret.slice(0, 8),
    );
  });

  it("keeps the cause when it quotes no credential", async () => {
    const { signIn } = harness("oidc", undefined, () =>
      Response.json({ error: "invalid_client" }, { status: 401 }),
    );

    expect((await rejection(signIn, ExternalAuthError)).cause).toBeDefined();
  });
});

describe.each(["oauth2", "oidc"] as const)(
  "an unusual answer that carries the client secret to the %s connector",
  (connector) => {
    const json = JSON.stringify({ message: `bad ${clientSecret}` });
    it.each([
      ["escapes its slashes", json.replaceAll("/", String.raw`\/`), 401],
      ["starts with it and is not JSON", clientSecret, 200],
      ["has it inside broken JSON", `{"a": 1, "b": ${clientSecret}}`, 200],
      [
        "has it as the error code",
        JSON.stringify({ error: clientSecret }),
        401,
      ],
      [
        "has it as the token_type",
        JSON.stringify({ access_token: "at-1", token_type: clientSecret }),
        200,
      ],
    ])("never reaches an error when it %s", async (_, body, status) => {
      const { provider, signIn } = harness(
        connector,
        undefined,
        () =>
          new Response(body, {
            status,
            headers: { "content-type": `text/${clientSecret}` },
          }),
      );

      for (const attempt of [
        signIn,
        () => provider.refreshTokens(new Secret("refresh-1")),
      ]) {
        const outcome = await attempt().catch((error: unknown) => error);
        expect(inspect(outcome, { depth: null })).not.toContain(
          clientSecret.slice(0, 8),
        );
      }
    });
  },
);

describe("a profile request that fails", () => {
  const accessToken = "at-live-0123/4567";
  const connectors = {
    oauth2: (fetchStub: typeof fetch) =>
      oauth2Provider({
        id: "acme",
        displayName: "Acme",
        clientId,
        clientSecret,
        authorizationEndpoint: `${ISSUER}/authorize`,
        tokenEndpoint: `${ISSUER}/token`,
        userInfoEndpoint: `${ISSUER}/me`,
        defaultScopes: [],
        mapProfile: () => ({ subject: "person-1" }),
        fetch: fetchStub,
      }),
    github: (fetchStub: typeof fetch) =>
      githubProvider({ clientId, clientSecret, fetch: fetchStub }),
  };

  async function failure(
    connector: keyof typeof connectors,
    token: string,
    answer: (request: Request) => Response,
  ): Promise<ExternalAuthError> {
    const provider = connectors[connector](async (input, init) =>
      new URL(input instanceof Request ? input.url : input).pathname.endsWith(
        "token",
      )
        ? Response.json({ access_token: token, token_type: "bearer" })
        : answer(new Request(input, init)),
    );
    return await rejection(
      () =>
        provider.fetchProfile({
          code: "code-1",
          redirectUri,
          codeVerifier: "verifier-1",
        }),
      ExternalAuthError,
    );
  }

  it.each([
    ["oauth2", 403],
    ["oauth2", 200],
    ["github", 200],
  ] as const)(
    "keeps the echoed access token and client secret out of the %s error for HTTP %s",
    async (connector, status) => {
      for (const credential of [accessToken, clientSecret]) {
        const error = await failure(
          connector,
          accessToken,
          () => new Response(`${credential} is refused`, { status }),
        );
        const shown = inspect(error, { depth: null });
        expect(shown).toContain("[REDACTED]");
        expect(shown).not.toContain(credential.slice(0, 8));
      }
    },
  );

  it.each(["oauth2", "github"] as const)(
    "keeps an access token that no header can hold out of the %s error",
    async (connector) => {
      const error = await failure(connector, `${accessToken}\n1`, () =>
        Response.json({ id: 1 }),
      );
      expect(error.message).toContain("could not reach");
      expect(inspect(error, { depth: null })).not.toContain(
        accessToken.slice(0, 8),
      );
    },
  );
});

it.each(["fetchProfile", "revokeTokens"] as const)(
  "drops a failed fetch's cause in %s when it holds the raw answer with the secret",
  async (call) => {
    const provider = oauth2Provider({
      id: "acme",
      displayName: "Acme",
      clientId,
      clientSecret,
      authorizationEndpoint: `${ISSUER}/authorize`,
      tokenEndpoint: `${ISSUER}/token`,
      revocationEndpoint: `${ISSUER}/revoke`,
      defaultScopes: [],
      mapProfile: () => ({ subject: "person-1" }),
      fetch: async () => {
        throw new TypeError("fetch failed", {
          cause: Object.assign(new Error("Parse Error"), {
            data: `garbage ${clientSecret}`,
          }),
        });
      },
    });
    const error = await rejection(
      () =>
        call === "fetchProfile"
          ? provider.fetchProfile({ code: "code-1", redirectUri })
          : provider.revokeTokens({ accessToken: new Secret("at-1") }),
      ExternalAuthError,
    );
    expect(error.message).toContain("fetch failed");
    expect(error.cause).toBeUndefined();
  },
);

it("drops the cause of an unfinished token answer that holds the secret", async () => {
  const { signIn } = harness(
    "oauth2",
    undefined,
    () =>
      new Response(
        new ReadableStream({
          pull: (controller) => {
            controller.error(
              Object.assign(new TypeError("terminated"), {
                data: `garbage ${clientSecret}`,
              }),
            );
          },
        }),
      ),
  );
  const error = await rejection(signIn, ExternalAuthError);
  expect(error.message).toContain("could not be read");
  expect(error.cause).toBeUndefined();
});

it("keeps an echoed Authorization header out of a failed GitHub revocation", async () => {
  const provider = githubProvider({
    clientId,
    clientSecret,
    fetch: async (input, init) => {
      const { headers } = new Request(input, init);
      return Response.json(
        { message: `got ${headers.get("authorization")}` },
        { status: 500 },
      );
    },
  });
  const error = await rejection(
    () => provider.revokeTokens({ accessToken: new Secret("at-live-0123") }),
    ExternalAuthError,
  );
  expect(error.message).toContain("got Basic [REDACTED]");
});

it("still reads a refusal whose code looks like part of the secret", async () => {
  const provider = oauth2Provider({
    id: "acme",
    displayName: "Acme",
    clientId,
    clientSecret: "test_invalid_client_secret",
    authorizationEndpoint: `${ISSUER}/authorize`,
    tokenEndpoint: `${ISSUER}/token`,
    defaultScopes: [],
    mapProfile: () => ({ subject: "person-1" }),
    fetch: async () =>
      Response.json({ error: "invalid_client" }, { status: 400 }),
  });
  const error = await rejection(
    () => provider.refreshTokens(new Secret("refresh-1")),
    ExternalAuthError,
  );
  expect(error.code).toBe("configuration");
});

describe("tokenEndpointAuthMethod", () => {
  it.each(["oauth2", "oidc"] as const)(
    "refuses a method the %s connector cannot send",
    (connector) => {
      const error = thrown(
        () => harness(connector, "private_key_jwt" as Method),
        ExternalAuthError,
      );
      expect(error.code).toBe("configuration");
    },
  );

  it("refuses a method without a client secret", () => {
    const error = thrown(
      () =>
        oidcProvider({
          issuer: ISSUER,
          clientId,
          tokenEndpointAuthMethod: "client_secret_post",
        }),
      ExternalAuthError,
    );
    expect(error.code).toBe("configuration");
    expect(error.message).toContain("clientSecret");
  });
});
