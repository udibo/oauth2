import { describe, expect, it } from "vitest";
import { rejection, thrown } from "../../_test_assert.ts";
import { Secret } from "../../models/secret.ts";
import { signTestIdToken, testJwks } from "./_test_id_token.ts";
import { ExternalAuthError } from "./errors.ts";
import { ExternalAuthFlow } from "./flow.ts";
import { discordProvider } from "./discord.ts";
import { githubProvider } from "./github.ts";
import { googleProvider } from "./google.ts";
import { microsoftProvider } from "./microsoft.ts";
import { oauth2Provider } from "./oauth2.ts";
import { oidcProvider } from "./oidc.ts";
import { appleProvider } from "./apple.ts";
import type { ExternalConnectionProvider } from "./provider.ts";

const NOW = 1_800_000_000_000;
const clock = { now: () => NOW };
const LONG_TOKEN = "refresh/token+0123456789";
const redirectUri = "https://app.example/connections/callback";
const TENANT = "11111111-2222-3333-4444-555555555555";
const OBJECT = "99999999-8888-7777-6666-555555555555";

interface Sent {
  method: string;
  url: string;
  headers: Headers;
  body: string;
}

interface ConnectorCase {
  name: string;
  issuer?: string;
  tokenUrl: string;
  refreshed: string[];
  create(fetchImpl: typeof fetch): ExternalConnectionProvider;
  claims?: Record<string, unknown>;
  callbackIss?: string;
  profile: Record<string, unknown>;
}

const oidcCase: ConnectorCase = {
  name: "oidcProvider",
  issuer: "https://sso.example",
  tokenUrl: "https://sso.example/token",
  refreshed: ["grant_type", "refresh_token"],
  create: (fetchImpl) =>
    oidcProvider({
      issuer: "https://sso.example",
      clientId: "client",
      clientSecret: "hush",
      fetch: fetchImpl,
      clock,
    }),
  claims: { sub: "user-1" },
  profile: { subject: "user-1" },
};

const googleCase: ConnectorCase = {
  ...oidcCase,
  name: "googleProvider",
  issuer: "https://accounts.google.com",
  tokenUrl: "https://accounts.google.com/token",
  create: (fetchImpl) =>
    googleProvider({
      clientId: "client",
      clientSecret: "hush",
      accessType: "offline",
      fetch: fetchImpl,
      clock,
    }),
};

const microsoftCase: ConnectorCase = {
  name: "microsoftProvider",
  issuer: `https://login.microsoftonline.com/${TENANT}/v2.0`,
  tokenUrl: `https://login.microsoftonline.com/${TENANT}/v2.0/token`,
  refreshed: ["client_id", "client_secret", "grant_type", "refresh_token"],
  create: (fetchImpl) =>
    microsoftProvider({
      clientId: "client",
      clientSecret: "hush",
      audience: TENANT,
      fetch: fetchImpl,
      clock,
    }),
  claims: { sub: "pairwise", tid: TENANT, oid: OBJECT },
  profile: { subject: `${TENANT}:${OBJECT}` },
};

const githubCase: ConnectorCase = {
  name: "githubProvider",
  tokenUrl: "https://github.com/login/oauth/access_token",
  refreshed: ["client_id", "client_secret", "grant_type", "refresh_token"],
  create: (fetchImpl) =>
    githubProvider({
      clientId: "client",
      clientSecret: "hush",
      fetch: fetchImpl,
      clock,
    }),
  profile: { subject: "42" },
};

const oauth2Case: ConnectorCase = {
  name: "oauth2Provider",
  tokenUrl: "https://acme.example/token",
  refreshed: ["client_id", "client_secret", "grant_type", "refresh_token"],
  create: (fetchImpl) =>
    oauth2Provider({
      id: "acme",
      displayName: "Acme",
      authorizationEndpoint: "https://acme.example/authorize",
      tokenEndpoint: "https://acme.example/token",
      revocationEndpoint: "https://acme.example/revoke",
      clientId: "client",
      clientSecret: "hush",
      defaultScopes: ["files.read"],
      mapProfile: ({ profile }) => ({ subject: String(profile.user) }),
      fetch: fetchImpl,
      clock,
    }),
  profile: { subject: "acme-1" },
};

const discordCase: ConnectorCase = {
  ...oauth2Case,
  name: "discordProvider",
  tokenUrl: "https://discord.com/api/oauth2/token",
  create: (fetchImpl) =>
    discordProvider({
      clientId: "client",
      clientSecret: "hush",
      fetch: fetchImpl,
      clock,
    }),
  callbackIss: "https://discord.com",
  profile: { subject: "7" },
};

const cases = [
  discordCase,
  oidcCase,
  googleCase,
  microsoftCase,
  githubCase,
  oauth2Case,
];

function harness(
  connector: ConnectorCase,
  answers: {
    token?: Record<string, unknown>;
    tokenStatus?: number;
    revocation?: () => Response | Promise<Response>;
    revocationEndpoint?: string | null;
    advertisesNull?: boolean;
  } = {},
) {
  const sent: Sent[] = [];
  const redirects: (RequestRedirect | undefined)[] = [];
  let nonce: string | undefined;
  const fetchImpl: typeof fetch = async (input, init) => {
    const request = new Request(input, init);
    redirects.push(init?.redirect);
    const { url } = request;
    if (url.includes("/.well-known/")) {
      return Response.json({
        issuer: connector.issuer,
        authorization_endpoint: `${connector.issuer}/authorize`,
        token_endpoint: connector.tokenUrl,
        jwks_uri: `${connector.issuer}/jwks`,
        ...(answers.revocationEndpoint === null
          ? answers.advertisesNull
            ? { revocation_endpoint: null }
            : {}
          : {
              revocation_endpoint:
                answers.revocationEndpoint ?? `${connector.issuer}/revoke`,
            }),
      });
    }
    if (url.endsWith("/jwks")) {
      const { keys } = await testJwks();
      return Response.json({
        keys: keys.map((key: object) => ({ ...key, issuer: connector.issuer })),
      });
    }
    if (url === "https://discord.com/api/users/@me") {
      return Response.json({ id: "7", username: "ada" });
    }
    if (url === "https://api.github.com/user") {
      return Response.json({ id: 42, login: "octocat" });
    }
    if (url === "https://api.github.com/user/emails") return Response.json([]);
    sent.push({
      method: request.method,
      url,
      headers: request.headers,
      body: await request.text(),
    });
    if (url !== connector.tokenUrl) {
      return answers.revocation?.() ?? new Response(null, { status: 200 });
    }
    const seconds = Math.floor(NOW / 1000);
    return Response.json(
      {
        ...(answers.token ?? { access_token: "at-1", token_type: "bearer" }),
        user: "acme-1",
        ...(connector.claims
          ? {
              id_token: await signTestIdToken({
                iss: connector.issuer,
                aud: "client",
                iat: seconds,
                exp: seconds + 300,
                nonce,
                ...connector.claims,
              }),
            }
          : {}),
      },
      { status: answers.tokenStatus ?? 200 },
    );
  };
  const provider = connector.create(fetchImpl);
  const flow = new ExternalAuthFlow({ provider, clock });
  return {
    provider,
    flow,
    sent,
    redirects,
    async callback() {
      const { transient } = await flow.start({ redirectUri });
      nonce = transient.nonce;
      return {
        params: new URLSearchParams({
          code: "code-1",
          state: transient.state,
          ...(connector.callbackIss ? { iss: connector.callbackIss } : {}),
        }),
        transient,
      };
    },
  };
}

const fullToken = {
  access_token: "at-1",
  token_type: "Bearer",
  refresh_token: "rt-1",
  expires_in: 3600,
  refresh_token_expires_in: 86_400,
  scope: "files.read",
};

describe.each(cases)("a connection through $name", (connector) => {
  it("comes with the profile a sign-in gets and the provider's tokens", async () => {
    const { flow, callback } = harness(connector, { token: fullToken });
    const { profile, tokens } = await flow.finishConnection(await callback());

    expect(profile).toMatchObject(connector.profile);
    expect(tokens.accessToken.expose()).toBe("at-1");
    expect(tokens.refreshToken?.expose()).toBe("rt-1");
    expect(tokens.accessTokenExpiresAtMs).toBe(NOW + 3_600_000);
    expect(tokens.refreshTokenExpiresAtMs).toBe(NOW + 86_400_000);
    expect(tokens.scopes).toEqual(["files.read"]);
  });

  it("checks the callback before it redeems the code", async () => {
    const { flow, callback, sent } = harness(connector);
    const { params, transient } = await callback();
    params.set("state", "someone-elses");

    const error = await rejection(
      () => flow.finishConnection({ params, transient }),
      ExternalAuthError,
    );

    expect(error.code).toBe("state_mismatch");
    expect(sent).toEqual([]);
  });

  it("never puts the tokens in what a sign-in returns", async () => {
    const { flow, callback } = harness(connector, {
      token: { ...fullToken, access_token: "at-hidden" },
    });

    const profile = await flow.finish(await callback());

    expect(profile).not.toHaveProperty("tokens");
    expect(JSON.stringify(profile)).not.toContain("at-hidden");
    expect(JSON.stringify(profile)).not.toContain("rt-1");
  });

  it("refreshes with the client's credentials and returns the new tokens", async () => {
    const { provider, sent } = harness(connector, {
      token: { ...fullToken, access_token: "at-2", refresh_token: "rt-2" },
    });

    const tokens = await provider.refreshTokens(new Secret("rt-1"));

    expect(tokens?.accessToken.expose()).toBe("at-2");
    expect(tokens?.refreshToken?.expose()).toBe("rt-2");
    expect(tokens?.accessTokenExpiresAtMs).toBe(NOW + 3_600_000);
    const [request] = sent;
    const body = new URLSearchParams(request?.body);
    expect(request?.url).toBe(connector.tokenUrl);
    expect(body.get("grant_type")).toBe("refresh_token");
    expect(body.get("refresh_token")).toBe("rt-1");
    expect([...body.keys()].toSorted((a, b) => a.localeCompare(b))).toEqual(
      connector.refreshed,
    );
    expect(request?.headers.get("authorization")).toBe(
      connector.refreshed.includes("client_id")
        ? null
        : `Basic ${btoa("client:hush")}`,
    );
  });

  it("leaves the refresh token out when the provider sent no new one", async () => {
    const { provider } = harness(connector);

    const tokens = await provider.refreshTokens(new Secret("rt-1"));

    expect(tokens).not.toBeNull();
    expect(tokens).not.toHaveProperty("refreshToken");
  });

  it("answers null when the provider says the refresh token has ended", async () => {
    const { provider } = harness(connector, {
      token: { error: "invalid_grant" },
      tokenStatus: 400,
    });

    expect(await provider.refreshTokens(new Secret("rt-1"))).toBeNull();
  });

  it("does not take an outage for an ended connection", async () => {
    const { provider } = harness(connector, {
      token: { error: "invalid_grant" },
      tokenStatus: 503,
    });

    const error = await rejection(
      () => provider.refreshTokens(new Secret("rt-1")),
      ExternalAuthError,
    );

    expect(error.code).toBe("provider_error");
  });

  it("reports refused client credentials as a configuration error", async () => {
    const { provider } = harness(connector, {
      token: { error: "invalid_client" },
      tokenStatus: 401,
    });

    const error = await rejection(
      () => provider.refreshTokens(new Secret("rt-1")),
      ExternalAuthError,
    );

    expect(error.code).toBe("configuration");
  });

  it("keeps a connection whose provider refuses for another reason", async () => {
    const { provider } = harness(connector, {
      token: { error: "temporarily_unavailable" },
      tokenStatus: 400,
    });

    const error = await rejection(
      () => provider.refreshTokens(new Secret("rt-1")),
      ExternalAuthError,
    );

    expect(error.code).toBe("provider_error");
  });
});

describe("reading a connection's tokens", () => {
  async function connectWith(token: Record<string, unknown>) {
    const { flow, callback } = harness(oauth2Case, { token });
    return (await flow.finishConnection(await callback())).tokens;
  }

  it("refuses a token bound to a key the connector does not hold", async () => {
    const error = await rejection(
      () => connectWith({ access_token: "at-1", token_type: "DPoP" }),
      ExternalAuthError,
    );
    expect(error.code).toBe("provider_error");
  });

  it("leaves out what the provider did not say", async () => {
    expect(
      Object.keys(await connectWith({ access_token: "at-1" })),
    ).toStrictEqual(["accessToken"]);
  });

  it.each([
    ["3600", NOW + 3_600_000],
    [0, NOW],
    [-1, undefined],
    ["soon", undefined],
    [1e300, undefined],
  ])("reads expires_in %j as %j", async (expiresIn, expected) => {
    const tokens = await connectWith({
      access_token: "at-1",
      expires_in: expiresIn,
    });
    expect(tokens.accessTokenExpiresAtMs).toBe(expected);
  });

  it("splits GitHub's comma-separated scopes, and reads none from an empty list", async () => {
    const scopesOf = async (scope: string) => {
      const { flow, callback } = harness(githubCase, {
        token: { access_token: "at-1", scope },
      });
      return (await flow.finishConnection(await callback())).tokens.scopes;
    };
    expect(await scopesOf("repo,user:email")).toEqual(["repo", "user:email"]);
    expect(await scopesOf("")).toEqual([]);
  });
});

describe("a provider that echoes the request", () => {
  const LONG_SECRET = "s3cret~with/marks!";
  const withLongSecret: ConnectorCase = {
    ...oauth2Case,
    create: (fetchImpl) =>
      oauth2Provider({
        id: "acme",
        displayName: "Acme",
        authorizationEndpoint: "https://acme.example/authorize",
        tokenEndpoint: oauth2Case.tokenUrl,
        clientId: "client",
        clientSecret: LONG_SECRET,
        defaultScopes: [],
        mapProfile: () => ({ subject: "acme-1" }),
        fetch: fetchImpl,
      }),
  };
  const echoed = new URLSearchParams({
    refresh_token: LONG_TOKEN,
    client_secret: LONG_SECRET,
  }).toString();

  it.each([
    [400, `${LONG_TOKEN} ${LONG_SECRET}`],
    [200, `${LONG_TOKEN} ${LONG_SECRET}`],
    [400, echoed],
  ])(
    "gets neither credential into the refresh error of an HTTP %i (%s)",
    async (tokenStatus, description) => {
      const { provider } = harness(withLongSecret, {
        token: { error: "invalid_request", error_description: description },
        tokenStatus,
      });

      const error = await rejection(
        () => provider.refreshTokens(new Secret(LONG_TOKEN)),
        ExternalAuthError,
      );

      expect(error.message.match(/\[REDACTED\]/g)).toHaveLength(2);
      expect(error.message).not.toContain("s3cret");
      expect(error.message).not.toContain("0123456789");
    },
  );
});

describe("refreshing", () => {
  it.each([
    [githubCase, "bad_refresh_token", 200],
    [microsoftCase, "interaction_required", 400],
  ])(
    "$0.name takes $1 as an ended connection",
    async (connector, error, tokenStatus) => {
      const { provider } = harness(connector, {
        token: { error },
        tokenStatus,
      });
      expect(await provider.refreshTokens(new Secret("rt-1"))).toBeNull();
    },
  );

  it.each([
    [oidcCase, "interaction_required", "provider_error"],
    [oauth2Case, "bad_refresh_token", "provider_error"],
    [githubCase, "incorrect_client_credentials", "configuration"],
    [googleCase, "deleted_client", "configuration"],
  ])(
    "$0.name reports $1 as $2 and does not end the connection",
    async (connector, reported, code) => {
      const { provider } = harness(connector, { token: { error: reported } });

      const error = await rejection(
        () => provider.refreshTokens(new Secret("rt-1")),
        ExternalAuthError,
      );

      expect(error.code).toBe(code);
    },
  );

  it("identifies a public OpenID client by its client_id", async () => {
    const { provider, sent } = harness({
      ...oidcCase,
      create: (fetchImpl) =>
        oidcProvider({
          issuer: "https://sso.example",
          clientId: "public",
          fetch: fetchImpl,
          clock,
        }),
    });

    await provider.refreshTokens(new Secret("rt-1"));

    expect(sent[0]?.headers.has("authorization")).toBe(false);
    expect(new URLSearchParams(sent[0]?.body).get("client_id")).toBe("public");
  });
});

describe("revoking", () => {
  const tokens = {
    accessToken: new Secret("at-1"),
    refreshToken: new Secret("rt-1"),
  };

  it.each([
    [oidcCase, "https://sso.example/revoke"],
    [oauth2Case, "https://acme.example/revoke"],
    [discordCase, "https://discord.com/api/oauth2/token/revoke"],
  ])(
    "$0.name sends the refresh token to the revocation endpoint",
    async (connector, endpoint) => {
      const { provider, sent } = harness(connector);

      expect(await provider.revokeTokens(tokens)).toBe(true);

      const body = new URLSearchParams(sent[0]?.body);
      expect(sent[0]?.url).toBe(endpoint);
      expect(body.get("token")).toBe("rt-1");
      expect(body.get("token_type_hint")).toBe("refresh_token");
    },
  );

  it("sends the access token when there is no refresh token", async () => {
    const { provider, sent } = harness(oidcCase);

    await provider.revokeTokens({ accessToken: tokens.accessToken });

    const body = new URLSearchParams(sent[0]?.body);
    expect(body.get("token")).toBe("at-1");
    expect(body.get("token_type_hint")).toBe("access_token");
  });

  it("ends one GitHub token and never the person's whole grant", async () => {
    const { provider, sent } = harness(githubCase, {
      revocation: () => new Response(null, { status: 204 }),
    });

    expect(await provider.revokeTokens(tokens)).toBe(true);

    expect(sent).toHaveLength(1);
    expect(sent[0]).toMatchObject({
      method: "DELETE",
      url: "https://api.github.com/applications/client/token",
      body: JSON.stringify({ access_token: "at-1" }),
    });
    expect(sent[0]?.headers.get("authorization")).toBe(
      `Basic ${btoa("client:hush")}`,
    );
  });

  it("answers false when the provider has no way to revoke", async () => {
    const microsoft = harness(microsoftCase);
    const oidc = harness(oidcCase, { revocationEndpoint: null });

    expect(await microsoft.provider.revokeTokens(tokens)).toBe(false);
    expect(await oidc.provider.revokeTokens(tokens)).toBe(false);
    expect([...microsoft.sent, ...oidc.sent]).toEqual([]);
  });

  it("counts a token that already ended as revoked", async () => {
    const { provider } = harness(googleCase, {
      revocation: () =>
        Response.json({ error: "invalid_token" }, { status: 400 }),
    });

    expect(await provider.revokeTokens(tokens)).toBe(true);
  });

  it.each([
    [401, {}, "configuration"],
    [401, { error: "invalid_token" }, "configuration"],
    [404, {}, "provider_error"],
    [400, { error: "invalid_client" }, "configuration"],
    [400, { error: "unsupported_token_type" }, "provider_error"],
    [503, { error: "invalid_token" }, "provider_error"],
    [200, { ok: false, error: "invalid_auth" }, "provider_error"],
    [400, { error: "bad", error_description: LONG_TOKEN }, "provider_error"],
  ])(
    "reports HTTP %i %j as %s, without the token",
    async (status, body, code) => {
      const { provider } = harness(oidcCase, {
        revocation: () => Response.json(body, { status }),
      });

      const error = await rejection(
        () =>
          provider.revokeTokens({
            ...tokens,
            refreshToken: new Secret(LONG_TOKEN),
          }),
        ExternalAuthError,
      );

      expect(error.code).toBe(code);
      expect(error.message).not.toContain(LONG_TOKEN);
    },
  );

  it.each([oidcCase, oauth2Case, githubCase])(
    "$name never follows a redirect with the tokens",
    async (connector) => {
      const { provider, redirects } = harness(connector);

      await provider.revokeTokens(tokens);

      expect(redirects.at(-1)).toBe("error");
    },
  );

  it("takes a GitHub token it no longer knows as ended only when no refresh token goes with it", async () => {
    const { provider } = harness(githubCase, {
      revocation: () =>
        Response.json({ message: "Not Found" }, { status: 404 }),
    });

    expect(
      await provider.revokeTokens({ accessToken: tokens.accessToken }),
    ).toBe(true);
    const error = await rejection(
      () => provider.revokeTokens(tokens),
      ExternalAuthError,
    );
    expect(error.code).toBe("provider_error");
  });

  it("still signs people in when discovery says there is no revocation endpoint", async () => {
    const { flow, provider, callback } = harness(oidcCase, {
      revocationEndpoint: null,
      advertisesNull: true,
    });

    expect((await flow.finish(await callback())).subject).toBe("user-1");
    expect(await provider.revokeTokens(tokens)).toBe(false);
  });

  it("refuses to send tokens to a revocation endpoint without TLS", async () => {
    const { provider, sent } = harness(oidcCase, {
      revocationEndpoint: "http://sso.example/revoke",
    });

    const error = await rejection(
      () => provider.revokeTokens(tokens),
      ExternalAuthError,
    );

    expect(error.code).toBe("configuration");
    expect(sent).toEqual([]);
  });
});

describe("starting a connection", () => {
  it("asks Google for offline access only when told to", async () => {
    const offline = await harness(googleCase).flow.start({ redirectUri });
    const signIn = await harness({
      ...googleCase,
      create: (fetchImpl) =>
        googleProvider({
          clientId: "client",
          clientSecret: "hush",
          fetch: fetchImpl,
          clock,
        }),
    }).flow.start({ redirectUri });

    expect(new URL(offline.url).searchParams.get("access_type")).toBe(
      "offline",
    );
    expect(new URL(signIn.url).searchParams.has("access_type")).toBe(false);
  });

  const withParams = (authorizationParams: Record<string, string>) =>
    harness({
      ...oidcCase,
      create: (fetchImpl) =>
        oidcProvider({
          issuer: "https://sso.example",
          clientId: "client",
          authorizationParams,
          fetch: fetchImpl,
          clock,
        }),
    });

  it("keeps the OpenID connector's own params over configured ones", async () => {
    const { url, transient } = await withParams({
      state: "attacker",
      redirect_uri: "https://attacker.example",
    }).flow.start({ redirectUri });

    expect(new URL(url).searchParams.get("state")).toBe(transient.state);
    expect(new URL(url).searchParams.get("redirect_uri")).toBe(redirectUri);
  });

  it.each(["nonce", "code_challenge", "request", "request_uri"])(
    "refuses an OpenID connector configured to send a fixed %s",
    (name) => {
      const error = thrown(
        () => withParams({ [name]: "fixed" }),
        ExternalAuthError,
      );
      expect(error.code).toBe("configuration");
    },
  );

  it("refuses to connect through a connector that only signs people in", async () => {
    const flow = new ExternalAuthFlow({
      provider: appleProvider({
        clientId: "com.example.web",
        teamId: "TEAM",
        keyId: "KEY",
        privateKey: "unused",
        clientSecret: () => Promise.resolve("jwt"),
      }),
      clock,
    });
    const { transient } = await flow.start({ redirectUri });

    const error = await rejection(
      () =>
        flow.finishConnection({
          params: new URLSearchParams({ code: "c", state: transient.state }),
          transient,
        }),
      ExternalAuthError,
    );

    expect(error.code).toBe("configuration");
  });
});
