import { describe, expect, it } from "vitest";
import { rejection, thrown } from "../../_test_assert.ts";
import { generateCodeChallenge } from "../../utils/pkce.ts";
import { ExternalAuthError } from "./errors.ts";
import { ExternalAuthFlow } from "./flow.ts";
import { oauth2Provider, type OAuth2ProviderOptions } from "./oauth2.ts";

const redirectUri = "https://app.example/auth/social/acme/callback";

function acmeProvider(authorizationParams: Record<string, string>) {
  return oauth2Provider({
    id: "acme",
    displayName: "Acme",
    authorizationEndpoint: "https://acme.example/oauth/authorize",
    tokenEndpoint: "https://acme.example/oauth/token",
    clientId: "acme-client-id",
    clientSecret: "acme-client-secret",
    defaultScopes: ["profile"],
    usesPkce: true,
    mapProfile: ({ profile }) => ({ subject: String(profile.id) }),
    authorizationParams,
  });
}

describe("oauth2Provider authorize URL", () => {
  it("keeps the protocol params over same-named authorizationParams", async () => {
    const provider = acmeProvider({
      state: "attacker-state",
      redirect_uri: "https://attacker.example/callback",
      client_id: "attacker-client",
      response_type: "token",
      scope: "admin",
      audience: "https://api.acme.example",
    });
    const codeVerifier = "verifier-verifier-verifier-verifier-verifier";
    const url = new URL(
      await provider.buildAuthorizationUrl({
        redirectUri,
        scopes: ["profile"],
        state: "flow-state",
        codeVerifier,
      }),
    );

    expect(url.searchParams.get("state")).toStrictEqual("flow-state");
    expect(url.searchParams.get("code_challenge")).toStrictEqual(
      await generateCodeChallenge(codeVerifier),
    );
    expect(url.searchParams.get("code_challenge_method")).toStrictEqual("S256");
    expect(url.searchParams.get("redirect_uri")).toStrictEqual(redirectUri);
    expect(url.searchParams.get("client_id")).toStrictEqual("acme-client-id");
    expect(url.searchParams.get("response_type")).toStrictEqual("code");
    expect(url.searchParams.get("scope")).toStrictEqual("profile");
    expect(url.searchParams.get("audience")).toStrictEqual(
      "https://api.acme.example",
    );
    expect(url.searchParams.getAll("state").length).toStrictEqual(1);
  });

  it.each([
    "client_secret",
    "code_verifier",
    "access_token",
    "code_challenge",
    "code_challenge_method",
    "nonce",
  ])("refuses %s in authorizationParams at construction", (name) => {
    const error = thrown(
      () => acmeProvider({ [name]: "value" }),
      ExternalAuthError,
    );
    expect(error.code).toStrictEqual("configuration");
    expect(error.message).toContain(`"${name}"`);
  });

  it("refuses a reserved parameter in the authorization endpoint's query at construction", () => {
    const error = thrown(
      () =>
        oauth2Provider({
          ...acmeOptions,
          authorizationEndpoint:
            "https://acme.example/oauth/authorize?client_secret=leaked",
        }),
      ExternalAuthError,
    );
    expect(error.code).toStrictEqual("configuration");
    expect(error.message).not.toContain("leaked");
  });

  it("compares reserved names exactly, so a differently-cased name is sent as given", async () => {
    const provider = acmeProvider({ Client_Secret: "kept", NONCE: "kept" });
    const url = new URL(
      await provider.buildAuthorizationUrl({
        redirectUri,
        scopes: ["profile"],
        state: "flow-state",
      }),
    );
    expect(url.searchParams.get("Client_Secret")).toStrictEqual("kept");
    expect(url.searchParams.get("NONCE")).toStrictEqual("kept");
    expect(url.searchParams.has("client_secret")).toStrictEqual(false);
  });
});

const acmeOptions: OAuth2ProviderOptions = {
  id: "acme",
  displayName: "Acme",
  authorizationEndpoint: "https://acme.example/oauth/authorize",
  tokenEndpoint: "https://acme.example/oauth/token",
  clientId: "acme-client-id",
  clientSecret: "acme-client-secret",
  defaultScopes: ["profile"],
  mapProfile: ({ profile }) => ({ subject: String(profile.id) }),
};

describe("oauth2Provider endpoint URLs", () => {
  it.each([
    ["authorizationEndpoint", "http://acme.example/oauth/authorize"],
    ["tokenEndpoint", "http://acme.example/oauth/token"],
    ["userInfoEndpoint", "http://acme.example/userinfo"],
    ["issuer", "http://acme.example"],
    ["tokenEndpoint", "http://localhost.acme.example/token"],
    ["tokenEndpoint", "http://127.1/token"],
    ["tokenEndpoint", "https://user:pass@acme.example/token"],
    ["tokenEndpoint", "https://acme.example/token#fragment"],
  ] as const)("refuses %s %s at construction", (name, value) => {
    const error = thrown(
      () => oauth2Provider({ ...acmeOptions, [name]: value }),
      ExternalAuthError,
    );
    expect(error.code).toStrictEqual("configuration");
    expect(error.message).toContain(name);
  });

  it("allows plain http on the exact loopback hosts, for development", () => {
    expect(() =>
      oauth2Provider({
        ...acmeOptions,
        authorizationEndpoint: "http://localhost:8080/authorize",
        tokenEndpoint: "http://127.0.0.1:8080/token",
        userInfoEndpoint: "http://[::1]:8080/userinfo",
        issuer: "http://LOCALHOST:8080",
      }),
    ).not.toThrow();
  });
});

describe("oauth2Provider raw profile", () => {
  it("is empty without a user-info endpoint, so the token response never reaches it", async () => {
    const flow = new ExternalAuthFlow({
      provider: oauth2Provider({
        ...acmeOptions,
        mapProfile: ({ tokens }) => ({ subject: String(tokens.raw.user_id) }),
        fetch: () =>
          Promise.resolve(
            Response.json({ access_token: "acme-token", user_id: "acme-1" }),
          ),
      }),
    });
    const { transient } = await flow.start({ redirectUri });
    const profile = await flow.finish({
      params: new URLSearchParams({ code: "c", state: transient.state }),
      transient,
    });
    expect(profile.subject).toStrictEqual("acme-1");
    expect(profile.raw).toStrictEqual({});
  });
});

describe("oauth2Provider authorization response issuer (RFC 9207)", () => {
  const issuer = "https://acme.example";

  function issuerHarness(
    config: Pick<
      OAuth2ProviderOptions,
      "issuer" | "authorizationResponseIssParameterSupported"
    >,
  ) {
    const context = { tokenCalls: 0 };
    const flow = new ExternalAuthFlow({
      provider: oauth2Provider({
        id: "acme",
        displayName: "Acme",
        authorizationEndpoint: `${issuer}/oauth/authorize`,
        tokenEndpoint: `${issuer}/oauth/token`,
        clientId: "acme-client-id",
        clientSecret: "acme-client-secret",
        defaultScopes: ["profile"],
        mapProfile: ({ profile }) => ({ subject: String(profile.user_id) }),
        fetch: (input) => {
          const url = input instanceof Request ? input.url : String(input);
          if (url !== `${issuer}/oauth/token`) {
            throw new Error(`unexpected fetch: ${url}`);
          }
          context.tokenCalls++;
          return Promise.resolve(
            Response.json({ access_token: "acme-token", user_id: "acme-1" }),
          );
        },
        ...config,
      }),
    });
    const finish = async (iss?: string) => {
      const { transient } = await flow.start({ redirectUri });
      const params = new URLSearchParams({
        code: "acme-code",
        state: transient.state,
      });
      if (iss !== undefined) params.set("iss", iss);
      return await flow.finish({ params, transient });
    };
    return { context, finish };
  }

  it("refuses an iss other than the configured issuer before redeeming the code", async () => {
    const { context, finish } = issuerHarness({ issuer });
    const error = await rejection(
      () => finish("https://evil.example"),
      ExternalAuthError,
    );
    expect(error.code).toStrictEqual("invalid_callback");
    expect(error.message).toContain("[acme]");
    expect(context.tokenCalls).toStrictEqual(0);
  });

  it("accepts an iss equal to the configured issuer", async () => {
    const { context, finish } = issuerHarness({ issuer });
    const profile = await finish(issuer);
    expect(profile.subject).toStrictEqual("acme-1");
    expect(context.tokenCalls).toStrictEqual(1);
  });

  it("accepts a missing iss unless the provider is configured as sending it", async () => {
    const { finish } = issuerHarness({ issuer });
    const profile = await finish();
    expect(profile.subject).toStrictEqual("acme-1");
  });

  it("refuses a missing iss when configured with authorizationResponseIssParameterSupported", async () => {
    const { context, finish } = issuerHarness({
      issuer,
      authorizationResponseIssParameterSupported: true,
    });
    const error = await rejection(() => finish(), ExternalAuthError);
    expect(error.code).toStrictEqual("invalid_callback");
    expect(error.message).toContain("missing `iss`");
    expect(context.tokenCalls).toStrictEqual(0);
  });

  it("refuses an iss when no issuer is configured, without echoing it, before redeeming the code", async () => {
    const { context, finish } = issuerHarness({});
    const error = await rejection(
      () => finish("https://anything.example"),
      ExternalAuthError,
    );
    expect(error.code).toStrictEqual("invalid_callback");
    expect(error.message).not.toContain("anything.example");
    expect(error.message).toContain('"issuer"');
    expect(context.tokenCalls).toStrictEqual(0);
  });

  it("rejects authorizationResponseIssParameterSupported without an issuer at construction", () => {
    const error = thrown(
      () =>
        oauth2Provider({
          id: "acme",
          displayName: "Acme",
          authorizationEndpoint: `${issuer}/oauth/authorize`,
          tokenEndpoint: `${issuer}/oauth/token`,
          clientId: "acme-client-id",
          clientSecret: "acme-client-secret",
          defaultScopes: ["profile"],
          mapProfile: ({ profile }) => ({ subject: String(profile.user_id) }),
          authorizationResponseIssParameterSupported: true,
        }),
      ExternalAuthError,
    );
    expect(error.code).toStrictEqual("configuration");
    expect(error.message).toContain("issuer");
  });
});
