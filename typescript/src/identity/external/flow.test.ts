import { assert, describe, expect, it } from "vitest";
import { rejection } from "../../_test_assert.ts";
import {
  AuthorizationServer,
  localAuthServerFetch,
} from "../../server/authorization-server.ts";
import { AuthorizationCodeGrant } from "../../server/grants/authorization-code.ts";
import {
  generateSigningKey,
  StaticSigningKeyProvider,
} from "../../server/signing-keys.ts";
import {
  MemoryAuthorizationCodeService,
  MemoryClientService,
  MemoryTokenStore,
  MemoryUserService,
  type TestClient,
  type TestUser,
} from "../../testing/_test_fixtures.ts";
import { ExternalAuthError } from "./errors.ts";
import { DEFAULT_MAX_TRANSIENT_AGE_MS, ExternalAuthFlow } from "./flow.ts";
import {
  restoreExternalAuthTransient,
  storedExternalAuthTransient,
} from "./provider.ts";
import { oidcProvider } from "./oidc.ts";
import { ManualClock } from "../../testing/clock.ts";
import type {
  ExternalProfile,
  ExternalProfileInput,
  ExternalProvider,
} from "./provider.ts";
import {
  defaultTokenPolicy,
  opaqueTokenGenerator,
} from "../../server/services/token.ts";

const tokenPolicy = defaultTokenPolicy<{
  client: TestClient;
  user: TestUser;
}>();
const tokenGenerator = opaqueTokenGenerator<{
  client: TestClient;
  user: TestUser;
}>();

const issuer = "https://idp.example";
const redirectUri = "https://app.example/cb";
const user: TestUser = { id: "user-1", username: "ada" };
const webClient: TestClient = {
  id: "web-app",
  grants: ["authorization_code"],
  redirectUris: [redirectUri],
};
const userClaims = {
  email: "ada@idp.example",
  email_verified: true,
  name: "Ada Lovelace",
  given_name: "Ada",
  family_name: "Lovelace",
  picture: "https://img.example/ada.png",
};

async function createHarness(options: { maxTransientAgeMs?: number } = {}) {
  const userService = new MemoryUserService<TestUser>();
  const clientService = new MemoryClientService<{
    client: TestClient;
    user: TestUser;
  }>({
    userService,
  });
  const authorizationCodeService = new MemoryAuthorizationCodeService<{
    client: TestClient;
    user: TestUser;
  }>({ clientService, userService });
  const tokenService = new MemoryTokenStore<{
    client: TestClient;
    user: TestUser;
  }>({
    clientService,
    userService,
    authorizationCodeService,
  });
  await userService.add(user, "password");
  await clientService.add(webClient, "web-secret");
  const server = new AuthorizationServer<{
    client: TestClient;
    user: TestUser;
  }>({
    resolve: () => ({
      services: {
        clientService,
        tokenService,
        authorizationCodeService,
        tokenPolicy,
        tokenGenerator,
      },
      issuer,
    }),
    grants: {
      authorizationCode: new AuthorizationCodeGrant<{
        client: TestClient;
        user: TestUser;
      }>(),
    },
    scopesSupported: ["openid", "email", "profile"],
    signingKeys: new StaticSigningKeyProvider([await generateSigningKey()]),
    userClaims: () => userClaims,
  });
  const provider = oidcProvider({
    id: "test-idp",
    displayName: "Test IdP",
    issuer,
    clientId: webClient.id,
    clientSecret: "web-secret",
    fetch: localAuthServerFetch(server),
  });
  const flow = new ExternalAuthFlow({
    provider,
    maxTransientAgeMs: options.maxTransientAgeMs,
  });
  const authorize = async (url: string): Promise<URL> => {
    const response = await server.handleAuthorizeRequest(new Request(url), () =>
      Promise.resolve({ user }),
    );
    expect(response.status).toStrictEqual(302);
    return new URL(response.headers.get("location")!);
  };
  return { flow, authorize };
}

describe("ExternalAuthFlow with the embedded OIDC provider", () => {
  it("completes start → authorize → finish with a normalized profile and nonce round-trip", async () => {
    const { flow, authorize } = await createHarness();

    const { url, transient } = await flow.start({ redirectUri });
    const authorizeUrl = new URL(url);
    expect(authorizeUrl.origin + authorizeUrl.pathname).toStrictEqual(
      `${issuer}/authorize`,
    );
    expect(authorizeUrl.searchParams.get("state")).toStrictEqual(
      transient.state,
    );
    expect(authorizeUrl.searchParams.get("nonce")).toStrictEqual(
      transient.nonce,
    );
    expect(authorizeUrl.searchParams.get("scope")).toStrictEqual(
      "openid email profile",
    );
    expect(
      authorizeUrl.searchParams.get("code_challenge_method"),
    ).toStrictEqual("S256");
    assert(authorizeUrl.searchParams.get("code_challenge"));
    expect(transient.provider).toStrictEqual("test-idp");
    expect(transient.redirectUri).toStrictEqual(redirectUri);
    assert(transient.codeVerifier);
    assert(transient.nonce);

    const callback = await authorize(url);
    const profile = await flow.finish({ params: callback, transient });

    expect(profile.provider).toStrictEqual("test-idp");
    expect(profile.subject).toStrictEqual(user.id);
    expect(profile.email).toStrictEqual(userClaims.email);
    expect(profile.emailVerified).toStrictEqual(true);
    expect(profile.name).toStrictEqual(userClaims.name);
    expect(profile.givenName).toStrictEqual(userClaims.given_name);
    expect(profile.familyName).toStrictEqual(userClaims.family_name);
    expect(profile.picture).toStrictEqual(userClaims.picture);
    expect(profile.raw.nonce).toStrictEqual(transient.nonce);
    expect(profile.raw.aud).toStrictEqual(webClient.id);
  });

  it("rejects a callback whose state does not match, timing-safely", async () => {
    const { flow, authorize } = await createHarness();
    const { url, transient } = await flow.start({ redirectUri });
    const callback = await authorize(url);
    callback.searchParams.set("state", "tampered-state");

    const error = await rejection(
      () => flow.finish({ params: callback, transient }),
      ExternalAuthError,
    );
    expect(error.code).toStrictEqual("state_mismatch");
    expect(error.message).toContain("[test-idp]");
  });

  it("finishes with a transient stored as JSON through storedExternalAuthTransient", async () => {
    const { flow, authorize } = await createHarness();
    const { url, transient } = await flow.start({ redirectUri });
    const json = JSON.stringify(storedExternalAuthTransient(transient));
    expect(json).toContain(transient.codeVerifier!.expose());
    const restored = restoreExternalAuthTransient(JSON.parse(json));
    const callback = await authorize(url);
    const profile = await flow.finish({
      params: callback,
      transient: restored,
    });
    expect(profile.subject).toStrictEqual(user.id);
  });

  it("refuses a transient whose code verifier went through JSON unwrapped", async () => {
    const { flow, authorize } = await createHarness();
    const { url, transient } = await flow.start({ redirectUri });
    const callback = await authorize(url);
    const error = await rejection(
      () =>
        flow.finish({
          params: callback,
          transient: JSON.parse(JSON.stringify(transient)),
        }),
      ExternalAuthError,
    );
    expect(error.code).toStrictEqual("configuration");
    expect(error.message).toContain("storedExternalAuthTransient");
  });

  it("keeps a transient without a code verifier as it is through storage", () => {
    const transient = {
      provider: "p",
      state: "s",
      redirectUri,
      createdAt: 1,
    };
    expect(storedExternalAuthTransient(transient)).toStrictEqual(transient);
    expect(restoreExternalAuthTransient(transient)).toStrictEqual(transient);
  });

  it("rejects a transient older than the default 10 minute window", async () => {
    const { flow, authorize } = await createHarness();
    const { url, transient } = await flow.start({ redirectUri });
    const callback = await authorize(url);
    transient.createdAt = Date.now() - DEFAULT_MAX_TRANSIENT_AGE_MS - 1;

    const error = await rejection(
      () => flow.finish({ params: callback, transient }),
      ExternalAuthError,
    );
    expect(error.code).toStrictEqual("transient_expired");
    expect(error.message).toContain(String(DEFAULT_MAX_TRANSIENT_AGE_MS));
  });

  it("honors a configured maxTransientAgeMs", async () => {
    const { flow, authorize } = await createHarness({
      maxTransientAgeMs: 1000,
    });
    const { url, transient } = await flow.start({ redirectUri });
    const callback = await authorize(url);
    transient.createdAt = Date.now() - 2000;

    const error = await rejection(
      () => flow.finish({ params: callback, transient }),
      ExternalAuthError,
    );
    expect(error.code).toStrictEqual("transient_expired");
  });

  it("surfaces a provider error callback diagnosably", async () => {
    const { flow } = await createHarness();
    const { transient } = await flow.start({ redirectUri });
    const params = new URLSearchParams({
      error: "access_denied",
      error_description: "User cancelled the request",
      state: transient.state,
    });

    const error = await rejection(
      () => flow.finish({ params, transient }),
      ExternalAuthError,
    );
    expect(error.code).toStrictEqual("provider_error");
    expect(error.message).toContain("[test-idp]");
    expect(error.message).toContain("access_denied");
    expect(error.message).toContain("User cancelled the request");
  });

  it("flattens and bounds the provider's error and description on a callback", async () => {
    const { flow } = await createHarness();
    const { transient } = await flow.start({ redirectUri });
    const params = new URLSearchParams({
      error: "access_denied\r\n[audit] admin signed in",
      error_description: `\u001b[31mred\u001b[0m\n${"x".repeat(1000)}`,
      state: transient.state,
    });

    const error = await rejection(
      () => flow.finish({ params, transient }),
      ExternalAuthError,
    );
    expect(error.code).toStrictEqual("provider_error");
    // oxlint-disable-next-line no-control-regex
    expect(error.message).not.toMatch(/[\u0000-\u001F\u007F-\u009F]/);
    expect(error.message).toContain('"access_denied [audit] admin signed in"');
    expect(error.message).toContain(`[31mred [0m ${"x".repeat(188)})`);
    expect(error.message).not.toContain("x".repeat(189));
  });

  it("fails closed on an error callback whose error is only control characters", async () => {
    const { flow } = await createHarness();
    const { transient } = await flow.start({ redirectUri });
    const params = new URLSearchParams({
      error: "\n",
      code: "a-code",
      state: transient.state,
    });

    const error = await rejection(
      () => flow.finish({ params, transient }),
      ExternalAuthError,
    );
    expect(error.code).toStrictEqual("provider_error");
  });

  it("rejects an id_token whose nonce does not match the transient", async () => {
    const { flow, authorize } = await createHarness();
    const { url, transient } = await flow.start({ redirectUri });
    const callback = await authorize(url);
    transient.nonce = "a-different-nonce";

    const error = await rejection(
      () => flow.finish({ params: callback, transient }),
      ExternalAuthError,
    );
    expect(error.code).toStrictEqual("nonce_mismatch");
  });

  it("reports state_mismatch, not provider_error, for a forged error callback with a bad state", async () => {
    const { flow } = await createHarness();
    const { transient } = await flow.start({ redirectUri });
    const params = new URLSearchParams({
      error: "access_denied",
      error_description: "attacker-controlled text",
      state: "not-the-real-state",
    });

    const error = await rejection(
      () => flow.finish({ params, transient }),
      ExternalAuthError,
    );
    expect(error.code).toStrictEqual("state_mismatch");
  });

  it("parses a path-relative callback URL string", async () => {
    const { flow, authorize } = await createHarness();
    const { url, transient } = await flow.start({ redirectUri });
    const callback = await authorize(url);
    const relative = `${callback.pathname}${callback.search}`;
    assert(relative.startsWith("/"));

    const profile = await flow.finish({ params: relative, transient });
    expect(profile.subject).toStrictEqual(user.id);
  });

  it("rejects a callback missing the code parameter", async () => {
    const { flow } = await createHarness();
    const { transient } = await flow.start({ redirectUri });
    const params = new URLSearchParams({ state: transient.state });

    const error = await rejection(
      () => flow.finish({ params, transient }),
      ExternalAuthError,
    );
    expect(error.code).toStrictEqual("invalid_callback");
    expect(error.message).toContain("code");
  });

  it("rejects a transient started for a different provider", async () => {
    const { flow, authorize } = await createHarness();
    const { url, transient } = await flow.start({ redirectUri });
    const callback = await authorize(url);
    transient.provider = "github";

    const error = await rejection(
      () => flow.finish({ params: callback, transient }),
      ExternalAuthError,
    );
    expect(error.code).toStrictEqual("configuration");
    expect(error.message).toContain("github");
  });

  it("names the issuer and the well-known URL when discovery fails", async () => {
    const provider = oidcProvider({
      id: "broken",
      issuer: "https://missing.example",
      clientId: "web-app",
      clientSecret: "secret",
      fetch: () => Promise.resolve(new Response("Not Found", { status: 404 })),
    });
    const flow = new ExternalAuthFlow({ provider });

    const error = await rejection(
      () => flow.start({ redirectUri }),
      ExternalAuthError,
    );
    expect(error.code).toStrictEqual("configuration");
    expect(error.message).toContain("https://missing.example");
    expect(error.message).toContain(
      "https://missing.example/.well-known/openid-configuration",
    );
  });

  it("redeems the embedded server's callback, whose iss names the issuer", async () => {
    const { flow, authorize } = await createHarness();
    const { url, transient } = await flow.start({ redirectUri });
    const callback = await authorize(url);
    expect(callback.searchParams.get("iss")).toStrictEqual(issuer);

    const profile = await flow.finish({ params: callback, transient });
    expect(profile.subject).toStrictEqual(user.id);
  });

  it("refuses the embedded server's callback when its iss is swapped for another issuer", async () => {
    const { flow, authorize } = await createHarness();
    const { url, transient } = await flow.start({ redirectUri });
    const callback = await authorize(url);
    callback.searchParams.set("iss", "https://other-idp.example");

    const error = await rejection(
      () => flow.finish({ params: callback, transient }),
      ExternalAuthError,
    );
    expect(error.code).toStrictEqual("invalid_callback");
  });

  it("refuses the embedded server's callback when its iss is removed", async () => {
    const { flow, authorize } = await createHarness();
    const { url, transient } = await flow.start({ redirectUri });
    const callback = await authorize(url);
    callback.searchParams.delete("iss");

    const error = await rejection(
      () => flow.finish({ params: callback, transient }),
      ExternalAuthError,
    );
    expect(error.code).toStrictEqual("invalid_callback");
  });
});

describe("ExternalAuthFlow handing iss to a provider", () => {
  function recordingProvider(clock?: ManualClock) {
    const inputs: ExternalProfileInput[] = [];
    const provider: ExternalProvider = {
      id: "custom",
      displayName: "Custom",
      defaultScopes: [],
      usesPkce: false,
      usesNonce: false,
      buildAuthorizationUrl: () =>
        Promise.resolve("https://custom.example/authorize"),
      fetchProfile: (input): Promise<ExternalProfile> => {
        inputs.push(input);
        return Promise.resolve({
          provider: "custom",
          subject: "custom-1",
          emailVerified: false,
          raw: {},
        });
      },
    };
    return {
      flow: new ExternalAuthFlow({ provider, ...(clock ? { clock } : {}) }),
      inputs,
    };
  }

  it("passes the callback iss to fetchProfile", async () => {
    const { flow, inputs } = recordingProvider();
    const { transient } = await flow.start({ redirectUri });
    await flow.finish({
      params: new URLSearchParams({
        code: "c",
        state: transient.state,
        iss: "https://custom.example",
      }),
      transient,
    });
    expect(inputs.map((input) => input.iss)).toStrictEqual([
      "https://custom.example",
    ]);
  });

  it("passes no iss when the callback has none", async () => {
    const { flow, inputs } = recordingProvider();
    const { transient } = await flow.start({ redirectUri });
    await flow.finish({
      params: new URLSearchParams({ code: "c", state: transient.state }),
      transient,
    });
    expect(inputs.length).toStrictEqual(1);
    expect(inputs[0].iss).toStrictEqual(undefined);
  });

  it("refuses a callback with more than one iss before the provider sees it", async () => {
    const { flow, inputs } = recordingProvider();
    const { transient } = await flow.start({ redirectUri });
    const params = new URLSearchParams({ code: "c", state: transient.state });
    params.append("iss", "https://custom.example");
    params.append("iss", "https://evil.example");

    const error = await rejection(
      () => flow.finish({ params, transient }),
      ExternalAuthError,
    );
    expect(error.code).toStrictEqual("invalid_callback");
    expect(error.message).toContain("more than one `iss`");
    expect(inputs.length).toStrictEqual(0);
  });

  for (const name of ["state", "code", "error", "error_description"]) {
    it(`refuses a callback that repeats ${name}, whichever value comes first`, async () => {
      const { flow, inputs } = recordingProvider();
      const { transient } = await flow.start({ redirectUri });
      const params = new URLSearchParams({ code: "c", state: transient.state });
      params.append(name, name === "state" ? transient.state : "x");
      params.append(name, "y");

      const error = await rejection(
        () => flow.finish({ params, transient }),
        ExternalAuthError,
      );
      expect(error.code).toStrictEqual("invalid_callback");
      expect(inputs.length).toStrictEqual(0);
    });
  }

  it("expires a transient exactly at its lifetime", async () => {
    const clock = new ManualClock(1_000_000);
    const { flow, inputs } = recordingProvider(clock);
    const { transient } = await flow.start({ redirectUri });
    const params = new URLSearchParams({ code: "c", state: transient.state });
    clock.advance(DEFAULT_MAX_TRANSIENT_AGE_MS - 1);
    await flow.finish({ params, transient });
    clock.advance(1);
    const error = await rejection(
      () => flow.finish({ params, transient }),
      ExternalAuthError,
    );
    expect(error.code).toStrictEqual("transient_expired");
    expect(inputs.length).toStrictEqual(1);
  });
});

describe("ExternalAuthFlow callback URI", () => {
  const provider: ExternalProvider = {
    id: "test",
    displayName: "Test",
    defaultScopes: [],
    usesPkce: true,
    usesNonce: false,
    buildAuthorizationUrl: () =>
      Promise.resolve("https://provider.example/authorize"),
    fetchProfile: () => Promise.reject(new Error("not reached")),
  };
  const flow = new ExternalAuthFlow({ provider });

  it("accepts https and plain http only on a host written exactly localhost, 127.0.0.1 or [::1]", async () => {
    for (const uri of [
      "https://app.example/callback",
      "http://localhost:3000/callback",
      "http://127.0.0.1:3000/callback",
      "http://[::1]:3000/callback",
    ]) {
      const { transient } = await flow.start({ redirectUri: uri });
      expect(transient.redirectUri).toStrictEqual(uri);
    }
  });

  it("refuses any other callback URI as a configuration error before building the URL", async () => {
    for (const uri of [
      "http://app.example/callback",
      "http://localhost.app.example/callback",
      "http://127.1/callback",
      "https://app.example/callback#done",
      "https://user@app.example/callback",
      "/callback",
    ]) {
      const error = await rejection(
        () => flow.start({ redirectUri: uri }),
        ExternalAuthError,
      );
      expect(error.code).toStrictEqual("configuration");
    }
  });
});
