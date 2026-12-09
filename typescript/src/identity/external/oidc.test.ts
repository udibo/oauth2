import { describe, expect, it } from "vitest";
import { rejection, thrown } from "../../_test_assert.ts";
import { encodeBase64Url } from "../../utils/_encoding.ts";
import { MemoryDiscoveryCache } from "../../client/discovery-cache.ts";
import { ExternalAuthError } from "./errors.ts";
import { ExternalAuthFlow } from "./flow.ts";
import { oidcProvider, type OidcProviderOptions } from "./oidc.ts";
import { signTestIdToken, testJwks } from "./_test_id_token.ts";
import { accessTokenHash } from "./_id-token-keys.ts";

const clientId = "web-app";
const clientSecret = "secret";
const redirectUri = "https://app.example/cb";

function discoveryStub(
  issuer: string,
  extraMetadata: Record<string, unknown> = {},
): typeof fetch {
  return (input) => {
    const url = input instanceof Request ? input.url : String(input);
    if (url.endsWith("/.well-known/oauth-authorization-server")) {
      return Promise.resolve(new Response("Not Found", { status: 404 }));
    }
    if (url.endsWith("/jwks")) {
      return testJwks().then((jwks) => Response.json(jwks));
    }
    if (url.endsWith("/.well-known/openid-configuration")) {
      return Promise.resolve(
        Response.json({
          issuer,
          authorization_endpoint: `${issuer}/authorize`,
          token_endpoint: `${issuer}/token`,
          jwks_uri: `${issuer}/jwks`,
          ...extraMetadata,
        }),
      );
    }
    return Promise.resolve(new Response("Not Found", { status: 404 }));
  };
}

function tokenStub(
  issuer: string,
  claims: Record<string, unknown>,
  extraMetadata: Record<string, unknown> = {},
) {
  const discovery = discoveryStub(issuer, extraMetadata);
  const context = { nonce: undefined as string | undefined, tokenCalls: 0 };
  const fetchStub: typeof fetch = async (input, init) => {
    const url = input instanceof Request ? input.url : String(input);
    if (url !== `${issuer}/token`) return await discovery(input, init);
    context.tokenCalls++;
    const idToken = await signTestIdToken({
      iss: issuer,
      aud: clientId,
      sub: "sso-1",
      exp: Math.floor(Date.now() / 1000) + 3600,
      iat: Math.floor(Date.now() / 1000),
      nonce: context.nonce,
      ...claims,
    });
    return Response.json({
      token_type: "Bearer",
      access_token: "sso-access-token",
      expires_in: 3600,
      id_token: idToken,
    });
  };
  return { fetch: fetchStub, context };
}

function signIn(
  claims: Record<string, unknown>,
  config?: Pick<OidcProviderOptions, "azp">,
  callback: { iss?: string[]; metadata?: Record<string, unknown> } = {},
  stub = tokenStub("https://sso.example", claims, callback.metadata),
): Promise<Awaited<ReturnType<ExternalAuthFlow["finish"]>>> {
  const issuer = "https://sso.example";
  const flow = new ExternalAuthFlow({
    provider: oidcProvider({
      issuer,
      clientId,
      clientSecret,
      fetch: stub.fetch,
      ...config,
    }),
  });
  return flow.start({ redirectUri }).then(({ transient }) => {
    stub.context.nonce = transient.nonce;
    const params = new URLSearchParams({
      code: "sso-code",
      state: transient.state,
    });
    for (const iss of callback.iss ?? []) params.append("iss", iss);
    return flow.finish({ params, transient });
  });
}

describe("oidcProvider", () => {
  it("rejects a non-https issuer at construction", () => {
    const error = thrown(
      () =>
        oidcProvider({
          issuer: "http://sso.example",
          clientId,
          clientSecret,
        }),
      ExternalAuthError,
    );
    expect(error.code).toStrictEqual("configuration");
    expect(error.message).toContain("https");
  });

  it("allows an http issuer on localhost for development", () => {
    const provider = oidcProvider({
      issuer: "http://localhost:9000",
      clientId,
      clientSecret,
    });
    expect(provider.id).toStrictEqual("oidc");
  });

  it("constructs a public provider when clientSecret is omitted", () => {
    const provider = oidcProvider({ issuer: "https://sso.example", clientId });
    expect(provider.id).toStrictEqual("oidc");
  });

  it("constructs a public provider when clientSecret is explicitly undefined", () => {
    const config: OidcProviderOptions = {
      issuer: "https://sso.example",
      clientId,
      clientSecret: undefined,
    };
    expect(oidcProvider(config).id).toStrictEqual("oidc");
  });

  it("authenticates a secretless provider with a body client_id, no Authorization", async () => {
    const issuer = "https://sso.example";
    let tokenInit: RequestInit | undefined;
    const provider = oidcProvider({
      issuer,
      clientId,
      fetch: ((input: RequestInfo | URL, init?: RequestInit) => {
        const url = input instanceof Request ? input.url : String(input);
        if (url === `${issuer}/token`) {
          tokenInit = init;
          return Promise.resolve(
            Response.json({ access_token: "at", token_type: "Bearer" }),
          );
        }
        return discoveryStub(issuer)(input, init);
      }) as typeof fetch,
    });
    const flow = new ExternalAuthFlow({ provider });
    const { transient } = await flow.start({ redirectUri });

    await rejection(() =>
      flow.finish({
        params: new URLSearchParams({ code: "c", state: transient.state }),
        transient,
      }),
    );

    const headers = new Headers(tokenInit?.headers);
    expect(
      headers.has("Authorization"),
      "a secretless provider must not send Basic credentials",
    ).toStrictEqual(false);
    expect(
      new URLSearchParams(tokenInit?.body as string).get("client_id"),
    ).toStrictEqual(clientId);
  });

  it("rejects a discovery document whose issuer differs from the configured issuer", async () => {
    const provider = oidcProvider({
      issuer: "https://real.example",
      clientId,
      clientSecret,
      fetch: discoveryStub("https://evil.example"),
    });
    const flow = new ExternalAuthFlow({ provider });

    const error = await rejection(
      () => flow.start({ redirectUri }),
      ExternalAuthError,
    );
    expect(error.code).toStrictEqual("configuration");
    expect(error.message).toContain("https://evil.example");
    expect(error.message).toContain("https://real.example");
  });

  it("tolerates a trailing-slash difference between configured and document issuer", async () => {
    const provider = oidcProvider({
      issuer: "https://real.example/",
      clientId,
      clientSecret,
      fetch: discoveryStub("https://real.example"),
    });
    const flow = new ExternalAuthFlow({ provider });

    const { url } = await flow.start({ redirectUri });
    expect(url).toContain("https://real.example/authorize");
  });

  it("shares one discovery fetch across connectors given the same cache", async () => {
    const issuer = "https://real.example";
    let discoveries = 0;
    const stub = discoveryStub(issuer);
    const countingFetch: typeof fetch = (input, init) => {
      const url = input instanceof Request ? input.url : String(input);
      if (url.endsWith("/.well-known/openid-configuration")) discoveries++;
      return stub(input, init);
    };
    const discoveryCache = new MemoryDiscoveryCache();
    const startFlow = () =>
      new ExternalAuthFlow({
        provider: oidcProvider({
          issuer,
          clientId,
          clientSecret,
          fetch: countingFetch,
          discoveryCache,
        }),
      }).start({ redirectUri });

    await startFlow();
    await startFlow();

    expect(discoveries).toStrictEqual(1);
  });

  it("re-discovers per connector without a shared cache", async () => {
    const issuer = "https://real.example";
    let discoveries = 0;
    const stub = discoveryStub(issuer);
    const countingFetch: typeof fetch = (input, init) => {
      const url = input instanceof Request ? input.url : String(input);
      if (url.endsWith("/.well-known/openid-configuration")) discoveries++;
      return stub(input, init);
    };
    const startFlow = () =>
      new ExternalAuthFlow({
        provider: oidcProvider({
          issuer,
          clientId,
          clientSecret,
          fetch: countingFetch,
        }),
      }).start({ redirectUri });

    await startFlow();
    await startFlow();

    expect(discoveries).toStrictEqual(2);
  });

  it("rejects an id_token whose azp names a different client", async () => {
    const error = await rejection(
      () => signIn({ azp: "another-client" }),
      ExternalAuthError,
    );
    expect(error.code).toStrictEqual("provider_error");
    expect(error.message).toContain("azp");
  });

  it("accepts a foreign azp when the config opts out of the check", async () => {
    const profile = await signIn({ azp: "another-client" }, { azp: "ignore" });
    expect(profile.subject).toStrictEqual("sso-1");
  });

  describe("authorization response issuer (RFC 9207)", () => {
    const issuer = "https://sso.example";
    const advertised = { authorization_response_iss_parameter_supported: true };

    it("refuses an iss naming another issuer before redeeming the code", async () => {
      const stub = tokenStub(issuer, {}, advertised);
      const error = await rejection(
        () => signIn({}, undefined, { iss: ["https://evil.example"] }, stub),
        ExternalAuthError,
      );
      expect(error.code).toStrictEqual("invalid_callback");
      expect(error.message).toContain("does not match the issuer");
      expect(stub.context.tokenCalls).toStrictEqual(0);
    });

    it("refuses a mismatched iss from an issuer that does not advertise it", async () => {
      const stub = tokenStub(issuer, {});
      const error = await rejection(
        () => signIn({}, undefined, { iss: ["https://evil.example"] }, stub),
        ExternalAuthError,
      );
      expect(error.code).toStrictEqual("invalid_callback");
      expect(stub.context.tokenCalls).toStrictEqual(0);
    });

    it("compares iss exactly, refusing a trailing-slash variant", async () => {
      const stub = tokenStub(issuer, {}, advertised);
      const error = await rejection(
        () => signIn({}, undefined, { iss: [`${issuer}/`] }, stub),
        ExternalAuthError,
      );
      expect(error.code).toStrictEqual("invalid_callback");
      expect(stub.context.tokenCalls).toStrictEqual(0);
    });

    it("compares iss case-sensitively, refusing a letter-case variant", async () => {
      const stub = tokenStub(issuer, {}, advertised);
      const error = await rejection(
        () => signIn({}, undefined, { iss: ["https://SSO.example"] }, stub),
        ExternalAuthError,
      );
      expect(error.code).toStrictEqual("invalid_callback");
      expect(error.message).toContain("does not match the issuer");
      expect(stub.context.tokenCalls).toStrictEqual(0);
    });

    it("refuses a missing iss when discovery advertises the parameter", async () => {
      const stub = tokenStub(issuer, {}, advertised);
      const error = await rejection(
        () => signIn({}, undefined, {}, stub),
        ExternalAuthError,
      );
      expect(error.code).toStrictEqual("invalid_callback");
      expect(error.message).toContain("missing `iss`");
      expect(stub.context.tokenCalls).toStrictEqual(0);
    });

    it("accepts a missing iss when discovery does not advertise the parameter", async () => {
      const stub = tokenStub(issuer, {});
      const profile = await signIn({}, undefined, {}, stub);
      expect(profile.subject).toStrictEqual("sso-1");
      expect(stub.context.tokenCalls).toStrictEqual(1);
    });

    it("accepts an iss equal to the discovered issuer", async () => {
      const stub = tokenStub(issuer, {}, advertised);
      const profile = await signIn({}, undefined, { iss: [issuer] }, stub);
      expect(profile.subject).toStrictEqual("sso-1");
      expect(stub.context.tokenCalls).toStrictEqual(1);
    });
  });
});

describe("oidcProvider id_token signature", () => {
  const issuer = "https://sso.example";

  function keyStub(options: {
    idToken: (claims: Record<string, unknown>) => Promise<string>;
    jwksStatus?: number;
    accessToken?: string;
  }) {
    const discovery = discoveryStub(issuer, { jwks_uri: `${issuer}/jwks` });
    const context = { nonce: undefined as string | undefined, jwksCalls: 0 };
    const fetchStub: typeof fetch = async (input, init) => {
      const url = input instanceof Request ? input.url : String(input);
      if (url === `${issuer}/jwks`) {
        context.jwksCalls++;
        if (options.jwksStatus) {
          return new Response("down", { status: options.jwksStatus });
        }
        return Response.json(await testJwks());
      }
      if (url !== `${issuer}/token`) return await discovery(input, init);
      return Response.json({
        token_type: "Bearer",
        access_token: options.accessToken ?? "sso-access-token",
        id_token: await options.idToken({
          iss: issuer,
          aud: clientId,
          sub: "sso-1",
          exp: Math.floor(Date.now() / 1000) + 3600,
          iat: Math.floor(Date.now() / 1000),
          nonce: context.nonce,
        }),
      });
    };
    return { fetch: fetchStub, context };
  }

  async function finish(
    stub: ReturnType<typeof keyStub>,
    flow?: ExternalAuthFlow,
  ) {
    flow ??= new ExternalAuthFlow({
      provider: oidcProvider({
        issuer,
        clientId,
        clientSecret,
        fetch: stub.fetch,
      }),
    });
    const { transient } = await flow.start({ redirectUri });
    stub.context.nonce = transient.nonce;
    return await flow.finish({
      params: new URLSearchParams({ code: "sso-code", state: transient.state }),
      transient,
    });
  }

  function encodeSegment(value: unknown): string {
    return encodeBase64Url(new TextEncoder().encode(JSON.stringify(value)));
  }

  it("refuses an unsecured (alg none) id_token without fetching keys", async () => {
    const stub = keyStub({
      idToken: (claims) =>
        Promise.resolve(
          `${encodeSegment({ alg: "none" })}.${encodeSegment(claims)}.`,
        ),
    });
    const error = await rejection(() => finish(stub), ExternalAuthError);
    expect(error.code).toStrictEqual("provider_error");
    expect(stub.context.jwksCalls).toStrictEqual(0);
  });

  it("refuses an id_token whose signature does not verify", async () => {
    const stub = keyStub({
      idToken: async (claims) => {
        const [header, payload] = (await signTestIdToken(claims)).split(".");
        const forged = await signTestIdToken({ ...claims, sub: "other" });
        return `${header}.${payload}.${forged.split(".")[2]}`;
      },
    });
    const error = await rejection(() => finish(stub), ExternalAuthError);
    expect(error.code).toStrictEqual("provider_error");
  });

  it("refetches the keys at most once per interval for an unknown kid", async () => {
    const stub = keyStub({
      idToken: (claims) => signTestIdToken(claims, { kid: "unknown" }),
    });
    const flow = new ExternalAuthFlow({
      provider: oidcProvider({
        issuer,
        clientId,
        clientSecret,
        fetch: stub.fetch,
      }),
    });
    await rejection(() => finish(stub, flow), ExternalAuthError);
    await rejection(() => finish(stub, flow), ExternalAuthError);
    expect(stub.context.jwksCalls).toStrictEqual(1);
  });

  it("fails closed when the keys cannot be fetched", async () => {
    const stub = keyStub({ idToken: signTestIdToken, jwksStatus: 503 });
    const error = await rejection(() => finish(stub), ExternalAuthError);
    expect(error.code).toStrictEqual("provider_error");
  });

  it("checks at_hash against the access token when present", async () => {
    const good = keyStub({
      idToken: async (claims) =>
        signTestIdToken({
          ...claims,
          at_hash: await accessTokenHash("sso-access-token"),
        }),
    });
    expect((await finish(good)).subject).toStrictEqual("sso-1");
    const bad = keyStub({
      idToken: (claims) =>
        signTestIdToken({ ...claims, at_hash: "AAAAAAAAAAAAAAAAAAAAAA" }),
    });
    const error = await rejection(() => finish(bad), ExternalAuthError);
    expect(error.code).toStrictEqual("provider_error");
  });

  it("refuses iat and nbf further ahead than the clock tolerance", async () => {
    for (const claim of ["iat", "nbf"]) {
      const now = Math.floor(Date.now() / 1000);
      const ok = keyStub({
        idToken: (claims) => signTestIdToken({ ...claims, [claim]: now + 60 }),
      });
      expect((await finish(ok)).subject).toStrictEqual("sso-1");
      const ahead = keyStub({
        idToken: (claims) =>
          signTestIdToken({ ...claims, [claim]: now + 3600 }),
      });
      const error = await rejection(() => finish(ahead), ExternalAuthError);
      expect(error.code).toStrictEqual("provider_error");
    }
  });

  it("applies a configured clock tolerance to exp", async () => {
    const stub = keyStub({
      idToken: (claims) =>
        signTestIdToken({ ...claims, exp: Math.floor(Date.now() / 1000) - 5 }),
    });
    const strict = new ExternalAuthFlow({
      provider: oidcProvider({
        issuer,
        clientId,
        clientSecret,
        fetch: stub.fetch,
        clockToleranceSeconds: 0,
      }),
    });
    const error = await rejection(
      () => finish(stub, strict),
      ExternalAuthError,
    );
    expect(error.code).toStrictEqual("provider_error");
    expect((await finish(stub)).subject).toStrictEqual("sso-1");
  });

  it("refuses a negative or non-finite clock tolerance at construction", () => {
    for (const clockToleranceSeconds of [-1, Number.NaN, Infinity]) {
      expect(() =>
        oidcProvider({ issuer, clientId, clockToleranceSeconds }),
      ).toThrow(
        expect.objectContaining({ code: "configuration" }) as unknown as Error,
      );
    }
  });
});
