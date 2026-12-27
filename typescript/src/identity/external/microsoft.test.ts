import { describe, expect, it } from "vitest";
import { generateCodeChallenge } from "../../utils/pkce.ts";
import { MemoryDiscoveryCache } from "../../client/discovery-cache.ts";
import { rejection } from "../../_test_assert.ts";
import { accessTokenHash } from "./_id-token-keys.ts";
import { signTestIdToken, TEST_KID, testJwks } from "./_test_id_token.ts";
import { ExternalAuthError } from "./errors.ts";
import { ExternalAuthFlow } from "./flow.ts";
import { microsoftProvider } from "./microsoft.ts";
import { oidcProvider } from "./oidc.ts";
import type { ExternalProfile } from "./provider.ts";

const authority = "https://login.microsoftonline.com";
const template = `${authority}/{tenantid}/v2.0`;
const directory = "72f988bf-86f1-41af-91ab-2d7cd011db47";
const otherDirectory = "11111111-2222-3333-4444-555555555555";
const personal = "9188040d-6c67-4c5b-b112-36a304b66dad";
const oid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
const clientId = "microsoft-client-id";
const redirectUri = "https://app.example/auth/social/microsoft/callback";
const decoyKey = (async () => {
  const { publicKey } = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const { kty, crv, x, y } = await crypto.subtle.exportKey("jwk", publicKey);
  return { kty, crv, x, y, issuer: template };
})();
const issuerOf = (tid: string) => `${authority}/${tid}/v2.0`;

interface Scenario {
  audience?: string;
  /** Overrides merged over a valid token; `undefined` removes a claim. */
  claims?: Record<string, unknown>;
  header?: Record<string, unknown>;
  /** The signing key's `issuer`; `null` publishes the key without one. */
  keyIssuer?: unknown;
  /** A key published ahead of the signing key, under this `kid`. */
  decoyKid?: string;
  /** Replaces the token endpoint's answer. */
  tokenAnswer?: () => Response;
  /** Changes the signed ID token before it is returned. */
  tamper?: (idToken: string) => string;
  metadata?: Record<string, unknown>;
  iss?: string;
  cache?: MemoryDiscoveryCache;
}

function setUp(scenario: Scenario = {}) {
  const audience = scenario.audience ?? "common";
  const requests: string[] = [];
  const redirects = new Map<string, RequestRedirect | undefined>();
  const seen: { nonce?: string; body?: URLSearchParams } = {};
  const base = `${authority}/${audience.toLowerCase()}`;
  const fetchStub: typeof fetch = async (input, init) => {
    const url = String(input);
    requests.push(url);
    redirects.set(url, init?.redirect);
    if (url === `${base}/v2.0/.well-known/openid-configuration`) {
      return Response.json({
        issuer:
          audience === "common" || audience === "organizations"
            ? template
            : issuerOf(audience.toLowerCase()),
        authorization_endpoint: `${base}/oauth2/v2.0/authorize`,
        token_endpoint: `${base}/oauth2/v2.0/token`,
        jwks_uri: `${base}/discovery/v2.0/keys`,
        userinfo_endpoint: "https://graph.microsoft.com/oidc/userinfo",
        ...scenario.metadata,
      });
    }
    if (url === `${base}/oauth2/v2.0/token`) {
      seen.body = new URLSearchParams(init?.body as URLSearchParams);
      if (scenario.tokenAnswer) return scenario.tokenAnswer();
      const now = Math.floor(Date.now() / 1000);
      const idToken = await signTestIdToken(
        {
          iss: issuerOf(directory),
          tid: directory,
          oid,
          sub: "pairwise-sub",
          aud: clientId,
          iat: now,
          exp: now + 3600,
          nonce: seen.nonce,
          ...scenario.claims,
        },
        scenario.header,
      );
      return Response.json({
        token_type: "Bearer",
        access_token: "microsoft-access-token",
        id_token: scenario.tamper?.(idToken) ?? idToken,
      });
    }
    if (url === `${base}/discovery/v2.0/keys`) {
      const [key] = (await testJwks()).keys;
      const issuer =
        scenario.keyIssuer === undefined ? template : scenario.keyIssuer;
      return Response.json({
        keys: [
          ...(scenario.decoyKid === undefined
            ? []
            : [{ ...(await decoyKey), kid: scenario.decoyKid }]),
          issuer === null ? key : { ...key, issuer },
        ],
      });
    }
    throw new Error(`unexpected fetch: ${url}`);
  };
  const flow = new ExternalAuthFlow({
    provider: microsoftProvider({
      clientId,
      clientSecret: "microsoft-client-secret",
      audience,
      fetch: fetchStub,
      ...(scenario.cache ? { discoveryCache: scenario.cache } : {}),
    }),
  });
  async function signIn(): Promise<ExternalProfile> {
    const { transient } = await flow.start({ redirectUri });
    seen.nonce = transient.nonce;
    return await flow.finish({
      params: new URLSearchParams({
        code: "microsoft-code",
        state: transient.state,
        ...(scenario.iss === undefined ? {} : { iss: scenario.iss }),
      }),
      transient,
    });
  }
  const redeemed = () => requests.some((url) => url.endsWith("/token"));
  return { flow, signIn, requests, redirects, seen, redeemed };
}

const signIn = (scenario?: Scenario) => setUp(scenario).signIn();
const refusal = (scenario: Scenario) =>
  rejection(() => signIn(scenario), ExternalAuthError);

const fromDirectory = (tid: string) => ({ iss: issuerOf(tid), tid });

describe("microsoftProvider", () => {
  it("sends the browser to the audience's authorize endpoint with PKCE and a nonce", async () => {
    const { url, transient } = await setUp({
      audience: "organizations",
    }).flow.start({ redirectUri });
    const parsed = new URL(url);
    expect(parsed.origin + parsed.pathname).toBe(
      `${authority}/organizations/oauth2/v2.0/authorize`,
    );
    expect(parsed.searchParams.get("client_id")).toBe(clientId);
    expect(parsed.searchParams.get("scope")).toBe("openid email profile");
    expect(parsed.searchParams.get("code_challenge_method")).toBe("S256");
    expect(parsed.searchParams.get("code_challenge")).toBe(
      await generateCodeChallenge(transient.codeVerifier!.expose()),
    );
    expect(parsed.searchParams.get("nonce")).toBe(transient.nonce);
    expect(parsed.searchParams.get("state")).toBe(transient.state);
  });

  it("maps the ID token's claims and redeems the code with the secret and verifier", async () => {
    const { signIn, seen } = setUp({
      claims: {
        email: "ada@example.com",
        name: "Ada Lovelace",
        given_name: "Ada",
        family_name: "Lovelace",
      },
    });
    const profile = await signIn();
    expect(profile).toMatchObject({
      provider: "microsoft",
      email: "ada@example.com",
      name: "Ada Lovelace",
      givenName: "Ada",
      familyName: "Lovelace",
    });
    expect(profile.raw.sub).toBe("pairwise-sub");
    expect(seen.body?.get("client_secret")).toBe("microsoft-client-secret");
    expect(seen.body?.get("code_verifier")).toBeTruthy();
    expect(seen.body?.get("redirect_uri")).toBe(redirectUri);
  });

  it("never calls the advertised UserInfo endpoint", async () => {
    const { signIn, requests } = setUp();
    await signIn();
    expect(requests.filter((url) => url.includes("graph"))).toEqual([]);
  });

  it("follows no redirect on any request to Microsoft", async () => {
    const { signIn, redirects } = setUp();
    await signIn();
    expect(redirects.size).toBe(3);
    for (const redirect of redirects.values()) {
      expect(["error", "manual"]).toContain(redirect);
    }
  });

  it.each<[string, () => Response]>([
    ["answers with an error", () => new Response("down", { status: 503 })],
    ["is not JSON", () => new Response("<html>")],
    ["is not an object", () => Response.json(null)],
  ])("refuses to start when discovery %s", async (_name, answer) => {
    const provider = microsoftProvider({
      clientId,
      clientSecret: "microsoft-client-secret",
      audience: "common",
      fetch: async () => answer(),
    });
    const error = await rejection(
      () => new ExternalAuthFlow({ provider }).start({ redirectUri }),
      ExternalAuthError,
    );
    expect(error.code).toBe("configuration");
    expect(error.message).toContain("discovery document");
  });

  it.each([
    [400, { error: "invalid_client" }, "client credentials"],
    [400, { error: "invalid_grant" }, "rejected the code"],
    [200, { access_token: "no-id-token" }, '"openid" scope'],
  ])("explains a token response of %i %j", async (status, body, text) => {
    const attempt = setUp({
      tokenAnswer: () => Response.json(body, { status }),
    });
    const error = await rejection(attempt.signIn, ExternalAuthError);
    expect(error.code).toBe("provider_error");
    expect(error.message).toContain(text);
  });

  it("asks for an account picker when the caller sends a prompt", async () => {
    const { url } = await setUp().flow.start({
      redirectUri,
      prompt: "select_account",
    });
    expect(new URL(url).searchParams.get("prompt")).toBe("select_account");
  });

  describe("audience", () => {
    it.each(["", "consumers", "contoso.com", "{tenantid}", `${directory}/x`])(
      "refuses %j at construction",
      async (audience) => {
        const error = await rejection(
          async () => setUp({ audience }),
          ExternalAuthError,
        );
        expect(error.code).toBe("configuration");
      },
    );

    it.each([directory, personal])(
      "common accepts an account of directory %s",
      async (tid) => {
        const profile = await signIn({ claims: fromDirectory(tid) });
        expect(profile.subject).toBe(`${tid}:${oid}`);
      },
    );

    it("organizations accepts a work account and refuses a personal one", async () => {
      const audience = "organizations";
      await signIn({ audience });
      const error = await refusal({
        audience,
        claims: fromDirectory(personal),
      });
      expect(error.code).toBe("provider_error");
      expect(error.message).toContain("does not allow");
    });

    it("organizations refuses a personal account's directory in capitals", async () => {
      const error = await refusal({
        audience: "organizations",
        claims: fromDirectory(personal.toUpperCase()),
      });
      expect(error.message).toContain("does not allow");
    });

    it("a directory ID, in any letter case, accepts only its own accounts", async () => {
      const audience = directory.toUpperCase();
      await signIn({ audience, keyIssuer: issuerOf(directory) });
      const error = await refusal({
        audience,
        claims: fromDirectory(otherDirectory),
      });
      expect(error.message).toContain("does not allow");
    });
  });

  describe("discovery issuer", () => {
    it.each([
      ["common", issuerOf(directory)],
      ["common", issuerOf("common")],
      ["common", "https://login.microsoftonline.us/{tenantid}/v2.0"],
      ["common", `${template}/`],
      ["organizations", issuerOf("organizations")],
      [directory, template],
      [directory, issuerOf(otherDirectory)],
    ])("for %s refuses %s", async (audience, issuer) => {
      const { flow } = setUp({ audience, metadata: { issuer } });
      const error = await rejection(
        () => flow.start({ redirectUri }),
        ExternalAuthError,
      );
      expect(error.code).toBe("configuration");
    });

    it.each(["authorization_endpoint", "token_endpoint", "jwks_uri"])(
      "refuses a document whose %s is missing or plain http",
      async (name) => {
        for (const value of [undefined, "http://login.microsoftonline.com/x"]) {
          const { flow } = setUp({ metadata: { [name]: value } });
          const error = await rejection(
            () => flow.start({ redirectUri }),
            ExternalAuthError,
          );
          expect(error.code).toBe("configuration");
          expect(error.message).toContain(name);
        }
      },
    );

    it("reads the document once through a shared cache", async () => {
      const cache = new MemoryDiscoveryCache();
      await signIn({ cache });
      const second = setUp({ cache });
      await second.signIn();
      expect(
        second.requests.filter((url) => url.includes("well-known")),
      ).toEqual([]);
    });

    it("checks a document again when it comes from the cache", async () => {
      const cache = new MemoryDiscoveryCache();
      cache.resolve = async () => ({
        metadata: { issuer: "https://evil.example" } as never,
        expiresAtMs: Infinity,
      });
      const error = await refusal({ cache });
      expect(error.code).toBe("configuration");
    });

    it("leaves oidcProvider refusing the template, with or without a cache microsoftProvider filled", async () => {
      const shared = new MemoryDiscoveryCache();
      await signIn({ cache: shared });
      for (const discoveryCache of [shared, new MemoryDiscoveryCache()]) {
        const generic = oidcProvider({
          issuer: `${authority}/common/v2.0`,
          clientId,
          discoveryCache,
          fetch: async () =>
            Response.json({
              issuer: template,
              authorization_endpoint: `${authority}/a`,
              token_endpoint: `${authority}/t`,
              jwks_uri: `${authority}/k`,
            }),
        });
        const error = await rejection(
          () =>
            new ExternalAuthFlow({ provider: generic }).start({ redirectUri }),
          ExternalAuthError,
        );
        expect(error.code).toBe("configuration");
      }
    });

    it("stores its document under a key no ordinary issuer reads", async () => {
      const cache = new MemoryDiscoveryCache();
      await signIn({ cache });
      let loaded = false;
      await cache.resolve(`${authority}/common/v2.0`, async () => {
        loaded = true;
        return { issuer: "loaded" } as never;
      });
      expect(loaded).toBe(true);
    });
  });

  describe("ID token issuer", () => {
    it.each<[string, Record<string, unknown>]>([
      ["iss and tid disagree", { tid: otherDirectory }],
      ["iss is the template", { iss: template }],
      [
        "tid is the template's placeholder",
        { iss: template, tid: "{tenantid}" },
      ],
      ["tid is a name", fromDirectory("contoso.com")],
      ["tid is missing", { tid: undefined }],
      ["tid has a path before it", fromDirectory(`x/${directory}`)],
      ["tid carries a path", fromDirectory(`${directory}/v2.0/x`)],
      ["tid ends in a line break", fromDirectory(`${directory}\n`)],
      [
        "iss is another host",
        { iss: `https://evil.example/${directory}/v2.0` },
      ],
      [
        "iss is the v1.0 issuer",
        { iss: `https://sts.windows.net/${directory}/` },
      ],
    ])("is refused when %s", async (_name, claims) => {
      expect((await refusal({ claims })).code).toBe("provider_error");
    });
  });

  describe("signing key issuer", () => {
    it("accepts a key published for the token's own directory", async () => {
      await signIn({
        claims: fromDirectory(personal),
        keyIssuer: issuerOf(personal),
      });
    });

    it.each<[string, unknown]>([
      ["names only the personal-account directory", issuerOf(personal)],
      ["is missing", null],
      ["is not a string", 1],
      [
        "is another cloud's template",
        "https://login.microsoftonline.us/{tenantid}/v2.0",
      ],
    ])(
      "refuses a work account's token when it %s",
      async (_name, keyIssuer) => {
        const error = await refusal({ keyIssuer });
        expect(error.code).toBe("provider_error");
        expect(error.message).toContain("not published for its issuer");
      },
    );

    it.each(["another-key", TEST_KID])(
      "is read from the key that verified, not one published first as %s",
      async (decoyKid) => {
        const error = await refusal({
          decoyKid,
          keyIssuer: issuerOf(personal),
        });
        expect(error.message).toContain("not published for its issuer");
        await signIn({
          decoyKid,
          keyIssuer: issuerOf(personal),
          claims: fromDirectory(personal),
        });
      },
    );

    it("refuses a token that names no kid", async () => {
      const error = await refusal({ header: { kid: undefined } });
      expect(error.message).toContain("kid");
    });
  });

  describe("callback iss (RFC 9207)", () => {
    const advertised = {
      authorization_response_iss_parameter_supported: true,
    };

    it("may be absent until discovery advertises it", async () => {
      await signIn();
      const attempt = setUp({ metadata: advertised });
      const error = await rejection(attempt.signIn, ExternalAuthError);
      expect(error.code).toBe("invalid_callback");
      expect(attempt.redeemed()).toBe(false);
    });

    it("is accepted when it is the account's directory issuer", async () => {
      await signIn({ metadata: advertised, iss: issuerOf(directory) });
    });

    it.each([
      ["common", template],
      ["common", issuerOf("common")],
      ["common", "https://evil.example"],
      ["common", `https://evil.example.example.c/${directory}/v2.0`],
      ["common", `${issuerOf(directory)}/`],
      ["common", ""],
      ["organizations", issuerOf(personal)],
      [directory, issuerOf(otherDirectory)],
    ])("for %s refuses %j before redeeming the code", async (audience, iss) => {
      const attempt = setUp({ audience, iss });
      const error = await rejection(attempt.signIn, ExternalAuthError);
      expect(error.code).toBe("invalid_callback");
      expect(attempt.redeemed()).toBe(false);
    });

    it("must equal the ID token's iss", async () => {
      const attempt = setUp({ iss: issuerOf(otherDirectory) });
      const error = await rejection(attempt.signIn, ExternalAuthError);
      expect(error.code).toBe("invalid_callback");
      expect(attempt.redeemed()).toBe(true);
    });
  });

  describe("ordinary ID token checks", () => {
    it.each<[string, Record<string, unknown>, string]>([
      ["another audience", { aud: "someone-else" }, "aud"],
      ["another authorized party", { azp: "someone-else" }, "azp"],
      ["an expired token", { exp: 1 }, "expired"],
      ["a wrong at_hash", { at_hash: "wrong" }, "at_hash"],
    ])("refuse %s", async (_name, claims, text) => {
      const error = await refusal({ claims });
      expect(error.code).toBe("provider_error");
      expect(error.message).toContain(text);
    });

    it("refuse a token issued in the future", async () => {
      const iat = Math.floor(Date.now() / 1000) + 3600;
      expect((await refusal({ claims: { iat } })).message).toContain("iat");
    });

    it("refuse claims changed after signing", async () => {
      const error = await refusal({
        tamper: (idToken) => {
          const [header, payload, signature] = idToken.split(".");
          const claims = JSON.parse(
            Buffer.from(payload, "base64url").toString(),
          ) as Record<string, unknown>;
          const changed = JSON.stringify({ ...claims, oid: otherDirectory });
          return `${header}.${Buffer.from(changed).toString("base64url")}.${signature}`;
        },
      });
      expect(error.message).toContain("signature did not verify");
    });

    it("refuse another sign-in's nonce", async () => {
      const error = await refusal({ claims: { nonce: "other" } });
      expect(error.code).toBe("nonce_mismatch");
    });

    it("accept the at_hash of the access token beside it", async () => {
      await signIn({
        claims: { at_hash: await accessTokenHash("microsoft-access-token") },
      });
    });
  });

  describe("subject", () => {
    it("is the directory ID and object ID in lowercase, not the per-registration sub", async () => {
      const profile = await signIn({
        claims: {
          ...fromDirectory(directory.toUpperCase()),
          oid: oid.toUpperCase(),
        },
      });
      expect(profile.subject).toBe(`${directory}:${oid}`);
    });

    it.each([undefined, "", "not-a-guid", 7])(
      "is refused when oid is %j",
      async (value) => {
        const error = await refusal({ claims: { oid: value } });
        expect(error.code).toBe("provider_error");
        expect(error.message).toContain('"oid"');
      },
    );
  });

  describe("emailVerified", () => {
    const email = "victim@example.com";

    it.each([undefined, false, true, 1, "true"])(
      "is false when xms_edov is %j, which stays on raw",
      async (value) => {
        const profile = await signIn({ claims: { email, xms_edov: value } });
        expect(profile).toMatchObject({ email, emailVerified: false });
        expect(profile.raw.xms_edov).toBe(value);
      },
    );

    it.each([undefined, "", 7])(
      "never comes with an address when the email claim is %j",
      async (value) => {
        const profile = await signIn({
          claims: { email: value, preferred_username: email },
        });
        expect(profile.email).toBeUndefined();
        expect(profile.emailVerified).toBe(false);
      },
    );

    it("is false when a hostile directory asserts a victim's address with email_verified", async () => {
      const profile = await signIn({
        claims: {
          ...fromDirectory(otherDirectory),
          email,
          email_verified: true,
        },
      });
      expect(profile).toMatchObject({ email, emailVerified: false });
    });
  });
});
