import { assert, describe, expect, it } from "vitest";
import { rejection } from "../../_test_assert.ts";
import { signTestIdToken, testJwks } from "./_test_id_token.ts";
import { ExternalAuthError } from "./errors.ts";
import { ExternalAuthFlow } from "./flow.ts";
import { googleProvider, type GoogleProviderOptions } from "./google.ts";

const clientId = "google-client-id";
const clientSecret = "google-client-secret";
const redirectUri = "https://app.example/auth/social/google/callback";

function createGoogleStub(options: {
  claims: Record<string, unknown>;
  userinfo?: Record<string, unknown>;
  advertisesIss?: boolean;
}) {
  const context = {
    nonce: undefined as string | undefined,
    tokenCalls: 0,
    tokenRequest: undefined as
      | { headers: Headers; body: URLSearchParams }
      | undefined,
  };
  const fetchStub: typeof fetch = async (input, init) => {
    const request =
      input instanceof Request
        ? new Request(input, init)
        : new Request(String(input), init);
    switch (request.url) {
      case "https://accounts.google.com/.well-known/oauth-authorization-server":
        return new Response("Not Found", { status: 404 });
      case "https://accounts.google.com/.well-known/openid-configuration":
        return Response.json({
          issuer: "https://accounts.google.com",
          authorization_endpoint:
            "https://accounts.google.com/o/oauth2/v2/auth",
          token_endpoint: "https://oauth2.googleapis.com/token",
          jwks_uri: "https://www.googleapis.com/oauth2/v3/certs",
          ...(options.advertisesIss
            ? { authorization_response_iss_parameter_supported: true }
            : {}),
          ...(options.userinfo
            ? {
                userinfo_endpoint:
                  "https://openidconnect.googleapis.com/v1/userinfo",
              }
            : {}),
        });
      case "https://oauth2.googleapis.com/token":
        context.tokenCalls++;
        context.tokenRequest = {
          headers: request.headers,
          body: new URLSearchParams(await request.text()),
        };
        return Response.json({
          token_type: "Bearer",
          access_token: "google-access-token",
          expires_in: 3600,
          id_token: await signTestIdToken({
            iss: "https://accounts.google.com",
            aud: clientId,
            exp: Math.floor(Date.now() / 1000) + 3600,
            iat: Math.floor(Date.now() / 1000),
            nonce: context.nonce,
            ...options.claims,
          }),
        });
      case "https://www.googleapis.com/oauth2/v3/certs":
        return Response.json(await testJwks());
      case "https://openidconnect.googleapis.com/v1/userinfo":
        return Response.json(options.userinfo);
      default:
        throw new Error(`unexpected fetch: ${request.method} ${request.url}`);
    }
  };
  return { fetch: fetchStub, context };
}

async function signIn(
  stub: ReturnType<typeof createGoogleStub>,
  config?: Pick<GoogleProviderOptions, "azp">,
  iss?: string,
): Promise<Awaited<ReturnType<ExternalAuthFlow["finish"]>>> {
  const flow = new ExternalAuthFlow({
    provider: googleProvider({
      clientId,
      clientSecret,
      fetch: stub.fetch,
      ...config,
    }),
  });
  const { url, transient } = await flow.start({ redirectUri });
  expect(url).toContain("https://accounts.google.com/o/oauth2/v2/auth");
  stub.context.nonce = transient.nonce;
  return await flow.finish({
    params: new URLSearchParams({
      code: "google-code",
      state: transient.state,
      ...(iss === undefined ? {} : { iss }),
    }),
    transient,
  });
}

describe("googleProvider", () => {
  it("maps Google claims and keeps hd in raw when email_verified is true", async () => {
    const stub = createGoogleStub({
      claims: {
        sub: "g-123",
        email: "ada@example.com",
        email_verified: true,
        name: "Ada Lovelace",
        given_name: "Ada",
        family_name: "Lovelace",
        picture: "https://img.example/ada.png",
        hd: "example.com",
      },
    });
    const profile = await signIn(stub);

    expect(profile.provider).toStrictEqual("google");
    expect(profile.subject).toStrictEqual("g-123");
    expect(profile.email).toStrictEqual("ada@example.com");
    expect(profile.emailVerified).toStrictEqual(true);
    expect(profile.name).toStrictEqual("Ada Lovelace");
    expect(profile.givenName).toStrictEqual("Ada");
    expect(profile.familyName).toStrictEqual("Lovelace");
    expect(profile.picture).toStrictEqual("https://img.example/ada.png");
    expect(profile.raw.hd).toStrictEqual("example.com");

    const tokenRequest = stub.context.tokenRequest!;
    assert(tokenRequest.headers.get("authorization")?.startsWith("Basic "));
    expect(tokenRequest.body.get("code")).toStrictEqual("google-code");
    expect(tokenRequest.body.get("redirect_uri")).toStrictEqual(redirectUri);
    assert(tokenRequest.body.get("code_verifier"));
  });

  it("maps email_verified false to emailVerified false", async () => {
    const stub = createGoogleStub({
      claims: {
        sub: "g-456",
        email: "grace@example.com",
        email_verified: false,
      },
    });
    const profile = await signIn(stub);
    expect(profile.email).toStrictEqual("grace@example.com");
    expect(profile.emailVerified).toStrictEqual(false);
  });

  it("defaults emailVerified to false when the claim is absent", async () => {
    const stub = createGoogleStub({
      claims: { sub: "g-789", email: "joan@example.com" },
    });
    const profile = await signIn(stub);
    expect(profile.emailVerified).toStrictEqual(false);
  });

  it("rejects an expired id_token", async () => {
    const stub = createGoogleStub({
      claims: {
        sub: "g-exp",
        email: "old@example.com",
        exp: Math.floor(Date.now() / 1000) - 3600,
      },
    });
    const error = await rejection(() => signIn(stub), ExternalAuthError);
    expect(error.code).toStrictEqual("provider_error");
    expect(error.message).toContain("expired");
  });

  it("rejects an id_token with multiple audiences and a foreign azp", async () => {
    const stub = createGoogleStub({
      claims: {
        sub: "g-azp",
        email: "azp@example.com",
        aud: [clientId, "another-client"],
        azp: "another-client",
      },
    });
    const error = await rejection(() => signIn(stub), ExternalAuthError);
    expect(error.code).toStrictEqual("provider_error");
    expect(error.message).toContain("azp");
  });

  it("accepts a cross-client azp when the config opts out of the check", async () => {
    const stub = createGoogleStub({
      claims: {
        sub: "g-cross-client",
        email: "cross@example.com",
        azp: "another-client-of-the-same-project",
      },
    });
    const profile = await signIn(stub, { azp: "ignore" });
    expect(profile.subject).toStrictEqual("g-cross-client");
  });

  it("accepts a single-element aud array with no azp claim", async () => {
    const stub = createGoogleStub({
      claims: {
        sub: "g-single-aud",
        email: "single@example.com",
        email_verified: true,
        aud: [clientId],
      },
    });
    const profile = await signIn(stub);
    expect(profile.subject).toStrictEqual("g-single-aud");
    expect(profile.email).toStrictEqual("single@example.com");
  });

  it("merges userinfo claims over id_token claims when the sub matches", async () => {
    const stub = createGoogleStub({
      claims: {
        sub: "g-123",
        email: "ada@example.com",
        email_verified: true,
        picture: "https://img.example/stale.png",
      },
      userinfo: {
        sub: "g-123",
        picture: "https://img.example/fresh.png",
        locale: "en-GB",
      },
    });
    const profile = await signIn(stub);
    expect(profile.picture).toStrictEqual("https://img.example/fresh.png");
    expect(profile.raw.locale).toStrictEqual("en-GB");
    expect(profile.email).toStrictEqual("ada@example.com");
  });

  it("refuses a userinfo response whose sub does not match the id_token", async () => {
    const stub = createGoogleStub({
      claims: { sub: "g-123", email: "ada@example.com", email_verified: true },
      userinfo: { sub: "g-999", email: "attacker@example.com" },
    });
    const error = await rejection(() => signIn(stub), ExternalAuthError);
    expect(error.code).toStrictEqual("provider_error");
    expect(error.message).not.toContain("attacker@example.com");
  });

  it("verifies a different userinfo address only when userinfo says so", async () => {
    const stub = createGoogleStub({
      claims: { sub: "g-123", email: "ada@example.com", email_verified: true },
      userinfo: { sub: "g-123", email: "ada@new.example" },
    });
    const profile = await signIn(stub);
    expect(profile.email).toStrictEqual("ada@new.example");
    expect(profile.emailVerified).toStrictEqual(false);
  });

  it("keeps the id_token's verification when userinfo repeats its address without a flag", async () => {
    const stub = createGoogleStub({
      claims: { sub: "g-123", email: "ada@example.com", email_verified: true },
      userinfo: { sub: "g-123", email: "ada@example.com" },
    });
    const profile = await signIn(stub);
    expect(profile.email).toStrictEqual("ada@example.com");
    expect(profile.emailVerified).toStrictEqual(true);
  });

  it("takes a userinfo address with its own verification over the id_token's", async () => {
    const stub = createGoogleStub({
      claims: { sub: "g-123", email: "ada@example.com", email_verified: false },
      userinfo: {
        sub: "g-123",
        email: "ada@new.example",
        email_verified: true,
      },
    });
    const profile = await signIn(stub);
    expect(profile.email).toStrictEqual("ada@new.example");
    expect(profile.emailVerified).toStrictEqual(true);
  });

  it("keeps the id_token's address pair when userinfo sends email_verified alone", async () => {
    const stub = createGoogleStub({
      claims: { sub: "g-123", email: "ada@example.com", email_verified: false },
      userinfo: { sub: "g-123", email_verified: true },
    });
    const profile = await signIn(stub);
    expect(profile.email).toStrictEqual("ada@example.com");
    expect(profile.emailVerified).toStrictEqual(false);
  });

  it("keeps the id_token's protocol claims over userinfo's", async () => {
    const stub = createGoogleStub({
      claims: { sub: "g-123" },
      userinfo: { sub: "g-123", iss: "https://evil.example", aud: "other" },
    });
    const profile = await signIn(stub);
    expect(profile.raw.iss).toStrictEqual("https://accounts.google.com");
    expect(profile.raw.aud).not.toStrictEqual("other");
  });

  it("refuses a callback iss naming another issuer before redeeming the code", async () => {
    const stub = createGoogleStub({ claims: { sub: "g-mixup" } });
    const error = await rejection(
      () => signIn(stub, undefined, "https://evil.example"),
      ExternalAuthError,
    );
    expect(error.code).toStrictEqual("invalid_callback");
    expect(error.message).toContain("[google]");
    expect(stub.context.tokenCalls).toStrictEqual(0);
  });

  it("refuses a missing callback iss once Google's discovery advertises it", async () => {
    const stub = createGoogleStub({
      claims: { sub: "g-no-iss" },
      advertisesIss: true,
    });
    const error = await rejection(() => signIn(stub), ExternalAuthError);
    expect(error.code).toStrictEqual("invalid_callback");
    expect(stub.context.tokenCalls).toStrictEqual(0);
  });

  it("accepts a callback iss of https://accounts.google.com", async () => {
    const stub = createGoogleStub({
      claims: { sub: "g-iss" },
      advertisesIss: true,
    });
    const profile = await signIn(
      stub,
      undefined,
      "https://accounts.google.com",
    );
    expect(profile.subject).toStrictEqual("g-iss");
  });
});
