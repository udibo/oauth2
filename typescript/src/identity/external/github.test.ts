import { assert, describe, expect, it } from "vitest";
import { rejection } from "../../_test_assert.ts";
import { generateCodeChallenge } from "../../utils/pkce.ts";
import { ExternalAuthError } from "./errors.ts";
import { ExternalAuthFlow } from "./flow.ts";
import { githubProvider } from "./github.ts";

const clientId = "github-client-id";
const clientSecret = "github-client-secret";
const redirectUri = "https://app.example/auth/social/github/callback";

const octocat = {
  id: 583231,
  login: "octocat",
  name: "The Octocat",
  avatar_url: "https://avatars.example/octocat.png",
  email: null as string | null,
};

function createGithubStub(options: {
  user?: Record<string, unknown>;
  emails?: unknown;
  emailsStatus?: number;
}) {
  const context = {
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
      case "https://github.com/login/oauth/access_token":
        context.tokenRequest = {
          headers: request.headers,
          body: new URLSearchParams(await request.text()),
        };
        return Response.json({
          access_token: "gh-token",
          token_type: "bearer",
        });
      case "https://api.github.com/user":
        return Response.json(options.user ?? octocat);
      case "https://api.github.com/user/emails":
        if (options.emailsStatus) {
          return new Response("Forbidden", { status: options.emailsStatus });
        }
        return Response.json(options.emails ?? []);
      default:
        throw new Error(`unexpected fetch: ${request.method} ${request.url}`);
    }
  };
  return { fetch: fetchStub, context };
}

async function signIn(stub: ReturnType<typeof createGithubStub>) {
  const flow = new ExternalAuthFlow({
    provider: githubProvider({ clientId, clientSecret, fetch: stub.fetch }),
  });
  const { url, transient } = await flow.start({ redirectUri });
  const authorizeUrl = new URL(url);
  expect(authorizeUrl.origin + authorizeUrl.pathname).toStrictEqual(
    "https://github.com/login/oauth/authorize",
  );
  expect(authorizeUrl.searchParams.get("scope")).toStrictEqual(
    "read:user user:email",
  );
  expect(transient.nonce).toStrictEqual(undefined);
  const profile = await flow.finish({
    params: new URLSearchParams({ code: "gh-code", state: transient.state }),
    transient,
  });
  return profile;
}

describe("githubProvider", () => {
  it("sends no PKCE parameters for an attempt that has no verifier", async () => {
    const stub = createGithubStub({});
    const provider = githubProvider({
      clientId,
      clientSecret,
      fetch: stub.fetch,
    });

    const url = new URL(
      await provider.buildAuthorizationUrl({
        redirectUri,
        scopes: ["read:user"],
        state: "s",
      }),
    );
    expect(url.searchParams.has("code_challenge")).toStrictEqual(false);
    expect(url.searchParams.has("code_challenge_method")).toStrictEqual(false);

    await provider.fetchProfile({ code: "gh-code", redirectUri });
    expect(stub.context.tokenRequest?.body.has("code_verifier")).toStrictEqual(
      false,
    );
  });

  it("binds the code to the sign-in attempt with an S256 PKCE challenge and verifier", async () => {
    const stub = createGithubStub({});
    const flow = new ExternalAuthFlow({
      provider: githubProvider({ clientId, clientSecret, fetch: stub.fetch }),
    });
    const { url, transient } = await flow.start({ redirectUri });
    const authorizeUrl = new URL(url);
    assert(transient.codeVerifier, "the transient must carry a verifier");

    expect(authorizeUrl.searchParams.get("code_challenge")).toStrictEqual(
      await generateCodeChallenge(transient.codeVerifier.expose()),
    );
    expect(
      authorizeUrl.searchParams.get("code_challenge_method"),
    ).toStrictEqual("S256");

    await flow.finish({
      params: new URLSearchParams({ code: "gh-code", state: transient.state }),
      transient,
    });
    expect(stub.context.tokenRequest?.body.get("code_verifier")).toStrictEqual(
      transient.codeVerifier?.expose(),
    );
  });

  it("selects the verified primary email from /user/emails", async () => {
    const stub = createGithubStub({
      emails: [
        {
          email: "octocat@users.noreply.github.com",
          primary: false,
          verified: true,
        },
        { email: "octocat@example.com", primary: true, verified: true },
      ],
    });
    const profile = await signIn(stub);

    expect(profile.provider).toStrictEqual("github");
    expect(profile.subject).toStrictEqual("583231");
    expect(profile.email).toStrictEqual("octocat@example.com");
    expect(profile.emailVerified).toStrictEqual(true);
    expect(profile.name).toStrictEqual("The Octocat");
    expect(profile.picture).toStrictEqual(
      "https://avatars.example/octocat.png",
    );
    expect(profile.raw.login).toStrictEqual("octocat");
    assert(Array.isArray(profile.raw.emails));

    const tokenRequest = stub.context.tokenRequest!;
    expect(tokenRequest.headers.get("accept")).toStrictEqual(
      "application/json",
    );
    expect(tokenRequest.body.get("client_id")).toStrictEqual(clientId);
    expect(tokenRequest.body.get("client_secret")).toStrictEqual(clientSecret);
    expect(tokenRequest.body.get("code")).toStrictEqual("gh-code");
    expect(tokenRequest.body.get("redirect_uri")).toStrictEqual(redirectUri);
  });

  it("ignores /user/emails entries that carry no string email", async () => {
    const stub = createGithubStub({
      emails: [
        null,
        "octocat@example.com",
        { primary: true, verified: true },
        { email: "octocat@example.com", primary: true, verified: true },
      ],
    });
    const profile = await signIn(stub);
    expect(profile.email).toStrictEqual("octocat@example.com");
    expect(profile.emailVerified).toStrictEqual(true);
  });

  it("falls back to the public email when every /user/emails entry is malformed", async () => {
    const stub = createGithubStub({
      user: { ...octocat, email: "octocat@public.example" },
      emails: [null, { verified: true }],
    });
    const profile = await signIn(stub);
    expect(profile.email).toStrictEqual("octocat@public.example");
    expect(profile.emailVerified).toStrictEqual(false);
  });

  it.each([
    ["a name", "octocat"],
    ["zero", 0],
    ["a negative number", -1],
    ["a fraction", 1.5],
    ["a padded string", "0583231"],
  ])("refuses a user id that is %s", async (_, id) => {
    const stub = createGithubStub({ user: { ...octocat, id } });
    const error = await rejection(() => signIn(stub), ExternalAuthError);
    expect(error.code).toStrictEqual("provider_error");
  });

  it("accepts a user id given as decimal text", async () => {
    const stub = createGithubStub({ user: { ...octocat, id: "583231" } });
    expect((await signIn(stub)).subject).toStrictEqual("583231");
  });
});
