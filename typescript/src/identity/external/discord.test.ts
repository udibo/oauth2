import { assert, describe, expect, it } from "vitest";
import { generateCodeChallenge } from "../../utils/pkce.ts";
import { rejection } from "../../_test_assert.ts";
import { ExternalAuthError } from "./errors.ts";
import { ExternalAuthFlow } from "./flow.ts";
import { discordProvider } from "./discord.ts";

const clientId = "discord-client-id";
const clientSecret = "discord-client-secret";
const redirectUri = "https://app.example/auth/social/discord/callback";

const discordUser = {
  id: "80351110224678912",
  username: "nelly",
  global_name: "Nelly",
  avatar: "8342729096ea3675442027381ff50dfe",
  email: "nelly@example.com",
  verified: true,
};

function createDiscordStub(
  options: {
    user?: Record<string, unknown>;
    userStatus?: number;
  } = {},
) {
  const fetchStub: typeof fetch = async (input, init) => {
    const request =
      input instanceof Request
        ? new Request(input, init)
        : new Request(String(input), init);
    if (request.url === "https://discord.com/api/oauth2/token") {
      return Response.json({
        access_token: "discord-token",
        token_type: "Bearer",
      });
    }
    if (request.url === "https://discord.com/api/users/@me") {
      if (options.userStatus) {
        return new Response("nope", { status: options.userStatus });
      }
      return Response.json(options.user ?? discordUser);
    }
    throw new Error(`unexpected fetch: ${request.method} ${request.url}`);
  };
  return { fetch: fetchStub };
}

async function signIn(stub: ReturnType<typeof createDiscordStub>) {
  const flow = new ExternalAuthFlow({
    provider: discordProvider({ clientId, clientSecret, fetch: stub.fetch }),
  });
  const { url, transient } = await flow.start({ redirectUri });
  const authorizeUrl = new URL(url);
  expect(authorizeUrl.origin + authorizeUrl.pathname).toStrictEqual(
    "https://discord.com/api/oauth2/authorize",
  );
  expect(authorizeUrl.searchParams.get("response_type")).toStrictEqual("code");
  expect(authorizeUrl.searchParams.get("client_id")).toStrictEqual(clientId);
  expect(authorizeUrl.searchParams.get("redirect_uri")).toStrictEqual(
    redirectUri,
  );
  expect(authorizeUrl.searchParams.get("scope")).toStrictEqual(
    "identify email",
  );
  expect(authorizeUrl.searchParams.get("state")).toStrictEqual(transient.state);
  assert(transient.codeVerifier);
  expect(authorizeUrl.searchParams.get("code_challenge")).toStrictEqual(
    await generateCodeChallenge(transient.codeVerifier.expose()),
  );
  expect(transient.nonce).toStrictEqual(undefined);
  const profile = await flow.finish({
    params: new URLSearchParams({
      code: "discord-code",
      iss: "https://discord.com",
      state: transient.state,
    }),
    transient,
  });
  return profile;
}

describe("discordProvider", () => {
  it.each(["../../evil", "A1B2", "a_", "abc?x=1"])(
    "gives no picture for an avatar %s that is not a hex image hash",
    async (avatar) => {
      const stub = createDiscordStub({ user: { ...discordUser, avatar } });
      expect((await signIn(stub)).picture).toStrictEqual(undefined);
    },
  );

  it("surfaces a profile endpoint failure diagnosably", async () => {
    const stub = createDiscordStub({ userStatus: 403 });
    const error = await rejection(() => signIn(stub), ExternalAuthError);
    expect(error.code).toStrictEqual("provider_error");
    expect(error.message).toContain("[discord]");
  });
});
