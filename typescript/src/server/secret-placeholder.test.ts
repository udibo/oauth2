import { describe, expect, it, vi } from "vitest";
import { SECRET_PLACEHOLDER } from "../models/secret.ts";
import { createMemoryAuthorizationServer } from "../testing/server.ts";
import { encodeBasicAuth } from "../utils/basic-auth.ts";

const TOKEN_URL = "http://localhost/oauth2/token";

async function setup() {
  const oauth = await createMemoryAuthorizationServer({
    issuer: "http://localhost",
    users: [{ user: { id: "u1", username: "alice" }, password: "pw" }],
    clients: [
      {
        client: {
          id: "app",
          grants: [
            "authorization_code",
            "refresh_token",
            "client_credentials",
            "urn:ietf:params:oauth:grant-type:device_code",
          ],
          redirectUris: ["http://app/cb"],
        },
        secret: "s3cret",
        ownerUserId: "u1",
      },
    ],
  });
  return oauth;
}

function spyOnMethods(service: object) {
  const proto = Object.getPrototypeOf(service) as Record<string, unknown>;
  return Object.getOwnPropertyNames(proto)
    .filter(
      (name) => name !== "constructor" && typeof proto[name] === "function",
    )
    .map((name) => vi.spyOn(service as Record<string, () => unknown>, name));
}

function expectNoneCalled(spies: ReturnType<typeof spyOnMethods>) {
  for (const spy of spies) expect(spy).not.toHaveBeenCalled();
}

function post(
  oauth: Awaited<ReturnType<typeof setup>>,
  url: string,
  params: Record<string, string>,
  secret = "s3cret",
) {
  return oauth.fetch(url, {
    method: "POST",
    headers: {
      Authorization: encodeBasicAuth("app", secret),
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams(params),
  });
}

describe("a presented placeholder never reaches a store", () => {
  it("refuses the placeholder as a client secret before the client store is asked", async () => {
    const oauth = await setup();
    const spies = spyOnMethods(oauth.services.clientService);
    const res = await post(
      oauth,
      TOKEN_URL,
      { grant_type: "client_credentials" },
      SECRET_PLACEHOLDER,
    );
    expect(res.status).toBe(401);
    expect((await res.json()).error).toBe("invalid_client");
    expectNoneCalled(spies);
  });

  it("refuses the placeholder as an authorization code before the code store is asked", async () => {
    const oauth = await setup();
    const spies = spyOnMethods(oauth.services.authorizationCodeService);
    const res = await post(oauth, TOKEN_URL, {
      grant_type: "authorization_code",
      code: SECRET_PLACEHOLDER,
      redirect_uri: "http://app/cb",
      code_verifier: "a".repeat(43),
    });
    expect(res.status).toBe(400);
    expect((await res.json()).error).toBe("invalid_grant");
    expectNoneCalled(spies);
  });

  it("refuses the placeholder as a refresh token before the token store is asked", async () => {
    const oauth = await setup();
    const spies = spyOnMethods(oauth.services.tokenService);
    const res = await post(oauth, TOKEN_URL, {
      grant_type: "refresh_token",
      refresh_token: SECRET_PLACEHOLDER,
    });
    expect(res.status).toBe(400);
    expect((await res.json()).error).toBe("invalid_grant");
    expectNoneCalled(spies);
  });

  it("refuses the placeholder as a device code before the device store is asked", async () => {
    const oauth = await setup();
    const spies = spyOnMethods(oauth.services.deviceAuthorizationService);
    const res = await post(oauth, TOKEN_URL, {
      grant_type: "urn:ietf:params:oauth:grant-type:device_code",
      device_code: SECRET_PLACEHOLDER,
    });
    expect(res.status).toBe(400);
    expect((await res.json()).error).toBe("invalid_grant");
    expectNoneCalled(spies);
  });

  it("answers inactive for the placeholder at introspection without asking the token store", async () => {
    const oauth = await setup();
    const spies = spyOnMethods(oauth.services.tokenService);
    const res = await post(oauth, "http://localhost/oauth2/introspect", {
      token: SECRET_PLACEHOLDER,
    });
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ active: false });
    expectNoneCalled(spies);
  });

  it("accepts revoking the placeholder without asking the token store", async () => {
    const oauth = await setup();
    const spies = spyOnMethods(oauth.services.tokenService);
    const res = await post(oauth, "http://localhost/oauth2/revoke", {
      token: SECRET_PLACEHOLDER,
      token_type_hint: "refresh_token",
    });
    expect(res.status).toBe(200);
    expectNoneCalled(spies);
  });
});
