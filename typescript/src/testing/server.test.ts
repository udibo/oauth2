import { describe, expect, it } from "vitest";
import { Scope } from "../models/scope.ts";
import { rejection } from "../_test_assert.ts";
import { encodeBasicAuth } from "../utils/basic-auth.ts";
import { DirectClient } from "../client/direct-client.ts";
import {
  MemoryAuthRequestStorage,
  MemoryRefreshTokenStorage,
} from "../client/storage.ts";
import { ResourceServer } from "../server/resource-server.ts";
import { createMemoryAuthorizationServer } from "./server.ts";

describe("createMemoryAuthorizationServer", () => {
  it("seeds users + clients and exposes a fetch that dispatches in-process", async () => {
    const oauth = await createMemoryAuthorizationServer({
      issuer: "http://localhost",
      users: [
        {
          user: { id: "u1", username: "alice" },
          password: "password",
        },
      ],
      clients: [
        {
          client: {
            id: "client-1",
            grants: [
              "client_credentials",
              "authorization_code",
              "refresh_token",
            ],
            redirectUris: ["http://app/cb"],
          },
          secret: "secret",
          ownerUserId: "u1",
        },
      ],
    });

    const tokenResponse = await oauth.fetch("http://localhost/oauth2/token", {
      method: "POST",
      headers: {
        Authorization: encodeBasicAuth("client-1", "secret"),
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: new URLSearchParams({ grant_type: "client_credentials" }),
    });
    expect(tokenResponse.status).toBe(200);
    const body = await tokenResponse.json();
    expect(body.token_type).toBe("Bearer");
    expect(typeof body.access_token).toBe("string");
  });

  it("mints, introspects, validates and revokes a token for a client seeded without a user", async () => {
    const oauth = await createMemoryAuthorizationServer({
      issuer: "http://localhost",
      clients: [
        {
          client: { id: "m2m", grants: ["client_credentials"] },
          secret: "s",
        },
      ],
    });
    const authorization = encodeBasicAuth("m2m", "s");
    const post = (path: string, params: Record<string, string>) =>
      oauth.fetch(`http://localhost/oauth2/${path}`, {
        method: "POST",
        headers: {
          Authorization: authorization,
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams(params),
      });

    const tokenResponse = await post("token", {
      grant_type: "client_credentials",
      scope: "read",
    });
    expect(tokenResponse.status).toBe(200);
    const { access_token: accessToken } = await tokenResponse.json();
    expect(typeof accessToken).toBe("string");

    const introspection = await (
      await post("introspect", {
        token: accessToken,
      })
    ).json();
    expect(introspection.active).toBe(true);
    expect(introspection.client_id).toBe("m2m");
    expect(introspection.sub).toBe(undefined);
    expect(introspection.username).toBe(undefined);

    const resourceServer = new ResourceServer({
      resolve: () => ({
        services: { tokenService: oauth.services.tokenService },
      }),
    });
    const context = await resourceServer.authenticate(
      new Request("http://api.localhost/resource", {
        headers: { Authorization: `Bearer ${accessToken}` },
      }),
      new Scope("read"),
    );
    expect(context.client.id).toBe("m2m");
    expect(context.user).toBe(undefined);

    expect((await post("revoke", { token: accessToken })).status).toBe(200);
    const afterRevocation = await (
      await post("introspect", {
        token: accessToken,
      })
    ).json();
    expect(afterRevocation.active).toBe(false);
  });

  it("publishes server metadata that reflects the configured grants", async () => {
    const oauth = await createMemoryAuthorizationServer({
      issuer: "http://localhost",
      grants: { authorizationCode: true, clientCredentials: false },
    });
    const metaResponse = await oauth.fetch(
      "http://localhost/.well-known/oauth-authorization-server",
    );
    expect(metaResponse.status).toBe(200);
    const metadata = await metaResponse.json();
    expect(metadata.issuer).toStrictEqual("http://localhost");
    expect(
      metadata.grant_types_supported.includes("authorization_code"),
    ).toStrictEqual(true);
    expect(
      metadata.grant_types_supported.includes("client_credentials"),
    ).toStrictEqual(false);
  });

  it("can be injected into a DirectClient's fetch option", async () => {
    const oauth = await createMemoryAuthorizationServer({
      issuer: "http://localhost",
      users: [
        {
          user: { id: "service-user", username: "m2m-owner" },
          password: "irrelevant",
        },
      ],
      clients: [
        {
          client: { id: "m2m", grants: ["client_credentials"] },
          secret: "shh",
          ownerUserId: "service-user",
        },
      ],
    });

    const client = new DirectClient({
      clientId: "m2m",
      clientSecret: "shh",
      endpoints: { token: "http://localhost/oauth2/token" },
      fetch: oauth.fetch,
    });
    const tokens = await client.getClientCredentialsToken();
    expect(tokens.accessToken.expose()).toBeTypeOf("string");
  });

  it("addUser / addClient seed mid-test", async () => {
    const oauth = await createMemoryAuthorizationServer();
    await oauth.addUser({ id: "u9", username: "late" }, "pw");
    await oauth.addClient(
      { id: "late-client", grants: ["client_credentials"] },
      "s",
    );
    const seededUser = await oauth.services.userService.get("u9");
    expect(seededUser?.username).toBe("late");
    const seededClient = await oauth.services.clientService.get("late-client");
    expect(seededClient?.id).toBe("late-client");
  });

  it("fetch throws an actionable error for the authorization endpoint", async () => {
    const oauth = await createMemoryAuthorizationServer({
      issuer: "http://localhost",
    });
    await rejection(
      () =>
        oauth.fetch(
          "http://localhost/oauth2/authorize?response_type=code&client_id=x&state=s",
        ),
      Error,
      "cannot dispatch the authorization endpoint",
    );
  });

  it("fetch refuses an origin the server does not serve", async () => {
    const oauth = await createMemoryAuthorizationServer({
      issuer: "http://localhost",
    });
    await rejection(
      () =>
        oauth.fetch("http://evil.test/oauth2/token", {
          method: "POST",
          body: new URLSearchParams({ grant_type: "client_credentials" }),
        }),
      Error,
      "http://evil.test is not an origin this authorization server serves",
    );
    await rejection(
      () => oauth.fetch("http://evil.test/.well-known/openid-configuration"),
      Error,
      "is not an origin this authorization server serves",
    );
  });

  it("issues a password-grant refresh token only with the refresh grant", async () => {
    for (const refreshToken of [true, false]) {
      const oauth = await createMemoryAuthorizationServer({
        issuer: "http://localhost",
        grants: { password: true, refreshToken },
        users: [{ user: { id: "u1", username: "alice" }, password: "pw" }],
        clients: [
          {
            client: {
              id: "app",
              grants: ["password", ...(refreshToken ? ["refresh_token"] : [])],
            },
            secret: "s",
          },
        ],
      });
      const response = await oauth.fetch("http://localhost/oauth2/token", {
        method: "POST",
        headers: { authorization: encodeBasicAuth("app", "s") },
        body: new URLSearchParams({
          grant_type: "password",
          username: "alice",
          password: "pw",
        }),
      });
      const body = (await response.json()) as { refresh_token?: string };
      expect(response.status).toBe(200);
      expect(typeof body.refresh_token === "string").toBe(refreshToken);
    }
  });

  it("authorize() drives the /authorize leg and yields a redeemable code", async () => {
    const oauth = await createMemoryAuthorizationServer({
      issuer: "http://localhost",
      users: [{ user: { id: "u1", username: "alice" }, password: "pw" }],
      clients: [
        {
          client: {
            id: "spa",
            grants: ["authorization_code", "refresh_token"],
            redirectUris: ["http://app/cb"],
          },
        },
      ],
    });

    const client = new DirectClient({
      authRequestStorage: new MemoryAuthRequestStorage(),
      refreshTokenStorage: new MemoryRefreshTokenStorage(),
      clientId: "spa",
      redirectUri: "http://app/cb",
      endpoints: {
        authorization: "http://localhost/oauth2/authorize",
        token: "http://localhost/oauth2/token",
      },
      idTokenKeys: { keys: [] },
      expectedIssuer: "http://localhost",
      fetch: oauth.fetch,
    });

    const begin = await client.login({ scope: "read" });
    const redirect = await oauth.authorize(begin.url);
    expect(redirect.status).toBe(302);
    const callbackUrl = redirect.headers.get("Location")!;
    expect(new URL(callbackUrl).searchParams.has("code")).toStrictEqual(true);

    const result = await client.handleAuthorizationCallback(
      new URL(callbackUrl).searchParams,
    );
    expect(result.tokens.accessToken.expose()).toBeTypeOf("string");
  });

  it("device authorization is drivable through fetch (default verificationUri)", async () => {
    const oauth = await createMemoryAuthorizationServer({
      issuer: "http://localhost",
      clients: [
        {
          client: {
            id: "device-client",
            grants: ["urn:ietf:params:oauth:grant-type:device_code"],
          },
        },
      ],
    });
    const res = await oauth.fetch(
      "http://localhost/oauth2/device_authorization",
      {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ client_id: "device-client" }),
      },
    );
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(typeof body.device_code).toBe("string");
    expect(body.verification_uri).toBe("http://localhost/device");
  });

  it("does not advertise the device authorization endpoint with the device grant disabled", async () => {
    const oauth = await createMemoryAuthorizationServer({
      issuer: "http://localhost",
      grants: { deviceCode: false },
    });

    const metadata = await (
      await oauth.server.handleMetadataRequest(
        new Request("http://localhost/.well-known/oauth-authorization-server"),
      )
    ).json();

    expect(metadata).not.toHaveProperty("device_authorization_endpoint");
  });

  it("advertises an explicitly configured device authorization endpoint with the device grant disabled", async () => {
    const oauth = await createMemoryAuthorizationServer({
      issuer: "http://localhost",
      grants: { deviceCode: false },
      endpoints: { deviceAuthorization: "http://localhost/custom/device" },
    });

    const metadata = await (
      await oauth.server.handleMetadataRequest(
        new Request("http://localhost/.well-known/oauth-authorization-server"),
      )
    ).json();

    expect(metadata.device_authorization_endpoint).toBe(
      "http://localhost/custom/device",
    );
  });

  it("advertises the default device authorization endpoint with the device grant enabled", async () => {
    const oauth = await createMemoryAuthorizationServer({
      issuer: "http://localhost",
    });

    const metadata = await (
      await oauth.server.handleMetadataRequest(
        new Request("http://localhost/.well-known/oauth-authorization-server"),
      )
    ).json();

    expect(metadata.device_authorization_endpoint).toBe(
      "http://localhost/oauth2/device_authorization",
    );
  });
});
