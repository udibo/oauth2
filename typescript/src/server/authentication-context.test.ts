import { assert, describe, expect, it } from "vitest";
import type { AuthenticationContext } from "../models/authentication.ts";
import { Scope } from "../models/scope.ts";
import { systemClock } from "../utils/clock.ts";
import {
  testVerifier,
  testChallenge,
  basicAuthHeader,
  MemoryAuthorizationCodeService,
  MemoryClientService,
  MemoryTokenStore,
  MemoryUserService,
  type TestClient,
  type TestUser,
  tokenRequest,
} from "../testing/_test_fixtures.ts";
import { AuthorizationServer } from "./authorization-server.ts";
import { AuthorizationCodeGrant } from "./grants/authorization-code.ts";
import { generateToken } from "./grants/grant.ts";
import { RefreshTokenGrant } from "./grants/refresh-token.ts";
import {
  generateSigningKey,
  jwtTokenGenerator,
  StaticSigningKeyProvider,
  verifyJwt,
} from "./signing-keys.ts";
import { defaultTokenPolicy } from "./services/token.ts";

const tokenPolicy = defaultTokenPolicy<{
  client: TestClient;
  user: TestUser;
}>();

describe("authentication event propagation", () => {
  for (const recorded of ["verified", "unknown", "legacy"]) {
    it(`keeps ${recorded} context on code, token views and refresh descendants`, async () => {
      const user: TestUser = { id: "context-user", username: "person" };
      const client: TestClient = {
        id: "context-client",
        grants: ["authorization_code", "refresh_token"],
        redirectUris: ["https://app.example/callback"],
      };
      const userService = new MemoryUserService();
      const clientService = new MemoryClientService({ userService });
      const key = await generateSigningKey();
      const tokenGenerator = jwtTokenGenerator<{
        client: TestClient;
        user: TestUser;
      }>({
        signingKeys: new StaticSigningKeyProvider([key]),
        issuer: "https://auth.example",
        userClaims: (_user, _scope, _client, event) => ({ ...event }),
      });
      const authorizationCodeService = new MemoryAuthorizationCodeService({
        clientService,
        userService,
      });
      const tokenService = new MemoryTokenStore<{
        client: TestClient;
        user: TestUser;
      }>({
        clientService,
        userService,
        authorizationCodeService,
      });
      await userService.add(user, "password");
      await clientService.add(client, "secret", user.id);
      const services = {
        userService,
        clientService,
        tokenService,
        tokenPolicy,
        tokenGenerator,
        authorizationCodeService,
      };
      const claims = (
        _user: TestUser,
        _scope?: Scope | null,
        event?: AuthenticationContext,
      ): Record<string, unknown> => ({ ...event });
      const server = new AuthorizationServer<{
        client: TestClient;
        user: TestUser;
      }>({
        resolve: () => ({ services, issuer: "https://auth.example" }),
        grants: {
          authorizationCode: new AuthorizationCodeGrant<{
            client: TestClient;
            user: TestUser;
          }>({
            requirePKCE: false,
          }),
          refreshToken: new RefreshTokenGrant<{
            client: TestClient;
            user: TestUser;
          }>(),
        },
        signingKeys: new StaticSigningKeyProvider([key]),
        userClaims: claims,
        introspectionClaims: (token) => ({ ...token.authenticationContext }),
      });
      const event:
        | { auth_time?: number; acr?: string; amr?: string[] }
        | undefined =
        recorded === "verified"
          ? { auth_time: 1000, acr: "single", amr: ["pwd"] }
          : recorded === "unknown"
            ? {}
            : undefined;
      const expected = structuredClone(event);
      const expectedClaims = {
        auth_time: expected?.auth_time,
        acr: expected?.acr,
        amr: expected?.amr,
      };
      const authorize = await server.handleAuthorizeRequest(
        new Request(
          `https://auth.example/authorize?client_id=context-client&response_type=code&redirect_uri=https%3A%2F%2Fapp.example%2Fcallback&scope=openid&state=state&code_challenge=${testChallenge}`,
        ),
        () => Promise.resolve({ user, authenticationContext: event }),
      );
      expect(authorize.status).toStrictEqual(302);
      const code = new URL(authorize.headers.get("location")!).searchParams.get(
        "code",
      );
      assert.exists(code);
      if (event) {
        event.auth_time = 2000;
        event.acr = "mfa";
        if (event.amr) event.amr.push("otp", "mfa");
        else event.amr = ["pwd", "otp", "mfa"];
      }
      const exchange = await server.handleTokenRequest(
        tokenRequest(
          {
            grant_type: "authorization_code",
            code_verifier: testVerifier,
            code,
            redirect_uri: "https://app.example/callback",
          },
          basicAuthHeader(client.id, "secret"),
        ),
      );
      expect(exchange.status).toStrictEqual(200);
      let credential = await exchange.json();
      for (let generation = 0; generation < 3; generation++) {
        const id = await verifyJwt(credential.id_token, key.publicJwk);
        assert.exists(id);
        expect({
          auth_time: id.auth_time,
          acr: id.acr,
          amr: id.amr,
        }).toStrictEqual(expectedClaims);
        const access = await verifyJwt(credential.access_token, key.publicJwk);
        assert.exists(access);
        expect({
          auth_time: access.auth_time,
          acr: access.acr,
          amr: access.amr,
        }).toStrictEqual(expectedClaims);
        const info = await server.handleUserInfoRequest(
          new Request("https://auth.example/userinfo", {
            headers: { authorization: `Bearer ${credential.access_token}` },
          }),
        );
        expect(info.status).toStrictEqual(200);
        expect(await info.json()).toStrictEqual({ sub: user.id, ...expected });
        const introspection = await server.handleIntrospectionRequest(
          tokenRequest(
            { token: credential.access_token },
            basicAuthHeader(client.id, "secret"),
          ),
        );
        const inspected = await introspection.json();
        expect({
          auth_time: inspected.auth_time,
          acr: inspected.acr,
          amr: inspected.amr,
        }).toStrictEqual(expectedClaims);
        const stored = await tokenService.getToken(credential.access_token);
        expect(stored?.authenticationContext).toStrictEqual(expected);
        const refresh = await server.handleTokenRequest(
          tokenRequest(
            {
              grant_type: "refresh_token",
              refresh_token: credential.refresh_token,
            },
            basicAuthHeader(client.id, "secret"),
          ),
        );
        expect(refresh.status).toStrictEqual(200);
        credential = await refresh.json();
      }
    });
  }

  it("does not attach a user event to a token without a user", async () => {
    const key = await generateSigningKey();
    let userClaimsCalled = false;
    const tokenGenerator = jwtTokenGenerator<{
      client: TestClient;
      user: TestUser;
    }>({
      signingKeys: new StaticSigningKeyProvider([key]),
      issuer: "https://auth.example",
      userClaims: (_user, _scope, _client, event) => {
        userClaimsCalled = true;
        return { ...event };
      },
    });
    const token = await generateToken(
      { allowRefreshToken: true, clock: systemClock },
      { tokenPolicy, tokenGenerator },
      {
        client: { id: "machine" },
        scope: new Scope("read"),
        authenticationContext: {
          auth_time: 1000,
          acr: "mfa",
          amr: ["pwd", "otp", "mfa"],
        },
      },
    );
    expect(token.authenticationContext).toStrictEqual(undefined);
    const claims = await verifyJwt(token.accessToken.expose(), key.publicJwk);
    assert.exists(claims);
    expect(claims.sub).toStrictEqual("machine");
    for (const name of ["auth_time", "acr", "amr"]) {
      expect(Object.hasOwn(claims, name)).toStrictEqual(false);
    }
    expect(userClaimsCalled).toStrictEqual(false);
  });

  it("exposes raw authentication controls to application policy without converting malformed values", () => {
    const userService = new MemoryUserService();
    const clientService = new MemoryClientService({ userService });
    const tokenService = new MemoryTokenStore({ clientService, userService });
    const server = new AuthorizationServer<{
      client: TestClient;
      user: TestUser;
    }>({
      resolve: () => ({ services: { clientService, tokenService } }),
      grants: {},
    });
    const parsed = server.parseAuthorizeParameters(
      new Request(
        `https://auth.example/authorize?acr_values=single+mfa&max_age=0&prompt=login&code_challenge=${testChallenge}`,
      ),
    );
    expect(parsed.acrValues).toStrictEqual("single mfa");
    expect(parsed.maxAge).toStrictEqual("0");
    expect(parsed.prompt).toStrictEqual("login");
    expect(
      server.parseAuthorizeParameters(
        new Request(
          `https://auth.example/authorize?max_age=garbage&code_challenge=${testChallenge}`,
        ),
      ).maxAge,
    ).toStrictEqual("garbage");
  });
});
