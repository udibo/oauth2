// One consumer shared by Deno, Bun and both Workers compatibility modes.
import { Hono } from "hono";
import { generateDpopKey, createDpopProof } from "@udibo/oauth2/client";
import { MemoryDpopReplayStore } from "@udibo/oauth2/server";
import {
  ClientCredentialsGrant,
  generateSigningKey,
  signJwt,
} from "@udibo/oauth2/server/authorization";
import { JwksTokenReader } from "@udibo/oauth2/server/resource";
import { base64urlEncode } from "@udibo/oauth2/crypto";
import { HonoAuthorizationServer } from "@udibo/oauth2/hono/authorization-server";
import { HonoResourceServer } from "@udibo/oauth2/hono/resource-server";
import {
  MemoryPasskeyStore,
  MemoryPasskeyChallengeStore,
  PasskeyService,
} from "@udibo/oauth2/identity/passkeys";
import { pbkdf2Verifier } from "@udibo/oauth2/identity/migration";
import {
  createMemoryAuthorizationServer,
  MemoryUserService,
  TestPasskeyAuthenticator,
} from "@udibo/oauth2/testing";

const issuer = "https://issuer.example";
const origin = "https://api.example";
function check(value, name) {
  if (!value) throw new Error(name);
}

async function protectedApi() {
  const key = await generateSigningKey();
  const proofKey = await generateDpopKey();
  const { crv, kty, x, y } = proofKey.publicJwk;
  const canonical = new TextEncoder().encode(
    JSON.stringify({ crv, kty, x, y }),
  );
  const jkt = base64urlEncode(
    new Uint8Array(await crypto.subtle.digest("SHA-256", canonical)),
  );
  const iat = Math.floor(Date.now() / 1000);
  const accessToken = await signJwt(
    key,
    {
      iss: issuer,
      sub: "app",
      client_id: "app",
      aud: origin,
      iat,
      exp: iat + 600,
      jti: crypto.randomUUID(),
      cnf: { jkt },
    },
    { typ: "at+jwt" },
  );
  const tokenService = new JwksTokenReader({
    issuer,
    audience: origin,
    jwksUri: issuer + "/keys",
    fetch: async () => Response.json({ keys: [key.publicJwk] }),
    getClient: (claims) => ({ id: claims.client_id }),
    getUser: () => undefined,
  });
  const server = new HonoResourceServer({
    origin,
    services: { tokenService },
    dpop: { replayStore: new MemoryDpopReplayStore() },
  });
  const app = new Hono().get("/", server.protect(), (c) =>
    c.text(server.getContext(c).client.id),
  );
  const url = origin + "/";
  const headers = {
    Authorization: "DPoP " + accessToken,
    DPoP: await createDpopProof(proofKey, { url, method: "GET", accessToken }),
  };
  const response = await app.request(url, { headers });
  check(
    response.status === 200 && (await response.text()) === "app",
    "signed token and proof",
  );
  check((await app.request(url, { headers })).status === 401, "proof replay");
}

async function issueToken() {
  const secret = crypto.randomUUID();
  const { services } = await createMemoryAuthorizationServer({
    clients: [
      { client: { id: "app", grants: ["client_credentials"] }, secret },
    ],
  });
  const server = new HonoAuthorizationServer({
    issuer,
    tokenEndpoint: issuer + "/token",
    services,
    grants: { clientCredentials: new ClientCredentialsGrant() },
  });
  const app = new Hono().post("/token", server.tokenHandler());
  const response = await app.request(issuer + "/token", {
    method: "POST",
    headers: { Authorization: "Basic " + btoa("app:" + secret) },
    body: new URLSearchParams({ grant_type: "client_credentials" }),
  });
  check(
    response.status === 200 && (await response.json()).access_token,
    "client credentials",
  );
}

async function passkey() {
  const relyingParty = {
    id: "login.example.com",
    name: "Example",
    origins: ["https://login.example.com"],
  };
  const user = { id: "1", name: "ada", displayName: "Ada" };
  const device = new TestPasskeyAuthenticator({
    origin: relyingParty.origins[0],
  });
  const service = new PasskeyService({
    store: new MemoryPasskeyStore(),
    challenges: new MemoryPasskeyChallengeStore(),
  });
  const registration = await service.startRegistration({ user, relyingParty });
  const result = await service.finishRegistration({
    relyingParty,
    ceremonyId: registration.ceremonyId,
    userId: user.id,
    response: await device.register(registration.options),
    name: "key",
  });
  check(result.registered, "passkey registration");
  const login = await service.startAuthentication({ relyingParty });
  const auth = await service.finishAuthentication({
    relyingParty,
    ceremonyId: login.ceremonyId,
    response: await device.authenticate(login.options),
  });
  check(auth.valid, "passkey sign-in");
}

export async function probe() {
  check(
    new Request(issuer, { redirect: "error" }).redirect === "error",
    "redirect refusal",
  );
  await protectedApi();
  await issueToken();
  await passkey();
  const users = new MemoryUserService();
  await users.add({ id: "1", username: "ada" }, "correct");
  check(
    (await users.getAuthenticated("ada", "correct"))?.id === "1",
    "memory password",
  );
  check(!(await users.getAuthenticated("ada", "wrong")), "wrong password");
  const verifier = pbkdf2Verifier();
  const hash =
    "pbkdf2_sha256$10000$runtime-test$CA4p2EvtafkSf4zHv4BoePMVavnw6+tuIV2wt06binw=";
  check(await verifier.verify("password", hash), "legacy password");
  check(!(await verifier.verify("wrong", hash)), "wrong legacy password");
}
export default {
  async fetch() {
    await probe();
    return new Response("passed");
  },
};
