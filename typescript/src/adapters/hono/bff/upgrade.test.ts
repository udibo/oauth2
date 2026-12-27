import { readFileSync } from "node:fs";
import { Hono } from "hono";
import { expect, it } from "vitest";
import { EncryptedCookieAuthRequestStorage } from "./auth-request-store.ts";
import {
  EncryptedCookieSessionStore,
  storedSessionData,
} from "./session-store.ts";

// Written by npm @udibo/oauth2 0.130.1 with an extra field on each record.
// A rolling deployment can send the rewritten cookie back to the other version.
const fixture = JSON.parse(
  readFileSync(new URL("./cookies-0.130.1.test.json", import.meta.url), "utf8"),
) as {
  secret: string;
  now: number;
  session: string;
  cookie: string;
};
const options = {
  secret: fixture.secret,
  clock: { now: () => fixture.now + 1000 },
};

it("retains unfamiliar session fields while renewing a 0.130.1 cookie", async () => {
  const store = new EncryptedCookieSessionStore(options);
  const before = await store.read(fixture.session);
  if (!before) throw new Error("Expected a session");
  const updatedAt = options.clock.now();
  const renewed = await store.update(fixture.session, {
    ...before,
    updatedAtMs: updatedAt,
  });
  const after = await store.read(renewed);
  expect(after && storedSessionData(after)).toMatchObject({
    updatedAt,
    refreshToken: "rt",
    tokens: { accessToken: "at" },
    user: { sub: "u1" },
    future: "next",
  });
});

it("retains a 0.130.1 sign-in when another tab starts one", async () => {
  const storage = new EncryptedCookieAuthRequestStorage(options);
  const app = new Hono();
  app.get("/", async (c) => {
    const requests = storage.forRequest(c);
    const pending = await requests.get("start");
    if (!pending) return c.notFound();
    await requests.set("second", { ...pending, returnTo: "/second" });
    return c.body(null, 204);
  });
  app.get("/finish", async (c) => {
    const pending = await storage.forRequest(c).take("start");
    return c.json(
      pending && { ...pending, codeVerifier: pending.codeVerifier.expose() },
    );
  });
  const response = await app.request("/", {
    headers: { cookie: fixture.cookie },
  });
  expect(response.status).toBe(204);
  const cookie = response.headers.get("set-cookie")?.split(";")[0];
  if (!cookie) throw new Error("Expected a rewritten sign-in cookie");
  const finish = await app.request("/finish", { headers: { cookie } });
  expect(await finish.json()).toMatchObject({
    future: "next",
    codeVerifier: "a".repeat(43),
    returnTo: "/home",
  });
});
