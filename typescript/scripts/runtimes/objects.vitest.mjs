import { expect, it, vi } from "vitest";
import { setTimeout as delay } from "node:timers/promises";
import {
  DirectClient,
  restoreAuthRequestRecord,
  Secret,
} from "@udibo/oauth2/client";
import { Hono } from "hono";
import { sha256Hash } from "@udibo/oauth2/crypto";
import { InvalidGrantError } from "@udibo/oauth2/server";
import { restoreSessionData } from "@udibo/oauth2/hono/bff";
import { runSessionStoreContractTests } from "@udibo/oauth2/hono/bff/testing";
import {
  DurableSessions,
  SessionClient,
  SingleUseRequests,
} from "./sessions.mjs";

function request(name, options, test = "") {
  return fetch(process.env.TEST_URL, {
    ...options,
    headers: { name, test, authorization: process.env.TEST_KEY },
  });
}
const namespace = {
  getByName: (name) => ({ fetch: (_, options) => request(name, options) }),
};
const make = (ms) => new DurableSessions(namespace, ms);
runSessionStoreContractTests({
  makeStore: () => make(),
  makeBoundedStore: make,
});

function sample(token = "old", createdAt = Date.now()) {
  return restoreSessionData({
    tokens: { accessToken: "access", tokenType: "Bearer" },
    refreshToken: token,
    createdAt,
    updatedAt: Date.now(),
  });
}
const client = new SessionClient({
  issuer: "https://issuer.example",
  clientId: "web-app",
  redirectUri: "https://app.example/auth/callback",
});
const inspect = async (key, test) =>
  (await request(await sha256Hash("session:" + key), {}, test)).json();

it("sets the alarm from session creation even when storage happens later", async () => {
  const createdAt = Date.now() - 5000;
  const key = await make(60000).create(sample("old", createdAt));
  expect(await inspect(key, "alarm")).toBe(createdAt + 60000);
});

it("uses a digest for the session and lock object name", async () => {
  const getByName = vi.fn(namespace.getByName);
  const store = new DurableSessions({ getByName });
  const key = await store.create(sample());
  await store.withRefreshLock(key, () => store.read(key));
  const digest = await sha256Hash("session:" + key);
  for (const [name] of getByName.mock.calls) expect(name).toBe(digest);
});

it("claims one pending state when two callbacks present the same cookie", async () => {
  const factory = new SingleUseRequests(namespace, {
    secret: crypto.randomUUID(),
    keyContext: "test",
    cookie: { secure: false },
  });
  const state = crypto.randomUUID();
  const app = new Hono();
  app.get("/start", async (c) => {
    await factory.forRequest(c).set(
      state,
      restoreAuthRequestRecord({
        createdAt: Date.now(),
        codeVerifier: "test-verifier",
      }),
    );
    return c.text("ok");
  });
  app.get("/return", async (c) =>
    c.json(!!(await factory.forRequest(c).take(state))),
  );
  const cookie = (await app.request("/start")).headers
    .get("set-cookie")
    .split(";")[0];
  const attempt = async () =>
    (await app.request("/return", { headers: { cookie } })).json();
  expect(
    (await Promise.all([attempt(), attempt()])).filter(Boolean),
  ).toHaveLength(1);
});

it("two clients racing to spend the same token reach the provider once", async () => {
  const provider = vi
    .spyOn(DirectClient.prototype, "exchangeRefreshToken")
    .mockResolvedValue(sample("new"));
  try {
    const key = await make().create(sample());
    const attempt = async (store) =>
      store.withRefreshLock(key, async (lease) => {
        const current = await store.read(key);
        if (current.refreshToken.expose() !== "old") return false;
        await lease.update(
          await client.exchangeRefreshToken(current.refreshToken),
        );
        return true;
      });
    expect(
      (await Promise.all([attempt(make()), attempt(make())])).filter(Boolean),
    ).toHaveLength(1);
    expect(provider).toHaveBeenCalledTimes(1);
    expect((await make().read(key)).refreshToken.expose()).toBe("new");
  } finally {
    provider.mockRestore();
  }
});

it("loses a provider response before save and never presents the old token again", async () => {
  const provider = vi
    .spyOn(DirectClient.prototype, "exchangeRefreshToken")
    .mockResolvedValue(sample("new"));
  try {
    const key = await make().create(sample());
    await make().withRefreshLock(key, async (lease) => {
      const result = await client.exchangeRefreshToken(new Secret("old"));
      // The owner disappeared without saving or releasing. Advance only its deadline.
      await inspect(key, "expire");
      const peer = make();
      expect(await peer.read(key)).toBeNull();
      expect(await inspect(key, "exists")).toBe(false);
      await expect(
        peer.withRefreshLock(key, () =>
          client.exchangeRefreshToken(new Secret("old")),
        ),
      ).rejects.toBeInstanceOf(InvalidGrantError);
      await expect(lease.update(result)).rejects.toBeInstanceOf(
        InvalidGrantError,
      );
    });
    expect(provider).toHaveBeenCalledTimes(1);
    expect(await make().read(key)).toBeNull();
  } finally {
    provider.mockRestore();
  }
});

it("does not invoke a callback without a live lock", async () => {
  const key = await make().create(sample());
  await make().destroy(key);
  const callback = vi.fn(async () => true);
  await expect(make().withRefreshLock(key, callback)).rejects.toBeInstanceOf(
    InvalidGrantError,
  );
  expect(callback).not.toHaveBeenCalled();
});

it("refuses to put the spent token back if the provider did not rotate", async () => {
  const provider = vi
    .spyOn(DirectClient.prototype, "exchangeRefreshToken")
    .mockResolvedValue(sample());
  try {
    const key = await make().create(sample());
    await expect(
      make().withRefreshLock(key, async (lease) => {
        await lease.update(
          await client.exchangeRefreshToken(new Secret("old")),
        );
      }),
    ).rejects.toBeInstanceOf(InvalidGrantError);
    expect(await make().read(key)).toBeNull();
  } finally {
    provider.mockRestore();
  }
});

it("rejects unfenced resurrection", async () => {
  const store = make();
  const key = await store.create(sample());
  await store.destroy(key);
  await expect(store.update(key, sample())).rejects.toBeInstanceOf(
    InvalidGrantError,
  );
});

it("an actual alarm deletes the underlying row without a read", async () => {
  const key = await make(1000).create(sample());
  expect(await inspect(key, "exists")).toBe(true);
  await delay(1100);
  await expect
    .poll(() => inspect(key, "exists"), { timeout: 10000 })
    .toBe(false);
}, 15000);
