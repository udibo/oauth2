import { Hono } from "hono";
import { afterEach, describe, expect, it, vi } from "vitest";

import { testEnv } from "../test/env.ts";

async function sessionApp(env: Partial<typeof testEnv> = {}): Promise<Hono> {
  vi.resetModules();
  for (const [name, value] of Object.entries({ ...testEnv, ...env })) {
    vi.stubEnv(name, value);
  }
  const { readSession, startSession } = await import("./sessions.ts");
  const app = new Hono();
  app.post("/start", (c) => {
    startSession(c, "user-1");
    return c.body(null, 204);
  });
  app.get("/whoami", (c) => c.json({ userId: readSession(c)?.userId ?? null }));
  return app;
}

async function whoami(app: Hono, cookie: string): Promise<string | null> {
  const res = await app.request("/whoami", { headers: { cookie } });
  return (await res.json()).userId;
}

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllEnvs();
});

describe("issuer login session", () => {
  it("ends fourteen days after sign-in, on the server and in the cookie", async () => {
    const app = await sessionApp();
    const start = await app.request("/start", { method: "POST" });
    const setCookie = start.headers.get("set-cookie")!;
    expect(setCookie).toMatch(/^idp_session=[^;]+;/);
    expect(setCookie).toContain(`Max-Age=${14 * 24 * 60 * 60}`);
    const cookie = setCookie.split(";")[0]!;
    expect(await whoami(app, cookie)).toBe("user-1");

    vi.useFakeTimers({
      now: Date.now() + 14 * 24 * 60 * 60 * 1000 + 1000,
      toFake: ["Date"],
    });
    expect(await whoami(app, cookie)).toBeNull();
  });

  it("uses a __Host- prefixed Secure cookie when served over https", async () => {
    const app = await sessionApp({ ORIGIN: "https://app.example.com" });
    const start = await app.request("/start", { method: "POST" });
    const setCookie = start.headers.get("set-cookie")!;
    expect(setCookie).toMatch(/^__Host-idp_session=[^;]+;/);
    expect(setCookie).toContain("Secure");
    expect(setCookie).toContain("Path=/");
    expect(setCookie).not.toContain("Domain=");
    const cookie = setCookie.split(";")[0]!;
    expect(await whoami(app, cookie)).toBe("user-1");
    expect(await whoami(app, cookie.replace("__Host-", ""))).toBeNull();
  });
});
