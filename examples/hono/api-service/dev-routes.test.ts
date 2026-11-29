import { afterEach, describe, expect, it, vi } from "vitest";

async function loadApp(env: Record<string, string>) {
  vi.resetModules();
  for (const [name, value] of Object.entries(env)) vi.stubEnv(name, value);
  return (await import("./main.ts")).default;
}

afterEach(() => {
  vi.unstubAllEnvs();
});

describe("/dev routes", () => {
  it("are not mounted without DEV_ROUTES=1", async () => {
    const app = await loadApp({ DEV_ROUTES: "" });
    const token = await app.request("/dev/token", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ grant_type: "client_credentials" }),
    });
    expect(token.status).toBe(404);
    expect((await app.request("/dev/callback")).status).toBe(404);
    expect((await app.request("/api/public")).status).toBe(200);
  });

  it("are mounted with DEV_ROUTES=1 on loopback", async () => {
    const app = await loadApp({ DEV_ROUTES: "1" });
    expect((await app.request("/dev/callback")).status).toBe(200);
  });
});
