import type { AddressInfo } from "node:net";

import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { type RunningServer, startServer } from "./serve.ts";

describe("startServer", () => {
  let running: RunningServer;

  beforeAll(async () => {
    running = await startServer(0);
  });

  afterAll(async () => {
    await running.close();
  });

  it("listens on the loopback interface by default", () => {
    expect((running.server.address() as AddressInfo).address).toBe("127.0.0.1");
  });

  it("serves the app on the port the operating system picked", async () => {
    expect(new URL(running.url).port).not.toBe("0");
    const res = await fetch(`${running.url}/api/public`);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({
      message: "Public endpoint — no token required.",
    });
  });
});
