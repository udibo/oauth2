import { describe, expect, it, vi } from "vitest";

const createHonoServer = vi.hoisted(() =>
  vi.fn((options: unknown) => Promise.resolve(options)),
);
vi.mock("react-router-hono-server/node", () => ({ createHonoServer }));

describe("server entry listener", () => {
  it("binds the configured host, loopback by default", async () => {
    await import("./index.ts");
    expect(createHonoServer).toHaveBeenCalledWith(
      expect.objectContaining({ hostname: "127.0.0.1", port: 8000 }),
    );
  });
});
