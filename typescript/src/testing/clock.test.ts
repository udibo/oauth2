import { describe, expect, it } from "vitest";
import { ManualClock } from "./clock.ts";
import { createMemoryAuthorizationServer } from "./server.ts";

const START = Date.UTC(2030, 0, 1);

describe("ManualClock", () => {
  it("stands still until advanced", () => {
    const clock = new ManualClock(START);
    expect(clock.now()).toBe(START);
    clock.advance(1_500);
    expect(clock.now()).toBe(START + 1_500);
  });

  it("can be set backwards", () => {
    const clock = new ManualClock(START);
    clock.set(START - 60_000);
    expect(clock.now()).toBe(START - 60_000);
  });

  it("refuses a negative advance or an invalid time", () => {
    const clock = new ManualClock(START);
    expect(() => clock.advance(-1)).toThrow(RangeError);
    expect(() => clock.advance(Number.NaN)).toThrow(RangeError);
    expect(() => clock.set(Number.NaN)).toThrow(RangeError);
    expect(() => clock.set(new Date(START) as never)).toThrow(RangeError);
    expect(() => new ManualClock(Number.POSITIVE_INFINITY)).toThrow(RangeError);
  });
});

describe("createMemoryAuthorizationServer with a clock", () => {
  async function issue(clock: ManualClock): Promise<{
    introspect: () => Promise<unknown>;
    expiresIn: unknown;
  }> {
    const oauth = await createMemoryAuthorizationServer({ clock });
    await oauth.addClient(
      { id: "api", grants: ["client_credentials"] },
      "secret",
    );
    const basic = `Basic ${btoa("api:secret")}`;
    const tokenResponse = await oauth.fetch("http://localhost/oauth2/token", {
      method: "POST",
      headers: {
        authorization: basic,
        "content-type": "application/x-www-form-urlencoded",
      },
      body: "grant_type=client_credentials",
    });
    const token = (await tokenResponse.json()) as {
      access_token: string;
      expires_in: unknown;
    };
    return {
      expiresIn: token.expires_in,
      introspect: async () => {
        const response = await oauth.fetch(
          "http://localhost/oauth2/introspect",
          {
            method: "POST",
            headers: {
              authorization: basic,
              "content-type": "application/x-www-form-urlencoded",
            },
            body: new URLSearchParams({ token: token.access_token }),
          },
        );
        return ((await response.json()) as { active: unknown }).active;
      },
    };
  }

  it("expires tokens on the injected clock, not the wall clock", async () => {
    const clock = new ManualClock(START);
    const { expiresIn, introspect } = await issue(clock);
    expect(expiresIn).toBe(3600);

    clock.advance(3_599_000);
    expect(await introspect()).toBe(true);

    clock.advance(1_001);
    expect(await introspect()).toBe(false);
  });
});
