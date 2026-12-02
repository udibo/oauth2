import { describe, expect, it } from "vitest";

import { parseConfig } from "./config.ts";

describe("parseConfig", () => {
  it("runs locally with no variables set", () => {
    expect(parseConfig({})).toEqual({
      origin: "http://localhost:8000",
      port: 8000,
      host: "127.0.0.1",
      demoAccount: true,
      secureCookies: false,
      clientSecret: "dev-only-secret",
    });
  });

  it("listens on loopback unless HOST names another interface", () => {
    expect(parseConfig({}).host).toBe("127.0.0.1");
    expect(
      parseConfig({ HOST: "0.0.0.0", OAUTH2_CLIENT_SECRET: "from-the-vault" })
        .host,
    ).toBe("0.0.0.0");
  });

  it.each(["127.0.0.1", "localhost", "::1", "[::1]"])(
    "seeds the demo account when HOST is the loopback %s",
    (host) => {
      expect(parseConfig({ HOST: host }).demoAccount).toBe(true);
    },
  );

  it.each(["0.0.0.0", "::", "192.168.1.20"])(
    "does not seed the demo account when HOST is %s",
    (host) => {
      const config = parseConfig({
        HOST: host,
        OAUTH2_CLIENT_SECRET: "from-the-vault",
      });
      expect(config.demoAccount).toBe(false);
    },
  );

  it("refuses the public fallback secret when HOST is not loopback", () => {
    expect(() => parseConfig({ HOST: "0.0.0.0" })).toThrow(
      /OAUTH2_CLIENT_SECRET: must be set/,
    );
  });

  it.each([
    "http://localhost:8000",
    "http://127.0.0.1:8000",
    "http://[::1]:8000",
  ])("seeds the demo account for the loopback origin %s", (origin) => {
    expect(parseConfig({ ORIGIN: origin }).demoAccount).toBe(true);
  });

  it.each([
    ["https://app.example.com", {}],
    ["http://localhost.example.com", {}],
    ["https://localhost:8000", {}],
    ["http://localhost:8000", { APP_ENV: "production" }],
  ])(
    "does not seed the demo account for %s %o",
    (origin, extra: NodeJS.ProcessEnv) => {
      const config = parseConfig({
        ORIGIN: origin,
        OAUTH2_CLIENT_SECRET: "from-the-vault",
        ...extra,
      });
      expect(config.demoAccount).toBe(false);
    },
  );

  it("refuses the public fallback secret for an origin other than loopback", () => {
    expect(() => parseConfig({ ORIGIN: "https://app.example.com" })).toThrow(
      /OAUTH2_CLIENT_SECRET: must be set/,
    );
  });

  it("derives Secure cookies from an https origin and drops any path", () => {
    const config = parseConfig({
      ORIGIN: "https://app.example.com/ignored",
      OAUTH2_CLIENT_SECRET: "from-the-vault",
    });
    expect(config.origin).toBe("https://app.example.com");
    expect(config.secureCookies).toBe(true);
  });

  it("uses the secret and port it is given", () => {
    const config = parseConfig({
      OAUTH2_CLIENT_SECRET: "from-the-vault",
      PORT: "3100",
    });
    expect(config.clientSecret).toBe("from-the-vault");
    expect(config.port).toBe(3100);
  });

  it("refuses to start in production without a client secret", () => {
    expect(() => parseConfig({ APP_ENV: "production" })).toThrow(
      /OAUTH2_CLIENT_SECRET: must be set/,
    );
  });

  it("starts in production with a client secret", () => {
    const config = parseConfig({
      APP_ENV: "production",
      OAUTH2_CLIENT_SECRET: "from-the-vault",
    });
    expect(config.demoAccount).toBe(false);
  });

  it("lists every invalid variable in one error", () => {
    expect(() =>
      parseConfig({ ORIGIN: "not a url", PORT: "99999", APP_ENV: "staging" }),
    ).toThrow(/ORIGIN[\s\S]*PORT[\s\S]*APP_ENV/);
  });
});
