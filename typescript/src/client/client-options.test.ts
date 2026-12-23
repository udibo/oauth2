import { describe, expect, it } from "vitest";
import { rejection, thrown } from "../_test_assert.ts";
import { ServerError, TemporarilyUnavailableError } from "../errors.ts";
import { DirectClient, PrivateNetworkRefusedError } from "./direct-client.ts";
import { isPrivateNetworkHost } from "./_network.ts";
import {
  MemoryAuthRequestStorage,
  MemoryRefreshTokenStorage,
  MemoryTokenStorage,
} from "./storage.ts";

const TOKEN_URL = "https://auth.example/token";
const REVOKE_URL = "https://auth.example/revoke";
const INTROSPECT_URL = "https://auth.example/introspect";
const DEVICE_URL = "https://auth.example/device_authorization";

function recordingFetch(answer: () => Response = () => Response.json({})) {
  const sent: Request[] = [];
  const fetch = (input: RequestInfo | URL, init?: RequestInit) => {
    sent.push(new Request(input, init));
    return Promise.resolve(answer());
  };
  return { sent, fetch: fetch as typeof globalThis.fetch };
}

const tokenAnswer = () =>
  Response.json({ access_token: "at", token_type: "Bearer", expires_in: 60 });

describe("expectedIssuer", () => {
  it("refuses an empty expected issuer", () => {
    expect(
      () =>
        new DirectClient({
          clientId: "app",
          endpoints: { token: TOKEN_URL },
          idTokenKeys: { keys: [] },
          expectedIssuer: "",
        }),
    ).toThrow(
      new TypeError("expectedIssuer must be a non-empty issuer identifier"),
    );
  });
});

describe("tokenEndpointAuthMethod", () => {
  it("sends client_secret_post credentials in the body to every endpoint", async () => {
    const { sent, fetch } = recordingFetch(tokenAnswer);
    const client = new DirectClient({
      clientId: "app",
      clientSecret: "s3cret",
      tokenEndpointAuthMethod: "client_secret_post",
      endpoints: {
        token: TOKEN_URL,
        revocation: REVOKE_URL,
        introspection: INTROSPECT_URL,
        deviceAuthorization: DEVICE_URL,
      },
      idTokenKeys: { keys: [] },
      expectedIssuer: "https://auth.example.com",
      fetch,
      tokenStorage: new MemoryTokenStorage(),
      refreshTokenStorage: new MemoryRefreshTokenStorage(),
    });
    await client.getClientCredentialsToken();
    await client.revoke("at");
    await client.introspect("at").catch(() => {});
    await client.startDeviceAuthorization().catch(() => {});
    expect(sent.map((request) => request.url)).toStrictEqual([
      TOKEN_URL,
      REVOKE_URL,
      INTROSPECT_URL,
      DEVICE_URL,
    ]);
    for (const request of sent) {
      expect(request.headers.get("authorization")).toBeNull();
      const body = new URLSearchParams(await request.text());
      expect(body.get("client_id")).toBe("app");
      expect(body.get("client_secret")).toBe("s3cret");
    }
  });

  it("keeps HTTP Basic as the default", async () => {
    const { sent, fetch } = recordingFetch(tokenAnswer);
    const client = new DirectClient({
      clientId: "app",
      clientSecret: "s3cret",
      endpoints: { token: TOKEN_URL },
      fetch,
      tokenStorage: new MemoryTokenStorage(),
    });
    await client.getClientCredentialsToken();
    expect(sent[0]!.headers.get("authorization")).toMatch(/^Basic /);
    expect(
      new URLSearchParams(await sent[0]!.text()).has("client_secret"),
    ).toBe(false);
  });

  it("is refused for a public client and for an unknown method", () => {
    expect(
      thrown(
        () =>
          new DirectClient({
            clientId: "app",
            tokenEndpointAuthMethod: "client_secret_post",
            endpoints: { token: TOKEN_URL },
          }),
      ).message,
    ).toContain("needs a `clientSecret`");
    expect(
      thrown(
        () =>
          new DirectClient({
            clientId: "app",
            clientSecret: "s3cret",
            tokenEndpointAuthMethod: "private_key_jwt" as "client_secret_post",
            endpoints: { token: TOKEN_URL },
          }),
      ),
    ).toBeInstanceOf(TypeError);
  });
});

describe("timeoutMs", () => {
  it("fails a request to the authorization server that passes it", async () => {
    const fetch = ((_input: RequestInfo | URL, init?: RequestInit) =>
      new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () =>
          reject(init.signal!.reason),
        );
      })) as typeof globalThis.fetch;
    const client = new DirectClient({
      clientId: "app",
      clientSecret: "s3cret",
      endpoints: { token: TOKEN_URL },
      fetch,
      timeoutMs: 20,
      tokenStorage: new MemoryTokenStorage(),
    });
    const error = await rejection(client.getClientCredentialsToken());
    expect(error).toBeInstanceOf(TemporarilyUnavailableError);
  });

  it("puts a deadline on fetch() resource requests", async () => {
    const fetch = ((_input: RequestInfo | URL, init?: RequestInit) =>
      new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () =>
          reject(init.signal!.reason),
        );
      })) as typeof globalThis.fetch;
    const client = new DirectClient({
      clientId: "app",
      endpoints: { token: TOKEN_URL },
      fetch,
      timeoutMs: 20,
      tokenStorage: new MemoryTokenStorage(),
    });
    const error = await rejection(client.fetch("https://api.example/things"));
    expect(error.name).toBe("TimeoutError");
  });

  it("must be a positive number", () => {
    for (const timeoutMs of [0, -1, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(
        thrown(() => new DirectClient({ clientId: "app", timeoutMs })),
      ).toBeInstanceOf(TypeError);
    }
  });
});

describe("allowPrivateNetwork: false", () => {
  it("refuses a private issuer before sending anything", async () => {
    const { sent, fetch } = recordingFetch();
    const client = new DirectClient({
      clientId: "app",
      issuer: "http://127.0.0.1:9000",
      redirectUri: "https://rp.example/callback",
      allowPrivateNetwork: false,
      fetch,
      authRequestStorage: new MemoryAuthRequestStorage(),
    });
    const error = await rejection(client.login());
    expect(error.message).toContain("private network");
    expect(sent).toHaveLength(0);
  });

  it("refuses a private configured endpoint and fetch() target", async () => {
    const { sent, fetch } = recordingFetch(tokenAnswer);
    const client = new DirectClient({
      clientId: "app",
      clientSecret: "s3cret",
      endpoints: { token: "https://10.0.0.5/token" },
      allowPrivateNetwork: false,
      fetch,
      tokenStorage: new MemoryTokenStorage(),
    });
    expect(
      (await rejection(client.getClientCredentialsToken())).message,
    ).toContain("private network");
    expect(
      (await rejection(client.fetch("http://localhost:8080/things"))).message,
    ).toContain("private network");
    expect(sent).toHaveLength(0);
  });

  it("refuses with a PrivateNetworkRefusedError, also for a URL whose host it cannot read", async () => {
    const { sent, fetch } = recordingFetch();
    const client = new DirectClient({
      clientId: "app",
      endpoints: { token: TOKEN_URL, userInfo: "https://[fd00::1]/userinfo" },
      allowPrivateNetwork: false,
      fetch,
      tokenStorage: new MemoryTokenStorage(),
    });
    expect(await rejection(client.fetch("/things"))).toBeInstanceOf(
      PrivateNetworkRefusedError,
    );
    expect(await rejection(client.getUserInfo())).toBeInstanceOf(
      PrivateNetworkRefusedError,
    );
    expect(sent).toHaveLength(0);
  });

  it("refuses a discovery redirect instead of following it", async () => {
    const seen: (RequestRedirect | undefined)[] = [];
    const fetch = ((_input: RequestInfo | URL, init?: RequestInit) => {
      seen.push(init?.redirect);
      return Promise.resolve(
        new Response(null, {
          status: 302,
          headers: { Location: "http://169.254.169.254/latest" },
        }),
      );
    }) as typeof globalThis.fetch;
    const client = new DirectClient({
      clientId: "app",
      issuer: "https://auth.example",
      allowPrivateNetwork: false,
      fetch,
    });
    await rejection(client.discover());
    expect(seen.length).toBeGreaterThan(0);
    expect(seen.every((redirect) => redirect === "manual")).toBe(true);
  });

  it("refuses a redirect from the token endpoint, as it always does", async () => {
    const fetch = (() =>
      Promise.resolve(
        new Response(null, {
          status: 307,
          headers: { Location: "http://10.0.0.1/token" },
        }),
      )) as typeof globalThis.fetch;
    const client = new DirectClient({
      clientId: "app",
      clientSecret: "s3cret",
      endpoints: { token: TOKEN_URL },
      allowPrivateNetwork: false,
      fetch,
      tokenStorage: new MemoryTokenStorage(),
    });
    expect(await rejection(client.getClientCredentialsToken())).toBeInstanceOf(
      ServerError,
    );
  });

  it("hands fetch() redirects back unfollowed", async () => {
    const seen: (RequestRedirect | undefined)[] = [];
    const fetch = ((_input: RequestInfo | URL, init?: RequestInit) => {
      seen.push(init?.redirect);
      return Promise.resolve(new Response(null, { status: 204 }));
    }) as typeof globalThis.fetch;
    const client = new DirectClient({
      clientId: "app",
      endpoints: { token: TOKEN_URL },
      allowPrivateNetwork: false,
      fetch,
      tokenStorage: new MemoryTokenStorage(),
    });
    await client.fetch("https://api.example/things", { redirect: "follow" });
    expect(seen).toStrictEqual(["manual"]);
  });

  it("sends to a public host", async () => {
    const { sent, fetch } = recordingFetch();
    const client = new DirectClient({
      clientId: "app",
      endpoints: { token: TOKEN_URL },
      allowPrivateNetwork: false,
      fetch,
      tokenStorage: new MemoryTokenStorage(),
    });
    await client.fetch("https://api.example/things");
    expect(sent).toHaveLength(1);
  });
});

describe("discovery redirects", () => {
  const metadata = {
    issuer: "https://auth.example",
    authorization_endpoint: "https://auth.example/authorize",
    token_endpoint: TOKEN_URL,
  };

  function redirecting(location: string) {
    const seen: string[] = [];
    const fetch = ((input: RequestInfo | URL) => {
      const url = String(input);
      seen.push(url);
      return Promise.resolve(
        url.includes("/.well-known/")
          ? new Response(null, { status: 302, headers: { Location: location } })
          : Response.json(metadata),
      );
    }) as typeof globalThis.fetch;
    return { seen, fetch };
  }

  it("follows a redirect within the issuer's origin", async () => {
    const { seen, fetch } = redirecting("/moved/metadata");
    const client = new DirectClient({
      clientId: "app",
      issuer: "https://auth.example",
      fetch,
    });
    await client.discover();
    expect(seen).toEqual([
      "https://auth.example/.well-known/oauth-authorization-server",
      "https://auth.example/moved/metadata",
    ]);
  });

  it.each([
    ["another host", "https://other.example/metadata"],
    ["a scheme downgrade", "http://auth.example/metadata"],
    ["another port", "https://auth.example:8443/metadata"],
  ])("refuses a redirect to %s", async (_, location) => {
    const { seen, fetch } = redirecting(location);
    const client = new DirectClient({
      clientId: "app",
      issuer: "https://auth.example",
      fetch,
    });
    expect(await rejection(client.discover())).toBeInstanceOf(ServerError);
    expect(seen.every((url) => url.startsWith("https://auth.example/"))).toBe(
      true,
    );
  });

  it("stops after ten redirects", async () => {
    const { seen, fetch } = redirecting("/.well-known/again");
    const client = new DirectClient({
      clientId: "app",
      issuer: "https://auth.example",
      fetch,
    });
    expect(await rejection(client.discover())).toBeInstanceOf(ServerError);
    expect(seen).toHaveLength(22);
  });

  it("checks where a browser's followed redirect ended", async () => {
    const sent: RequestRedirect[] = [];
    const answer = (url: string) => {
      sent.push("follow");
      const res = Response.json(metadata);
      Object.defineProperty(res, "redirected", { value: true });
      Object.defineProperty(res, "url", { value: url });
      return res;
    };
    for (const [ended, refused] of [
      ["https://auth.example/moved", false],
      ["https://other.example/moved", true],
    ] as const) {
      const fetch = ((_input: RequestInfo | URL, init?: RequestInit) => {
        if (init?.redirect === "manual") {
          const res = new Response(null, { status: 200 });
          Object.defineProperty(res, "type", { value: "opaqueredirect" });
          Object.defineProperty(res, "status", { value: 0 });
          sent.push("manual");
          return Promise.resolve(res);
        }
        return Promise.resolve(answer(ended));
      }) as typeof globalThis.fetch;
      const client = new DirectClient({
        clientId: "app",
        issuer: "https://auth.example",
        fetch,
      });
      if (refused) {
        expect(await rejection(client.discover())).toBeInstanceOf(ServerError);
      } else {
        await client.discover();
      }
    }
    expect(sent).toContain("follow");
  });
});

describe("isPrivateNetworkHost", () => {
  const host = (url: string) => new URL(url).hostname;

  it.each([
    "http://localhost",
    "http://app.localhost",
    "http://127.0.0.1",
    "http://0x7f.1",
    "http://10.1.2.3",
    "http://172.16.0.1",
    "http://192.168.1.1",
    "http://169.254.169.254",
    "http://100.64.0.1",
    "http://0.0.0.0",
    "http://224.0.0.1",
    "http://[::1]",
    "http://[::]",
    "http://[fc00::1]",
    "http://[fe80::1]",
    "http://[::ffff:127.0.0.1]",
    "http://[64:ff9b::a00:1]",
    "http://[2002:c0a8:101::]",
    "http://[2001:db8::1]",
    "http://[2002:808:808::]",
  ])("counts %s as private", (url) => {
    expect(isPrivateNetworkHost(host(url))).toBe(true);
  });

  it.each([
    "https://auth.example",
    "http://8.8.8.8",
    "http://172.32.0.1",
    "http://[2606:4700::1111]",
    "http://[::ffff:8.8.8.8]",
  ])("counts %s as public", (url) => {
    expect(isPrivateNetworkHost(host(url))).toBe(false);
  });
});
