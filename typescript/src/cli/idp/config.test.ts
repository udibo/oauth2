import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { rejection, thrown } from "../../_test_assert.ts";
import {
  corsOriginsOf,
  defaultDevIdpConfig,
  loadDevIdpConfig,
  parseDevIdpConfig,
  postLogoutRedirectUrisOf,
} from "./config.ts";

async function withConfigFile(
  contents: string,
  fn: (path: string) => Promise<void>,
): Promise<void> {
  const directory = await mkdtemp(join(tmpdir(), "oauth2-idp-config-"));
  try {
    const path = join(directory, "idp.json");
    await writeFile(path, contents);
    await fn(path);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

describe("parseDevIdpConfig", () => {
  it("fills every default so the server has nothing left to resolve", () => {
    const config = parseDevIdpConfig({});

    expect(config.port).toStrictEqual(9000);
    expect(config.hostname).toStrictEqual("127.0.0.1");
    expect(config.consent).toStrictEqual("auto");
    expect(config.requirePKCE).toStrictEqual(true);
    expect(config.grants.authorization_code).toStrictEqual(true);
    expect(config.grants.password).toStrictEqual(false);
    expect(config.users).toStrictEqual(defaultDevIdpConfig().users);
  });

  it("defaults a user's id to its username and its claims to none", () => {
    const config = parseDevIdpConfig({
      users: [{ username: "dev@example.com", password: "hunter2" }],
      clients: [],
    });

    expect(config.users[0].id).toStrictEqual("dev@example.com");
    expect(config.users[0].claims).toStrictEqual({});
  });

  it("keeps declared users, clients, and scopes", () => {
    const config = parseDevIdpConfig({
      issuer: "https://idp.test",
      port: 4444,
      consent: "prompt",
      scopesSupported: ["openid", "orders:read"],
      users: [
        {
          id: "u1",
          username: "dev",
          password: "pw",
          claims: { name: "Dev" },
        },
      ],
      clients: [
        {
          id: "web",
          secret: "s3cret",
          redirectUris: ["http://localhost:4000/cb"],
          grants: ["authorization_code"],
        },
      ],
    });

    expect(config.issuer).toStrictEqual("https://idp.test");
    expect(config.port).toStrictEqual(4444);
    expect(config.consent).toStrictEqual("prompt");
    expect(config.scopesSupported).toStrictEqual(["openid", "orders:read"]);
    expect(config.users[0].claims).toStrictEqual({ name: "Dev" });
    expect(config.clients[0].secret).toStrictEqual("s3cret");
  });

  it("rejects an unknown field instead of ignoring the typo", () => {
    thrown(
      () => parseDevIdpConfig({ user: [] }),
      Error,
      "config.user is not a known option",
    );
  });

  it("names the path of a missing or mistyped field", () => {
    thrown(
      () => parseDevIdpConfig({ users: [{ username: "dev" }], clients: [] }),
      Error,
      "users[0].password must be a non-empty string",
    );
    thrown(
      () => parseDevIdpConfig({ port: "9000" }),
      Error,
      "config.port must be an integer >= 0",
    );
    thrown(
      () => parseDevIdpConfig({ consent: "maybe" }),
      Error,
      'config.consent must be "auto" or "prompt"',
    );
    thrown(
      () => parseDevIdpConfig({ requirePKCE: "no" }),
      Error,
      "config.requirePKCE must be true or false",
    );
  });

  it("keeps requirePKCE: false when the config sets it", () => {
    expect(parseDevIdpConfig({ requirePKCE: false }).requirePKCE).toStrictEqual(
      false,
    );
  });

  it("names the path of a grant flag or collection of the wrong type", () => {
    thrown(
      () => parseDevIdpConfig({ grants: { password: "yes" } }),
      Error,
      "config.grants.password must be true or false",
    );
    thrown(
      () => parseDevIdpConfig({ grants: [] }),
      Error,
      "config.grants must be an object",
    );
    thrown(
      () => parseDevIdpConfig({ users: {} }),
      Error,
      "config.users must be an array",
    );
    thrown(
      () => parseDevIdpConfig({ accessTokenLifetime: 0 }),
      Error,
      "config.accessTokenLifetime must be an integer >= 1",
    );
  });

  it("requires a redirect URI for an authorization_code client", () => {
    thrown(
      () =>
        parseDevIdpConfig({
          users: [],
          clients: [{ id: "web", grants: ["authorization_code"] }],
        }),
      Error,
      "clients[0].redirectUris must list at least one URI",
    );
  });

  it("rejects duplicate user and client ids", () => {
    thrown(
      () =>
        parseDevIdpConfig({
          users: [
            { username: "dev", password: "pw" },
            { username: "dev", password: "pw" },
          ],
          clients: [],
        }),
      Error,
      'more than one user with id "dev"',
    );
    thrown(
      () =>
        parseDevIdpConfig({
          users: [],
          clients: [
            { id: "web", grants: ["client_credentials"] },
            { id: "web", grants: ["client_credentials"] },
          ],
        }),
      Error,
      'more than one client with id "web"',
    );
  });

  it("defaults a client to opaque access tokens with no audience", () => {
    const config = parseDevIdpConfig({
      users: [],
      clients: [{ id: "machine", grants: ["client_credentials"] }],
    });

    expect(config.clients[0].accessTokenFormat).toStrictEqual("opaque");
    expect(config.clients[0].audience).toBeUndefined();
    for (const client of defaultDevIdpConfig().clients) {
      expect(client.accessTokenFormat).toStrictEqual("opaque");
    }
  });

  it("defaults a JWT client's audience to its client id", () => {
    const config = parseDevIdpConfig({
      users: [],
      clients: [
        {
          id: "machine",
          grants: ["client_credentials"],
          accessTokenFormat: "jwt",
        },
        {
          id: "api-client",
          grants: ["client_credentials"],
          accessTokenFormat: "jwt",
          audience: "https://api.example.com",
        },
      ],
    });

    expect(config.clients[0].accessTokenFormat).toStrictEqual("jwt");
    expect(config.clients[0].audience).toStrictEqual("machine");
    expect(config.clients[1].audience).toStrictEqual("https://api.example.com");
  });

  it("refuses an access token format other than opaque or jwt", () => {
    for (const accessTokenFormat of ["JWT", "at+jwt", "", true, 1]) {
      thrown(
        () =>
          parseDevIdpConfig({
            users: [],
            clients: [
              {
                id: "machine",
                grants: ["client_credentials"],
                accessTokenFormat,
              },
            ],
          }),
        Error,
        'clients[0].accessTokenFormat must be "opaque" or "jwt"',
      );
    }
  });

  it("refuses an audience that is not a non-empty string", () => {
    for (const audience of ["", ["https://api.example.com"], 7]) {
      thrown(
        () =>
          parseDevIdpConfig({
            users: [],
            clients: [
              {
                id: "machine",
                grants: ["client_credentials"],
                accessTokenFormat: "jwt",
                audience,
              },
            ],
          }),
        Error,
        "clients[0].audience must be a non-empty string",
      );
    }
  });

  it("refuses an audience on a client whose access tokens are opaque", () => {
    for (const format of [{}, { accessTokenFormat: "opaque" }]) {
      thrown(
        () =>
          parseDevIdpConfig({
            users: [],
            clients: [
              {
                id: "machine",
                grants: ["client_credentials"],
                audience: "https://api.example.com",
                ...format,
              },
            ],
          }),
        Error,
        'clients[0].audience only applies with "accessTokenFormat": "jwt"',
      );
    }
  });

  it("keeps the signing algorithms, a pinned key list and a client's ID token algorithm", () => {
    const config = parseDevIdpConfig({
      signingAlgorithms: ["ES256", "RS256"],
      clients: [
        {
          id: "rp",
          redirectUris: ["https://rp.test/cb"],
          idTokenSignedResponseAlg: "RS256",
        },
      ],
    });
    const pinned = parseDevIdpConfig({
      signingKey: [
        { kty: "EC", d: "a" },
        { kty: "RSA", d: "b" },
      ],
    });

    expect(config.signingAlgorithms).toStrictEqual(["ES256", "RS256"]);
    expect(config.clients[0].idTokenSignedResponseAlg).toStrictEqual("RS256");
    expect(pinned.signingKey).toStrictEqual([
      { kty: "EC", d: "a" },
      { kty: "RSA", d: "b" },
    ]);
  });

  it("refuses an unknown, repeated or empty signing algorithm list", () => {
    thrown(
      () => parseDevIdpConfig({ signingAlgorithms: ["ES256", "HS256"] }),
      Error,
      "config.signingAlgorithms[1] must be one of ES256, RS256",
    );
    thrown(
      () => parseDevIdpConfig({ signingAlgorithms: ["RS256", "RS256"] }),
      Error,
      "config.signingAlgorithms must not repeat an algorithm",
    );
    thrown(
      () => parseDevIdpConfig({ signingAlgorithms: [] }),
      Error,
      "config.signingAlgorithms must be a non-empty array",
    );
    thrown(
      () => parseDevIdpConfig({ signingKey: [] }),
      Error,
      "config.signingKey must list at least one key",
    );
  });

  it("refuses signingAlgorithms next to a pinned signing key", () => {
    thrown(
      () =>
        parseDevIdpConfig({
          signingKey: { kty: "EC", d: "a" },
          signingAlgorithms: ["ES256"],
        }),
      Error,
      'config.signingAlgorithms cannot be combined with "signingKey"',
    );
  });

  it("keeps a JWT client's access token algorithm and refuses it on an opaque client", () => {
    const config = parseDevIdpConfig({
      clients: [
        {
          id: "api",
          grants: ["client_credentials"],
          accessTokenFormat: "jwt",
          accessTokenSignedResponseAlg: "RS256",
        },
      ],
    });

    expect(config.clients[0].accessTokenSignedResponseAlg).toStrictEqual(
      "RS256",
    );
    thrown(
      () =>
        parseDevIdpConfig({
          clients: [
            {
              id: "api",
              grants: ["client_credentials"],
              accessTokenSignedResponseAlg: "RS256",
            },
          ],
        }),
      Error,
      'clients[0].accessTokenSignedResponseAlg only applies with "accessTokenFormat": "jwt"',
    );
  });

  it("refuses a client ID token algorithm it cannot sign with", () => {
    thrown(
      () =>
        parseDevIdpConfig({
          clients: [
            {
              id: "rp",
              redirectUris: ["https://rp.test/cb"],
              idTokenSignedResponseAlg: "none",
            },
          ],
        }),
      Error,
      "clients[0].idTokenSignedResponseAlg must be one of ES256, RS256",
    );
  });

  it("requires a private JWK when a signing key is pinned", () => {
    thrown(
      () => parseDevIdpConfig({ signingKey: { kty: "EC" } }),
      Error,
      "config.signingKey.d must be a non-empty string",
    );
  });
});

describe("loadDevIdpConfig", () => {
  it("reads and validates a config file", async () => {
    await withConfigFile(
      JSON.stringify({
        port: 4100,
        users: [{ username: "dev", password: "pw" }],
        clients: [
          {
            id: "web",
            redirectUris: ["http://localhost:4000/cb"],
          },
        ],
      }),
      async (path) => {
        const config = await loadDevIdpConfig(path);
        expect(config.port).toStrictEqual(4100);
        expect(config.users[0].username).toStrictEqual("dev");
        expect(config.clients[0].grants).toStrictEqual([
          "authorization_code",
          "refresh_token",
        ]);
      },
    );
  });

  it("names the file when the JSON is malformed", async () => {
    await withConfigFile("{ not json", async (path) => {
      const error = await rejection(() => loadDevIdpConfig(path), Error);
      expect(error.message).toMatch(/is not valid JSON/);
      expect(error.message.includes(path)).toStrictEqual(true);
    });
  });

  it("names the file when a field is invalid", async () => {
    await withConfigFile(JSON.stringify({ port: -1 }), async (path) => {
      const error = await rejection(() => loadDevIdpConfig(path), Error);
      expect(error.message).toMatch(/config.port must be an integer/);
      expect(error.message.includes(path)).toStrictEqual(true);
    });
  });

  it("reports a missing file by name", async () => {
    const error = await rejection(
      () => loadDevIdpConfig("/nonexistent/idp.json"),
      Error,
    );
    expect(error.message).toMatch(/cannot read config \/nonexistent\/idp.json/);
  });
});

describe("dev identity provider CORS origins", () => {
  it("defaults corsOrigins to none and keeps the listed ones", () => {
    expect(parseDevIdpConfig({}).corsOrigins).toStrictEqual([]);
    expect(
      parseDevIdpConfig({
        corsOrigins: ["http://localhost:4200", "https://app.test"],
      }).corsOrigins,
    ).toStrictEqual(["http://localhost:4200", "https://app.test"]);
  });

  it("refuses a corsOrigins entry that is not a bare http(s) origin", () => {
    for (const entry of [
      "*",
      "null",
      "localhost:3000",
      "http://localhost:3000/",
      "http://localhost:3000/app",
      "http://*.example.com",
      "http://LOCALHOST:3000",
      "http://localhost:80",
      "com.example.app://callback",
      "file:///tmp/app.html",
    ]) {
      thrown(
        () => parseDevIdpConfig({ corsOrigins: ["http://ok.test", entry] }),
        Error,
        "config.corsOrigins[1] must be an http(s) origin with no path",
      );
    }
    thrown(
      () => parseDevIdpConfig({ corsOrigins: "http://localhost:3000" }),
      Error,
      "config.corsOrigins must be an array of strings",
    );
  });

  it("derives the allowed origins from redirect URIs, post-logout URIs and corsOrigins", () => {
    const config = parseDevIdpConfig({
      clients: [
        {
          id: "spa",
          redirectUris: [
            "http://localhost:3000/callback",
            "http://localhost:3000/silent",
            "https://app.test/cb?x=1",
          ],
          postLogoutRedirectUris: ["http://localhost:3001/signed-out"],
        },
        { id: "native", redirectUris: ["com.example.app:/callback"] },
      ],
      corsOrigins: ["http://localhost:4200"],
    });

    expect([...corsOriginsOf(config)].sort()).toStrictEqual([
      "http://localhost:3000",
      "http://localhost:3001",
      "http://localhost:4200",
      "https://app.test",
    ]);
  });

  it("ignores a corsOrigins entry that is not an origin when a caller skips the parser", () => {
    const config = {
      ...defaultDevIdpConfig(),
      clients: [],
      corsOrigins: [
        "*",
        "null",
        "http://localhost:3000/app",
        "http://*.a.test",
        "http://a.test",
      ],
    };

    expect([...corsOriginsOf(config)]).toStrictEqual(["http://a.test"]);
  });
});

describe("dev identity provider post-logout redirect URIs", () => {
  it("accepts a client's postLogoutRedirectUris alongside its redirect URIs", () => {
    const [client] = parseDevIdpConfig({
      clients: [
        {
          id: "spa",
          redirectUris: ["http://localhost:3000/callback"],
          postLogoutRedirectUris: ["http://localhost:3000/signed-out"],
        },
      ],
    }).clients;

    expect(client.postLogoutRedirectUris).toStrictEqual([
      "http://localhost:3000/signed-out",
    ]);
    expect(postLogoutRedirectUrisOf(client)).toStrictEqual([
      "http://localhost:3000/signed-out",
      "http://localhost:3000/callback",
    ]);
  });

  it("names the path of a mistyped postLogoutRedirectUris", () => {
    thrown(
      () =>
        parseDevIdpConfig({
          clients: [
            {
              id: "spa",
              redirectUris: ["http://localhost:3000/callback"],
              postLogoutRedirectUris: "http://localhost:3000/",
            },
          ],
        }),
      Error,
      "clients[0].postLogoutRedirectUris must be an array of strings",
    );
  });
});
