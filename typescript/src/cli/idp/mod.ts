/**
 * The `idp dev` command: runs the development identity provider from a config
 * file (or the built-in demo config) and prints what it seeded.
 *
 * @module
 */

import {
  generateSigningKey,
  importSigningKeyJwk,
  type SigningKey,
} from "../../server/signing-keys.ts";

import {
  defaultDevIdpConfig,
  type DevIdpConfig,
  jwtAudienceOf,
  loadDevIdpConfig,
} from "./config.ts";
import { shownArgument } from "../_arguments.ts";
import {
  ADMIN_TOKEN_HEADER,
  isLoopbackHostname,
  MIN_ADMIN_TOKEN_LENGTH,
  startDevIdentityProvider,
} from "./server.ts";

const SIGNING_KEY_VARIABLE = "IDP_SIGNING_KEY";
const ADMIN_TOKEN_VARIABLE = "IDP_ADMIN_TOKEN";

interface IdpDevArgs {
  configPath?: string;
  port?: number;
  hostname?: string;
  issuer?: string;
  adminToken?: string;
  allowRemoteAccess?: boolean;
}

const VALUE_FLAGS = [
  "--config",
  "--port",
  "--hostname",
  "--issuer",
  "--admin-token",
];
const BOOLEAN_FLAGS = ["--unsafe-remote-access"];

/** `idp dev --help`. */
export function idpDevHelp(): string {
  return [
    "Usage: udibo-oauth2 idp dev [--config <file>] [--port <number>]",
    "                            [--hostname <host>] [--issuer <url>]",
    "                            [--admin-token <token>] [--unsafe-remote-access]",
    "",
    "Runs a local OpenID provider for development and CI, with seeded users and",
    "clients and /__admin/ endpoints that mint tokens. State is in memory.",
    "",
    "Options:",
    "  --config <file>         Config file. Default: a built-in demo config.",
    "  --port <number>         Port to listen on. 0 picks a free port.",
    "  --hostname <host>       Address to bind. Default: loopback.",
    "  --issuer <url>          Issuer URL. Default: derived from the bind address.",
    `  --admin-token <token>   Token for /__admin/ requests, at least ${MIN_ADMIN_TOKEN_LENGTH}`,
    `                          characters. Default: ${ADMIN_TOKEN_VARIABLE}, else a`,
    "                          random one. Prefer the variable: other local users",
    "                          can read a command line.",
    "  --unsafe-remote-access  Allow binding an address that is not loopback.",
    "",
    `${SIGNING_KEY_VARIABLE} holds the signing key; without it or a "signingKey"`,
    "in the config, a key is generated for this process.",
  ].join("\n");
}

function parseIdpDevArgs(args: string[]): IdpDevArgs {
  const parsed: IdpDevArgs = {};
  for (let index = 0; index < args.length; index++) {
    const argument = args[index];
    const separator = argument.indexOf("=");
    const flag = separator === -1 ? argument : argument.slice(0, separator);
    if (BOOLEAN_FLAGS.includes(flag) && separator === -1) {
      parsed.allowRemoteAccess = true;
      continue;
    }
    if (!VALUE_FLAGS.includes(flag)) {
      throw new Error(
        `unknown option ${shownArgument(argument)} (expected one of: ${[
          ...VALUE_FLAGS,
          ...BOOLEAN_FLAGS,
        ].join(", ")})`,
      );
    }
    const value =
      separator === -1 ? args[++index] : argument.slice(separator + 1);
    if (value === undefined || value.length === 0) {
      throw new Error(`${flag} requires a value`);
    }
    if (separator === -1 && value.startsWith("--")) {
      throw new Error(
        `${flag} requires a value, got the option ${shownArgument(value)}`,
      );
    }
    if (flag === "--config") parsed.configPath = value;
    if (flag === "--hostname") parsed.hostname = value;
    if (flag === "--issuer") parsed.issuer = value;
    if (flag === "--admin-token") parsed.adminToken = value;
    if (flag === "--port") {
      const port = Number(value);
      if (!Number.isInteger(port) || port < 0 || port > 65535) {
        throw new Error(`--port must be an integer between 0 and 65535`);
      }
      parsed.port = port;
    }
  }
  return parsed;
}

function readVariable(name: string): string | undefined {
  return process.env[name] || undefined;
}

async function importSigningKeys(value: unknown): Promise<SigningKey[]> {
  const jwks = Array.isArray(value) ? value : [value];
  return await Promise.all(
    jwks.map((jwk) => importSigningKeyJwk(jwk as JsonWebKey)),
  );
}

async function resolveSigningKeys(
  config: DevIdpConfig,
): Promise<{ keys: SigningKey[]; source: string }> {
  const fromEnvironment = readVariable(SIGNING_KEY_VARIABLE);
  if (fromEnvironment) {
    let jwk: unknown;
    try {
      jwk = JSON.parse(fromEnvironment);
    } catch {
      throw new Error(`${SIGNING_KEY_VARIABLE} is not valid JSON`);
    }
    return {
      keys: await importSigningKeys(jwk),
      source: SIGNING_KEY_VARIABLE,
    };
  }
  if (config.signingKey) {
    return {
      keys: await importSigningKeys(config.signingKey),
      source: "the config file",
    };
  }
  const algorithms = config.signingAlgorithms ?? ["ES256", "RS256"];
  return {
    keys: await Promise.all(
      algorithms.map((alg) => generateSigningKey({ alg })),
    ),
    source: "",
  };
}

const NOT_PRINTED = "(in the config file, not printed)";

function describeSeed(config: DevIdpConfig, printSecrets: boolean): string[] {
  const lines = ["Users:"];
  if (config.users.length === 0) lines.push("  (none)");
  for (const user of config.users) {
    lines.push(
      `  ${user.username}  password: ${
        printSecrets ? user.password : NOT_PRINTED
      }  sub: ${user.id}`,
    );
  }
  lines.push("", "Clients:");
  if (config.clients.length === 0) lines.push("  (none)");
  for (const client of config.clients) {
    lines.push(
      `  ${client.id}  ${
        client.secret
          ? `secret: ${printSecrets ? client.secret : NOT_PRINTED}`
          : "public client"
      }`,
      `    grants: ${client.grants.join(", ")}`,
      `    redirect URIs: ${client.redirectUris.join(", ") || "(none)"}`,
      jwtAudienceOf(client) === undefined
        ? "    access tokens: opaque"
        : `    access tokens: jwt, audience ${jwtAudienceOf(client)}`,
    );
  }
  return lines;
}

/**
 * Runs the development identity provider until the process is stopped.
 *
 * Accepts `--config <path>`, `--port <number>`, `--hostname <host>`,
 * `--issuer <url>`, `--admin-token <token>`, and `--unsafe-remote-access`;
 * flags win over the config file, which wins over the built-in demo config.
 * `IDP_ADMIN_TOKEN` supplies the admin token when the flag is absent.
 *
 * Aborting `signal` shuts the server down and resolves the returned promise.
 *
 * @throws {Error} When an option or the config file is invalid, or when the
 * bind address is not loopback and `--unsafe-remote-access` was not passed.
 */
export async function idpDev(
  args: string[],
  signal?: AbortSignal,
): Promise<void> {
  const options = parseIdpDevArgs(args);
  const config = options.configPath
    ? await loadDevIdpConfig(options.configPath)
    : defaultDevIdpConfig();
  if (options.port !== undefined) config.port = options.port;
  if (options.hostname !== undefined) config.hostname = options.hostname;
  if (options.issuer !== undefined) config.issuer = options.issuer;

  const { keys, source } = await resolveSigningKeys(config);
  const fromVariable = readVariable(ADMIN_TOKEN_VARIABLE);
  const adminTokenSource =
    options.adminToken !== undefined
      ? "--admin-token"
      : fromVariable !== undefined
        ? ADMIN_TOKEN_VARIABLE
        : undefined;
  const idp = await startDevIdentityProvider({
    config,
    signingKeys: keys,
    adminToken: options.adminToken ?? fromVariable,
    allowRemoteAccess: options.allowRemoteAccess,
  });
  const loopback = isLoopbackHostname(idp.hostname);
  const stop = (): void => void idp.shutdown();
  if (signal?.aborted) stop();
  else signal?.addEventListener("abort", stop, { once: true });

  console.log(
    [
      "@udibo/oauth2 development identity provider",
      "",
      "  DEVELOPMENT AND CI ONLY. State is in memory and the /__admin/",
      "  endpoints mint tokens for any seeded user without their password.",
      "  Never expose this server to a network you do not control.",
      "",
      `Listening on ${idp.url}`,
      `Reachable from: ${
        loopback
          ? "this machine only (loopback)"
          : `ANY HOST THAT CAN REACH ${idp.hostname}:${idp.port} — remote access was enabled explicitly`
      }`,
      `Issuer: ${idp.issuer}${
        config.issuer
          ? ""
          : " (derived from the bind address; pin it with --issuer)"
      }`,
      `Discovery: ${idp.url}/.well-known/openid-configuration`,
      `JWKS: ${idp.url}/jwks`,
      `ID token algorithms: ${keys.map((key) => key.alg).join(", ")} (default ${keys[0].alg}, client option idTokenSignedResponseAlg)`,
      `Signing ${keys.length === 1 ? "key" : "keys"}: ${
        source ? `loaded from ${source}` : "generated"
      } (${
        keys.length === 1
          ? `kid ${keys[0].kid}`
          : keys.map((key) => `${key.alg} kid ${key.kid}`).join(", ")
      })`,
      `Consent: ${
        config.consent === "prompt" ? "prompted" : "granted automatically"
      }`,
      `PKCE: ${
        config.requirePKCE
          ? "required"
          : "optional only for confidential OpenID Connect clients using a nonce"
      }`,
      "",
      adminTokenSource
        ? `Admin token: from ${adminTokenSource} (not printed)`
        : `Admin token: ${idp.adminToken.expose()}`,
      `  Send it as the ${ADMIN_TOKEN_HEADER} header on every /__admin/ request.`,
      ...(adminTokenSource
        ? []
        : [`  Set ${ADMIN_TOKEN_VARIABLE} to choose it yourself.`]),
      "",
      ...describeSeed(config, options.configPath === undefined),
    ].join("\n"),
  );

  if (!loopback) {
    console.error(
      `\nWARNING: bound to ${idp.hostname}, which is not loopback. Anyone who ` +
        `can reach this port can sign in with a seeded user's password and use ` +
        `a client's secret (the demo config's are public), and anyone who also ` +
        `holds the admin token can mint tokens for any seeded user. One-click ` +
        `sign-in is off. Only do this on a network you control, such as a CI ` +
        `job's private network.`,
    );
  }

  if (!source) {
    console.error(
      `\nNo ${SIGNING_KEY_VARIABLE} and no "signingKey" in the config: this ` +
        `key exists only for this process, so tokens and JWKS change on ` +
        `every restart. Pin one with "udibo-oauth2 oidc keygen".`,
    );
  }

  await idp.finished;
}
