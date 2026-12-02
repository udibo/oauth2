/**
 * Environment-driven configuration, parsed once at startup so a bad value
 * fails the boot instead of the first request. Every value has a local-dev
 * default, so the app runs with no `.env` file; `.env.example` lists them all.
 * The local-dev conveniences fail closed: the demo account and the public
 * fallback client secret apply only to a loopback `http` origin served on a
 * loopback `HOST` outside `APP_ENV=production`, and the server listens on
 * loopback unless `HOST` says otherwise.
 *
 * @module
 */

import { z } from "zod";

const environmentSchema = z
  .object({
    ORIGIN: z
      .url({ protocol: /^https?$/ })
      .default("http://localhost:8000")
      .transform((value) => new URL(value).origin),
    PORT: z.coerce.number().int().min(0).max(65535).default(8000),
    HOST: z.string().min(1).default("127.0.0.1"),
    APP_ENV: z
      .enum(["development", "test", "production"])
      .default("development"),
    OAUTH2_CLIENT_SECRET: z.string().min(1).optional(),
  })
  .refine((env) => localDevelopment(env) || env.OAUTH2_CLIENT_SECRET, {
    path: ["OAUTH2_CLIENT_SECRET"],
    message:
      "must be set when APP_ENV=production, ORIGIN is not a loopback http " +
      "origin or HOST is not loopback — the development fallback is public " +
      "in the template source",
  });

const LOOPBACK_HOSTNAMES = new Set(["localhost", "127.0.0.1", "[::1]"]);
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);

function localDevelopment(env: {
  ORIGIN: string;
  HOST: string;
  APP_ENV: string;
}): boolean {
  const origin = new URL(env.ORIGIN);
  return (
    env.APP_ENV !== "production" &&
    origin.protocol === "http:" &&
    LOOPBACK_HOSTNAMES.has(origin.hostname) &&
    LOOPBACK_HOSTS.has(env.HOST)
  );
}

/** Validated settings for this process. */
export interface Config {
  /** Public origin the app is served from; issuer and redirect URIs derive from it. */
  origin: string;
  /** Port the production server listens on. */
  port: number;
  /** Interface the production server binds; loopback unless `HOST` is set. */
  host: string;
  /**
   * Whether to seed the demo account: only for a loopback `http` origin on a
   * loopback `HOST` outside `APP_ENV=production`.
   */
  demoAccount: boolean;
  /** Cookies are marked `Secure` whenever the app is served over HTTPS. */
  secureCookies: boolean;
  /** Secret for the app's confidential OAuth2 client. */
  clientSecret: string;
}

/**
 * Parses and validates `env`.
 *
 * @throws {Error} Listing every invalid variable when validation fails.
 */
export function parseConfig(env: NodeJS.ProcessEnv): Config {
  const parsed = environmentSchema.safeParse(env);
  if (!parsed.success) {
    const problems = parsed.error.issues.map(
      (issue) => `${issue.path.join(".") || "environment"}: ${issue.message}`,
    );
    throw new Error(`Invalid configuration:\n- ${problems.join("\n- ")}`);
  }
  const { ORIGIN, PORT, HOST, OAUTH2_CLIENT_SECRET } = parsed.data;
  return {
    origin: ORIGIN,
    port: PORT,
    host: HOST,
    demoAccount: localDevelopment(parsed.data),
    secureCookies: ORIGIN.startsWith("https:"),
    clientSecret: OAUTH2_CLIENT_SECRET ?? "dev-only-secret",
  };
}

/** Settings for this process, validated at import time. */
export const config: Config = parseConfig(process.env);
