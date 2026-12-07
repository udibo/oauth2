/**
 * The development identity provider itself: a real {@link AuthorizationServer}
 * over the in-memory services, served on a socket with a sign-in page, an
 * optional consent screen, RP-initiated logout, CORS for the configured
 * clients' origins, and a test-control surface under `/__admin/`.
 *
 * Everything here is packaging — the protocol behavior is the same code an
 * application runs in production. What makes it a development tool is the
 * storage (memory, dropped on exit) and the admin endpoints, which mint tokens
 * for any seeded user without their password.
 *
 * Guardrails enforced rather than documented: the admin endpoints require a
 * startup token in a custom header (so a browser must preflight, and a
 * drive-by page cannot); a non-loopback bind needs an explicit opt-in, and
 * turns the one-click sign-in off; on loopback, a request whose `Host` is not
 * this server is refused (DNS rebinding); the issuer is pinned at startup
 * instead of read from `Host`; the sign-in and consent forms carry single-use
 * tokens; and the pages forbid framing and scripts.
 *
 * @module
 */

import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { isIPv4 } from "node:net";

import { serve as serveNode } from "@hono/node-server";

import type { Client } from "../../models/client.ts";
import {
  type AuthenticateUserFn,
  AuthorizationServer,
  type AuthorizationServerOptions,
  type HandleConsentFn,
} from "../../server/authorization-server.ts";
import { AuthorizationCodeGrant } from "../../server/grants/authorization-code.ts";
import { ClientCredentialsGrant } from "../../server/grants/client-credentials.ts";
import { PasswordGrant } from "../../server/grants/password.ts";
import { RefreshTokenGrant } from "../../server/grants/refresh-token.ts";
import {
  defaultTokenPolicy,
  opaqueTokenGenerator,
  type TokenGenerator,
} from "../../server/services/token.ts";
import { satisfiesAuthenticationRequest } from "../../server/authentication-request.ts";
import {
  checkClientTokenSizes,
  jwtTokenGenerator,
  type SigningKey,
  type SigningKeyProvider,
  StaticSigningKeyProvider,
  verifyJwt,
} from "../../server/signing-keys.ts";
import { isIdTokenType, jwtHeader } from "../../server/_jwt-header.ts";
import {
  generateCodeChallenge,
  generateCodeVerifier,
  generateState,
} from "../../utils/pkce.ts";
import { DEFAULT_MAX_BODY_BYTES, readBoundedBody } from "../../utils/_body.ts";
import { randomToken, timingSafeEqualString } from "../../utils/crypto.ts";
import { safeReturnTo } from "../../utils/url.ts";
import {
  MemoryAuthorizationCodeService,
  MemoryClientService,
  MemoryTokenStore,
  MemoryUserService,
} from "../../testing/services.ts";

import { claimsForScope, claimsSupportedBy } from "./claims.ts";
import {
  corsOriginsOf,
  type DevIdpConfig,
  jwtAudienceOf,
  postLogoutRedirectUrisOf,
} from "./config.ts";
import {
  consentPage,
  htmlResponse,
  loginPage,
  messagePage,
  PAGE_SECURITY_HEADERS,
  statusPage,
} from "./pages.ts";

const SESSION_COOKIE = "dev_idp_session";
const CONSENT_COOKIE = "dev_idp_consent";
const CONSENT_LIFETIME = 120;
const FORM_TOKEN_LIFETIME = 600;
const MAX_FORM_TOKENS = 1000;

/** Shortest admin token a caller may choose. */
export const MIN_ADMIN_TOKEN_LENGTH = 16;

/** Header the admin endpoints require, carrying the token printed at startup. */
export const ADMIN_TOKEN_HEADER = "x-admin-token";

const LOOPBACK_HOSTNAMES = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);
const WILDCARD_HOSTNAMES = new Set(["0.0.0.0", "::", "[::]"]);

/**
 * Whether a bind address only accepts connections from this machine. A
 * non-loopback bind exposes the admin endpoints to the network, so it needs an
 * explicit opt-in.
 */
export function isLoopbackHostname(hostname: string): boolean {
  return (
    LOOPBACK_HOSTNAMES.has(hostname) ||
    (isIPv4(hostname) && hostname.startsWith("127."))
  );
}

interface DevIdpUser {
  id: string;
  username: string;
  claims: Record<string, unknown>;
}

interface ConsentDecision {
  userId: string;
  clientId: string;
  returnTo: string;
  createdAt: number;
  approved: boolean;
}

type FormToken =
  | { purpose: "login"; createdAt: number }
  | {
      purpose: "consent";
      createdAt: number;
      sessionId: string;
      returnTo: string;
    };

function nowSeconds(): number {
  return Math.floor(Date.now() / 1000);
}

const REAUTHENTICATION_WINDOW_SECONDS = 600;

interface DevIdpSession {
  userId: string;
  authTime: number;
  signedInFor?: string;
}

function newSession(userId: string, signedInFor?: string): DevIdpSession {
  return {
    userId,
    authTime: Math.floor(Date.now() / 1000),
    ...(signedInFor === undefined ? {} : { signedInFor }),
  };
}

interface DevIdpState {
  server: AuthorizationServer<{ client: Client; user: DevIdpUser }>;
  userService: MemoryUserService<DevIdpUser>;
  clientService: MemoryClientService<{
    client: Client;
    user: DevIdpUser;
  }>;
  sessions: Map<string, DevIdpSession>;
  consents: Map<string, ConsentDecision>;
  formTokens: Map<string, FormToken>;
  secrets: Map<string, string>;
}

function issueFormToken(state: DevIdpState, token: FormToken): string {
  const oldest = token.createdAt - FORM_TOKEN_LIFETIME;
  for (const [id, entry] of state.formTokens) {
    if (entry.createdAt >= oldest && state.formTokens.size < MAX_FORM_TOKENS) {
      break;
    }
    state.formTokens.delete(id);
  }
  const id = randomToken(16);
  state.formTokens.set(id, token);
  return id;
}

function takeFormToken(
  state: DevIdpState,
  id: string | undefined,
): FormToken | undefined {
  if (!id) return undefined;
  const token = state.formTokens.get(id);
  if (!token) return undefined;
  state.formTokens.delete(id);
  return nowSeconds() - token.createdAt <= FORM_TOKEN_LIFETIME
    ? token
    : undefined;
}

function devIdpTokenGenerator(jwt: {
  audiences: ReadonlyMap<string, string>;
  signingKeys: SigningKeyProvider;
  issuer: { value: string };
  lifetimeSeconds: number;
}): TokenGenerator<{ client: Client; user: DevIdpUser }> {
  const opaque = opaqueTokenGenerator<{
    client: Client;
    user: DevIdpUser;
  }>();
  return {
    generateAccessToken: (request) => {
      const audience = jwt.audiences.get(request.client.id);
      if (audience === undefined) return opaque.generateAccessToken(request);
      return jwtTokenGenerator<{ client: Client; user: DevIdpUser }>({
        signingKeys: jwt.signingKeys,
        issuer: jwt.issuer.value,
        audience,
        lifetimeSeconds: jwt.lifetimeSeconds,
      }).generateAccessToken(request);
    },
    generateRefreshToken: (request) => opaque.generateRefreshToken(request),
  };
}

async function assertClientsCanBeSigned(
  config: DevIdpConfig,
  signingKeys: StaticSigningKeyProvider,
): Promise<void> {
  for (const client of config.clients) {
    for (const [alg, kind] of [
      [client.idTokenSignedResponseAlg, "ID tokens"],
      [client.accessTokenSignedResponseAlg, "access tokens"],
    ] as const) {
      if (alg && !signingKeys.signingAlgorithms.includes(alg)) {
        throw new Error(
          `client ${client.id} asks for ${alg} ${kind}, but the provider has ` +
            `no ${alg} signing key; add one to "signingKey" or "signingAlgorithms"`,
        );
      }
    }
    const audience = jwtAudienceOf(client);
    for (const user of config.users) {
      const claims = { preferred_username: user.username, ...user.claims };
      try {
        await checkClientTokenSizes(
          {
            ...client,
            accessTokenFormat: audience === undefined ? "opaque" : "jwt",
          },
          {
            signingKeys,
            issuer: config.issuer ?? `http://${config.hostname}:65535`,
            subject: user.id,
            idToken: client.grants.some(
              (grant) => grant !== "client_credentials",
            ),
            idTokenClaims: claims,
            ...(audience === undefined ? {} : { audience }),
          },
        );
      } catch (error) {
        throw new Error(`${(error as Error).message} for user ${user.id}`, {
          cause: error,
        });
      }
    }
  }
}

function jwtAudiences(config: DevIdpConfig): Map<string, string> {
  const audiences = new Map<string, string>();
  for (const client of config.clients) {
    const audience = jwtAudienceOf(client);
    if (audience !== undefined) audiences.set(client.id, audience);
  }
  return audiences;
}

async function createState(
  config: DevIdpConfig,
  signingKeys: StaticSigningKeyProvider,
  issuer: { value: string },
): Promise<DevIdpState> {
  const userService = new MemoryUserService<DevIdpUser>();
  const clientService = new MemoryClientService<{
    client: Client;
    user: DevIdpUser;
  }>({
    userService,
  });
  const authorizationCodeService = new MemoryAuthorizationCodeService<{
    client: Client;
    user: DevIdpUser;
  }>({ clientService, userService });
  const sessions = new Map<string, DevIdpSession>();
  const tokenService = new MemoryTokenStore<{
    client: Client;
    user: DevIdpUser;
  }>({
    clientService,
    userService,
    authorizationCodeService,
  });
  const tokenPolicy = defaultTokenPolicy<{
    client: Client;
    user: DevIdpUser;
  }>({
    accessTokenLifetime: config.accessTokenLifetime,
  });
  const issuing = {
    clientService,
    tokenService,
    tokenPolicy,
    tokenGenerator: devIdpTokenGenerator({
      audiences: jwtAudiences(config),
      signingKeys,
      issuer,
      lifetimeSeconds: config.accessTokenLifetime,
    }),
  };

  const services = { ...issuing, authorizationCodeService, userService };
  const grants: AuthorizationServerOptions<
    { client: Client; user: DevIdpUser },
    typeof services
  >["grants"] = {};
  if (config.grants.authorization_code) {
    grants.authorizationCode = new AuthorizationCodeGrant({
      allowRefreshToken: config.grants.refresh_token,
      requirePKCE: config.requirePKCE,
    });
  }
  if (config.grants.client_credentials) {
    grants.clientCredentials = new ClientCredentialsGrant();
  }
  if (config.grants.refresh_token) {
    grants.refreshToken = new RefreshTokenGrant();
  }
  if (config.grants.password) {
    grants.password = new PasswordGrant({
      allowRefreshToken: config.grants.refresh_token,
    });
  }

  const server = new AuthorizationServer<
    { client: Client; user: DevIdpUser },
    typeof services
  >({
    resolve: () => ({
      services,
      issuer: issuer.value,
    }),
    grants,
    scopesSupported: config.scopesSupported,
    claimsSupported: claimsSupportedBy(
      config.users.map((user) => ({
        claims: { preferred_username: user.username, ...user.claims },
      })),
    ),
    signingKeys,
    userClaims: (user, scope) =>
      claimsForScope(
        { preferred_username: user.username, ...user.claims },
        scope,
      ),
    endSession: ({ request }) => {
      const sessionId = readCookie(request, SESSION_COOKIE);
      if (sessionId) sessions.delete(sessionId);
      return {
        headers: { "set-cookie": cookie(SESSION_COOKIE, "", { maxAge: 0 }) },
      };
    },
  });

  const secrets = new Map<string, string>();
  for (const user of config.users) {
    await userService.add(
      {
        id: user.id,
        username: user.username,
        claims: user.claims,
      },
      user.password,
    );
  }
  for (const client of config.clients) {
    await clientService.add(
      {
        id: client.id,
        grants: client.grants,
        redirectUris: client.redirectUris,
        postLogoutRedirectUris: postLogoutRedirectUrisOf(client),
        ...(client.idTokenSignedResponseAlg
          ? { idTokenSignedResponseAlg: client.idTokenSignedResponseAlg }
          : {}),
        ...(client.accessTokenSignedResponseAlg
          ? {
              accessTokenSignedResponseAlg: client.accessTokenSignedResponseAlg,
            }
          : {}),
      },
      client.secret,
      client.ownerUserId,
    );
    if (client.secret) secrets.set(client.id, client.secret);
  }

  return {
    server,
    userService,
    clientService,
    sessions,
    consents: new Map(),
    formTokens: new Map(),
    secrets,
  };
}

function readCookie(request: Request, name: string): string | undefined {
  const header = request.headers.get("cookie");
  if (!header) return undefined;
  for (const entry of header.split(";")) {
    const separator = entry.indexOf("=");
    if (separator === -1) continue;
    if (entry.slice(0, separator).trim() === name) {
      const value = entry.slice(separator + 1).trim();
      try {
        return decodeURIComponent(value);
      } catch {
        return value;
      }
    }
  }
  return undefined;
}

function cookie(
  name: string,
  value: string,
  options: { maxAge?: number; path?: string } = {},
): string {
  const parts = [
    `${name}=${encodeURIComponent(value)}`,
    `Path=${options.path ?? "/"}`,
    "HttpOnly",
    "SameSite=Lax",
  ];
  if (options.maxAge !== undefined) parts.push(`Max-Age=${options.maxAge}`);
  return parts.join("; ");
}

function redirect(location: string, headers: HeadersInit = {}): Response {
  return new Response(null, {
    status: 303,
    headers: { ...Object.fromEntries(new Headers(headers)), location },
  });
}

function withSecurityHeaders(response: Response): Response {
  const secured = new Response(response.body, response);
  secured.headers.set("x-content-type-options", "nosniff");
  if (
    secured.headers.get("content-type")?.startsWith("text/html") &&
    !secured.headers.has("content-security-policy")
  ) {
    for (const [name, value] of Object.entries(PAGE_SECURITY_HEADERS)) {
      secured.headers.set(name, value);
    }
  }
  return secured;
}

function hostAuthority(hostname: string, port: number): string {
  const bare = hostname.replace(/^\[|\]$/g, "");
  return `${bare.includes(":") ? `[${bare}]` : bare}:${port}`;
}

/**
 * The `Host` values the server answers: its issuer, the address it bound and
 * the name it was asked to bind, plus the loopback names when bound to
 * loopback. Anything else is a page that resolved its own name to this
 * machine (DNS rebinding).
 */
function servedHosts(
  issuer: string,
  names: readonly string[],
  port: number,
): Set<string> {
  const hosts = new Set(names.map((name) => hostAuthority(name, port)));
  const issuerUrl = new URL(issuer);
  hosts.add(issuerUrl.host);
  if (issuerUrl.port === "") {
    hosts.add(
      hostAuthority(
        issuerUrl.hostname.replace(/^\[|\]$/g, ""),
        issuerUrl.protocol === "https:" ? 443 : 80,
      ),
    );
  }
  return new Set([...hosts].map((host) => host.toLowerCase()));
}

function json(body: unknown, status = 200): Response {
  return Response.json(body, {
    status,
    headers: { "cache-control": "no-store" },
  });
}

function jsonError(status: number, message: string): Response {
  return json({ error: message }, status);
}

function rejectUnauthorizedAdmin(
  request: Request,
  adminToken: string,
): Response | undefined {
  if (request.headers.has("origin")) {
    return jsonError(
      403,
      "the admin API refuses browser cross-origin requests; call it from your test runner",
    );
  }
  const presented = request.headers.get(ADMIN_TOKEN_HEADER);
  if (!presented || !timingSafeEqualString(presented, adminToken)) {
    return jsonError(
      401,
      `the admin API requires the ${ADMIN_TOKEN_HEADER} header; its value is printed at startup`,
    );
  }
  if (request.method === "POST") {
    const contentType = request.headers.get("content-type") ?? "";
    if (!contentType.toLowerCase().startsWith("application/json")) {
      return jsonError(
        415,
        "the admin API requires content-type: application/json",
      );
    }
  }
  return undefined;
}

const CORS_PATHS = new Set([
  "/.well-known/openid-configuration",
  "/.well-known/oauth-authorization-server",
  "/token",
  "/revoke",
  "/userinfo",
  "/jwks",
]);
const CORS_PREFLIGHT_MAX_AGE = 600;

function varyOnOrigin(headers: Headers): void {
  headers.append("vary", "Origin");
}

function answerPreflight(origin: string, allowed: boolean): Response {
  const headers = new Headers({ "cache-control": "no-store" });
  varyOnOrigin(headers);
  if (!allowed) {
    return Response.json(
      {
        error: `origin ${origin} is not allowed; register a redirect URI on it or list it in "corsOrigins"`,
      },
      { status: 403, headers },
    );
  }
  headers.set("access-control-allow-origin", origin);
  headers.set("access-control-allow-methods", "GET, POST");
  headers.set("access-control-allow-headers", "authorization, content-type");
  headers.set("access-control-max-age", String(CORS_PREFLIGHT_MAX_AGE));
  return new Response(null, { status: 204, headers });
}

function pathAndQuery(request: Request): string {
  const { pathname, search } = new URL(request.url);
  return `${pathname}${search}`;
}

function formValue(form: FormData, name: string): string | undefined {
  const value = form.get(name);
  return typeof value === "string" ? value : undefined;
}

function currentSession(
  state: DevIdpState,
  request: Request,
): DevIdpSession | undefined {
  const sessionId = readCookie(request, SESSION_COOKIE);
  return sessionId ? state.sessions.get(sessionId) : undefined;
}

async function currentUser(
  state: DevIdpState,
  request: Request,
): Promise<DevIdpUser | undefined> {
  const session = currentSession(state, request);
  return session ? await state.userService.get(session.userId) : undefined;
}

function loginPageFor(
  state: DevIdpState,
  config: DevIdpConfig,
  quickSignIn: boolean,
  returnTo: string,
  error?: string,
): string {
  return loginPage({
    returnTo,
    users: config.users,
    quickSignIn,
    formToken: issueFormToken(state, {
      purpose: "login",
      createdAt: nowSeconds(),
    }),
    ...(error === undefined ? {} : { error }),
  });
}

function authenticateUserFor(
  state: DevIdpState,
  config: DevIdpConfig,
  quickSignIn: boolean,
  request: Request,
): AuthenticateUserFn<{ client: Client; user: DevIdpUser }> {
  return async (_request, authentication) => {
    const returnTo = pathAndQuery(request);
    const session = currentSession(state, request);
    const user = session && (await state.userService.get(session.userId));
    if (session && user) {
      const result = {
        user,
        authenticationContext: { auth_time: session.authTime },
        reauthenticated:
          session.signedInFor === returnTo &&
          Math.floor(Date.now() / 1000) - session.authTime <=
            REAUTHENTICATION_WINDOW_SECONDS,
      };
      if (
        !authentication ||
        satisfiesAuthenticationRequest(authentication, result, Date.now())
      ) {
        return result;
      }
    }
    return htmlResponse(loginPageFor(state, config, quickSignIn, returnTo));
  };
}

function sameReturnTo(a: string, b: string): boolean {
  const base = "http://idp.invalid";
  const left = new URL(a, base);
  const right = new URL(b, base);
  return (
    left.origin === right.origin &&
    left.pathname === right.pathname &&
    left.search === right.search
  );
}

const grantConsent: HandleConsentFn<Client> = () =>
  Promise.resolve({ approved: true });

function handleConsentFor(
  state: DevIdpState,
  request: Request,
): HandleConsentFn<Client> {
  return async (client, requestedScope) => {
    const sessionId = readCookie(request, SESSION_COOKIE);
    const user = await currentUser(state, request);
    if (!user || !sessionId) return { approved: false };

    const returnTo = pathAndQuery(request);
    const decisionId = readCookie(request, CONSENT_COOKIE);
    const decision = decisionId ? state.consents.get(decisionId) : undefined;
    if (decision && decisionId) {
      state.consents.delete(decisionId);
      if (
        decision.userId === user.id &&
        decision.clientId === client.id &&
        sameReturnTo(decision.returnTo, returnTo) &&
        nowSeconds() - decision.createdAt <= CONSENT_LIFETIME
      ) {
        return { approved: decision.approved };
      }
    }

    return htmlResponse(
      consentPage({
        clientId: client.id,
        scope: requestedScope?.toString() || undefined,
        username: user.username,
        returnTo,
        formToken: issueFormToken(state, {
          purpose: "consent",
          createdAt: nowSeconds(),
          sessionId,
          returnTo,
        }),
      }),
    );
  };
}

class BodyTooLargeError extends Error {}

async function readBody(request: Request): Promise<Uint8Array<ArrayBuffer>> {
  const bytes = await readBoundedBody(request, DEFAULT_MAX_BODY_BYTES);
  if (!bytes) {
    throw new BodyTooLargeError(
      `request body exceeds ${DEFAULT_MAX_BODY_BYTES} bytes`,
    );
  }
  return bytes;
}

async function readFormBody(request: Request): Promise<FormData> {
  return await new Response(await readBody(request), {
    headers: { "content-type": request.headers.get("content-type") ?? "" },
  }).formData();
}

async function handleLoginSubmission(
  state: DevIdpState,
  config: DevIdpConfig,
  quickSignInAllowed: boolean,
  request: Request,
): Promise<Response> {
  const form = await readFormBody(request);
  const returnTo = safeReturnTo(formValue(form, "return_to"));
  const quickSignIn = formValue(form, "as");

  if (
    takeFormToken(state, formValue(form, "form_token"))?.purpose !== "login"
  ) {
    return htmlResponse(
      loginPageFor(
        state,
        config,
        quickSignInAllowed,
        returnTo,
        "This sign-in form expired or was not issued by this server. Sign in again.",
      ),
      403,
    );
  }

  let user: DevIdpUser | undefined;
  let error: string | undefined;
  if (quickSignIn !== undefined && quickSignIn.length > 0) {
    user = quickSignInAllowed
      ? await state.userService.findByUsername(quickSignIn)
      : undefined;
    if (!quickSignInAllowed) {
      error =
        "One-click sign-in is off because this server is not bound to loopback. Enter the password.";
    } else if (!user) error = `No seeded user named "${quickSignIn}".`;
  } else {
    const username = formValue(form, "username");
    const password = formValue(form, "password");
    user =
      username !== undefined && password !== undefined
        ? await state.userService.getAuthenticated(username, password)
        : undefined;
    if (!user) error = "Unknown username or password.";
  }

  if (!user) {
    return htmlResponse(
      loginPageFor(state, config, quickSignInAllowed, returnTo, error),
      401,
    );
  }

  const sessionId = randomToken(16);
  state.sessions.set(sessionId, newSession(user.id, returnTo));
  return redirect(returnTo, {
    "set-cookie": cookie(SESSION_COOKIE, sessionId),
  });
}

async function handleConsentSubmission(
  state: DevIdpState,
  request: Request,
): Promise<Response> {
  const user = await currentUser(state, request);
  if (!user) return redirect("/login");

  const form = await readFormBody(request);
  const returnTo = safeReturnTo(formValue(form, "return_to"));
  const target = new URL(returnTo, request.url);
  const clientId = target.searchParams.get("client_id");
  if (target.pathname !== "/authorize" || !clientId) {
    return htmlResponse(
      messagePage("Invalid consent request", "Start again from your app."),
      400,
    );
  }

  const token = takeFormToken(state, formValue(form, "form_token"));
  const sessionId = readCookie(request, SESSION_COOKIE);
  if (
    token?.purpose !== "consent" ||
    !sessionId ||
    token.sessionId !== sessionId ||
    !sameReturnTo(token.returnTo, returnTo)
  ) {
    return htmlResponse(
      messagePage(
        "Consent form expired",
        "This consent form expired or was not issued for this request. Start again from your app.",
      ),
      403,
    );
  }

  const decisionId = randomToken(16);
  state.consents.set(decisionId, {
    userId: user.id,
    clientId,
    returnTo,
    createdAt: nowSeconds(),
    approved: form.get("decision") === "approve",
  });
  return redirect(returnTo, {
    "set-cookie": cookie(CONSENT_COOKIE, decisionId, {
      maxAge: CONSENT_LIFETIME,
    }),
  });
}

async function endSessionParameters(
  request: Request,
): Promise<URLSearchParams> {
  if (request.method !== "POST") return new URL(request.url).searchParams;
  return new URLSearchParams(new TextDecoder().decode(await readBody(request)));
}

async function namesClient(
  params: URLSearchParams,
  signingKeys: StaticSigningKeyProvider,
  issuer: string,
): Promise<boolean> {
  if (params.get("client_id")) return true;
  const hint = params.get("id_token_hint");
  const header = hint ? jwtHeader(hint) : undefined;
  if (!hint || !isIdTokenType(header?.typ)) return false;
  const key =
    typeof header?.kid === "string"
      ? (await signingKeys.getPublicJwks()).keys.find(
          (jwk) => (jwk as { kid?: unknown }).kid === header.kid,
        )
      : (await signingKeys.getSigningKey()).publicJwk;
  if (!key) return false;
  const claims = await verifyJwt(hint, key, { ignoreExpiration: true });
  return claims !== undefined && claims.iss === issuer;
}

async function handleEndSession(
  state: DevIdpState,
  config: DevIdpConfig,
  signingKeys: StaticSigningKeyProvider,
  issuer: string,
  request: Request,
): Promise<Response> {
  const params = await endSessionParameters(request);
  const requested = params.get("post_logout_redirect_uri");
  if (requested && !(await namesClient(params, signingKeys, issuer))) {
    const registrant = config.clients.find((client) =>
      postLogoutRedirectUrisOf(client).includes(requested),
    );
    if (registrant) params.set("client_id", registrant.id);
  }

  const url = new URL(request.url);
  url.search = params.toString();
  const response = await state.server.handleEndSessionRequest(
    new Request(url, { headers: request.headers }),
  );
  if (response.status === 302) {
    return new Response(null, { status: 303, headers: response.headers });
  }
  if (response.status !== 204) return response;

  const headers = new Headers(response.headers);
  headers.set("content-type", "text/html; charset=utf-8");
  headers.set("cache-control", "no-store");
  return requested
    ? new Response(
        messagePage(
          "Invalid logout request",
          "The session was dropped, but post_logout_redirect_uri must exactly match a redirect URI or post-logout redirect URI registered by the client the request names, or by any configured client when it names none.",
        ),
        { status: 400, headers },
      )
    : new Response(messagePage("Signed out", "The session was dropped."), {
        status: 200,
        headers,
      });
}

async function readJsonBody(
  request: Request,
): Promise<Record<string, unknown>> {
  const text = new TextDecoder().decode(await readBody(request));
  if (text.trim().length === 0) return {};
  const parsed: unknown = JSON.parse(text);
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("body must be a JSON object");
  }
  return parsed as Record<string, unknown>;
}

async function resolveRequestedUser(
  state: DevIdpState,
  body: Record<string, unknown>,
): Promise<DevIdpUser | undefined> {
  if (typeof body.userId === "string") {
    return await state.userService.get(body.userId);
  }
  if (typeof body.username === "string") {
    return await state.userService.findByUsername(body.username);
  }
  return undefined;
}

async function handleAdminSession(
  state: DevIdpState,
  request: Request,
): Promise<Response> {
  const body = await readJsonBody(request);
  const user = await resolveRequestedUser(state, body);
  if (!user) {
    return jsonError(400, 'no seeded user matched "userId" or "username"');
  }
  const sessionId = randomToken(16);
  state.sessions.set(sessionId, newSession(user.id));
  return new Response(
    JSON.stringify({
      sessionId,
      cookie: SESSION_COOKIE,
      user: { id: user.id, username: user.username },
    }),
    {
      status: 200,
      headers: {
        "content-type": "application/json",
        "cache-control": "no-store",
        "set-cookie": cookie(SESSION_COOKIE, sessionId),
      },
    },
  );
}

async function handleAdminTokens(
  state: DevIdpState,
  config: DevIdpConfig,
  request: Request,
): Promise<Response> {
  const body = await readJsonBody(request);
  const user = await resolveRequestedUser(state, body);
  if (!user) {
    return jsonError(400, 'no seeded user matched "userId" or "username"');
  }
  if (typeof body.clientId !== "string") {
    return jsonError(400, '"clientId" is required');
  }
  const client = await state.clientService.get(body.clientId);
  if (!client) return jsonError(400, `unknown client "${body.clientId}"`);
  if (!client.grants?.includes("authorization_code")) {
    return jsonError(
      400,
      `client "${client.id}" is not registered for the authorization_code grant`,
    );
  }
  const redirectUri =
    typeof body.redirectUri === "string"
      ? body.redirectUri
      : client.redirectUris?.[0];
  if (!redirectUri) {
    return jsonError(400, `client "${client.id}" has no redirect URI`);
  }
  const scope =
    typeof body.scope === "string"
      ? body.scope
      : config.scopesSupported.join(" ");

  const verifier = generateCodeVerifier();
  const origin = new URL(request.url).origin;
  const authorizeUrl = new URL("/authorize", origin);
  authorizeUrl.search = new URLSearchParams({
    response_type: "code",
    client_id: client.id,
    redirect_uri: redirectUri,
    scope,
    state: generateState(),
    code_challenge: await generateCodeChallenge(verifier),
    code_challenge_method: "S256",
  }).toString();

  const authorized = await state.server.handleAuthorizeRequest(
    new Request(authorizeUrl),
    () => Promise.resolve({ user }),
  );
  const location = authorized.headers.get("location");
  if (!location) {
    return jsonError(400, "the authorization request was rejected");
  }
  const authorizeParams = new URL(location).searchParams;
  const code = authorizeParams.get("code");
  if (!code) {
    return jsonError(
      400,
      authorizeParams.get("error_description") ??
        authorizeParams.get("error") ??
        "the authorization request failed",
    );
  }

  const form = new URLSearchParams({
    grant_type: "authorization_code",
    code,
    redirect_uri: redirectUri,
    client_id: client.id,
    code_verifier: verifier,
  });
  const secret = state.secrets.get(client.id);
  if (secret) form.set("client_secret", secret);
  return await state.server.handleTokenRequest(
    new Request(new URL("/token", origin), {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: form,
    }),
  );
}

function adminState(
  state: DevIdpState,
  config: DevIdpConfig,
  issuer: string,
): Response {
  return json({
    issuer,
    users: config.users.map((user) => ({
      id: user.id,
      username: user.username,
    })),
    clients: config.clients.map((client) => ({
      id: client.id,
      confidential: client.secret !== undefined,
      redirectUris: client.redirectUris,
      grants: client.grants,
      accessTokenFormat: client.accessTokenFormat ?? "opaque",
      audience: jwtAudienceOf(client),
    })),
    sessions: state.sessions.size,
  });
}

/** A running development identity provider. */
export interface DevIdentityProvider {
  /** Base URL the server is reachable at. */
  url: string;
  /** Issuer pinned at startup and stamped into every token and metadata document. */
  issuer: string;
  /** Token the `/__admin/` endpoints require in {@link ADMIN_TOKEN_HEADER}. */
  adminToken: string;
  /** Port the server bound. Resolved when the config asked for port `0`. */
  port: number;
  /** Hostname the server bound. */
  hostname: string;
  /** Resolves once the server has finished shutting down. */
  finished: Promise<void>;
  /** Stops accepting connections and drains in-flight requests. */
  shutdown(): Promise<void>;
}

/** Options for {@link startDevIdentityProvider}. */
export interface StartDevIdentityProviderOptions {
  /** Resolved configuration, as returned by the config parser. */
  config: DevIdpConfig;
  /**
   * Keys the server signs id_tokens with and publishes at `/jwks`: one, or one
   * per algorithm with the default first.
   */
  signingKeys: readonly SigningKey[];
  /**
   * Token the admin endpoints require. Generated when omitted; supply one so a
   * CI job can hold it before the server starts.
   */
  adminToken?: string;
  /**
   * Permits binding a non-loopback address, which exposes the admin endpoints
   * to the network. Refused unless this is explicitly set.
   */
  allowRemoteAccess?: boolean;
}

/**
 * Starts the development identity provider on a socket and resolves once it is
 * accepting connections.
 *
 * The caller owns the lifetime: keep the returned {@link DevIdentityProvider}
 * and call `shutdown()` (a test's `finally`, a CI teardown step). Nothing is
 * written to disk and no state survives the process.
 *
 * **This server is for development and CI only.** Its `/__admin/` endpoints
 * mint tokens for any seeded user without their password; they are gated by
 * {@link DevIdentityProvider.adminToken}, not by anything stronger.
 *
 * @throws {Error} When the config binds a non-loopback address without
 * `allowRemoteAccess`.
 *
 * @example
 * ```ts
 * const idp = await startDevIdentityProvider({
 *   config: defaultDevIdpConfig(),
 *   signingKeys: [await generateSigningKey()],
 * });
 * try {
 *   const discovery = await fetch(
 *     `${idp.url}/.well-known/openid-configuration`,
 *   );
 *   // ...point the app under test at the discovered endpoints.
 * } finally {
 *   await idp.shutdown();
 * }
 * ```
 */
export async function startDevIdentityProvider(
  options: StartDevIdentityProviderOptions,
): Promise<DevIdentityProvider> {
  const { config } = options;
  if (!isLoopbackHostname(config.hostname) && !options.allowRemoteAccess) {
    throw new Error(
      `refusing to bind ${config.hostname}: a non-loopback address exposes the ` +
        `admin endpoints, which mint tokens for any seeded user. Pass ` +
        `--unsafe-remote-access if the network really is one you control.`,
    );
  }
  if (
    options.adminToken !== undefined &&
    options.adminToken.length < MIN_ADMIN_TOKEN_LENGTH
  ) {
    throw new Error(
      `the admin token must be at least ${MIN_ADMIN_TOKEN_LENGTH} characters`,
    );
  }
  const adminToken = options.adminToken ?? randomToken(16);
  let quickSignIn = false;
  let allowedHosts: Set<string> | undefined;
  const issuer = { value: config.issuer ?? "" };
  const signingKeys = new StaticSigningKeyProvider(options.signingKeys);
  await assertClientsCanBeSigned(config, signingKeys);
  let state = await createState(config, signingKeys, issuer);

  const corsOrigins = corsOriginsOf(config);

  const handler = async (request: Request): Promise<Response> =>
    withSecurityHeaders(await answer(request));

  const answer = async (request: Request): Promise<Response> => {
    const host = request.headers.get("host")?.toLowerCase();
    if (allowedHosts && (!host || !allowedHosts.has(host))) {
      return jsonError(
        421,
        `this server does not answer for host ${JSON.stringify(host ?? "")}; use its issuer or the address it is bound to`,
      );
    }
    const { pathname } = new URL(request.url);
    if (!CORS_PATHS.has(pathname)) return await route(request, pathname);

    const origin = request.headers.get("origin");
    const allowed = origin !== null && corsOrigins.has(origin);
    if (
      origin !== null &&
      request.method === "OPTIONS" &&
      request.headers.has("access-control-request-method")
    ) {
      return answerPreflight(origin, allowed);
    }
    const routed = await route(request, pathname);
    const response = new Response(routed.body, routed);
    varyOnOrigin(response.headers);
    if (allowed) response.headers.set("access-control-allow-origin", origin);
    return response;
  };

  const route = async (
    request: Request,
    pathname: string,
  ): Promise<Response> => {
    const { method } = request;

    if (pathname.startsWith("/__admin/")) {
      const rejected = rejectUnauthorizedAdmin(request, adminToken);
      if (rejected) return rejected;
    }

    try {
      switch (pathname) {
        case "/":
          return htmlResponse(
            statusPage({
              issuer: issuer.value,
              users: config.users,
              clients: config.clients,
            }),
          );
        case "/authorize": {
          let authorizeRequest: Request;
          try {
            authorizeRequest =
              await state.server.authorizeRequestAsGet(request);
          } catch (error) {
            return state.server.resourceServer.handleAuthError(error);
          }
          return await state.server.handleAuthorizeRequest(
            authorizeRequest,
            authenticateUserFor(state, config, quickSignIn, authorizeRequest),
            config.consent === "prompt"
              ? handleConsentFor(state, authorizeRequest)
              : grantConsent,
          );
        }
        case "/token":
          return await state.server.handleTokenRequest(request);
        case "/revoke":
          return await state.server.handleRevocationRequest(request);
        case "/introspect":
          return await state.server.handleIntrospectionRequest(request);
        case "/userinfo":
          return await state.server.handleUserInfoRequest(request);
        case "/jwks":
          return await state.server.handleJwksRequest(request);
        case "/.well-known/openid-configuration":
          return await state.server.handleOidcMetadataRequest(request);
        case "/.well-known/oauth-authorization-server":
          return await state.server.handleMetadataRequest(request);
        case "/login":
          if (method === "POST") {
            return await handleLoginSubmission(
              state,
              config,
              quickSignIn,
              request,
            );
          }
          return htmlResponse(
            loginPageFor(
              state,
              config,
              quickSignIn,
              safeReturnTo(new URL(request.url).searchParams.get("return_to")),
            ),
          );
        case "/consent":
          if (method !== "POST") return jsonError(405, "method must be POST");
          return await handleConsentSubmission(state, request);
        case "/end_session":
        case "/logout":
          return await handleEndSession(
            state,
            config,
            signingKeys,
            issuer.value,
            request,
          );
        case "/__admin/reset":
          if (method !== "POST") return jsonError(405, "method must be POST");
          state = await createState(config, signingKeys, issuer);
          return json({ reset: true });
        case "/__admin/session":
          if (method !== "POST") return jsonError(405, "method must be POST");
          return await handleAdminSession(state, request);
        case "/__admin/tokens":
          if (method !== "POST") return jsonError(405, "method must be POST");
          return await handleAdminTokens(state, config, request);
        case "/__admin/state":
          return adminState(state, config, issuer.value);
        default:
          return jsonError(404, `no route for ${pathname}`);
      }
    } catch (error) {
      return jsonError(
        error instanceof BodyTooLargeError ? 413 : 400,
        error instanceof Error ? error.message : String(error),
      );
    }
  };

  const server = serveNode({
    fetch: handler,
    port: config.port,
    hostname: config.hostname,
    overrideGlobalObjects: false,
  }) as Server;
  await new Promise<void>((resolve, reject) => {
    server.once("listening", resolve);
    server.once("error", reject);
  });
  const { address: hostname, port } = server.address() as AddressInfo;
  quickSignIn = isLoopbackHostname(hostname);
  if (!quickSignIn && !options.allowRemoteAccess) {
    server.close();
    throw new Error(
      `refusing to serve on ${hostname}: ${config.hostname} resolved to an ` +
        `address that is not loopback, which exposes the admin endpoints. Pass ` +
        `--unsafe-remote-access if the network really is one you control.`,
    );
  }
  const host = hostname.includes(":") ? `[${hostname}]` : hostname;
  const url = `http://${host}:${port}`;
  issuer.value ||= `http://${
    WILDCARD_HOSTNAMES.has(hostname) ? "localhost" : host
  }:${port}`;
  if (quickSignIn) {
    allowedHosts = servedHosts(
      issuer.value,
      [hostname, config.hostname, "localhost", "127.0.0.1", "::1"],
      port,
    );
  } else if (!WILDCARD_HOSTNAMES.has(hostname)) {
    allowedHosts = servedHosts(issuer.value, [hostname, config.hostname], port);
  }
  const finished = new Promise<void>((resolve) => {
    server.once("close", resolve);
  });
  const shutdown = (): Promise<void> => {
    server.close();
    server.closeIdleConnections();
    return finished;
  };
  return {
    url,
    issuer: issuer.value,
    adminToken,
    hostname,
    port,
    finished,
    shutdown,
  };
}
