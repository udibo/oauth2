import { describe, expect, it, vi } from "vitest";
import { Secret } from "@udibo/oauth2/server";

import {
  MemoryAuthorizationCodeService,
  MemoryDeviceAuthorizationService,
  MemoryTokenStore,
} from "@udibo/oauth2/testing";

import app from "./main.ts";
import { appSessions, delivery } from "./oauth2/identity.ts";
import {
  bff,
  DEMO_CLIENT,
  DEMO_CLIENT_SECRET,
  deviceService,
  issuerSession,
  sessionStore,
  tokenGenerator,
  userService,
} from "./oauth2/server.ts";

function setCookieValue(res: Response, name: string): string | undefined {
  const setCookie = res.headers.get("set-cookie");
  if (!setCookie) return undefined;
  const match = new RegExp(`${name}=([^;]+)`).exec(setCookie);
  return match?.[1];
}

/**
 * Drives the OAuth2 dance up to the point where the SPA holds a BFF
 * session cookie. Mirrors what the SPA's "Sign in" button kicks off:
 *
 *   1. `POST /auth/login` builds an authorize URL, binds the `state` to
 *      this browser with the login-state cookie, and redirects.
 *   2. `GET /oauth2/authorize` → no IDP session → redirects to `/login`.
 *   3. `POST /login` with credentials opens an IDP session and
 *      redirects back to the authorize URL.
 *   4. `GET /oauth2/authorize` (with IDP session) → renders the consent
 *      page (200).
 *   5. `POST /consent` records the decision server-side (one-time,
 *      bound to user/client/scope), sets the `consent_id` cookie, and
 *      redirects back to the authorize endpoint.
 *   6. `GET /oauth2/authorize` (with the consent cookie) consumes the
 *      decision → redirects to `/auth/callback` with a code.
 *   7. `GET /auth/callback` — carrying the login-state cookie from step 1,
 *      without which it refuses a `state` this browser never started —
 *      exchanges the code, sets the BFF session cookie, redirects to
 *      `return_to`.
 */
async function signInThroughLoginForm(opts: {
  username: string;
  returnTo?: string;
  consent?: "approve" | "deny";
}): Promise<{ session: string; returnTo: string; idpSession: string }> {
  const { callbackPath, loginState, idpSession } =
    await authorizeThroughLoginForm(opts);
  const callbackRes = await app.request(callbackPath, {
    headers: { cookie: `${bff.loginStateCookieName}=${loginState}` },
  });
  expect(callbackRes.status).toBe(302);
  const session = setCookieValue(callbackRes, "oauth2_session")!;
  expect(typeof session).toBe("string");
  return {
    session,
    idpSession,
    returnTo: callbackRes.headers.get("Location")!,
  };
}

/**
 * Steps 1–6 of {@link signInThroughLoginForm}: stops at the redirect to
 * `/auth/callback`, so the code is minted but not yet exchanged.
 */
async function authorizeThroughLoginForm(opts: {
  username: string;
  returnTo?: string;
  consent?: "approve" | "deny";
}): Promise<{ callbackPath: string; loginState: string; idpSession: string }> {
  const returnTo = opts.returnTo ?? "/welcome";
  const consent = opts.consent ?? "approve";
  const loginRes = await app.request(
    `/auth/login?return_to=${encodeURIComponent(returnTo)}`,
    { method: "POST" },
  );
  expect(loginRes.status).toBe(302);
  const authorizeUrl = loginRes.headers.get("Location")!;
  const loginState = setCookieValue(loginRes, bff.loginStateCookieName)!;
  expect(typeof loginState).toBe("string");

  const authorizePath =
    new URL(authorizeUrl).pathname + new URL(authorizeUrl).search;
  const loginRedirectRes = await app.request(authorizePath);
  expect(loginRedirectRes.status).toBe(302);
  const loginUrl = loginRedirectRes.headers.get("Location")!;
  expect(loginUrl).toMatch(/^\/login\?return_to=/);

  const loginParam = new URL(loginUrl, "http://localhost").searchParams.get(
    "return_to",
  )!;
  const submitRes = await app.request("/login", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      username: opts.username,
      password: "password",
      return_to: loginParam,
    }),
  });
  expect(submitRes.status).toBe(302);
  const idpSession = setCookieValue(submitRes, "idp_session")!;
  expect(typeof idpSession).toBe("string");
  const resumedAuthorize = submitRes.headers.get("Location")!;
  const resumedPath =
    new URL(resumedAuthorize, "http://localhost").pathname +
    new URL(resumedAuthorize, "http://localhost").search;

  const consentPageRes = await app.request(resumedPath, {
    headers: { cookie: `idp_session=${idpSession}` },
  });
  expect(consentPageRes.status).toBe(200);
  const consentHtml = await consentPageRes.text();
  const queryMatch = consentHtml.match(
    /name="authorize_query" value="([^"]*)"/,
  );
  if (!queryMatch) {
    throw new Error("consent page is missing the authorize_query hidden input");
  }
  const authorizeQuery = queryMatch[1].replaceAll("&amp;", "&");

  const consentRes = await app.request("/consent", {
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded",
      cookie: `idp_session=${idpSession}`,
    },
    body: new URLSearchParams({
      decision: consent,
      authorize_query: authorizeQuery,
    }),
  });
  expect(consentRes.status).toBe(302);
  const consentId = setCookieValue(consentRes, "consent_id")!;
  expect(typeof consentId).toBe("string");
  const postConsentAuthorize = consentRes.headers.get("Location")!;
  const postConsentPath =
    new URL(postConsentAuthorize, "http://localhost").pathname +
    new URL(postConsentAuthorize, "http://localhost").search;

  const authorizeRes = await app.request(postConsentPath, {
    headers: { cookie: `idp_session=${idpSession}; consent_id=${consentId}` },
  });
  expect(authorizeRes.status).toBe(302);
  const callbackUrl = authorizeRes.headers.get("Location")!;
  expect(callbackUrl).toContain("/auth/callback");
  expect(callbackUrl).toContain("code=");

  return {
    callbackPath: new URL(callbackUrl).pathname + new URL(callbackUrl).search,
    loginState,
    idpSession,
  };
}

/** Resolve a path+search from a possibly-absolute URL. */
function toPath(u: string): string {
  const url = new URL(u, "http://localhost");
  return url.pathname + url.search;
}

/**
 * Completes an authorize flow that already has an IDP session — the post
 * sign-up / "start-fresh" path. Starting from either a `/auth/login` URL or an
 * authorize URL, drives the consent approval through to a BFF session cookie,
 * carrying the login-state cookie `/auth/login` set so `/auth/callback`
 * recognizes the `state` as one this browser started.
 */
async function approveConsentToSession(
  startUrl: string,
  idpSession: string,
  startedLoginState?: string,
): Promise<string> {
  const cookie = `idp_session=${idpSession}`;
  let authorizeUrl = startUrl;
  let loginState = startedLoginState;

  if (toPath(authorizeUrl).startsWith("/auth/login")) {
    const res = await app.request(toPath(authorizeUrl), {
      headers: { cookie },
    });
    expect(res.status).toBe(302);
    authorizeUrl = res.headers.get("Location")!;
    loginState = setCookieValue(res, bff.loginStateCookieName);
    expect(typeof loginState).toBe("string");
  }

  const consentPageRes = await app.request(toPath(authorizeUrl), {
    headers: { cookie },
  });
  expect(consentPageRes.status).toBe(200);
  const authorizeQuery = (await consentPageRes.text())
    .match(/name="authorize_query" value="([^"]*)"/)![1]
    .replaceAll("&amp;", "&");

  const consentRes = await app.request("/consent", {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded", cookie },
    body: new URLSearchParams({
      decision: "approve",
      authorize_query: authorizeQuery,
    }),
  });
  expect(consentRes.status).toBe(302);
  const consentId = setCookieValue(consentRes, "consent_id")!;

  const authorizeRes = await app.request(
    toPath(consentRes.headers.get("Location")!),
    { headers: { cookie: `${cookie}; consent_id=${consentId}` } },
  );
  expect(authorizeRes.status).toBe(302);
  const callbackUrl = authorizeRes.headers.get("Location")!;
  expect(callbackUrl).toContain("/auth/callback");

  const callbackRes = await app.request(toPath(callbackUrl), {
    headers: loginState
      ? { cookie: `${bff.loginStateCookieName}=${loginState}` }
      : {},
  });
  expect(callbackRes.status).toBe(302);
  const session = setCookieValue(callbackRes, "oauth2_session")!;
  expect(typeof session).toBe("string");
  return session;
}

interface AppSession {
  session: string;
  idpSession: string;
  accessToken: string;
  refreshToken: string;
}

async function appSession(username: string): Promise<AppSession> {
  const { session, idpSession } = await signInThroughLoginForm({ username });
  const stored = await sessionStore.read(session);
  expect(stored?.refreshToken?.expose()).toBeTypeOf("string");
  return {
    session,
    idpSession,
    accessToken: stored!.tokens.accessToken.expose(),
    refreshToken: stored!.refreshToken!.expose(),
  };
}

const clientAuthorization = `Basic ${btoa(`${DEMO_CLIENT.id}:${DEMO_CLIENT_SECRET}`)}`;

async function tokenEndpoint(
  path: string,
  params: Record<string, string>,
): Promise<Response> {
  return await app.request(path, {
    method: "POST",
    headers: {
      authorization: clientAuthorization,
      "content-type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams(params).toString(),
  });
}

async function refreshStatus(refreshToken: string): Promise<number> {
  const res = await tokenEndpoint("/oauth2/token", {
    grant_type: "refresh_token",
    refresh_token: refreshToken,
  });
  await res.body?.cancel();
  return res.status;
}

async function isActive(accessToken: string): Promise<boolean> {
  const res = await tokenEndpoint("/oauth2/introspect", { token: accessToken });
  expect(res.status).toBe(200);
  return (await res.json()).active === true;
}

async function reportsSignedIn(session: string): Promise<boolean> {
  const res = await app.request("/auth/session", {
    headers: { cookie: `oauth2_session=${session}` },
  });
  return (await res.json()).isAuthenticated === true;
}

async function apiMeStatus(session: string): Promise<number> {
  const res = await app.request("/api/me", {
    headers: { cookie: `oauth2_session=${session}` },
  });
  await res.body?.cancel();
  return res.status;
}

async function idpSessionIsLive(idpSession: string): Promise<boolean> {
  const res = await app.request("/device", {
    headers: { cookie: `idp_session=${idpSession}` },
  });
  await res.body?.cancel();
  return res.status === 200;
}

async function expectSignedOut(session: AppSession): Promise<void> {
  expect(await reportsSignedIn(session.session)).toBe(false);
  expect(await apiMeStatus(session.session)).toBe(401);
  expect(await refreshStatus(session.refreshToken)).toBe(400);
  expect(await isActive(session.accessToken)).toBe(false);
}

describe("app-with-own-auth example", () => {
  it("no machine client gets admin", async () => {
    const narrowed = await tokenEndpoint("/oauth2/token", {
      grant_type: "client_credentials",
      scope: "read admin",
    });
    expect(narrowed.status).toBe(200);
    expect(((await narrowed.json()) as { scope: string }).scope).toBe("read");
    const refused = await tokenEndpoint("/oauth2/token", {
      grant_type: "client_credentials",
      scope: "admin",
    });
    expect(refused.status).toBe(400);
    expect(((await refused.json()) as { error: string }).error).toBe(
      "invalid_scope",
    );
  });

  it("GET / returns the SPA index page", async () => {
    const res = await app.request("/");
    expect(res.status).toBe(200);
    const body = await res.text();
    expect(body).toContain("App with own auth");
    expect(body).toContain(`action="/auth/login"`);
    expect(body).toContain(">Sign in<");
  });

  it("GET / lists the seeded user credentials", async () => {
    const res = await app.request("/");
    const body = await res.text();
    expect(body).toContain("<code>admin</code>");
    expect(body).toContain("<code>user</code>");
    expect(body).toContain("<code>password</code>");
  });

  it("GET / links to create-account", async () => {
    const body = await (await app.request("/")).text();
    expect(body).toContain(`href="/create-account"`);
  });

  it("login form links to create-account (with return_to) and forgot-password", async () => {
    const res = await app.request(
      `/login?return_to=${encodeURIComponent(
        "/oauth2/authorize?client_id=spa",
      )}`,
    );
    const html = await res.text();
    expect(html).toContain("/create-account?return_to=");
    expect(html).toContain(`href="/forgot-password"`);
  });

  it("GET /create-account renders the sign-up form", async () => {
    const res = await app.request("/create-account");
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain("Create your account");
    expect(html).toContain('name="username"');
    expect(html).toContain('name="password"');
  });

  it("create-account (from scratch) starts a fresh login and lands authenticated", async () => {
    const createRes = await app.request("/create-account", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        username: "newbie",
        name: "New Bie",
        password: "hunter2hunter2",
      }),
    });
    expect(createRes.status).toBe(302);
    const idpSession = setCookieValue(createRes, "idp_session")!;
    expect(typeof idpSession).toBe("string");
    const location = createRes.headers.get("Location")!;
    expect(location).toMatch(/^\/auth\/login\?return_to=/);

    const session = await approveConsentToSession(location, idpSession);
    const probe = await app.request("/auth/session", {
      headers: { cookie: `oauth2_session=${session}` },
    });
    const body = await probe.json();
    expect(body.isAuthenticated).toBe(true);
    expect(body.user?.username).toBe("newbie");
  });

  it("create-account (mid-authorize) resumes the in-flight authorize URL", async () => {
    const authorizeUrl =
      "/oauth2/authorize?response_type=code&client_id=spa&state=abc";
    const res = await app.request("/create-account", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        username: "midflow",
        password: "hunter2hunter2",
        return_to: authorizeUrl,
      }),
    });
    expect(res.status).toBe(302);
    expect(res.headers.get("Location")).toBe(authorizeUrl);
    await res.body?.cancel();
  });

  it("create-account rejects a duplicate username", async () => {
    const res = await app.request("/create-account", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ username: "admin", password: "whatever12" }),
    });
    expect(res.status).toBe(409);
    expect(await res.text()).toContain("taken");
  });

  it("create-account rejects a too-short password", async () => {
    const res = await app.request("/create-account", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        username: "weak-pw-user",
        password: "short",
      }),
    });
    expect(res.status).toBe(422);
    expect(await res.text()).toContain("at least 8 characters");
  });

  it("create-account refuses an off-site return_to (open-redirect guard)", async () => {
    const res = await app.request("/create-account", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        username: "offsite",
        password: "hunter2hunter2",
        return_to: "https://evil.example/phish",
      }),
    });
    expect(res.status).toBe(302);
    expect(res.headers.get("Location")).toBe("/auth/login?return_to=%2F");
    await res.body?.cancel();
  });

  it("GET /forgot-password renders the request form", async () => {
    const res = await app.request("/forgot-password");
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain("Reset your password");
    expect(html).toContain('name="email"');
  });

  it("POST /forgot-password is enumeration-safe (identical response for any email)", async () => {
    const known = await app.request("/forgot-password", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ email: "admin@example.test" }),
    });
    const unknown = await app.request("/forgot-password", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ email: "nobody@example.test" }),
    });
    expect(known.status).toBe(200);
    expect(unknown.status).toBe(200);
    const knownBody = await known.text();
    const unknownBody = await unknown.text();
    expect(knownBody).toStrictEqual(unknownBody);
    expect(knownBody).toContain("If an account exists");
  });

  it("GET /auth/session returns isAuthenticated=false without a cookie", async () => {
    const res = await app.request("/auth/session");
    expect(res.status).toBe(200);
    expect(await res.json()).toStrictEqual({
      isAuthenticated: false,
      user: null,
    });
  });

  it("GET /api/me returns 401 without a session cookie", async () => {
    const res = await app.request("/api/me");
    expect(res.status).toBe(401);
  });

  it("GET /api/admin returns 401 without a session cookie", async () => {
    const res = await app.request("/api/admin");
    expect(res.status).toBe(401);
  });

  it("GET /oauth2/authorize redirects to /login when no IDP session exists", async () => {
    const url = new URL("http://localhost/oauth2/authorize");
    url.searchParams.set("response_type", "code");
    url.searchParams.set("client_id", "spa");
    url.searchParams.set("state", "xyz");
    url.searchParams.set("redirect_uri", "http://localhost:8001/auth/callback");
    url.searchParams.set(
      "code_challenge",
      "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
    );
    url.searchParams.set("code_challenge_method", "S256");
    const res = await app.request(url.pathname + url.search);
    expect(res.status).toBe(302);
    expect(res.headers.get("Location")).toMatch(/^\/login\?return_to=/);
  });

  it("POST /login with bad credentials returns 401 and re-renders the form", async () => {
    const res = await app.request("/login", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        username: "user",
        password: "wrong",
      }),
    });
    expect(res.status).toBe(401);
    const html = await res.text();
    expect(html).toContain("Invalid username or password");
  });

  it("POST /login refuses an off-site return_to (open-redirect guard)", async () => {
    for (const evil of ["https://evil.example/phish", "//evil.example"]) {
      const res = await app.request("/login", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          username: "admin",
          password: "password",
          return_to: evil,
        }),
      });
      expect(res.status).toBe(302);
      expect(res.headers.get("Location")).toBe("/");
      await res.body?.cancel();
    }

    const ok = await app.request("/login", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        username: "admin",
        password: "password",
        return_to: "/oauth2/authorize?response_type=code",
      }),
    });
    expect(ok.status).toBe(302);
    expect(ok.headers.get("Location")).toBe(
      "/oauth2/authorize?response_type=code",
    );
    await ok.body?.cancel();
  });

  it("end-to-end: login form → api → logout clears both sessions", async () => {
    const { session, idpSession } = await signInThroughLoginForm({
      username: "user",
    });

    const probeRes = await app.request("/auth/session", {
      headers: { cookie: `oauth2_session=${session}` },
    });
    const probeBody = await probeRes.json();
    expect(probeBody.isAuthenticated).toBe(true);
    expect(probeBody.user?.sub).toBe("user-1");
    expect(probeBody.user?.username).toBe("user");

    const apiRes = await app.request("/api/me", {
      headers: { cookie: `oauth2_session=${session}` },
    });
    expect(apiRes.status).toBe(200);
    const apiBody = await apiRes.json();
    expect(apiBody.sub).toBe("user-1");
    expect(apiBody.client).toBe("spa");

    const adminRes = await app.request("/api/admin", {
      headers: { cookie: `oauth2_session=${session}` },
    });
    expect(adminRes.status).toBe(403);
    expect(adminRes.headers.get("WWW-Authenticate")).toContain(
      "insufficient_scope",
    );

    const writeRes = await app.request("/api/write", {
      headers: { cookie: `oauth2_session=${session}` },
    });
    expect(writeRes.status).toBe(200);

    const logoutRes = await app.request("/auth/logout", {
      method: "POST",
      headers: { cookie: `oauth2_session=${session}` },
    });
    expect(logoutRes.status).toBe(303);

    const postLogoutProbe = await app.request("/auth/session", {
      headers: { cookie: `oauth2_session=${session}` },
    });
    const postLogoutBody = await postLogoutProbe.json();
    expect(postLogoutBody.isAuthenticated).toBe(false);

    const idpLogoutRes = await app.request("/logout", {
      method: "POST",
      headers: { cookie: `idp_session=${idpSession}` },
    });
    expect(idpLogoutRes.status).toBe(204);
  });

  it("POST /logout honors return_to (consent 'switch user'), else 204", async () => {
    const submitRes = await app.request("/login", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        username: "user",
        password: "password",
        return_to: "/",
      }),
    });
    const idpSession = setCookieValue(submitRes, "idp_session")!;

    const switchRes = await app.request("/logout", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        cookie: `idp_session=${idpSession}`,
      },
      body: new URLSearchParams({
        return_to: "/oauth2/authorize?client_id=spa",
      }),
    });
    expect(switchRes.status).toBe(302);
    expect(switchRes.headers.get("Location")).toBe(
      "/oauth2/authorize?client_id=spa",
    );

    const plainRes = await app.request("/logout", { method: "POST" });
    expect(plainRes.status).toBe(204);

    const evilRes = await app.request("/logout", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ return_to: "https://evil.example/" }),
    });
    expect(evilRes.status).toBe(204);
  });

  it("end-to-end: admin user gets the admin scope and /api/admin succeeds", async () => {
    const { session } = await signInThroughLoginForm({ username: "admin" });
    const adminRes = await app.request("/api/admin", {
      headers: { cookie: `oauth2_session=${session}` },
    });
    expect(adminRes.status).toBe(200);
    const body = await adminRes.json();
    expect(body.sub).toBe("user-admin");
    expect(body.scope).toContain("admin");
  });

  it("consent page narrows the displayed scope to what the user can grant", async () => {
    const loginRes = await app.request("/auth/login?return_to=/welcome", {
      method: "POST",
    });
    const authorizeUrl = loginRes.headers.get("Location")!;
    const authorizePath =
      new URL(authorizeUrl).pathname + new URL(authorizeUrl).search;
    const loginRedirectRes = await app.request(authorizePath);
    const loginUrl = loginRedirectRes.headers.get("Location")!;
    const loginParam = new URL(loginUrl, "http://localhost").searchParams.get(
      "return_to",
    )!;
    const submitRes = await app.request("/login", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        username: "user",
        password: "password",
        return_to: loginParam,
      }),
    });
    const idpSession = setCookieValue(submitRes, "idp_session")!;
    const resumed = submitRes.headers.get("Location")!;
    const resumedPath =
      new URL(resumed, "http://localhost").pathname +
      new URL(resumed, "http://localhost").search;
    const consentPage = await app.request(resumedPath, {
      headers: { cookie: `idp_session=${idpSession}` },
    });
    const html = await consentPage.text();
    expect(html).toContain("<code>read</code>");
    expect(html).toContain("<code>write</code>");
    expect(html).not.toContain("<code>admin</code>");
  });

  it("denying consent redirects the client with error=access_denied", async () => {
    const loginRes = await app.request("/auth/login?return_to=/welcome", {
      method: "POST",
    });
    const authorizePath =
      new URL(loginRes.headers.get("Location")!).pathname +
      new URL(loginRes.headers.get("Location")!).search;
    const loginRedirectRes = await app.request(authorizePath);
    const loginParam = new URL(
      loginRedirectRes.headers.get("Location")!,
      "http://localhost",
    ).searchParams.get("return_to")!;
    const submitRes = await app.request("/login", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        username: "user",
        password: "password",
        return_to: loginParam,
      }),
    });
    const idpSession = setCookieValue(submitRes, "idp_session")!;
    const resumedPath =
      new URL(submitRes.headers.get("Location")!, "http://localhost").pathname +
      new URL(submitRes.headers.get("Location")!, "http://localhost").search;
    const consentPage = await app.request(resumedPath, {
      headers: { cookie: `idp_session=${idpSession}` },
    });
    const html = await consentPage.text();
    const queryMatch = html.match(/name="authorize_query" value="([^"]*)"/)!;
    const authorizeQuery = queryMatch[1].replaceAll("&amp;", "&");

    const denyRes = await app.request("/consent", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        cookie: `idp_session=${idpSession}`,
      },
      body: new URLSearchParams({
        decision: "deny",
        authorize_query: authorizeQuery,
      }),
    });
    expect(denyRes.status).toBe(302);
    const back = denyRes.headers.get("Location")!;
    expect(back).not.toContain("consent=");
    const denyConsentId = setCookieValue(denyRes, "consent_id")!;

    const backPath =
      new URL(back, "http://localhost").pathname +
      new URL(back, "http://localhost").search;
    const followRes = await app.request(backPath, {
      headers: {
        cookie: `idp_session=${idpSession}; consent_id=${denyConsentId}`,
      },
    });
    expect(followRes.status).toBe(302);
    const errorLocation = followRes.headers.get("Location")!;
    expect(errorLocation).toContain("error=access_denied");
  });

  it("a forged ?consent=approve on the authorize URL cannot skip the prompt", async () => {
    const submitRes = await app.request("/login", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        username: "user",
        password: "password",
        return_to: "/",
      }),
    });
    const idpSession = setCookieValue(submitRes, "idp_session")!;

    const loginRes = await app.request("/auth/login?return_to=/welcome", {
      method: "POST",
    });
    const forged = new URL(loginRes.headers.get("Location")!);
    forged.searchParams.set("consent", "approve");
    const res = await app.request(forged.pathname + forged.search, {
      headers: { cookie: `idp_session=${idpSession}` },
    });

    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('action="/consent"');
  });

  it("POST /consent without an IDP session is rejected (cross-site POST can't mint a decision)", async () => {
    const res = await app.request("/consent", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        decision: "approve",
        authorize_query: "?client_id=spa",
      }),
    });
    expect(res.status).toBe(403);
    await res.body?.cancel();
  });

  it("GET /device redirects to /login when no IDP session is set", async () => {
    const res = await app.request("/device?user_code=ABCD-EFGH");
    expect(res.status).toBe(302);
    const loc = res.headers.get("Location")!;
    expect(loc).toMatch(/^\/login\?return_to=/);
    expect(loc).toContain(encodeURIComponent("/device?user_code="));
  });

  it("GET /device renders the code-entry form when signed in", async () => {
    const submitRes = await app.request("/login", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        username: "admin",
        password: "password",
        return_to: "/",
      }),
    });
    const idpSession = setCookieValue(submitRes, "idp_session")!;
    const res = await app.request("/device", {
      headers: { cookie: `idp_session=${idpSession}` },
    });
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain("Authorize a device");
    expect(html).toContain('name="user_code"');
  });

  it("device flow: request → enter code → approve issues a token", async () => {
    const deviceRes = await app.request("/oauth2/device_authorization", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: "spa",
        client_secret: "spa-secret",
        scope: "read write",
      }),
    });
    expect(deviceRes.status).toBe(200);
    const codes = (await deviceRes.json()) as {
      device_code: string;
      user_code: string;
      verification_uri: string;
    };
    expect(typeof codes.device_code).toBe("string");
    expect(typeof codes.user_code).toBe("string");

    const submitRes = await app.request("/login", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        username: "admin",
        password: "password",
        return_to: "/",
      }),
    });
    const idpSession = setCookieValue(submitRes, "idp_session")!;

    const approvalPageRes = await app.request("/device", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        cookie: `idp_session=${idpSession}`,
      },
      body: new URLSearchParams({ user_code: codes.user_code }),
    });
    expect(approvalPageRes.status).toBe(200);
    const approvalHtml = await approvalPageRes.text();
    expect(approvalHtml).toContain("Authorize <em>spa</em>");

    const approveRes = await app.request("/device", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        cookie: `idp_session=${idpSession}`,
      },
      body: new URLSearchParams({
        user_code: codes.user_code,
        decision: "approve",
      }),
    });
    expect(approveRes.status).toBe(200);
    expect(await approveRes.text()).toContain("Device approved");

    const tokenRes = await app.request("/oauth2/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        device_code: codes.device_code,
        client_id: "spa",
        client_secret: "spa-secret",
      }),
    });
    expect(tokenRes.status).toBe(200);
    const tokens = await tokenRes.json();
    expect(typeof tokens.access_token).toBe("string");
    expect(tokens.scope).toBe("read write");
  });
  it("device approval narrows the scope to what the user can grant", async () => {
    const deviceRes = await app.request("/oauth2/device_authorization", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        client_id: "spa",
        client_secret: "spa-secret",
        scope: "read write admin",
      }),
    });
    const codes = (await deviceRes.json()) as {
      device_code: string;
      user_code: string;
    };
    const submitRes = await app.request("/login", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        username: "user",
        password: "password",
        return_to: "/",
      }),
    });
    const idpSession = setCookieValue(submitRes, "idp_session")!;
    const approveRes = await app.request("/device", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        cookie: `idp_session=${idpSession}`,
      },
      body: new URLSearchParams({
        user_code: codes.user_code,
        decision: "approve",
      }),
    });
    expect(await approveRes.text()).toContain("Device approved");

    const tokenRes = await app.request("/oauth2/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        device_code: codes.device_code,
        client_id: "spa",
        client_secret: "spa-secret",
      }),
    });
    expect(tokenRes.status).toBe(200);
    expect((await tokenRes.json()).scope).toBe("read write");
  });

  it("POST /device without an IDP session redirects to /login and approves nothing", async () => {
    const deviceRes = await tokenEndpoint("/oauth2/device_authorization", {
      scope: "read",
    });
    const codes = (await deviceRes.json()) as {
      device_code: string;
      user_code: string;
    };
    const res = await app.request("/device", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        user_code: codes.user_code,
        decision: "approve",
      }),
    });
    expect(res.status).toBe(302);
    expect(res.headers.get("Location")).toMatch(/^\/login\?return_to=/);
    const poll = await tokenEndpoint("/oauth2/token", {
      grant_type: "urn:ietf:params:oauth:grant-type:device_code",
      device_code: codes.device_code,
    });
    expect((await poll.json()).error).toBe("authorization_pending");
  });

  it("the login form escapes the return_to it echoes", async () => {
    const res = await app.request("/login", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        username: "user",
        password: "wrong",
        return_to: '/"><script>alert(1)</script>',
      }),
    });
    expect(res.status).toBe(401);
    const html = await res.text();
    expect(html).not.toContain("<script>");
    expect(html).toContain("&lt;script&gt;");
  });

  /**
   * Records `user`'s approval on a fresh consent page and returns the
   * authorize path it redirects to, the IDP session and the consent id.
   */
  async function recordedConsent(): Promise<{
    authorizePath: string;
    idpSession: string;
    consentId: string;
  }> {
    const loginRes = await app.request("/auth/login?return_to=/welcome", {
      method: "POST",
    });
    const loginRedirectRes = await app.request(
      toPath(loginRes.headers.get("Location")!),
    );
    const loginParam = new URL(
      loginRedirectRes.headers.get("Location")!,
      "http://localhost",
    ).searchParams.get("return_to")!;
    const submitRes = await app.request("/login", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        username: "user",
        password: "password",
        return_to: loginParam,
      }),
    });
    const idpSession = setCookieValue(submitRes, "idp_session")!;
    const consentPage = await app.request(
      toPath(submitRes.headers.get("Location")!),
      { headers: { cookie: `idp_session=${idpSession}` } },
    );
    const authorizeQuery = (await consentPage.text())
      .match(/name="authorize_query" value="([^"]*)"/)![1]
      .replaceAll("&amp;", "&");
    const consentRes = await app.request("/consent", {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        cookie: `idp_session=${idpSession}`,
      },
      body: new URLSearchParams({
        decision: "approve",
        authorize_query: authorizeQuery,
      }),
    });
    expect(consentRes.status).toBe(302);
    return {
      authorizePath: toPath(consentRes.headers.get("Location")!),
      idpSession,
      consentId: setCookieValue(consentRes, "consent_id")!,
    };
  }

  async function expectConsentPage(res: Response): Promise<void> {
    expect(res.status).toBe(200);
    expect(await res.text()).toContain('action="/consent"');
  }

  it("a consent decision is taken once", async () => {
    const { authorizePath, idpSession, consentId } = await recordedConsent();
    const cookie = `idp_session=${idpSession}; consent_id=${consentId}`;
    const first = await app.request(authorizePath, { headers: { cookie } });
    expect(first.status).toBe(302);
    expect(first.headers.get("Location")).toContain("code=");
    await expectConsentPage(
      await app.request(authorizePath, { headers: { cookie } }),
    );
  });

  it("a consent decision does not apply to another user", async () => {
    const { authorizePath, consentId } = await recordedConsent();
    const adminRes = await app.request("/login", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        username: "admin",
        password: "password",
        return_to: "/",
      }),
    });
    const admin = setCookieValue(adminRes, "idp_session")!;
    await expectConsentPage(
      await app.request(authorizePath, {
        headers: { cookie: `idp_session=${admin}; consent_id=${consentId}` },
      }),
    );
  });

  it("a consent decision does not apply to another scope", async () => {
    const { authorizePath, idpSession, consentId } = await recordedConsent();
    const narrowed = new URL(authorizePath, "http://localhost");
    narrowed.searchParams.set("scope", "read");
    await expectConsentPage(
      await app.request(narrowed.pathname + narrowed.search, {
        headers: {
          cookie: `idp_session=${idpSession}; consent_id=${consentId}`,
        },
      }),
    );
  });
});

describe("prompt and max_age on the embedded authorization server", () => {
  async function startLoginWith(
    params: Record<string, string>,
  ): Promise<{ authorizePath: string; loginState: string }> {
    const loginRes = await app.request("/auth/login", { method: "POST" });
    expect(loginRes.status).toBe(302);
    const authorizeUrl = new URL(loginRes.headers.get("Location")!);
    for (const [name, value] of Object.entries(params)) {
      authorizeUrl.searchParams.set(name, value);
    }
    return {
      authorizePath: authorizeUrl.pathname + authorizeUrl.search,
      loginState: setCookieValue(loginRes, bff.loginStateCookieName)!,
    };
  }

  async function signInAgainFor(authorizePath: string): Promise<string> {
    const submitRes = await app.request("/login", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        username: "user",
        password: "password",
        return_to: authorizePath,
      }),
    });
    expect(submitRes.status).toBe(302);
    expect(toPath(submitRes.headers.get("Location")!)).toBe(authorizePath);
    return setCookieValue(submitRes, "idp_session")!;
  }

  function expectLoginRedirectFor(res: Response, authorizePath: string) {
    expect(res.status).toBe(302);
    const location = new URL(res.headers.get("Location")!, "http://localhost");
    expect(location.pathname).toBe("/login");
    expect(location.searchParams.get("return_to")).toBe(authorizePath);
  }

  it("prompt=login sends a signed-in user to sign in again, then issues a code", async () => {
    const { idpSession } = await signInThroughLoginForm({ username: "user" });
    const { authorizePath, loginState } = await startLoginWith({
      prompt: "login",
    });

    expectLoginRedirectFor(
      await app.request(authorizePath, {
        headers: { cookie: `idp_session=${idpSession}` },
      }),
      authorizePath,
    );

    const freshSession = await signInAgainFor(authorizePath);
    const session = await approveConsentToSession(
      authorizePath,
      freshSession,
      loginState,
    );
    const me = await app.request("/api/me", {
      headers: { cookie: `oauth2_session=${session}` },
    });
    expect(me.status).toBe(200);
  });

  it("prompt=login does not count a sign-in older than ten minutes", async () => {
    const { authorizePath } = await startLoginWith({ prompt: "login" });
    const freshSession = await signInAgainFor(authorizePath);

    vi.useFakeTimers({ now: Date.now() + 11 * 60 * 1000, toFake: ["Date"] });
    try {
      expectLoginRedirectFor(
        await app.request(authorizePath, {
          headers: { cookie: `idp_session=${freshSession}` },
        }),
        authorizePath,
      );
    } finally {
      vi.useRealTimers();
    }
  });

  it("prompt=login does not count a sign-in made for another authorize request", async () => {
    const first = await startLoginWith({ prompt: "login" });
    const freshSession = await signInAgainFor(first.authorizePath);
    const second = await startLoginWith({ prompt: "login" });

    expectLoginRedirectFor(
      await app.request(second.authorizePath, {
        headers: { cookie: `idp_session=${freshSession}` },
      }),
      second.authorizePath,
    );
  });

  it("max_age sends an older sign-in to sign in again", async () => {
    const { idpSession } = await signInThroughLoginForm({ username: "user" });
    const { authorizePath } = await startLoginWith({ max_age: "300" });

    vi.useFakeTimers({ now: Date.now() + 10 * 60 * 1000, toFake: ["Date"] });
    try {
      expectLoginRedirectFor(
        await app.request(authorizePath, {
          headers: { cookie: `idp_session=${idpSession}` },
        }),
        authorizePath,
      );
    } finally {
      vi.useRealTimers();
    }
  });

  it("max_age issues a code for a recent sign-in, reporting its auth_time", async () => {
    const { idpSession } = await signInThroughLoginForm({ username: "user" });
    const { authorizePath, loginState } = await startLoginWith({
      max_age: "300",
    });

    const session = await approveConsentToSession(
      authorizePath,
      idpSession,
      loginState,
    );
    expect(typeof session).toBe("string");
  });
});

describe("password reset flow", () => {
  async function createAccount(options: {
    username: string;
    email?: string;
    password?: string;
  }): Promise<void> {
    const res = await app.request("/create-account", {
      method: "POST",
      body: new URLSearchParams({
        username: options.username,
        name: options.username,
        email: options.email ?? "",
        password: options.password ?? "original-password-1",
        return_to: "/",
      }),
    });
    expect(res.status).toBe(302);
  }

  it("resets a password end to end with a single-use emailed link", async () => {
    const username = `reset-${crypto.randomUUID().slice(0, 8)}`;
    const email = `${username}@example.com`;
    await createAccount({ username, email });

    let resetUrl = "";
    using _hook = vi
      .spyOn(delivery, "sendPasswordReset")
      .mockImplementation((message) => {
        resetUrl = message.url!;
      });

    const requestRes = await app.request("/forgot-password", {
      method: "POST",
      body: new URLSearchParams({ email }),
    });
    expect(requestRes.status).toBe(200);
    expect(resetUrl).toContain("/reset-password?token=");

    const token = new URL(resetUrl).searchParams.get("token")!;
    const formRes = await app.request(`/reset-password?token=${token}`);
    expect(formRes.status).toBe(200);

    const resetRes = await app.request("/reset-password", {
      method: "POST",
      body: new URLSearchParams({ token, password: "new-password-12" }),
    });
    expect(resetRes.status).toBe(200);
    expect(await resetRes.text()).toContain("Password reset");

    const oldLogin = await app.request("/login", {
      method: "POST",
      body: new URLSearchParams({
        username,
        password: "original-password-1",
        return_to: "/",
      }),
    });
    expect(oldLogin.status).toBe(401);

    const newLogin = await app.request("/login", {
      method: "POST",
      body: new URLSearchParams({
        username,
        password: "new-password-12",
        return_to: "/",
      }),
    });
    expect(newLogin.status).toBe(302);

    const reuseRes = await app.request("/reset-password", {
      method: "POST",
      body: new URLSearchParams({ token, password: "again-password-1" }),
    });
    expect(reuseRes.status).toBe(400);
  });

  async function resetPasswordFor(email: string, password: string) {
    let resetUrl = "";
    using _hook = vi
      .spyOn(delivery, "sendPasswordReset")
      .mockImplementation((message) => {
        resetUrl = message.url!;
      });
    await app.request("/forgot-password", {
      method: "POST",
      body: new URLSearchParams({ email }),
    });
    const token = new URL(resetUrl).searchParams.get("token")!;
    const res = await app.request("/reset-password", {
      method: "POST",
      body: new URLSearchParams({ token, password }),
    });
    expect(res.status).toBe(200);
    await res.body?.cancel();
  }

  it("ends every app session and token the account held before the reset", async () => {
    const username = `ends-${crypto.randomUUID().slice(0, 8)}`;
    const email = `${username}@example.com`;
    await createAccount({ username, email, password: "password" });
    const first = await appSession(username);
    const second = await appSession(username);
    expect(await apiMeStatus(second.session)).toBe(200);

    await resetPasswordFor(email, "new-password-12");

    for (const session of [first, second]) {
      await expectSignedOut(session);
      expect(await idpSessionIsLive(session.idpSession)).toBe(false);
    }
  });

  it("leaves another account's app session and tokens alone", async () => {
    const username = `owner-${crypto.randomUUID().slice(0, 8)}`;
    const email = `${username}@example.com`;
    await createAccount({ username, email });
    const bystanderName = `bystander-${crypto.randomUUID().slice(0, 8)}`;
    await createAccount({
      username: bystanderName,
      email: `${bystanderName}@example.com`,
      password: "password",
    });
    const bystander = await appSession(bystanderName);

    await resetPasswordFor(email, "new-password-12");

    expect(await reportsSignedIn(bystander.session)).toBe(true);
    expect(await apiMeStatus(bystander.session)).toBe(200);
    expect(await isActive(bystander.accessToken)).toBe(true);
    expect(await idpSessionIsLive(bystander.idpSession)).toBe(true);
    expect(await refreshStatus(bystander.refreshToken)).toBe(200);
  });

  it("signs out whoever registered the address once its owner resets the password", async () => {
    const username = `squatter-${crypto.randomUUID().slice(0, 8)}`;
    const email = `owner-${crypto.randomUUID().slice(0, 8)}@example.com`;
    await createAccount({ username, email, password: "password" });
    const squatter = await appSession(username);

    await resetPasswordFor(email, "owners-own-secret");

    await expectSignedOut(squatter);
  });

  async function approvedDeviceCode(username: string): Promise<string> {
    const deviceRes = await tokenEndpoint("/oauth2/device_authorization", {
      scope: "read",
    });
    expect(deviceRes.status).toBe(200);
    const codes = (await deviceRes.json()) as {
      device_code: string;
      user_code: string;
    };
    const signInRes = await app.request("/login", {
      method: "POST",
      body: new URLSearchParams({
        username,
        password: "password",
        return_to: "/",
      }),
    });
    const idpSession = setCookieValue(signInRes, "idp_session")!;
    expect(typeof idpSession).toBe("string");
    const approveRes = await app.request("/device", {
      method: "POST",
      headers: { cookie: `idp_session=${idpSession}` },
      body: new URLSearchParams({
        user_code: codes.user_code,
        decision: "approve",
      }),
    });
    expect(await approveRes.text()).toContain("Device approved");
    return codes.device_code;
  }

  async function pollDevice(deviceCode: string): Promise<Response> {
    return await tokenEndpoint("/oauth2/token", {
      grant_type: "urn:ietf:params:oauth:grant-type:device_code",
      device_code: deviceCode,
    });
  }

  async function followCallback(pending: {
    callbackPath: string;
    loginState: string;
  }): Promise<Response> {
    const res = await app.request(pending.callbackPath, {
      headers: { cookie: `${bff.loginStateCookieName}=${pending.loginState}` },
    });
    await res.body?.cancel();
    return res;
  }

  it("refuses an authorization code minted before the reset", async () => {
    const username = `pending-${crypto.randomUUID().slice(0, 8)}`;
    const email = `${username}@example.com`;
    await createAccount({ username, email, password: "password" });
    const pending = await authorizeThroughLoginForm({ username });

    await resetPasswordFor(email, "new-password-12");

    const replayed = await followCallback(pending);
    expect(setCookieValue(replayed, "oauth2_session")).toBeUndefined();
  });

  it("issues no live session from a code exchange the reset interrupts", async () => {
    const username = `inflight-${crypto.randomUUID().slice(0, 8)}`;
    const email = `${username}@example.com`;
    await createAccount({ username, email, password: "password" });
    const pending = await authorizeThroughLoginForm({ username });

    const generateAccessToken = tokenGenerator.generateAccessToken;
    let resetDuringExchange = false;
    using _interleave = vi
      .spyOn(tokenGenerator, "generateAccessToken")
      .mockImplementation(async function (this: unknown, ...args) {
        if (!resetDuringExchange) {
          resetDuringExchange = true;
          await resetPasswordFor(email, "new-password-12");
        }
        return await generateAccessToken(...args);
      });

    const callback = await followCallback(pending);
    expect(resetDuringExchange).toBe(true);
    expect(setCookieValue(callback, "oauth2_session")).toBeUndefined();
  });

  it("refuses a device approved before the reset", async () => {
    const username = `device-${crypto.randomUUID().slice(0, 8)}`;
    const email = `${username}@example.com`;
    await createAccount({ username, email, password: "password" });
    const deviceCode = await approvedDeviceCode(username);

    await resetPasswordFor(email, "new-password-12");

    const poll = await pollDevice(deviceCode);
    expect(poll.status).toBe(400);
    expect((await poll.json()).access_token).toBeUndefined();
  });

  it("leaves no live token from a device exchange the reset interrupts", async () => {
    const username = `device-inflight-${crypto.randomUUID().slice(0, 8)}`;
    const email = `${username}@example.com`;
    await createAccount({ username, email, password: "password" });
    const deviceCode = await approvedDeviceCode(username);

    const revoke = MemoryDeviceAuthorizationService.prototype.revoke;
    let resetRan = false;
    using _interleave = vi
      .spyOn(MemoryDeviceAuthorizationService.prototype, "revoke")
      .mockImplementation(async function (this: unknown, authorization) {
        const claimed = await revoke.call(this, authorization);
        if (!resetRan) {
          resetRan = true;
          await resetPasswordFor(email, "new-password-12");
        }
        return claimed;
      });

    const poll = await pollDevice(deviceCode);
    expect(poll.status).toBe(200);
    const { access_token } = await poll.json();
    if (!resetRan) {
      resetRan = true;
      await resetPasswordFor(email, "new-password-12");
    }

    expect(await isActive(access_token)).toBe(false);
  });

  /**
   * Holds an exchange after it mints its access token and before it claims
   * its code or device approval, until the reset reaches `revoke` on `store`;
   * the exchange then claims and finishes before the reset goes on.
   */
  async function exchangeMidReset(
    store: { revoke(this: unknown, ...args: never[]): Promise<boolean> },
    exchange: () => Promise<Response>,
    reset: () => Promise<void>,
  ): Promise<{ response: Response; accessToken: string }> {
    const generateAccessToken = tokenGenerator.generateAccessToken;
    const minted = Promise.withResolvers<string>();
    const claim = Promise.withResolvers<void>();
    using _holdExchange = vi
      .spyOn(tokenGenerator, "generateAccessToken")
      .mockImplementation(async function (this: unknown, ...args) {
        const accessToken = await generateAccessToken(...args);
        minted.resolve(Secret.from(accessToken).expose());
        await claim.promise;
        return accessToken;
      });
    const exchanged = exchange();
    const accessToken = await minted.promise;

    const revoke = store.revoke;
    let claimedDuringReset = false;
    using _claimMidReset = vi
      .spyOn(store, "revoke")
      .mockImplementation(async function (this: unknown, ...args: never[]) {
        if (!claimedDuringReset) {
          claimedDuringReset = true;
          claim.resolve();
          await exchanged;
        }
        return await revoke.apply(this, args);
      });

    await reset();
    expect(claimedDuringReset).toBe(true);
    return { response: await exchanged, accessToken };
  }

  it("refuses a code an authorize request saves after the reset ended its IDP session", async () => {
    const username = `straddle-${crypto.randomUUID().slice(0, 8)}`;
    const email = `${username}@example.com`;
    await createAccount({ username, email, password: "password" });

    const saveCode = MemoryAuthorizationCodeService.prototype.save;
    let resetBeforeSave = false;
    using _straddle = vi
      .spyOn(MemoryAuthorizationCodeService.prototype, "save")
      .mockImplementation(async function (this: unknown, code) {
        if (!resetBeforeSave) {
          resetBeforeSave = true;
          await resetPasswordFor(email, "new-password-12");
        }
        return await saveCode.call(this, code);
      });
    const pending = await authorizeThroughLoginForm({ username });

    expect(resetBeforeSave).toBe(true);
    const callback = await followCallback(pending);
    expect(setCookieValue(callback, "oauth2_session")).toBeUndefined();
  });

  it("refuses a device approval stored after the reset ended its IDP session", async () => {
    const username = `device-straddle-${crypto.randomUUID().slice(0, 8)}`;
    const email = `${username}@example.com`;
    await createAccount({ username, email, password: "password" });

    const approve = MemoryDeviceAuthorizationService.prototype.approve;
    let resetBeforeApproval = false;
    using _straddle = vi
      .spyOn(MemoryDeviceAuthorizationService.prototype, "approve")
      .mockImplementation(async function (this: unknown, ...args) {
        if (!resetBeforeApproval) {
          resetBeforeApproval = true;
          await resetPasswordFor(email, "new-password-12");
        }
        return await approve.apply(this, args);
      });
    const deviceCode = await approvedDeviceCode(username);

    expect(resetBeforeApproval).toBe(true);
    const poll = await pollDevice(deviceCode);
    expect(poll.status).toBe(400);
    expect((await poll.json()).access_token).toBeUndefined();
  });

  it("keeps a device approval bound to the session that approved it when later approvals of the same code fail", async () => {
    const username = `device-rebind-${crypto.randomUUID().slice(0, 8)}`;
    await createAccount({
      username,
      email: `${username}@example.com`,
      password: "password",
    });
    const deviceRes = await tokenEndpoint("/oauth2/device_authorization", {
      scope: "read",
    });
    const codes = (await deviceRes.json()) as {
      device_code: string;
      user_code: string;
    };
    const signIn = async (): Promise<string> => {
      const res = await app.request("/login", {
        method: "POST",
        body: new URLSearchParams({
          username,
          password: "password",
          return_to: "/",
        }),
      });
      return setCookieValue(res, "idp_session")!;
    };
    const approver = await signIn();
    const other = await signIn();

    const approve = MemoryDeviceAuthorizationService.prototype.approve;
    const entered: { session?: string; turn: PromiseWithResolvers<void> }[] =
      [];
    const allEntered = Promise.withResolvers<void>();
    using _hold = vi
      .spyOn(MemoryDeviceAuthorizationService.prototype, "approve")
      .mockImplementation(async function (this: unknown, ...args) {
        const turn = Promise.withResolvers<void>();
        entered.push({ session: issuerSession.getStore(), turn });
        if (entered.length === 3) allEntered.resolve();
        await turn.promise;
        return await approve.apply(this, args);
      });
    const approveAs = async (idpSession: string): Promise<Response> =>
      app.request("/device", {
        method: "POST",
        headers: { cookie: `idp_session=${idpSession}` },
        body: new URLSearchParams({
          user_code: codes.user_code,
          decision: "approve",
        }),
      });
    const responses = [approveAs(approver), approveAs(other), approveAs(other)];
    await allEntered.promise;
    expect(entered.filter((call) => call.session === approver)).toHaveLength(1);
    entered.find((call) => call.session === approver)?.turn.resolve();
    const approverText = await (await responses[0]!).text();
    for (const call of entered.filter((call) => call.session !== approver)) {
      call.turn.resolve();
    }
    const texts = [
      approverText,
      ...(await Promise.all(
        responses.slice(1).map(async (res) => await (await res).text()),
      )),
    ];
    expect(
      texts.filter((text) => text.includes("Device approved")),
    ).toHaveLength(1);

    await app.request("/logout", {
      method: "POST",
      headers: { cookie: `idp_session=${other}` },
    });

    const poll = await pollDevice(codes.device_code);
    expect(poll.status).toBe(200);
    expect((await poll.json()).access_token).toEqual(expect.any(String));
  });

  it("tells a device polling between its approval and the approval's session binding to keep waiting", async () => {
    const username = `device-gap-${crypto.randomUUID().slice(0, 8)}`;
    await createAccount({
      username,
      email: `${username}@example.com`,
      password: "password",
    });
    const deviceRes = await tokenEndpoint("/oauth2/device_authorization", {
      scope: "read",
    });
    const codes = (await deviceRes.json()) as {
      device_code: string;
      user_code: string;
    };
    const signInRes = await app.request("/login", {
      method: "POST",
      body: new URLSearchParams({
        username,
        password: "password",
        return_to: "/",
      }),
    });
    const idpSession = setCookieValue(signInRes, "idp_session")!;
    const approve = MemoryDeviceAuthorizationService.prototype.approve;
    let gapPoll: Response | undefined;
    using _gap = vi
      .spyOn(MemoryDeviceAuthorizationService.prototype, "approve")
      .mockImplementation(async function (this: unknown, ...args) {
        const approved = await approve.apply(this, args);
        gapPoll = await pollDevice(codes.device_code);
        return approved;
      });

    const approveRes = await app.request("/device", {
      method: "POST",
      headers: { cookie: `idp_session=${idpSession}` },
      body: new URLSearchParams({
        user_code: codes.user_code,
        decision: "approve",
      }),
    });
    expect(await approveRes.text()).toContain("Device approved");

    expect(await gapPoll?.json()).toStrictEqual({
      error: "authorization_pending",
      error_description: expect.any(String),
    });
    const bound = await deviceService.getByDeviceCode(codes.device_code);
    expect(bound?.authorized).toBe(true);
    expect(bound?.user?.username).toBe(username);
  });

  it("leaves no live session from a code claimed while the reset runs", async () => {
    const username = `claim-${crypto.randomUUID().slice(0, 8)}`;
    const email = `${username}@example.com`;
    await createAccount({ username, email, password: "password" });
    const pending = await authorizeThroughLoginForm({ username });

    const { response, accessToken } = await exchangeMidReset(
      MemoryAuthorizationCodeService.prototype,
      () => followCallback(pending),
      () => resetPasswordFor(email, "new-password-12"),
    );

    const session = setCookieValue(response, "oauth2_session");
    expect(session).toBeDefined();
    expect(await reportsSignedIn(session!)).toBe(false);
    expect(await isActive(accessToken)).toBe(false);
  });

  it("leaves no live token from a device approval claimed while the reset runs", async () => {
    const username = `device-claim-${crypto.randomUUID().slice(0, 8)}`;
    const email = `${username}@example.com`;
    await createAccount({ username, email, password: "password" });
    const deviceCode = await approvedDeviceCode(username);

    const { response, accessToken } = await exchangeMidReset(
      MemoryDeviceAuthorizationService.prototype,
      () => pollDevice(deviceCode),
      () => resetPasswordFor(email, "new-password-12"),
    );

    expect(response.status).toBe(200);
    await response.body?.cancel();
    expect(await isActive(accessToken)).toBe(false);
  });

  it("leaves no live token from a refresh the reset interrupts", async () => {
    const username = `refresh-${crypto.randomUUID().slice(0, 8)}`;
    const email = `${username}@example.com`;
    await createAccount({ username, email, password: "password" });
    const session = await appSession(username);

    const getRefreshToken = MemoryTokenStore.prototype.getRefreshToken;
    let resetDuringRefresh = false;
    using _interleave = vi
      .spyOn(MemoryTokenStore.prototype, "getRefreshToken")
      .mockImplementation(async function (this: unknown, refreshToken) {
        const record = await getRefreshToken.call(this, refreshToken);
        if (!resetDuringRefresh && refreshToken === session.refreshToken) {
          resetDuringRefresh = true;
          await resetPasswordFor(email, "new-password-12");
        }
        return record;
      });

    expect(await refreshStatus(session.refreshToken)).toBe(400);
    expect(resetDuringRefresh).toBe(true);
  });

  it("revokeOthers keeps the named IDP session and ends every other session and token", async () => {
    const username = `others-${crypto.randomUUID().slice(0, 8)}`;
    await createAccount({ username, password: "password" });
    const current = await appSession(username);
    const other = await appSession(username);
    const user = await userService.findByUsername(username);

    await appSessions.revokeOthers(user!.id, current.idpSession);

    expect(await idpSessionIsLive(current.idpSession)).toBe(true);
    expect(await idpSessionIsLive(other.idpSession)).toBe(false);
    await expectSignedOut(current);
    await expectSignedOut(other);

    const resumed = await approveConsentToSession(
      "/auth/login?return_to=/",
      current.idpSession,
    );
    expect(await apiMeStatus(resumed)).toBe(200);
  });

  it("revokeOthers refuses a device another session approved", async () => {
    const username = `others-device-${crypto.randomUUID().slice(0, 8)}`;
    await createAccount({ username, password: "password" });
    const deviceCode = await approvedDeviceCode(username);
    const signInRes = await app.request("/login", {
      method: "POST",
      body: new URLSearchParams({
        username,
        password: "password",
        return_to: "/",
      }),
    });
    const current = setCookieValue(signInRes, "idp_session")!;
    const user = await userService.findByUsername(username);

    await appSessions.revokeOthers(user!.id, current);

    const poll = await pollDevice(deviceCode);
    expect(poll.status).toBe(400);
    expect((await poll.json()).access_token).toBeUndefined();
  });

  it("rejects a too-short new password without burning the token", async () => {
    const username = `weak-${crypto.randomUUID().slice(0, 8)}`;
    const email = `${username}@example.com`;
    await createAccount({ username, email });

    let resetUrl = "";
    using _hook = vi
      .spyOn(delivery, "sendPasswordReset")
      .mockImplementation((message) => {
        resetUrl = message.url!;
      });
    await app.request("/forgot-password", {
      method: "POST",
      body: new URLSearchParams({ email }),
    });
    const token = new URL(resetUrl).searchParams.get("token")!;

    const weakRes = await app.request("/reset-password", {
      method: "POST",
      body: new URLSearchParams({ token, password: "short" }),
    });
    expect(weakRes.status).toBe(422);
    expect(await weakRes.text()).toContain("at least 8 characters");

    const retryRes = await app.request("/reset-password", {
      method: "POST",
      body: new URLSearchParams({ token, password: "long-enough-12" }),
    });
    expect(retryRes.status).toBe(200);
  });

  it("matches reset emails case-insensitively", async () => {
    let sent = false;
    using _hook = vi
      .spyOn(delivery, "sendPasswordReset")
      .mockImplementation(() => {
        sent = true;
      });
    const res = await app.request("/forgot-password", {
      method: "POST",
      body: new URLSearchParams({ email: "ADMIN@Example.com" }),
    });
    expect(res.status).toBe(200);
    expect(sent).toBe(true);
  });

  it("responds identically for unknown and known emails", async () => {
    using _hook = vi
      .spyOn(delivery, "sendPasswordReset")
      .mockImplementation(() => {});
    const known = await app.request("/forgot-password", {
      method: "POST",
      body: new URLSearchParams({ email: "admin@example.com" }),
    });
    const unknown = await app.request("/forgot-password", {
      method: "POST",
      body: new URLSearchParams({ email: "nobody@example.com" }),
    });
    expect(known.status).toBe(unknown.status);
    expect(await known.text()).toStrictEqual(await unknown.text());
  });

  it("rejects an invalid reset link", async () => {
    const res = await app.request("/reset-password?token=garbage");
    expect(res.status).toBe(400);
  });
});

describe("email verification flow", () => {
  it("verifies a new account's email with a single-use link", async () => {
    const username = `verify-${crypto.randomUUID().slice(0, 8)}`;
    const email = `${username}@example.com`;

    let verifyUrl = "";
    using _hook = vi
      .spyOn(delivery, "sendEmailVerification")
      .mockImplementation((message) => {
        verifyUrl = message.url!;
      });

    const createRes = await app.request("/create-account", {
      method: "POST",
      body: new URLSearchParams({
        username,
        name: username,
        email,
        password: "signup-password-1",
        return_to: "/",
      }),
    });
    expect(createRes.status).toBe(302);
    expect(verifyUrl).toContain("/verify-email?token=");
    const cookie = `idp_session=${setCookieValue(createRes, "idp_session")}`;

    const user = await userService.findByUsername(username);
    expect(user?.emailVerified).toBe(false);

    const token = new URL(verifyUrl).searchParams.get("token")!;
    const signedOut = await app.request(`/verify-email?token=${token}`);
    expect(signedOut.status).toBe(401);
    expect(await signedOut.text()).toContain("Sign in to verify your email");
    expect((await userService.findByUsername(username))?.emailVerified).toBe(
      false,
    );

    const verifyRes = await app.request(`/verify-email?token=${token}`, {
      headers: { cookie },
    });
    expect(verifyRes.status).toBe(200);
    expect(await verifyRes.text()).toContain("Email verified");
    expect((await userService.findByUsername(username))?.emailVerified).toBe(
      true,
    );

    const reuse = await app.request(`/verify-email?token=${token}`, {
      headers: { cookie },
    });
    expect(reuse.status).toBe(400);
  });

  it("rejects a missing or garbage token", async () => {
    const missing = await app.request("/verify-email");
    expect(missing.status).toBe(400);
    const garbage = await app.request("/verify-email?token=garbage");
    expect(garbage.status).toBe(400);
  });
});
