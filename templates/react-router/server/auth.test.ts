/**
 * Hermetic tests of the auth layer. Everything runs in-process via
 * `app.request(...)` — no sockets, no build, no React Router. The helpers walk the same
 * redirect chain the browser follows: identity form post → issuer session →
 * authorize → BFF callback → session cookie, carrying the login-state cookie
 * `/auth/login` sets so the callback recognizes the `state` as this browser's.
 *
 * @module
 */

import { describe, expect, it, vi } from "vitest";

import {
  MemoryAuthorizationCodeService,
  MemoryTokenService,
} from "@udibo/oauth2/testing";

import app from "./auth.ts";
import { config } from "./config.ts";
import { appSessions, delivery, lockout } from "./oauth2/identity.ts";
import {
  APP_CLIENT,
  bff,
  DEMO_PASSWORD,
  DEMO_USER,
  sessionStore,
  userService,
} from "./oauth2/server.ts";

function setCookieValue(res: Response, name: string): string | undefined {
  for (const value of res.headers.getSetCookie()) {
    const match = new RegExp(`^${name}=([^;]+)`).exec(value);
    if (match) return match[1];
  }
  return undefined;
}

function toPath(url: string): string {
  const parsed = new URL(url, "http://localhost:8000");
  return parsed.pathname + parsed.search;
}

interface SessionCookies {
  idpSession: string;
  bffSession: string;
  landedOn: string;
}

/**
 * Follows the redirect chain from a successful `/identity/*` response through
 * the authorize flow to a BFF session cookie, mirroring what the browser's
 * `fetch` does when it follows the redirects.
 */
async function followToSession(identityRes: Response): Promise<SessionCookies> {
  expect(identityRes.status).toBe(302);
  const idpSession = setCookieValue(identityRes, "idp_session")!;
  expect(typeof idpSession).toBe("string");
  const cookie = `idp_session=${idpSession}`;

  let location = identityRes.headers.get("location")!;
  let loginState: string | undefined;
  if (toPath(location).startsWith("/auth/login")) {
    const res = await app.request(toPath(location), { headers: { cookie } });
    expect(res.status).toBe(302);
    location = res.headers.get("location")!;
    loginState = setCookieValue(res, bff.loginStateCookieName);
    expect(typeof loginState).toBe("string");
  }

  const authorizeRes = await app.request(toPath(location), {
    headers: { cookie },
  });
  expect(authorizeRes.status).toBe(302);
  const callbackUrl = authorizeRes.headers.get("location")!;
  expect(callbackUrl).toContain("/auth/callback");
  expect(callbackUrl).toContain("code=");

  const callbackRes = await app.request(toPath(callbackUrl), {
    headers: loginState
      ? { cookie: `${bff.loginStateCookieName}=${loginState}` }
      : {},
  });
  expect(callbackRes.status).toBe(302);
  const bffSession = setCookieValue(callbackRes, "oauth2_session")!;
  expect(typeof bffSession).toBe("string");
  return {
    idpSession,
    bffSession,
    landedOn: callbackRes.headers.get("location")!,
  };
}

async function signIn(options: {
  email: string;
  password: string;
  returnTo?: string;
}): Promise<Response> {
  const query = options.returnTo
    ? `?return_to=${encodeURIComponent(options.returnTo)}`
    : "";
  return await app.request(`/identity/signin${query}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      identifier: options.email,
      password: options.password,
    }),
  });
}

async function signUp(options: {
  name: string;
  email: string;
  password: string;
}): Promise<Response> {
  return await app.request("/identity/signup", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(options),
  });
}

async function requestResetToken(email: string): Promise<string> {
  let resetUrl = "";
  using _hook = vi
    .spyOn(delivery, "sendPasswordReset")
    .mockImplementation((message) => {
      resetUrl = message.url!;
    });
  const request = await app.request("/identity/password/reset-request", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ email }),
  });
  expect(request.status).toBe(200);
  await request.body?.cancel();
  expect(resetUrl).toContain("/reset-password?token=");
  return new URL(resetUrl).searchParams.get("token")!;
}

async function resetPassword(email: string, password: string): Promise<void> {
  const token = await requestResetToken(email);
  const reset = await app.request("/identity/password/reset", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ token, password }),
  });
  expect(reset.status).toBe(200);
  await reset.body?.cancel();
}

async function reportsSignedIn(bffSession: string): Promise<boolean> {
  const probe = await app.request("/auth/session", {
    headers: { cookie: `oauth2_session=${bffSession}`, "x-csrf": "1" },
  });
  expect(probe.status).toBe(200);
  return (await probe.json()).isAuthenticated === true;
}

async function apiMeStatus(bffSession: string): Promise<number> {
  const res = await app.request("/api/me", {
    headers: { cookie: `oauth2_session=${bffSession}`, "x-csrf": "1" },
  });
  await res.body?.cancel();
  return res.status;
}

interface AppSession extends SessionCookies {
  accessToken: string;
  refreshToken: string;
}

async function appSession(identityRes: Response): Promise<AppSession> {
  const cookies = await followToSession(identityRes);
  const stored = await sessionStore.read(cookies.bffSession);
  expect(stored?.refreshToken).toBeTypeOf("string");
  return {
    ...cookies,
    accessToken: stored!.tokens.accessToken,
    refreshToken: stored!.refreshToken!,
  };
}

const clientAuthorization = `Basic ${btoa(`${APP_CLIENT.id}:${config.clientSecret}`)}`;

async function refreshStatus(refreshToken: string): Promise<number> {
  const res = await app.request("/oauth2/token", {
    method: "POST",
    headers: {
      authorization: clientAuthorization,
      "content-type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: refreshToken,
    }).toString(),
  });
  await res.body?.cancel();
  return res.status;
}

async function isActive(accessToken: string): Promise<boolean> {
  const res = await app.request("/oauth2/introspect", {
    method: "POST",
    headers: {
      authorization: clientAuthorization,
      "content-type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams({ token: accessToken }).toString(),
  });
  expect(res.status).toBe(200);
  return (await res.json()).active === true;
}

async function issuerSessionIsLive(idpSession: string): Promise<boolean> {
  const login = await app.request("/auth/login?return_to=/dashboard");
  const authorize = await app.request(toPath(login.headers.get("location")!), {
    headers: { cookie: `idp_session=${idpSession}` },
  });
  await authorize.body?.cancel();
  return (authorize.headers.get("location") ?? "").includes("/auth/callback");
}

function uniqueEmail(prefix: string): string {
  return `${prefix}-${crypto.randomUUID().slice(0, 8)}@example.com`;
}

interface PendingCallback {
  callbackPath: string;
  loginState: string;
}

/**
 * Walks `/auth/login` → `/oauth2/authorize` with a signed-in issuer session and
 * stops at the redirect to `/auth/callback`, so the code is minted but not yet
 * exchanged.
 */
async function pendingCallback(idpSession: string): Promise<PendingCallback> {
  const login = await app.request("/auth/login?return_to=/dashboard");
  expect(login.status).toBe(302);
  const loginState = setCookieValue(login, bff.loginStateCookieName)!;
  expect(typeof loginState).toBe("string");
  const authorize = await app.request(toPath(login.headers.get("location")!), {
    headers: { cookie: `idp_session=${idpSession}` },
  });
  expect(authorize.status).toBe(302);
  const callbackUrl = authorize.headers.get("location")!;
  expect(callbackUrl).toContain("/auth/callback");
  expect(callbackUrl).toContain("code=");
  return { callbackPath: toPath(callbackUrl), loginState };
}

async function followCallback(pending: PendingCallback): Promise<Response> {
  const res = await app.request(pending.callbackPath, {
    headers: { cookie: `${bff.loginStateCookieName}=${pending.loginState}` },
  });
  await res.body?.cancel();
  return res;
}

async function refresh(
  refreshToken: string,
): Promise<{ access_token: string; refresh_token: string }> {
  const res = await app.request("/oauth2/token", {
    method: "POST",
    headers: {
      authorization: clientAuthorization,
      "content-type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: refreshToken,
    }).toString(),
  });
  expect(res.status).toBe(200);
  return await res.json();
}

function casingVariants(email: string, count: number): string[] {
  const letters = [...email].flatMap((char, index) =>
    /[a-z]/.test(char) ? [index] : [],
  );
  expect(letters.length).toBeGreaterThanOrEqual(count);
  return letters
    .slice(0, count)
    .map(
      (index) =>
        email.slice(0, index) +
        email[index].toUpperCase() +
        email.slice(index + 1),
    );
}

describe("sign-in", () => {
  it("signs the demo user in end to end and reports the session", async () => {
    const { bffSession, landedOn } = await followToSession(
      await signIn({
        email: DEMO_USER.email,
        password: DEMO_PASSWORD,
        returnTo: "/dashboard",
      }),
    );
    expect(landedOn).toBe("/dashboard");

    const probe = await app.request("/auth/session", {
      headers: { cookie: `oauth2_session=${bffSession}`, "x-csrf": "1" },
    });
    expect(probe.status).toBe(200);
    const session = await probe.json();
    expect(session.isAuthenticated).toBe(true);
    expect(session.user.sub).toStrictEqual(DEMO_USER.id);
    expect(session.user.email).toStrictEqual(DEMO_USER.email);
  });

  it("matches the email case-insensitively", async () => {
    const res = await signIn({
      email: "Demo@Example.com",
      password: DEMO_PASSWORD,
    });
    expect(res.status).toBe(302);
    await res.body?.cancel();
  });

  it("rejects a wrong password with invalid_credentials", async () => {
    const res = await signIn({
      email: DEMO_USER.email,
      password: "wrong-password",
    });
    expect(res.status).toBe(401);
    expect(await res.json()).toStrictEqual({ error: "invalid_credentials" });
  });

  it("refuses an off-site return_to (open-redirect guard)", async () => {
    const res = await signIn({
      email: DEMO_USER.email,
      password: DEMO_PASSWORD,
      returnTo: "https://evil.example/phish",
    });
    expect(res.status).toBe(302);
    const location = res.headers.get("location")!;
    expect(location).not.toContain("evil.example");
    expect(location).toContain("/auth/login");
    await res.body?.cancel();
  });

  it("resumes an in-flight authorize URL unchanged (mid-authorize login)", async () => {
    const authorizeUrl = "/oauth2/authorize?response_type=code&client_id=web";
    const res = await signIn({
      email: DEMO_USER.email,
      password: DEMO_PASSWORD,
      returnTo: authorizeUrl,
    });
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toStrictEqual(authorizeUrl);
    await res.body?.cancel();
  });

  it("blocks a cross-site form post (CSRF)", async () => {
    const res = await app.request("/identity/signin", {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        origin: "https://evil.example",
      },
      body: new URLSearchParams({
        identifier: DEMO_USER.email,
        password: DEMO_PASSWORD,
      }),
    });
    expect(res.status).toBe(403);
    await res.body?.cancel();
  });
});

describe("sign-in throttling", () => {
  it("answers 429 with Retry-After once an identifier spends its attempts", async () => {
    const email = uniqueEmail("throttled");
    for (let attempt = 0; attempt < 10; attempt++) {
      const res = await signIn({ email, password: "wrong-password" });
      expect(res.status).toBe(401);
      await res.body?.cancel();
    }
    const throttled = await signIn({ email, password: "wrong-password" });
    expect(throttled.status).toBe(429);
    expect(Number(throttled.headers.get("retry-after"))).toBeGreaterThan(0);
    await throttled.body?.cancel();
  });

  it("throttles every casing of one email as the same identifier", async () => {
    const [first, ...rest] = casingVariants(uniqueEmail("cased"), 11);
    for (const email of [first, ...rest.slice(0, 9)]) {
      const res = await signIn({ email, password: "wrong-password" });
      expect(res.status).toBe(401);
      await res.body?.cancel();
    }
    const throttled = await signIn({ email: rest[9], password: "x" });
    expect(throttled.status).toBe(429);
    await throttled.body?.cancel();
  });

  it("locks an account after consecutive failed passwords", async () => {
    const email = uniqueEmail("locked");
    await (
      await signUp({ name: "Locked", email, password: "long-enough-1" })
    ).body?.cancel();
    const user = await userService.findByUsername(email);
    for (let attempt = 0; attempt < 10; attempt++) {
      const res = await signIn({ email, password: "wrong-password" });
      await res.body?.cancel();
    }
    expect((await lockout.status(user!.id)).locked).toBe(true);
  });
});

describe("prompt and max_age on the embedded authorization server", () => {
  async function startLoginWith(
    params: Record<string, string>,
  ): Promise<{ authorizePath: string; loginState: string }> {
    const loginRes = await app.request("/auth/login");
    expect(loginRes.status).toBe(302);
    const authorizeUrl = new URL(
      loginRes.headers.get("location")!,
      "http://localhost:8000",
    );
    for (const [name, value] of Object.entries(params)) {
      authorizeUrl.searchParams.set(name, value);
    }
    return {
      authorizePath: authorizeUrl.pathname + authorizeUrl.search,
      loginState: setCookieValue(loginRes, bff.loginStateCookieName)!,
    };
  }

  async function signInAgainFor(authorizePath: string): Promise<string> {
    const res = await signIn({
      email: DEMO_USER.email,
      password: DEMO_PASSWORD,
      returnTo: authorizePath,
    });
    expect(res.status).toBe(302);
    expect(toPath(res.headers.get("location")!)).toBe(authorizePath);
    await res.body?.cancel();
    return setCookieValue(res, "idp_session")!;
  }

  async function authorize(
    path: string,
    idpSession: string,
  ): Promise<Response> {
    return await app.request(path, {
      headers: { cookie: `idp_session=${idpSession}` },
    });
  }

  function expectLoginRedirectFor(res: Response, authorizePath: string) {
    expect(res.status).toBe(302);
    const location = new URL(
      res.headers.get("location")!,
      "http://localhost:8000",
    );
    expect(location.pathname).toBe("/login");
    expect(location.searchParams.get("return_to")).toBe(authorizePath);
  }

  async function redeem(res: Response, loginState: string): Promise<string> {
    expect(res.status).toBe(302);
    const callbackUrl = res.headers.get("location")!;
    expect(callbackUrl).toContain("code=");
    const callbackRes = await app.request(toPath(callbackUrl), {
      headers: { cookie: `${bff.loginStateCookieName}=${loginState}` },
    });
    expect(callbackRes.status).toBe(302);
    return setCookieValue(callbackRes, "oauth2_session")!;
  }

  it("prompt=login sends a signed-in user to sign in again, then issues a code", async () => {
    const { idpSession } = await followToSession(
      await signIn({ email: DEMO_USER.email, password: DEMO_PASSWORD }),
    );
    const { authorizePath, loginState } = await startLoginWith({
      prompt: "login",
    });

    expectLoginRedirectFor(
      await authorize(authorizePath, idpSession),
      authorizePath,
    );

    const freshSession = await signInAgainFor(authorizePath);
    const bffSession = await redeem(
      await authorize(authorizePath, freshSession),
      loginState,
    );
    expect(typeof bffSession).toBe("string");
  });

  it("prompt=login does not count a sign-in older than ten minutes", async () => {
    const { authorizePath } = await startLoginWith({ prompt: "login" });
    const freshSession = await signInAgainFor(authorizePath);

    vi.useFakeTimers({ now: Date.now() + 11 * 60 * 1000, toFake: ["Date"] });
    try {
      expectLoginRedirectFor(
        await authorize(authorizePath, freshSession),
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
      await authorize(second.authorizePath, freshSession),
      second.authorizePath,
    );
  });

  it("max_age issues a code for a recent sign-in, reporting its auth_time", async () => {
    const { idpSession } = await followToSession(
      await signIn({ email: DEMO_USER.email, password: DEMO_PASSWORD }),
    );
    const { authorizePath, loginState } = await startLoginWith({
      max_age: "300",
    });

    const bffSession = await redeem(
      await authorize(authorizePath, idpSession),
      loginState,
    );
    expect(typeof bffSession).toBe("string");
  });
});

describe("sign-up", () => {
  it("creates an account, sends a console verification link, and signs in", async () => {
    let verifyUrl = "";
    using _hook = vi
      .spyOn(delivery, "sendEmailVerification")
      .mockImplementation((message) => {
        verifyUrl = message.url!;
      });

    const email = `new-${crypto.randomUUID().slice(0, 8)}@example.com`;
    const { bffSession } = await followToSession(
      await signUp({ name: "New User", email, password: "long-enough-1" }),
    );
    expect(verifyUrl).toContain("/verify-email?token=");

    const probe = await app.request("/auth/session", {
      headers: { cookie: `oauth2_session=${bffSession}`, "x-csrf": "1" },
    });
    const session = await probe.json();
    expect(session.isAuthenticated).toBe(true);
    expect(session.user.email).toStrictEqual(email);
    expect(session.user.emailVerified).toBe(false);
  });

  it("keeps only the name and email from the sign-up body", async () => {
    const email = uniqueEmail("allowlist");
    const res = await app.request("/identity/signup", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        name: "Allowlisted",
        email,
        password: "long-enough-1",
        id: "user-demo",
        username: DEMO_USER.email,
        emailVerified: true,
      }),
    });
    expect(res.status).toBe(302);
    await res.body?.cancel();
    const user = await userService.findByUsername(email);
    expect(user).toMatchObject({
      username: email,
      name: "Allowlisted",
      email,
      emailVerified: false,
    });
    expect(user!.id).not.toBe("user-demo");
    expect((await userService.get("user-demo"))?.email).toBe(DEMO_USER.email);
  });

  it("rejects a duplicate email with identifier_taken", async () => {
    const res = await signUp({
      name: "Dupe",
      email: DEMO_USER.email,
      password: "long-enough-1",
    });
    expect(res.status).toBe(409);
    expect(await res.json()).toStrictEqual({ error: "identifier_taken" });
  });

  it("rejects a weak password with weak_password", async () => {
    const res = await signUp({
      name: "Weak",
      email: "weak@example.com",
      password: "short",
    });
    expect(res.status).toBe(422);
    expect(await res.json()).toStrictEqual({ error: "weak_password" });
  });
});

function sessionCookieOf(res: Response): string {
  return res.headers
    .getSetCookie()
    .map((line) => line.split(";")[0]!)
    .join("; ");
}

describe("email verification", () => {
  it("verifies with a single-use token from the account's own session, then rejects reuse", async () => {
    let verifyUrl = "";
    using _hook = vi
      .spyOn(delivery, "sendEmailVerification")
      .mockImplementation((message) => {
        verifyUrl = message.url!;
      });
    const email = `verify-${crypto.randomUUID().slice(0, 8)}@example.com`;
    const res = await signUp({
      name: "Verify Me",
      email,
      password: "long-enough-1",
    });
    expect(res.status).toBe(302);
    await res.body?.cancel();
    const cookie = sessionCookieOf(res);

    const token = new URL(verifyUrl).searchParams.get("token")!;
    const signedOut = await app.request("/identity/email/verify", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ token }),
    });
    expect(signedOut.status).toBe(401);
    expect(await signedOut.json()).toStrictEqual({ error: "sign_in_required" });
    expect((await userService.findByUsername(email))?.emailVerified).toBe(
      false,
    );

    const verify = await app.request("/identity/email/verify", {
      method: "POST",
      headers: { "content-type": "application/json", cookie },
      body: JSON.stringify({ token }),
    });
    expect(verify.status).toBe(200);
    expect((await verify.json()).ok).toBe(true);
    expect((await userService.findByUsername(email))?.emailVerified).toBe(true);

    const reuse = await app.request("/identity/email/verify", {
      method: "POST",
      headers: { "content-type": "application/json", cookie },
      body: JSON.stringify({ token }),
    });
    expect(reuse.status).toBe(400);
    await reuse.body?.cancel();
  });
});

describe("password reset", () => {
  it("logs a reset link and consumes it to set a new password", async () => {
    let resetUrl = "";
    using _hook = vi
      .spyOn(delivery, "sendPasswordReset")
      .mockImplementation((message) => {
        resetUrl = message.url!;
      });
    const email = `reset-${crypto.randomUUID().slice(0, 8)}@example.com`;
    await (
      await signUp({ name: "Reset Me", email, password: "long-enough-1" })
    ).body?.cancel();

    const request = await app.request("/identity/password/reset-request", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email }),
    });
    expect(request.status).toBe(200);
    expect((await request.json()).ok).toBe(true);
    expect(resetUrl).toContain("/reset-password?token=");

    const token = new URL(resetUrl).searchParams.get("token")!;
    const reset = await app.request("/identity/password/reset", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ token, password: "brand-new-secret" }),
    });
    expect(reset.status).toBe(200);
    expect((await reset.json()).ok).toBe(true);

    const withNew = await signIn({ email, password: "brand-new-secret" });
    expect(withNew.status).toBe(302);
    await withNew.body?.cancel();

    const withOld = await signIn({ email, password: "long-enough-1" });
    expect(withOld.status).toBe(401);
    await withOld.body?.cancel();
  });

  it("ends every app session and token the account held before the reset", async () => {
    const email = uniqueEmail("reset-ends");
    const signedUp = await appSession(
      await signUp({ name: "Owner", email, password: "long-enough-1" }),
    );
    const otherBrowser = await appSession(
      await signIn({ email, password: "long-enough-1" }),
    );
    expect(await apiMeStatus(otherBrowser.bffSession)).toBe(200);

    await resetPassword(email, "brand-new-secret");

    for (const session of [signedUp, otherBrowser]) {
      expect(await reportsSignedIn(session.bffSession)).toBe(false);
      expect(await apiMeStatus(session.bffSession)).toBe(401);
      expect(await refreshStatus(session.refreshToken)).toBe(400);
      expect(await isActive(session.accessToken)).toBe(false);
      expect(await issuerSessionIsLive(session.idpSession)).toBe(false);
    }
  });

  it("leaves another account's app session and tokens alone", async () => {
    const email = uniqueEmail("reset-owner");
    await (
      await signUp({ name: "Owner", email, password: "long-enough-1" })
    ).body?.cancel();
    const bystander = await appSession(
      await signUp({
        name: "Bystander",
        email: uniqueEmail("reset-bystander"),
        password: "long-enough-1",
      }),
    );

    await resetPassword(email, "brand-new-secret");

    expect(await reportsSignedIn(bystander.bffSession)).toBe(true);
    expect(await apiMeStatus(bystander.bffSession)).toBe(200);
    expect(await isActive(bystander.accessToken)).toBe(true);
    expect(await issuerSessionIsLive(bystander.idpSession)).toBe(true);
    expect(await refreshStatus(bystander.refreshToken)).toBe(200);
  });

  it("signs out whoever registered the address once its owner resets the password", async () => {
    const email = uniqueEmail("reset-preregistered");
    const squatter = await appSession(
      await signUp({ name: "Squatter", email, password: "squatter-pass" }),
    );
    expect(await apiMeStatus(squatter.bffSession)).toBe(200);

    await resetPassword(email, "owners-own-secret");

    expect(await reportsSignedIn(squatter.bffSession)).toBe(false);
    expect(await apiMeStatus(squatter.bffSession)).toBe(401);
    expect(await refreshStatus(squatter.refreshToken)).toBe(400);
    expect(await isActive(squatter.accessToken)).toBe(false);
    const withOld = await signIn({ email, password: "squatter-pass" });
    expect(withOld.status).toBe(401);
    await withOld.body?.cancel();
  });

  it("refuses an authorization code minted before the reset", async () => {
    const email = uniqueEmail("reset-pending-code");
    const signUpRes = await signUp({
      name: "Owner",
      email,
      password: "long-enough-1",
    });
    const idpSession = setCookieValue(signUpRes, "idp_session")!;
    await signUpRes.body?.cancel();
    const pending = await pendingCallback(idpSession);

    await resetPassword(email, "brand-new-secret");

    const replayed = await followCallback(pending);
    expect(setCookieValue(replayed, "oauth2_session")).toBeUndefined();
  });

  it("issues no live session from a code exchange the reset interrupts", async () => {
    const email = uniqueEmail("reset-inflight-code");
    const signUpRes = await signUp({
      name: "Owner",
      email,
      password: "long-enough-1",
    });
    const idpSession = setCookieValue(signUpRes, "idp_session")!;
    await signUpRes.body?.cancel();
    const pending = await pendingCallback(idpSession);

    const generateAccessToken =
      MemoryTokenService.prototype.generateAccessToken;
    let resetDuringExchange = false;
    using _interleave = vi
      .spyOn(MemoryTokenService.prototype, "generateAccessToken")
      .mockImplementation(async function (this: unknown, ...args) {
        if (!resetDuringExchange) {
          resetDuringExchange = true;
          await resetPassword(email, "brand-new-secret");
        }
        return await generateAccessToken.apply(this, args);
      });

    const callback = await followCallback(pending);
    expect(resetDuringExchange).toBe(true);
    expect(setCookieValue(callback, "oauth2_session")).toBeUndefined();
  });

  it("refuses a code an authorize request saves after the reset ended its issuer session", async () => {
    const email = uniqueEmail("reset-straddling-authorize");
    const signUpRes = await signUp({
      name: "Owner",
      email,
      password: "long-enough-1",
    });
    const idpSession = setCookieValue(signUpRes, "idp_session")!;
    await signUpRes.body?.cancel();

    const saveCode = MemoryAuthorizationCodeService.prototype.save;
    let resetBeforeSave = false;
    using _straddle = vi
      .spyOn(MemoryAuthorizationCodeService.prototype, "save")
      .mockImplementation(async function (this: unknown, code) {
        if (!resetBeforeSave) {
          resetBeforeSave = true;
          await resetPassword(email, "brand-new-secret");
        }
        return await saveCode.call(this, code);
      });
    const pending = await pendingCallback(idpSession);

    expect(resetBeforeSave).toBe(true);
    const callback = await followCallback(pending);
    expect(setCookieValue(callback, "oauth2_session")).toBeUndefined();
  });

  it("leaves no live session from a code claimed while the reset runs", async () => {
    const email = uniqueEmail("reset-claim-mid-reset");
    const signUpRes = await signUp({
      name: "Owner",
      email,
      password: "long-enough-1",
    });
    const idpSession = setCookieValue(signUpRes, "idp_session")!;
    await signUpRes.body?.cancel();
    const pending = await pendingCallback(idpSession);

    const generateAccessToken =
      MemoryTokenService.prototype.generateAccessToken;
    const minted = Promise.withResolvers<string>();
    const claim = Promise.withResolvers<void>();
    using _holdExchange = vi
      .spyOn(MemoryTokenService.prototype, "generateAccessToken")
      .mockImplementation(async function (this: unknown, ...args) {
        const accessToken = await generateAccessToken.apply(this, args);
        minted.resolve(accessToken);
        await claim.promise;
        return accessToken;
      });
    const callback = followCallback(pending);
    const accessToken = await minted.promise;

    const revokeCode = MemoryAuthorizationCodeService.prototype.revoke;
    let claimedDuringReset = false;
    using _claimMidReset = vi
      .spyOn(MemoryAuthorizationCodeService.prototype, "revoke")
      .mockImplementation(async function (this: unknown, code) {
        if (!claimedDuringReset) {
          claimedDuringReset = true;
          claim.resolve();
          await callback;
        }
        return await revokeCode.call(this, code);
      });

    await resetPassword(email, "brand-new-secret");

    expect(claimedDuringReset).toBe(true);
    const bffSession = setCookieValue(await callback, "oauth2_session");
    expect(bffSession).toBeDefined();
    expect(await reportsSignedIn(bffSession!)).toBe(false);
    expect(await apiMeStatus(bffSession!)).toBe(401);
    expect(await isActive(accessToken)).toBe(false);
  });

  it("leaves no live token from a refresh the reset interrupts", async () => {
    const email = uniqueEmail("reset-inflight-refresh");
    const session = await appSession(
      await signUp({ name: "Owner", email, password: "long-enough-1" }),
    );

    const getRefreshToken = MemoryTokenService.prototype.getRefreshToken;
    let rotated: { access_token: string; refresh_token: string } | undefined;
    let interleave = true;
    using _interleave = vi
      .spyOn(MemoryTokenService.prototype, "getRefreshToken")
      .mockImplementation(async function (this: unknown, refreshToken) {
        const record = await getRefreshToken.call(this, refreshToken);
        if (interleave && refreshToken === session.refreshToken) {
          interleave = false;
          rotated = await refresh(session.refreshToken);
        }
        return record;
      });

    await resetPassword(email, "brand-new-secret");

    expect(rotated).toBeDefined();
    expect(await refreshStatus(rotated!.refresh_token)).toBe(400);
    expect(await isActive(rotated!.access_token)).toBe(false);
  });

  it("stays enumeration-safe for an unknown email", async () => {
    const res = await app.request("/identity/password/reset-request", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email: "nobody@example.com" }),
    });
    expect(res.status).toBe(200);
    expect((await res.json()).ok).toBe(true);
  });
});

describe("signing out other sessions", () => {
  it("keeps the named issuer session and ends every other session and token", async () => {
    const email = uniqueEmail("revoke-others");
    const current = await appSession(
      await signUp({ name: "Owner", email, password: "long-enough-1" }),
    );
    const other = await appSession(
      await signIn({ email, password: "long-enough-1" }),
    );
    const user = await userService.findByUsername(email);

    await appSessions.revokeOthers(user!.id, current.idpSession);

    expect(await issuerSessionIsLive(current.idpSession)).toBe(true);
    expect(await issuerSessionIsLive(other.idpSession)).toBe(false);
    for (const session of [current, other]) {
      expect(await reportsSignedIn(session.bffSession)).toBe(false);
      expect(await apiMeStatus(session.bffSession)).toBe(401);
      expect(await refreshStatus(session.refreshToken)).toBe(400);
    }

    const resumed = await followCallback(
      await pendingCallback(current.idpSession),
    );
    const resumedSession = setCookieValue(resumed, "oauth2_session");
    expect(resumedSession).toBeDefined();
    expect(await apiMeStatus(resumedSession!)).toBe(200);
  });
});

describe("session + protected API", () => {
  it("reports an unauthenticated session without a cookie", async () => {
    const res = await app.request("/auth/session");
    expect(res.status).toBe(200);
    expect(await res.json()).toStrictEqual({
      isAuthenticated: false,
      user: null,
    });
  });

  it("rejects /api/me without a session", async () => {
    const res = await app.request("/api/me");
    expect(res.status).toBe(401);
    await res.body?.cancel();
  });

  it("serves /api/me with a session", async () => {
    const { bffSession } = await followToSession(
      await signIn({ email: DEMO_USER.email, password: DEMO_PASSWORD }),
    );
    const res = await app.request("/api/me", {
      headers: { cookie: `oauth2_session=${bffSession}`, "x-csrf": "1" },
    });
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.sub).toStrictEqual(DEMO_USER.id);
    expect(body.email).toStrictEqual(DEMO_USER.email);
  });
});

describe("sign-out", () => {
  it("clears both sessions on /auth/logout", async () => {
    const { idpSession, bffSession } = await followToSession(
      await signIn({ email: DEMO_USER.email, password: DEMO_PASSWORD }),
    );
    const cookie = `oauth2_session=${bffSession}; idp_session=${idpSession}`;

    const logout = await app.request("/auth/logout?return_to=/", {
      headers: { cookie, "sec-fetch-site": "same-origin" },
    });
    expect(logout.status).toBe(302);
    expect(logout.headers.get("location")).toBe("/");
    await logout.body?.cancel();

    const probe = await app.request("/auth/session", {
      headers: { cookie, "x-csrf": "1" },
    });
    expect(await probe.json()).toStrictEqual({
      isAuthenticated: false,
      user: null,
    });

    const login = await app.request("/auth/login?return_to=/dashboard");
    expect(login.status).toBe(302);
    const authorize = await app.request(
      toPath(login.headers.get("location")!),
      { headers: { cookie } },
    );
    expect(authorize.status).toBe(302);
    expect(authorize.headers.get("location") ?? "").toContain(
      "/login?return_to=",
    );
    await authorize.body?.cancel();
  });

  it("refuses a cross-site logout and keeps the issuer session", async () => {
    const { idpSession, bffSession } = await followToSession(
      await signIn({ email: DEMO_USER.email, password: DEMO_PASSWORD }),
    );
    const cookie = `oauth2_session=${bffSession}; idp_session=${idpSession}`;

    const forced = await app.request("/auth/logout?return_to=/", {
      headers: { cookie, origin: "https://evil.example" },
    });
    expect(forced.status).toBe(403);
    await forced.body?.cancel();

    const login = await app.request("/auth/login?return_to=/dashboard");
    const authorize = await app.request(
      toPath(login.headers.get("location")!),
      { headers: { cookie } },
    );
    expect(authorize.status).toBe(302);
    expect(authorize.headers.get("location") ?? "").toContain("/auth/callback");
    await authorize.body?.cancel();
  });
});
