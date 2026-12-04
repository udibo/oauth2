/**
 * The auth pages' route actions, driven the way a browser without JavaScript
 * submits them: a form-encoded POST to the page itself. Each action runs with
 * the context `createLoadContext` builds, so it reaches the real `/identity/*`
 * endpoints in-process, behind their same-origin guard.
 *
 * @module
 */

import { Hono } from "hono";
import { describe, expect, it, vi } from "vitest";

import { action as forgotPassword } from "../app/routes/forgot-password.tsx";
import { action as login } from "../app/routes/login.tsx";
import { action as resetPassword } from "../app/routes/reset-password.tsx";
import { action as signup } from "../app/routes/signup.tsx";
import { createLoadContext } from "./load-context.ts";
import { delivery } from "./oauth2/identity.ts";
import { DEMO_PASSWORD, DEMO_USER, userService } from "./oauth2/server.ts";

type RouteAction = (args: never) => Promise<unknown>;

const SAME_ORIGIN = {
  origin: "http://localhost",
  "sec-fetch-site": "same-origin",
};
const CROSS_SITE = {
  origin: "https://evil.example",
  "sec-fetch-site": "cross-site",
};

async function submit(
  routeAction: RouteAction,
  path: string,
  fields: Record<string, string>,
  headers: Record<string, string> = SAME_ORIGIN,
): Promise<unknown> {
  let result: unknown;
  const page = new Hono();
  page.post("*", async (c) => {
    const context = await createLoadContext(c);
    const run = routeAction as (args: object) => Promise<unknown>;
    result = await run({ request: c.req.raw, context, params: {} });
    return c.body(null, 204);
  });
  const res = await page.request(path, {
    method: "POST",
    headers: {
      ...headers,
      "content-type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams(fields),
  });
  expect(res.status).toBe(204);
  return result;
}

function redirectOf(result: unknown): Response {
  expect(result).toBeInstanceOf(Response);
  const response = result as Response;
  expect(response.status).toBe(302);
  expect(response.headers.get("x-remix-reload-document")).toBe("true");
  return response;
}

function setsIssuerSession(response: Response): boolean {
  return response.headers
    .getSetCookie()
    .some((cookie) => cookie.startsWith("idp_session="));
}

function failure(error: string, status: number) {
  return expect.objectContaining({ data: { error }, init: { status } });
}

function uniqueEmail(label: string): string {
  return `${label}-${crypto.randomUUID().slice(0, 8)}@example.com`;
}

async function requestResetToken(email: string): Promise<string> {
  let resetUrl = "";
  using _hook = vi
    .spyOn(delivery, "sendPasswordReset")
    .mockImplementation((message) => {
      resetUrl = message.url!;
    });
  expect(
    await submit(forgotPassword, "/forgot-password", { email }),
  ).toStrictEqual({ sent: true });
  return new URL(resetUrl).searchParams.get("token")!;
}

async function signsIn(email: string, password: string): Promise<boolean> {
  const result = await submit(login, "/login", { identifier: email, password });
  return result instanceof Response && setsIssuerSession(result);
}

describe("sign-in without JavaScript", () => {
  it("relays the sign-in redirect with the issuer session cookie", async () => {
    const response = redirectOf(
      await submit(login, "/login", {
        identifier: DEMO_USER.username,
        password: DEMO_PASSWORD,
      }),
    );
    expect(response.headers.get("location")).toBe("/auth/login?return_to=%2F");
    expect(setsIssuerSession(response)).toBe(true);
  });

  it("resumes the authorize request in the page's return_to", async () => {
    const authorize = "/oauth2/authorize?client_id=web&response_type=code";
    const response = redirectOf(
      await submit(login, `/login?return_to=${encodeURIComponent(authorize)}`, {
        identifier: DEMO_USER.username,
        password: DEMO_PASSWORD,
      }),
    );
    expect(response.headers.get("location")).toBe(authorize);
  });

  it("re-renders the page with the error for a wrong password", async () => {
    expect(
      await submit(login, "/login", {
        identifier: DEMO_USER.username,
        password: "not-the-password",
      }),
    ).toEqual(failure("Invalid email or password.", 401));
  });

  it("refuses a cross-site post before checking the credentials", async () => {
    expect(
      await submit(
        login,
        "/login",
        { identifier: DEMO_USER.username, password: DEMO_PASSWORD },
        CROSS_SITE,
      ),
    ).toEqual(failure("Something went wrong. Try again.", 403));
  });
});

describe("sign-up without JavaScript", () => {
  it("creates the account from the rendered fields and relays the sign-in redirect", async () => {
    const email = uniqueEmail("no-js-signup");
    const response = redirectOf(
      await submit(signup, "/signup", {
        email,
        firstName: "Ada",
        lastName: "Lovelace",
        password: "correct-horse",
        confirmPassword: "correct-horse",
      }),
    );
    expect(setsIssuerSession(response)).toBe(true);
    const user = await userService.findByUsername(email);
    expect(user?.name).toBe("Ada Lovelace");
  });

  it("re-renders the page with the error for a taken email", async () => {
    expect(
      await submit(signup, "/signup", {
        email: DEMO_USER.username,
        firstName: "Ada",
        lastName: "Lovelace",
        password: "correct-horse",
        confirmPassword: "correct-horse",
      }),
    ).toEqual(failure("That email is already registered.", 409));
  });

  it("checks the confirmation the form could not check without JavaScript", async () => {
    const email = uniqueEmail("no-js-mismatch");
    expect(
      await submit(signup, "/signup", {
        email,
        firstName: "Ada",
        lastName: "Lovelace",
        password: "correct-horse",
        confirmPassword: "battery-staple",
      }),
    ).toEqual(failure("Passwords do not match.", 400));
    expect(await userService.findByUsername(email)).toBeUndefined();
  });

  it("refuses a cross-site post without creating the account", async () => {
    const email = uniqueEmail("no-js-cross-site");
    expect(
      await submit(
        signup,
        "/signup",
        {
          email,
          firstName: "Ada",
          lastName: "Lovelace",
          password: "correct-horse",
          confirmPassword: "correct-horse",
        },
        CROSS_SITE,
      ),
    ).toEqual(failure("Something went wrong. Try again.", 403));
    expect(await userService.findByUsername(email)).toBeUndefined();
  });
});

describe("password reset request without JavaScript", () => {
  it("sends the reset link and shows the neutral confirmation", async () => {
    const token = await requestResetToken(DEMO_USER.username);
    expect(token).not.toBe("");
  });

  it("re-renders the page with the error once the address is throttled", async () => {
    const email = uniqueEmail("no-js-throttled");
    let result: unknown;
    for (let attempt = 0; attempt < 11; attempt++) {
      result = await submit(forgotPassword, "/forgot-password", { email });
    }
    expect(result).toEqual(
      failure("Too many attempts. Try again shortly.", 429),
    );
  });

  it("refuses a cross-site post without sending a link", async () => {
    using send = vi
      .spyOn(delivery, "sendPasswordReset")
      .mockImplementation(() => {});
    expect(
      await submit(
        forgotPassword,
        "/forgot-password",
        { email: DEMO_USER.username },
        CROSS_SITE,
      ),
    ).toEqual(failure("Something went wrong. Try again.", 403));
    expect(send).not.toHaveBeenCalled();
  });
});

describe("password reset without JavaScript", () => {
  async function accountWithResetToken(label: string) {
    const email = uniqueEmail(label);
    redirectOf(
      await submit(signup, "/signup", {
        email,
        firstName: "Reset",
        lastName: "Tester",
        password: "original-secret",
        confirmPassword: "original-secret",
      }),
    );
    return { email, token: await requestResetToken(email) };
  }

  it("reads the token from the page URL and sets the new password", async () => {
    const { email, token } = await accountWithResetToken("no-js-reset");
    expect(
      await submit(
        resetPassword,
        `/reset-password?token=${encodeURIComponent(token)}`,
        { password: "brand-new-secret", confirmPassword: "brand-new-secret" },
      ),
    ).toStrictEqual({ done: true });
    expect(await signsIn(email, "brand-new-secret")).toBe(true);
  });

  it("re-renders the page with the error for an invalid token", async () => {
    expect(
      await submit(resetPassword, "/reset-password?token=not-a-token", {
        password: "brand-new-secret",
        confirmPassword: "brand-new-secret",
      }),
    ).toEqual(failure("That link is invalid or has already been used.", 400));
  });

  it("refuses a cross-site post without consuming the token", async () => {
    const { email, token } = await accountWithResetToken("no-js-reset-xs");
    const path = `/reset-password?token=${encodeURIComponent(token)}`;
    const fields = {
      password: "attacker-chosen",
      confirmPassword: "attacker-chosen",
    };
    expect(await submit(resetPassword, path, fields, CROSS_SITE)).toEqual(
      failure("Something went wrong. Try again.", 403),
    );
    expect(await signsIn(email, "attacker-chosen")).toBe(false);
    expect(await submit(resetPassword, path, fields)).toStrictEqual({
      done: true,
    });
  });
});
