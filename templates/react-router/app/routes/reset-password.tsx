/**
 * Password-reset landing page — the target of the link the server logs on a
 * reset request. Built on the package's `ResetPasswordForm`, which carries the
 * token through and blocks a mismatched confirmation client-side. Consumes the
 * single-use token via `/identity/password/reset` and reports the outcome.
 *
 * The route `action` handles the same post when JavaScript never ran. The
 * token is not a form field, so the action reads it from the page's own URL;
 * it checks the confirmation, reposts to `/identity/password/reset`, and
 * re-renders the page with the outcome.
 *
 * @module
 */

import { type ReactNode, useState } from "react";
import { Link, useActionData, useSearchParams } from "react-router";

import { ResetPasswordForm } from "@udibo/oauth2/react/components";

import { identityPostContext } from "../context.ts";
import { actionError, formText } from "../lib/identity-action.ts";
import type { Route } from "./+types/reset-password";

const ERRORS: Record<string, string> = {
  invalid_token: "That link is invalid or has already been used.",
  token_expired: "That link has expired. Request a new one.",
  weak_password: "Password must be at least 8 characters.",
};

async function resetErrorMessage(response: Response | null): Promise<string> {
  const data = (await response?.json().catch(() => ({}))) as {
    error?: string;
  };
  return ERRORS[data?.error ?? ""] ?? "Something went wrong. Try again.";
}

export function meta(): Route.MetaDescriptors {
  return [{ title: "Choose a new password" }];
}

export async function action({ request, context }: Route.ActionArgs) {
  const form = await request.formData();
  const password = formText(form, "password");
  if (password !== formText(form, "confirmPassword")) {
    return actionError("Passwords do not match.", 400);
  }
  const response = await context.get(identityPostContext)(
    "/identity/password/reset",
    new URLSearchParams({
      token: new URL(request.url).searchParams.get("token") ?? "",
      password,
    }),
  );
  if (response.ok) return { done: true } as const;
  return actionError(await resetErrorMessage(response), response.status);
}

export default function ResetPassword(): ReactNode {
  const actionData = useActionData<typeof action>();
  const [searchParams] = useSearchParams();
  const token = searchParams.get("token");
  const [done, setDone] = useState(false);

  if (!token) {
    return (
      <main>
        <h1>Reset password</h1>
        <p>This link is missing its token. Request a new one.</p>
        <p>
          <Link to="/forgot-password">Request a reset link</Link>
        </p>
      </main>
    );
  }

  if (done || (actionData && "done" in actionData)) {
    return (
      <main>
        <h1>Password updated</h1>
        <p>
          Your password has been changed. <Link to="/login">Sign in</Link> with
          your new password.
        </p>
      </main>
    );
  }

  return (
    <main>
      <h1>Choose a new password</h1>
      {actionData && "error" in actionData && (
        <p role="alert">{actionData.error}</p>
      )}
      <ResetPasswordForm
        token={token}
        onSubmit={async (values) => {
          const response = await fetch("/identity/password/reset", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({
              token: values.token,
              password: values.password,
            }),
          }).catch(() => null);
          if (response?.ok) return;
          return { error: await resetErrorMessage(response) };
        }}
        onSuccess={() => setDone(true)}
      />
    </main>
  );
}
