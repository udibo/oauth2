/**
 * Password-reset request page, built on the package's
 * `RequestPasswordResetForm` — including its neutral, enumeration-safe success
 * state. Posts an email to `/identity/password/reset-request`; the server logs
 * a reset link (`/reset-password?token=…`) to its console and never reveals
 * whether the address has an account.
 *
 * The route `action` handles the same post when JavaScript never ran: it
 * reposts the email to `/identity/password/reset-request` and re-renders the
 * page with the same neutral confirmation.
 *
 * @module
 */

import type { ReactNode } from "react";
import { Link, useActionData } from "react-router";

import { RequestPasswordResetForm } from "@udibo/oauth2/react/components";

import { identityPostContext } from "../context.ts";
import { identityErrorMessage } from "../lib/identity.ts";
import { actionError, formText } from "../lib/identity-action.ts";
import type { Route } from "./+types/forgot-password";

const SENT =
  "If that address has an account, a reset link is on its way. In " +
  "this starter it's printed to the server console.";

export function meta(): Route.MetaDescriptors {
  return [{ title: "Reset your password" }];
}

export async function action({ request, context }: Route.ActionArgs) {
  const form = await request.formData();
  const response = await context.get(identityPostContext)(
    "/identity/password/reset-request",
    new URLSearchParams({ email: formText(form, "email") }),
  );
  if (response.ok) return { sent: true } as const;
  return actionError(await identityErrorMessage(response), response.status);
}

export default function ForgotPassword(): ReactNode {
  const actionData = useActionData<typeof action>();
  if (actionData && "sent" in actionData) {
    return (
      <main>
        <h1>Reset your password</h1>
        <p role="status">{SENT}</p>
        <p>
          <Link to="/login">Back to sign in</Link>
        </p>
      </main>
    );
  }
  return (
    <main>
      <h1>Reset your password</h1>
      {actionData?.error && <p role="alert">{actionData.error}</p>}
      <RequestPasswordResetForm
        labels={{ success: SENT }}
        onSubmit={async ({ email }) => {
          await fetch("/identity/password/reset-request", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ email }),
          }).catch(() => {});
        }}
      />
      <p>
        <Link to="/login">Back to sign in</Link>
      </p>
    </main>
  );
}
