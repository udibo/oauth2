/**
 * Sign-up page, built on the package's `SignUpForm` — including its
 * client-side confirm-password check — so this template does not hand-roll
 * markup the package already ships. It posts to `/identity/signup`; the server
 * creates the account, logs an email-verification link to its console, signs
 * the new user in, and the browser lands on `return_to` (default
 * `/dashboard`).
 *
 * The route `action` handles the same post when JavaScript never ran, where
 * the confirm-password check has not run either: it checks the confirmation,
 * reposts the fields to `/identity/signup`, and either relays the redirect
 * with its session cookies or re-renders the page with the error.
 *
 * @module
 */

import type { ReactNode } from "react";
import { Link, useActionData, useSearchParams } from "react-router";

import { SignUpForm } from "@udibo/oauth2/react/components";

import { identityPostContext } from "../context.ts";
import { submitIdentityForm } from "../lib/identity.ts";
import {
  actionError,
  formText,
  relaySignIn,
  withReturnTo,
} from "../lib/identity-action.ts";
import type { Route } from "./+types/signup";

export function meta(): Route.MetaDescriptors {
  return [{ title: "Create account" }];
}

function fullName(firstName: string, lastName: string): string {
  return `${firstName} ${lastName}`.trim();
}

export async function action({ request, context }: Route.ActionArgs) {
  const form = await request.formData();
  const field = (name: string) => formText(form, name);
  if (field("password") !== field("confirmPassword")) {
    return actionError("Passwords do not match.", 400);
  }
  const response = await context.get(identityPostContext)(
    withReturnTo("/identity/signup", request),
    new URLSearchParams({
      name: fullName(field("firstName"), field("lastName")),
      email: field("email"),
      password: field("password"),
    }),
  );
  return await relaySignIn(response);
}

export default function SignUp(): ReactNode {
  const actionData = useActionData<typeof action>();
  const [searchParams] = useSearchParams();
  const returnTo = searchParams.get("return_to");

  const loginTo = returnTo
    ? `/login?return_to=${encodeURIComponent(returnTo)}`
    : "/login";

  return (
    <main>
      <h1>Create account</h1>
      {actionData?.error && <p role="alert">{actionData.error}</p>}
      <SignUpForm
        showName
        onSubmit={async ({ email, password, firstName, lastName }) => {
          const error = await submitIdentityForm(
            "/identity/signup",
            { name: fullName(firstName, lastName), email, password },
            returnTo,
          );
          if (error) return { error };
        }}
      />
      <p>
        Already have an account? <Link to={loginTo}>Sign in</Link>.
      </p>
    </main>
  );
}
