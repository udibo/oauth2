/**
 * Sign-in page, built on the package's `SignInForm` so the accessible markup,
 * error summary, and focus handling come from `@udibo/oauth2/react/components`
 * instead of being hand-rolled here. It posts credentials to
 * `/identity/signin`; on success the server opens the sessions and the browser
 * lands back on `return_to` (an in-flight authorize URL when the user was
 * bounced here from a protected page, `/dashboard` otherwise).
 *
 * The route `action` handles the same post when JavaScript never ran: it
 * reposts the fields to `/identity/signin` and either relays the redirect with
 * its session cookies or re-renders the page with the error.
 *
 * @module
 */

import type { ReactNode } from "react";
import { Link, useActionData, useSearchParams } from "react-router";

import { SignInForm } from "@udibo/oauth2/react/components";

import { identityPostContext } from "../context.ts";
import { useDemoAccount } from "../lib/demo-account.ts";
import { submitIdentityForm } from "../lib/identity.ts";
import { formText, relaySignIn, withReturnTo } from "../lib/identity-action.ts";
import type { Route } from "./+types/login";

export function meta(): Route.MetaDescriptors {
  return [{ title: "Sign in" }];
}

export async function action({ request, context }: Route.ActionArgs) {
  const form = await request.formData();
  const response = await context.get(identityPostContext)(
    withReturnTo("/identity/signin", request),
    new URLSearchParams({
      identifier: formText(form, "identifier"),
      password: formText(form, "password"),
    }),
  );
  return await relaySignIn(response);
}

export default function Login(): ReactNode {
  const actionData = useActionData<typeof action>();
  const [searchParams] = useSearchParams();
  const returnTo = searchParams.get("return_to");
  const demoAccount = useDemoAccount();

  const signupTo = returnTo
    ? `/signup?return_to=${encodeURIComponent(returnTo)}`
    : "/signup";

  return (
    <main>
      <h1>Sign in</h1>
      {actionData?.error && <p role="alert">{actionData.error}</p>}
      <SignInForm
        labels={{ identifier: "Email" }}
        forgotPasswordHref="/forgot-password"
        onSubmit={async ({ identifier, password }) => {
          const error = await submitIdentityForm(
            "/identity/signin",
            { identifier, password },
            returnTo,
          );
          if (error) return { error };
        }}
      />
      <p>
        No account? <Link to={signupTo}>Create one</Link>.
      </p>
      {demoAccount && (
        <p>
          Demo account: <code>demo@example.com</code> / <code>password</code>
        </p>
      )}
    </main>
  );
}
