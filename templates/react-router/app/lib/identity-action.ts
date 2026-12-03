/**
 * Server-side helpers for the auth pages' route actions, which handle a form
 * submitted before React hydrates or after its bundle failed to load. Each
 * action reposts the fields to `/identity/*` through the request's
 * `identityPostContext` and relays the outcome to the browser.
 *
 * @module
 */

import { data, redirectDocument } from "react-router";

import { identityErrorMessage } from "./identity.ts";

/** What an auth page's action returns when the endpoint refused the post. */
export interface IdentityActionError {
  error: string;
}

/** A submitted text field's value, or `""` when it is missing or a file. */
export function formText(form: FormData, name: string): string {
  const value = form.get(name);
  return typeof value === "string" ? value : "";
}

/**
 * Appends the page's own `return_to` to an `/identity/*` path, so a sign-in
 * started by an authorize request resumes it.
 */
export function withReturnTo(path: string, request: Request): string {
  const returnTo = new URL(request.url).searchParams.get("return_to");
  return returnTo ? `${path}?return_to=${encodeURIComponent(returnTo)}` : path;
}

/**
 * Relays a sign-in or sign-up response: a redirect goes to the browser as a
 * document redirect with the session cookies the endpoint set, so the browser
 * walks the rest of the sign-in chain itself; a failure becomes the page's
 * error message with the endpoint's status.
 */
export async function relaySignIn(
  response: Response,
): Promise<Response | ReturnType<typeof data<IdentityActionError>>> {
  const location = response.headers.get("location");
  if (response.status >= 300 && response.status < 400 && location) {
    const headers = new Headers();
    for (const cookie of response.headers.getSetCookie()) {
      headers.append("set-cookie", cookie);
    }
    return redirectDocument(location, { status: response.status, headers });
  }
  if (response.ok) return redirectDocument("/dashboard");
  return actionError(await identityErrorMessage(response), response.status);
}

/** The page's error message, sent with `status`. */
export function actionError(
  error: string,
  status: number,
): ReturnType<typeof data<IdentityActionError>> {
  return data({ error }, { status });
}
