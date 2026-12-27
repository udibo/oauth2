/**
 * Delivery seam for identity self-service messages (verification, reset, and
 * passwordless sign-in links, plus one-time sign-in codes).
 *
 * The library owns the **token lifecycle** ({@link TokenFlowService}); your app
 * owns **transport** — SMTP, SES, Resend, Twilio, etc. So delivery is a set of
 * app-supplied async hooks, and the package ships URL builders so apps stop
 * hand-assembling `${protocol}://${host}/verify-email?token=…` strings.
 *
 * @module
 */

import { Secret, type SecretInput } from "../models/secret.ts";

/** What a delivery hook receives for one message. */
export interface DeliveryMessage {
  /** Recipient — an email address or phone number. */
  to: string;
  /**
   * The ready-to-use action link (already carrying the token).
   * `IdentityService` sets it only when configured with a `baseUrl`, building
   * it with the matching `build*Url` helper at its default path; otherwise it
   * is absent and you build the link from `token` yourself.
   */
  url?: string;
  /**
   * The raw token, for apps that compose their own URL or message. Call
   * `token.expose()` for its text; `String(token)` gives a placeholder.
   */
  token: Secret;
  /** The subject the token acts on (typically a user id). */
  subject: string;
  /** Token expiry, epoch ms. */
  expiresAtMs: number;
  /**
   * The browser binding a sign-in link carries, when the app passed one to
   * `IdentityService.requestSignInLink`. `url` already includes it; add it to
   * a link you build from `token` yourself.
   */
  binding?: string;
}

/** A single delivery transport callback. */
export type DeliveryHook = (message: DeliveryMessage) => Promise<void> | void;

/**
 * What a code-delivery hook receives for one message. Unlike a
 * {@link DeliveryMessage} there is no URL — a one-time code is typed in, not
 * clicked — and the raw `code` is the whole payload.
 */
export interface CodeDeliveryMessage {
  /** Recipient — an email address or phone number. */
  to: string;
  /**
   * The one-time code to include in the message body, e.g. `"482913"`. Call
   * `code.expose()` for its text; `String(code)` gives a placeholder.
   */
  code: Secret;
  /** The subject the code signs in (typically a user id). */
  subject: string;
  /** Code expiry, epoch ms. */
  expiresAtMs: number;
}

/** A delivery transport callback for one-time codes. */
export type CodeDeliveryHook = (
  message: CodeDeliveryMessage,
) => Promise<void> | void;

/**
 * App-supplied delivery transports. Omit a hook and that message is never sent
 * (the flow still mints and stores the token or code).
 *
 * Trigger point `delivery` (see `docs/extension-points.md`). The package calls a
 * hook after minting the credential; a **throw** (e.g. a mailer outage) is
 * trapped for every hook here: `IdentityService` invalidates the just-minted
 * token or code — best effort, so a failed send does not leave a live,
 * un-emailed credential in your store — and the requesting flow still resolves
 * with its uniform result, so a transport outage cannot become an
 * account-enumeration oracle. Handle transport failures inside the hook (log,
 * retry, queue) if you need to observe or recover from them; the flow will not
 * surface the throw to your caller.
 *
 * Every trapped failure emits the `delivery.failed` identity event, carrying the
 * hook and an `invalidated` flag. `invalidated: false` means the cleanup failed
 * too and a credential the recipient never received is live until it expires —
 * the one case that needs an alert, and only your `onEvent` hook can see it.
 */
export interface DeliveryHooks {
  /** Deliver an email-verification link. */
  sendEmailVerification?: DeliveryHook;
  /** Deliver a password-reset link. */
  sendPasswordReset?: DeliveryHook;
  /** Deliver an account-unlock link after a failed-attempt lockout. */
  sendAccountUnlock?: DeliveryHook;
  /** Deliver a passwordless sign-in (magic) link. */
  sendSignInLink?: DeliveryHook;
  /** Deliver a one-time sign-in code (no URL; the user types the code in). */
  sendSignInCode?: CodeDeliveryHook;
}

/**
 * Build an absolute action URL that embeds a token as a query parameter.
 *
 * @param base An origin (e.g. `https://app.example`) or origin + path prefix.
 * @param path The route the token is consumed at (e.g. `/reset-password`).
 * @param token The raw token to embed.
 * @param param The query parameter name. Defaults to `"token"`.
 */
export function buildTokenUrl(
  base: string,
  path: string,
  token: SecretInput,
  param = "token",
): string {
  const url = new URL(path, base);
  url.searchParams.set(param, Secret.from(token).expose());
  return url.toString();
}

/** Build an email-verification URL (default path `/verify-email`). */
export function buildVerificationUrl(
  base: string,
  token: SecretInput,
  path = "/verify-email",
): string {
  return buildTokenUrl(base, path, token);
}

/** Build a password-reset URL (default path `/reset-password`). */
export function buildResetUrl(
  base: string,
  token: SecretInput,
  path = "/reset-password",
): string {
  return buildTokenUrl(base, path, token);
}

/** Build a passwordless sign-in (magic-link) URL (default path `/signin-link`). */
export function buildSignInUrl(
  base: string,
  token: SecretInput,
  path = "/signin-link",
): string {
  return buildTokenUrl(base, path, token);
}

/** Build an account-unlock URL (default path `/unlock-account`). */
export function buildUnlockUrl(
  base: string,
  token: SecretInput,
  path = "/unlock-account",
): string {
  return buildTokenUrl(base, path, token);
}
