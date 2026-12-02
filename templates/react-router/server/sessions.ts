/**
 * The login session for the embedded issuer — who is signed in to *your app's
 * identity layer*. Distinct from the BFF's `oauth2_session` cookie, which
 * holds the OAuth2 tokens issued to the app.
 *
 * A session ends fourteen days after sign-in, matching the BFF's
 * `sessionMaxAgeMs`, and over https its cookie carries the `__Host-` prefix so
 * no subdomain can set or shadow it. In production, replace the in-memory
 * `Map` with a database/Redis store that keeps the same expiry.
 *
 * @module
 */

import type { Context } from "hono";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";

import { config } from "./config.ts";

const SESSION_COOKIE_NAME = config.secureCookies
  ? "__Host-idp_session"
  : "idp_session";
const SESSION_MAX_AGE_SECONDS = 14 * 24 * 60 * 60;

/** A login session: who signed in, when, and for which authorize request. */
export interface SessionRecord {
  userId: string;
  /** When the user signed in, in epoch seconds — the ID token's `auth_time`. */
  authTime: number;
  /** The authorize URL (path and query) the sign-in returned to, if any. */
  signedInFor?: string;
}

const sessions = new Map<string, SessionRecord>();

function liveSession(id: string): SessionRecord | undefined {
  const record = sessions.get(id);
  if (!record) return undefined;
  if (Date.now() / 1000 - record.authTime >= SESSION_MAX_AGE_SECONDS) {
    sessions.delete(id);
    return undefined;
  }
  return record;
}

/** Returns the request's session, or `undefined` when there is none. */
export function readSession(c: Context): SessionRecord | undefined {
  const id = readSessionId(c);
  return id === undefined ? undefined : sessions.get(id);
}

/** Returns the id of the request's live session, or `undefined`. */
export function readSessionId(c: Context): string | undefined {
  const id = getCookie(c, SESSION_COOKIE_NAME);
  return id !== undefined && liveSession(id) ? id : undefined;
}

/**
 * Whether the session `id` still exists: not ended by sign-out or a
 * revocation, and not past its fourteen days.
 */
export function isLiveSession(id: string): boolean {
  return liveSession(id) !== undefined;
}

/**
 * Opens a session for `userId` and sets the HttpOnly session cookie. Pass the
 * `return_to` the sign-in continues to as `signedInFor`, so the authorize
 * handler can tell a sign-in made for that request from an older one.
 */
export function startSession(
  c: Context,
  userId: string,
  signedInFor?: string,
): void {
  const id = crypto.randomUUID();
  sessions.set(id, {
    userId,
    authTime: Math.floor(Date.now() / 1000),
    signedInFor,
  });
  setCookie(c, SESSION_COOKIE_NAME, id, {
    path: "/",
    httpOnly: true,
    sameSite: "Lax",
    secure: config.secureCookies,
    maxAge: SESSION_MAX_AGE_SECONDS,
  });
}

/** Clears the session cookie and destroys the server-side record. */
export function endSession(c: Context): void {
  const id = getCookie(c, SESSION_COOKIE_NAME);
  if (id) sessions.delete(id);
  deleteCookie(c, SESSION_COOKIE_NAME, {
    path: "/",
    secure: config.secureCookies,
  });
}

/**
 * Destroys the sessions belonging to `userId` — called after a password reset
 * so other browsers are signed out. Pass `keepSessionId` to spare the current
 * session. Returns the number revoked.
 */
export function revokeUserSessions(
  userId: string,
  keepSessionId?: string,
): number {
  let revoked = 0;
  for (const [id, record] of sessions) {
    if (record.userId === userId && id !== keepSessionId) {
      sessions.delete(id);
      revoked++;
    }
  }
  return revoked;
}
