import { createContext } from "react-router";

import type { SessionState } from "@udibo/oauth2/client";

/** What the server knows about the request before React Router runs. */
export interface RequestContext {
  /** The BFF session for the request's cookie, with no tokens in it. */
  session: SessionState;
  /** True when the server seeded the demo account (`config.demoAccount`). */
  demoAccount: boolean;
}

/** Provided by `server/load-context.ts`; read in root and route loaders. */
export const requestContext = createContext<RequestContext>();

/**
 * Posts form fields to an `/identity/*` endpoint in-process, carrying the
 * browser request's own headers (cookies, `Origin`, `Sec-Fetch-Site`) so the
 * endpoint's same-origin guard judges the browser's request, not the server.
 * Resolves with the endpoint's raw response, redirects unfollowed.
 */
export type IdentityPost = (
  path: string,
  fields: URLSearchParams,
) => Promise<Response>;

/** Provided by `server/load-context.ts`; read in the auth pages' route actions. */
export const identityPostContext = createContext<IdentityPost>();
