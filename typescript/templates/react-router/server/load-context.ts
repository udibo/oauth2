import type { Context } from "hono";
import { RouterContextProvider } from "react-router";

import { identityPostContext, requestContext } from "../app/context.ts";
import auth from "./auth.ts";
import { config } from "./config.ts";
import { createIdentityPost } from "./identity-post.ts";
import { bff } from "./oauth2/server.ts";

/**
 * Builds the router context every loader and action receives: the BFF session
 * read from the request's cookie, whether the demo account exists, and the
 * in-process `/identity/*` poster the auth pages' actions use when a form is
 * submitted without JavaScript. This is how server-rendered pages know who is
 * signed in without a round trip.
 */
export async function createLoadContext(
  c: Context,
): Promise<RouterContextProvider> {
  const context = new RouterContextProvider();
  context.set(requestContext, {
    session: await bff.readSession(c),
    demoAccount: config.demoAccount,
  });
  context.set(identityPostContext, createIdentityPost(auth, c.req.raw));
  return context;
}
