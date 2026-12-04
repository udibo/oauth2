import type { IdentityPost } from "../app/context.ts";

interface FetchHandler {
  fetch(request: Request): Response | Promise<Response>;
}

const BODY_HEADERS = ["content-length", "content-type", "transfer-encoding"];

/**
 * Builds the {@link IdentityPost} a route action uses to reach `/identity/*`
 * on `app` for `incoming`, the browser's request. Every header except the
 * body's own is forwarded, so a cross-site post to the page is refused by the
 * same guard that refuses one sent to the endpoint directly.
 */
export function createIdentityPost(
  app: FetchHandler,
  incoming: Request,
): IdentityPost {
  return async (path, fields) => {
    const headers = new Headers(incoming.headers);
    for (const name of BODY_HEADERS) headers.delete(name);
    headers.set("content-type", "application/x-www-form-urlencoded");
    return await app.fetch(
      new Request(new URL(path, incoming.url), {
        method: "POST",
        headers,
        body: fields,
      }),
    );
  };
}
