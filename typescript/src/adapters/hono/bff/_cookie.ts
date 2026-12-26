/**
 * Reads one cookie the way every language's BFF does
 * (`conformance/vectors/bff-cookie-header.json`).
 *
 * Hono's `getCookie` strips the quotes from a lone `"` and answers `""`; a
 * lone quote is not a well-formed cookie value, so the pair is skipped and a
 * later cookie of the same name is read instead, as Rust, Go, Java and Python
 * do. Everything else is Hono's own parsing.
 *
 * @module
 */

import type { Context } from "hono";
import { getCookie } from "hono/cookie";

function trimCookieWhitespace(value: string): string {
  return value.replace(/^[ \t]+|[ \t]+$/g, "");
}

/** The value of the first well-formed `name` cookie, or `undefined`. */
export function readCookie(c: Context, name: string): string | undefined {
  const header = c.req.raw.headers.get("Cookie");
  if (!header) return undefined;
  const kept = header
    .split(";")
    .filter((pair) => {
      const equals = pair.indexOf("=");
      return (
        equals === -1 || trimCookieWhitespace(pair.slice(equals + 1)) !== '"'
      );
    })
    .join(";");
  try {
    if (kept === header) return getCookie(c, name);
    const headers = new Headers({ cookie: kept });
    return getCookie({ req: { raw: { headers } } } as unknown as Context, name);
  } catch (error) {
    // Hono 4.7 throws on malformed percent escapes in the cookie value.
    if (error instanceof URIError) return undefined;
    throw error;
  }
}
