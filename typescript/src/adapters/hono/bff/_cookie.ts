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
import { getCookie, setCookie } from "hono/cookie";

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
  function parse(cookie: string): string | undefined {
    if (cookie === header) return getCookie(c, name);
    const headers = new Headers({ cookie });
    return getCookie({ req: { raw: { headers } } } as unknown as Context, name);
  }
  try {
    return parse(kept);
  } catch (error) {
    if (!(error instanceof URIError)) throw error;
    // Hono 4.7 throws on malformed escapes. Let it select the same pair
    // without decoding its value, then decode only valid runs as newer Hono does.
    const escaped = kept.replace(/=[^;]*/g, (value) =>
      value.replaceAll("%", "%25"),
    );
    return parse(escaped)?.replace(/(?:%[0-9a-f]{2})+/gi, (run) => {
      try {
        return decodeURIComponent(run);
      } catch {
        return run;
      }
    });
  }
}

/** Expire the cookie without Hono's deleteCookie reading its value again. */
export function deleteCookie(
  c: Context,
  name: string,
  options: Parameters<typeof setCookie>[3],
): void {
  setCookie(c, name, "", { ...options, maxAge: 0 });
}
