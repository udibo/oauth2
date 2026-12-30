/** Express HTTP operations for the BFF. @module */
import type { ReadableStream as NodeReadableStream } from "node:stream/web";
import { Readable } from "node:stream";
import { isOAuth2Error, toOAuth2Error } from "../../errors.ts";
import { oauth2ErrorResponse } from "../../server/_error-response.ts";
import { pipeline } from "node:stream/promises";
import type {
  BffContext,
  Cookies,
  CookieAttributes,
} from "../_shared/bff/http.ts";
import { trimCookieWhitespace } from "../_shared/bff/_cookie-whitespace.ts";
import {
  type ExpressRequest,
  type ExpressResponse,
  type ExpressMiddleware,
  toFetchRequest,
  sendFetchResponse,
  writeResponseHeaders,
} from "./_common.ts";

interface Exchange {
  request: ExpressRequest;
  response: ExpressResponse;
}

export interface ExpressContext extends Exchange, BffContext {}

/** Read the first valid pair, preserving escapes that do not decode as UTF-8. */
export function cookieValue(header: string, name: string): string | undefined {
  for (const pair of header.split(";")) {
    const equals = pair.indexOf("=");
    if (equals < 0 || trimCookieWhitespace(pair.slice(0, equals)) !== name)
      continue;
    let value = trimCookieWhitespace(pair.slice(equals + 1));
    if (value.length >= 2 && value.startsWith('"') && value.endsWith('"'))
      value = value.slice(1, -1);
    if (!/^[\x20-\x21\x23-\x3a\x3c-\x5b\x5d-\x7e]*$/.test(value)) continue;
    return value.replace(/(?:%[0-9a-f]{2})+/gi, (run) => {
      try {
        return decodeURIComponent(run);
      } catch {
        return run;
      }
    });
  }
  return undefined;
}

function setCookie(
  { response }: Exchange,
  name: string,
  value: string,
  attributes: CookieAttributes,
): void {
  const { path, domain, secure, httpOnly, sameSite, maxAge } = attributes;
  if (
    !/^[\w!#$%&'*.^`|~+-]+$/.test(name) ||
    [path, domain, sameSite].some((field) => field && /[;\r\n]/.test(field))
  )
    throw new TypeError("Invalid BFF cookie name or attribute");
  const parts = [name + "=" + encodeURIComponent(value)];
  if (maxAge !== undefined) {
    if (!Number.isSafeInteger(maxAge) || maxAge < 0 || maxAge > 34560000)
      throw new RangeError("Invalid cookie Max-Age");
    parts.push("Max-Age=" + maxAge);
  }
  if (domain) parts.push("Domain=" + domain);
  if (path) parts.push("Path=" + path);
  if (httpOnly) parts.push("HttpOnly");
  if (secure) parts.push("Secure");
  parts.push("SameSite=" + sameSite);
  response.appendHeader("Set-Cookie", parts.join("; "));
}

export const cookies: Cookies<Exchange> = {
  readCookie: ({ request }, name) =>
    cookieValue(request.headers.cookie ?? "", name),
  setCookie,
  deleteCookie: (c, name, attributes) =>
    setCookie(c, name, "", { ...attributes, maxAge: 0 }),
};

type BodyMode = "parsed" | "form" | "stream";
type Handler = (c: ExpressContext) => Promise<Response | void>;

/** Validate the original authority before any hook runs. Express 4 needs an explicit rejection handler. */
export function middleware(
  handler: Handler,
  mode: BodyMode = "parsed",
): ExpressMiddleware {
  return (request, response, next) => {
    async function run(): Promise<void> {
      let raw: Request;
      try {
        raw = toFetchRequest(
          request,
          mode === "form"
            ? request.readableEnded
              ? "parsed"
              : "stream"
            : mode,
        );
      } catch {
        await sendFetchResponse(
          response,
          Response.json({ error: "invalid_request" }, { status: 400 }),
        );
        return;
      }
      const result = await handler({
        request,
        response,
        req: {
          raw,
          url: raw.url,
          method: raw.method,
          header: (name) => raw.headers.get(name) ?? undefined,
          query: (name) => new URL(raw.url).searchParams.get(name) ?? undefined,
          formData: () => raw.formData(),
        },
        header: (name, value) => {
          response.setHeader(name, value);
        },
        redirect: (location, status = 302) =>
          new Response(null, {
            status,
            headers: {
              Location: location.replace(/[^\x21-\x7e]+/gu, encodeURIComponent),
            },
          }),
        json: (value, status = 200) => Response.json(value, { status }),
        body: (body, init) =>
          new Response(
            body,
            typeof init === "number" ? { status: init } : init,
          ),
      }).catch((error: unknown) => {
        if (!isOAuth2Error(error)) throw error;
        const local = toOAuth2Error(error);
        return local.status >= 500
          ? Response.json({ error: "server_error" }, { status: 500 })
          : oauth2ErrorResponse(local);
      });
      if (!result) {
        next();
        return;
      }
      if (mode === "stream" && result.body) {
        writeResponseHeaders(response, result);
        await pipeline(
          Readable.fromWeb(result.body as NodeReadableStream<Uint8Array>),
          response,
        );
      } else await sendFetchResponse(response, result);
    }
    run().catch(next);
  };
}
