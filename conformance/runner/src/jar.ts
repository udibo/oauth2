/** One cookie a {@link CookieJar} holds. */
export interface StoredCookie {
  name: string;
  value: string;
  domain: string;
  hostOnly: boolean;
  path: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite: "Strict" | "Lax" | "None";
  /** Epoch seconds, or `undefined` for a session cookie. */
  expires: number | undefined;
  created: number;
}

/**
 * Where a request comes from, which decides the cookies it carries.
 * `crossSite` is true when the request or any earlier hop of its redirect
 * chain was started by another site; `navigation` is a top-level navigation
 * rather than a fetch or subresource.
 */
export interface RequestContext {
  crossSite: boolean;
  navigation: boolean;
  method: string;
}

/** Why the jar refused a `Set-Cookie`, for diagnostics. */
export interface Rejection {
  header: string;
  reason: string;
}

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS", "TRACE"]);

function isIp(host: string): boolean {
  return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || host.startsWith("[");
}

/** Whether a browser treats `url` as a secure context for cookies: https, or a loopback host. */
export function isTrustworthy(url: URL): boolean {
  if (url.protocol === "https:") return true;
  const host = url.hostname;
  return (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host) ||
    host === "[::1]"
  );
}

function defaultPath(url: URL): string {
  const path = url.pathname;
  if (!path.startsWith("/")) return "/";
  const last = path.lastIndexOf("/");
  return last <= 0 ? "/" : path.slice(0, last);
}

function domainMatches(host: string, domain: string): boolean {
  if (host === domain) return true;
  return !isIp(host) && host.endsWith(`.${domain}`);
}

function pathMatches(requestPath: string, cookiePath: string): boolean {
  if (requestPath === cookiePath) return true;
  if (!requestPath.startsWith(cookiePath)) return false;
  return cookiePath.endsWith("/") || requestPath[cookiePath.length] === "/";
}

/**
 * A browser cookie store, after RFC 6265bis as current browsers apply it:
 * host-only and Domain cookies, Path matching, Max-Age over Expires against
 * the scenario clock, Secure only from and to secure contexts (loopback
 * counts), the `__Secure-` and `__Host-` prefix rules, `SameSite=None` only
 * with Secure, a missing SameSite treated as `Lax`, and SameSite enforcement
 * by {@link RequestContext}. Cookies are keyed by name, domain and path, so
 * a deletion with another Path leaves the original in place. Ports are
 * ignored, as browsers ignore them.
 */
export class CookieJar {
  #cookies: StoredCookie[] = [];
  #counter = 0;
  readonly rejections: Rejection[] = [];

  /** Applies the `Set-Cookie` headers of a response to a request for `url` at `now` (epoch seconds). */
  store(headers: readonly string[], url: URL, now: number, context?: RequestContext): void {
    for (const header of headers) {
      const reason = this.#storeOne(header, url, now, context);
      if (reason) this.rejections.push({ header, reason });
    }
  }

  #storeOne(header: string, url: URL, now: number, context?: RequestContext): string | undefined {
    const [pair = "", ...attributes] = header.split(";");
    const eq = pair.indexOf("=");
    if (eq < 0) return "no name=value pair";
    const name = pair.slice(0, eq).trim();
    const value = pair.slice(eq + 1).trim();
    if (!name) return "empty name";
    let expires: number | undefined;
    let maxAge: number | undefined;
    let domain: string | undefined;
    let path: string | undefined;
    let secure = false;
    let httpOnly = false;
    let sameSite: StoredCookie["sameSite"] = "Lax";
    let sameSiteSet = false;
    for (const attribute of attributes) {
      const index = attribute.indexOf("=");
      const key = (index < 0 ? attribute : attribute.slice(0, index)).trim().toLowerCase();
      const raw = index < 0 ? "" : attribute.slice(index + 1).trim();
      switch (key) {
        case "expires": {
          const time = Date.parse(raw);
          if (!Number.isNaN(time)) expires = Math.floor(time / 1000);
          break;
        }
        case "max-age":
          if (/^-?\d+$/.test(raw)) maxAge = Number(raw);
          break;
        case "domain":
          domain = raw.replace(/^\./, "").toLowerCase() || undefined;
          break;
        case "path":
          path = raw.startsWith("/") ? raw : undefined;
          break;
        case "secure":
          secure = true;
          break;
        case "httponly":
          httpOnly = true;
          break;
        case "samesite": {
          const lower = raw.toLowerCase();
          sameSite = lower === "strict" ? "Strict" : lower === "none" ? "None" : "Lax";
          sameSiteSet = true;
          break;
        }
      }
    }
    if (secure && !isTrustworthy(url)) return "Secure set from an insecure origin";
    if (sameSiteSet && sameSite === "None" && !secure) return "SameSite=None without Secure";
    if (name.startsWith("__Secure-") && !secure) return "__Secure- prefix without Secure";
    if (name.startsWith("__Host-") && (!secure || domain !== undefined || path !== "/")) {
      return "__Host- prefix needs Secure, no Domain and Path=/";
    }
    if (context?.crossSite && !context.navigation && sameSite !== "None") {
      return `SameSite=${sameSite} cookie set by a cross-site subrequest`;
    }
    const host = url.hostname.toLowerCase();
    let hostOnly = true;
    let cookieDomain = host;
    if (domain !== undefined) {
      if (!domainMatches(host, domain)) return `Domain ${domain} does not cover ${host}`;
      if (domain !== host) {
        hostOnly = false;
        cookieDomain = domain;
      }
    }
    const cookiePath = path ?? defaultPath(url);
    const expiry = maxAge !== undefined ? now + maxAge : expires;
    const existing = this.#cookies.findIndex(
      (cookie) => cookie.name === name && cookie.domain === cookieDomain && cookie.path === cookiePath,
    );
    const created = existing >= 0 ? this.#cookies[existing]!.created : ++this.#counter;
    if (existing >= 0) this.#cookies.splice(existing, 1);
    if (expiry !== undefined && expiry <= now) return undefined;
    this.#cookies.push({
      name,
      value,
      domain: cookieDomain,
      hostOnly,
      path: cookiePath,
      secure,
      httpOnly,
      sameSite,
      expires: expiry,
      created,
    });
    return undefined;
  }

  /** The cookies a request for `url` at `now` carries in `context`, longest path first. */
  cookiesFor(url: URL, now: number, context: RequestContext): StoredCookie[] {
    const host = url.hostname.toLowerCase();
    const trustworthy = isTrustworthy(url);
    const laxAllowed = context.navigation && SAFE_METHODS.has(context.method.toUpperCase());
    return this.live(now)
      .filter((cookie) => (cookie.hostOnly ? cookie.domain === host : domainMatches(host, cookie.domain)))
      .filter((cookie) => pathMatches(url.pathname || "/", cookie.path))
      .filter((cookie) => !cookie.secure || trustworthy)
      .filter((cookie) => {
        if (!context.crossSite || cookie.sameSite === "None") return true;
        return cookie.sameSite === "Lax" && laxAllowed;
      })
      .sort((a, b) => b.path.length - a.path.length || a.created - b.created);
  }

  /** The `Cookie` header for a request, or `undefined` when it carries none. */
  header(url: URL, now: number, context: RequestContext): string | undefined {
    const cookies = this.cookiesFor(url, now, context);
    return cookies.length === 0 ? undefined : cookies.map(({ name, value }) => `${name}=${value}`).join("; ");
  }

  /** Every unexpired cookie. */
  live(now: number): StoredCookie[] {
    this.#cookies = this.#cookies.filter((cookie) => cookie.expires === undefined || cookie.expires > now);
    return [...this.#cookies];
  }

  /** Adds or replaces a cookie as a script or an attacker would, host-only at `path`. */
  plant(url: URL, name: string, value: string, path = "/"): void {
    const domain = url.hostname.toLowerCase();
    this.#cookies = this.#cookies.filter(
      (cookie) => !(cookie.name === name && cookie.domain === domain && cookie.path === path),
    );
    this.#cookies.push({
      name,
      value,
      domain,
      hostOnly: true,
      path,
      secure: false,
      httpOnly: false,
      sameSite: "Lax",
      expires: undefined,
      created: ++this.#counter,
    });
  }
}

/**
 * Splits one `Set-Cookie` header into its name, value and attributes, with
 * attribute names in their canonical case (`HttpOnly`, `SameSite`, `Max-Age`)
 * and flags as `true`, for assertions.
 */
export function parseSetCookie(header: string): {
  name: string;
  value: string;
  attributes: Record<string, string | true>;
} {
  const [pair = "", ...rest] = header.split(";");
  const eq = pair.indexOf("=");
  const canonical: Record<string, string> = {
    expires: "Expires",
    "max-age": "Max-Age",
    domain: "Domain",
    path: "Path",
    secure: "Secure",
    httponly: "HttpOnly",
    samesite: "SameSite",
    partitioned: "Partitioned",
    priority: "Priority",
  };
  const attributes: Record<string, string | true> = {};
  for (const attribute of rest) {
    const index = attribute.indexOf("=");
    const key = (index < 0 ? attribute : attribute.slice(0, index)).trim();
    if (!key) continue;
    const name = canonical[key.toLowerCase()] ?? key;
    attributes[name] = index < 0 ? true : attribute.slice(index + 1).trim();
  }
  return {
    name: (eq < 0 ? pair : pair.slice(0, eq)).trim(),
    value: eq < 0 ? "" : pair.slice(eq + 1).trim(),
    attributes,
  };
}
