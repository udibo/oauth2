import { describe, expect, it } from "vitest";

import { CookieJar, isTrustworthy, parseSetCookie, type RequestContext } from "./jar.ts";

const NOW = 1_000_000;
const app = new URL("http://127.0.0.1:4000/auth/callback");
const sameSite: RequestContext = { crossSite: false, navigation: true, method: "GET" };
const crossNavigation: RequestContext = { crossSite: true, navigation: true, method: "GET" };

function names(jar: CookieJar, url: URL, context: RequestContext = sameSite, now = NOW): string[] {
  return jar.cookiesFor(url, now, context).map(({ name }) => name);
}

describe("CookieJar", () => {
  it("withholds Strict cookies from a cross-site navigation and sends Lax ones only on safe methods", () => {
    const jar = new CookieJar();
    jar.store(["s=1; Path=/; SameSite=Strict", "l=2; Path=/; SameSite=Lax", "d=3; Path=/"], app, NOW);
    expect(names(jar, app)).toEqual(["s", "l", "d"]);
    expect(names(jar, app, crossNavigation)).toEqual(["l", "d"]);
    expect(names(jar, app, { crossSite: true, navigation: true, method: "POST" })).toEqual([]);
    expect(names(jar, app, { crossSite: true, navigation: false, method: "GET" })).toEqual([]);
  });

  it("accepts Secure from loopback, refuses it from a plain-http host, and needs Secure for SameSite=None", () => {
    const jar = new CookieJar();
    jar.store(["a=1; Secure; Path=/", "n=1; SameSite=None; Path=/"], app, NOW);
    jar.store(["b=1; Secure; Path=/"], new URL("http://bff.example/"), NOW);
    expect(names(jar, app)).toEqual(["a"]);
    expect(jar.rejections.map(({ reason }) => reason)).toEqual([
      "SameSite=None without Secure",
      "Secure set from an insecure origin",
    ]);
    expect(isTrustworthy(new URL("http://localhost:1/"))).toBe(true);
    expect(isTrustworthy(new URL("http://10.0.0.1/"))).toBe(false);
  });

  it("enforces the __Host- and __Secure- prefixes", () => {
    const jar = new CookieJar();
    jar.store(
      [
        "__Host-ok=1; Secure; Path=/",
        "__Host-path=1; Secure; Path=/auth",
        "__Host-domain=1; Secure; Path=/; Domain=127.0.0.1",
        "__Secure-plain=1; Path=/",
      ],
      app,
      NOW,
    );
    expect(names(jar, app)).toEqual(["__Host-ok"]);
  });

  it("defaults the path to the request's directory and matches paths on segment boundaries", () => {
    const jar = new CookieJar();
    jar.store(["a=1"], app, NOW);
    expect(jar.live(NOW)[0]!.path).toBe("/auth");
    expect(names(jar, new URL("http://127.0.0.1:4000/auth/session"))).toEqual(["a"]);
    expect(names(jar, new URL("http://127.0.0.1:4000/authx"))).toEqual([]);
    expect(names(jar, new URL("http://127.0.0.1:4000/"))).toEqual([]);
  });

  it("deletes only the cookie with the same name, domain and path", () => {
    const jar = new CookieJar();
    jar.store(["s=1; Path=/"], app, NOW);
    jar.store(["s=; Path=/auth; Max-Age=0"], app, NOW);
    expect(names(jar, app)).toEqual(["s"]);
    jar.store(["s=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT"], app, NOW);
    expect(names(jar, app)).toEqual([]);
  });

  it("expires cookies by Max-Age over Expires against the scenario clock", () => {
    const jar = new CookieJar();
    jar.store(["m=1; Path=/; Max-Age=10; Expires=Thu, 01 Jan 1970 00:00:00 GMT"], app, NOW);
    expect(names(jar, app, sameSite, NOW + 9)).toEqual(["m"]);
    expect(names(jar, app, sameSite, NOW + 10)).toEqual([]);
  });

  it("ignores the port and refuses a Domain that does not cover the host", () => {
    const jar = new CookieJar();
    jar.store(["a=1; Path=/", "b=1; Path=/; Domain=example.com"], app, NOW);
    expect(names(jar, new URL("http://127.0.0.1:5000/"))).toEqual(["a"]);
    expect(jar.rejections).toHaveLength(1);
  });

  it("refuses Lax and Strict cookies set by a cross-site subrequest", () => {
    const jar = new CookieJar();
    jar.store(["a=1; Path=/"], app, NOW, { crossSite: true, navigation: false, method: "GET" });
    jar.store(["b=1; Path=/; SameSite=Strict"], app, NOW, crossNavigation);
    expect(names(jar, app)).toEqual(["b"]);
  });
});

describe("parseSetCookie", () => {
  it("canonicalizes attribute names and keeps flags as true", () => {
    expect(parseSetCookie("sid=abc; path=/; httponly; samesite=Lax; max-age=60")).toEqual({
      name: "sid",
      value: "abc",
      attributes: { Path: "/", HttpOnly: true, SameSite: "Lax", "Max-Age": "60" },
    });
  });
});
