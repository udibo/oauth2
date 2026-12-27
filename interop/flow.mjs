import { CookieJar } from "tough-cookie";
import { load } from "cheerio";
export async function flow(start, jar = new CookieJar()) {
  let u = new URL(start),
    body;
  let submittedPassword = false;
  if (
    u.searchParams.get("response_type") === "code" &&
    (u.searchParams.get("code_challenge_method") !== "S256" ||
      !u.searchParams.get("code_challenge"))
  ) {
    throw Error("Missing S256 PKCE");
  }
  for (let i = 0; i < 30; i++) {
    if (u.hostname !== "127.0.0.1") throw Error("nonlocal");
    if (u.port === "9100") {
      const step = u.pathname.slice(1);
      if (u.searchParams.has("error"))
        console.error("OIDC", u.searchParams.get("error"), u.searchParams.get("error_description"));
      if (step === "cb" && process.env.INTEROP_MODE === "switch" && !submittedPassword) {
        throw Error("Expected a fresh user sign-in");
      }
      if (step.startsWith("auth/") || ["cb", "done"].includes(step)) return u;
      const key = step + "_challenge";
      const api = "http://127.0.0.1:4445/admin/oauth2/auth/requests/" + step;
      const q = "?" + key + "=" + encodeURIComponent(u.searchParams.get(key));
      const data =
        step === "login"
          ? { subject: "alice", remember: true }
          : step === "consent"
            ? { grant_scope: (await (await fetch(api + q)).json()).requested_scope, remember: true }
            : {};
      const result = await (
        await fetch(api + "/accept" + q, {
          method: "PUT",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(data),
        })
      ).json();
      if (!result.redirect_to) throw Error(JSON.stringify(result.error));
      u = new URL(result.redirect_to);
      continue;
    }
    const r = await fetch(u, {
      redirect: "manual",
      method: body ? "POST" : "GET",
      body,
      headers: { cookie: await jar.getCookieString(u.href) },
    });
    for (const c of r.headers.getSetCookie()) await jar.setCookie(c, u.href);
    body = undefined;
    if (r.headers.has("location")) {
      u = new URL(r.headers.get("location"), u);
      continue;
    }
    const $ = load(await r.text()),
      f = $("form").first();
    if (!f.length)
      throw Error(
        u.pathname +
          " " +
          r.status +
          " " +
          $("body").text().trim().replace(/\s+/g, " ").slice(0, 140),
      );
    body = new URLSearchParams();
    for (const el of f.find("input[name],button[name]")) {
      const k = el.attribs.name;
      if (["cancel", "deny", "as"].includes(k)) continue;
      body.set(
        k,
        {
          login: "alice@example.org",
          username: "alice",
          password: "testpass",
          approval: "approve",
          logout: "yes",
        }[k] ??
          el.attribs.value ??
          "",
      );
    }
    if (body.has("password")) submittedPassword = true;
    if (u.pathname.includes("session/end")) body.set("logout", "yes");
    u = new URL(f.attr("action") || u, u);
  }
  throw Error("too many redirects " + u.pathname);
}
