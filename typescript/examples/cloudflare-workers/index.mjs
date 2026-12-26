import process from "node:process";
import { Hono } from "hono";
import { env } from "cloudflare:workers";
import {
  DurableSessions,
  SessionClient,
  SingleUseRequests,
} from "./sessions.mjs";
export { SessionObject } from "./sessions.mjs";
import { HonoBff } from "@udibo/oauth2/hono/bff";

const { AUTH_CLIENT_SECRET, SESSION_SECRET } = process.env;
if (!AUTH_CLIENT_SECRET || !SESSION_SECRET)
  throw new Error("Missing app secrets");
const client = new SessionClient({
  issuer: "http://127.0.0.1:9000",
  clientId: "web-app",
  clientSecret: AUTH_CLIENT_SECRET,
  redirectUri: "http://127.0.0.1:3100/auth/callback",
});
const keys = { secret: SESSION_SECRET, keyContext: "web-app-local" };
const cookie = { secure: false }; // Loopback HTTP only
const bff = new HonoBff({
  client,
  scope: "openid profile orders:read",
  cookie,
  sessionStore: new DurableSessions(env.SESSIONS),
  authRequestStorage: new SingleUseRequests(env.SESSIONS, { ...keys, cookie }),
});
const app = new Hono();
app.route("/auth", bff.routes());
app.get("/", (c) =>
  c.html('<a href="/auth/login?return_to=/account">Sign in</a>'),
);
app.get("/account", async (c) => {
  c.header("Cache-Control", "no-store");
  if (!(await bff.readSession(c)).isAuthenticated) return c.redirect("/");
  return c.html(`<button>Orders</button><pre></pre>
    <a href="/auth/logout?return_to=/">Sign out</a>
    <script>
      document.querySelector("button").onclick = async () => {
        const response = await fetch("/api/orders", { headers: { "X-CSRF": "1" } });
        document.querySelector("pre").textContent = await response.text();
      };
    </script>`);
});
app.get(
  "/api/orders",
  bff.proxy("http://127.0.0.1:3200", { stripPrefix: "/api" }),
);
export default app;
