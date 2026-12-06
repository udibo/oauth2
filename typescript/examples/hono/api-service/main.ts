/**
 * Example: a Hono app whose API routes require an OAuth2 bearer token.
 *
 * Mount layout (one sub-app per prefix — Hono best practice for larger
 * apps; see https://hono.dev/docs/guides/best-practices):
 *
 *   - `app.route("/", home)` — interactive walkthrough at `GET /`
 *     that drives every OAuth2 grant against the companion
 *     authorization server (port 8001 by default) and tests the resulting tokens
 *     against this server's `/api/*` endpoints (`routes/home.ts`).
 *   - `app.route("/api", api)` — protected API endpoints
 *     (`routes/api.ts`). Each route demonstrates a different scope
 *     requirement on `resourceServer.protect()`:
 *       - `GET /api/public`  — no token required.
 *       - `GET /api/private` — any valid token.
 *       - `GET /api/write`   — token must carry `write` scope.
 *       - `GET /api/admin`   — token must carry `admin` scope.
 *   - `app.route("/dev", dev)` — dev-only redirect callback +
 *     token-endpoint proxy used by the homepage's in-browser runners
 *     (`routes/dev.ts`). Mounted only with `DEV_ROUTES=1` on loopback
 *     (`config.ts`); `pnpm start` and `pnpm dev` set it from `dev.env`.
 *     Not part of how a real api-service pairs with an auth server;
 *     included so the example is self-contained.
 *
 * Run:
 *   Terminal 1: (in the app-with-own-auth example) pnpm start
 *   Terminal 2: pnpm start
 *
 * @module
 */

import { Hono } from "hono";

import type { HonoResourceServerVariables } from "@udibo/oauth2/hono/resource-server";
import { config } from "./config.ts";
import { type ExampleClient, type ExampleUser } from "./oauth2/server.ts";
import home from "./routes/home.ts";
import api from "./routes/api.ts";
import dev from "./routes/dev.ts";

const app = new Hono<{
  Variables: HonoResourceServerVariables<{
    client: ExampleClient;
    user: ExampleUser;
  }>;
}>();

app.route("/", home);
app.route("/api", api);
if (config.devRoutes) app.route("/dev", dev);

export default app;
