import assert from "node:assert/strict";
import app from "./main.ts";
import { config } from "./config.ts";

const metadata = await app.request(
  "/oauth2/.well-known/oauth-authorization-server",
);
assert.equal(metadata.status, 200);
const document = await metadata.json();
assert.equal(document.issuer, config.publicUrl);
assert.equal(document.token_endpoint, config.publicUrl + "/oauth2/token");
const profile = await app.request("/api/me");
assert.equal(profile.status, 401);
console.log(metadata.status, profile.status);
