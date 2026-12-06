import { exportJWK, generateKeyPair, SignJWT, type CryptoKey, type JWK } from "jose";

import { buildRequest, headerFields, type Snapshot } from "./execute.ts";
import { loadLedger, type LedgerEntry } from "./ledger.ts";
import { loadSeed } from "./scenario.ts";
import type { RequestSpec } from "./scenario.ts";

/** A small seeded generator (mulberry32), so a run is reproduced from its seed alone. */
export function random(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

type Next = () => number;

function pick<T>(next: Next, items: readonly T[]): T {
  return items[Math.floor(next() * items.length)] as T;
}

function chance(next: Next, probability: number): boolean {
  return next() < probability;
}

export const ISSUER = "https://issuer.example";
const CLIENTS = ["web-app", "spa", "service", "unknown-client"] as const;
const SECRETS: Record<string, string> = { "web-app": "web-app-secret", service: "service-secret" };
const REDIRECTS: Record<string, string> = {
  "web-app": "https://rp.example/callback",
  spa: "https://spa.example/callback",
};
const SCOPES = ["openid", "openid offline_access", "openid profile email offline_access", "read", "read write", "unknown", "", "openid openid", "OPENID"];
const AUTH = ["basic", "basic", "basic", "wrong-secret", "none", "post", "both", "basic-unknown"] as const;
type Auth = (typeof AUTH)[number];

/** One generated step: plain data, so a report can print it and a run can be replayed. */
export type StepPlan =
  | {
      kind: "authorize";
      client: string;
      method: "GET" | "POST";
      responseType: string | null;
      redirect: "registered" | "other" | "missing";
      scope: string | null;
      pkce: "S256" | "plain" | "none" | "bad-method" | "short";
      state: boolean;
      nonce: boolean;
      prompt: string | null;
      maxAge: string | null;
      duplicate: boolean;
    }
  | {
      kind: "token_code";
      pick: number;
      auth: Auth;
      verifier: "right" | "wrong" | "missing";
      redirect: "right" | "missing" | "other";
      dpop: boolean;
    }
  | { kind: "token_refresh"; pick: number; auth: Auth; scope: string | null; dpop: boolean }
  | { kind: "token_client_credentials"; auth: Auth; scope: string | null; dpop: boolean; resource: string | null }
  | { kind: "token_malformed"; variant: "unknown-grant" | "no-grant" | "json-body" | "get" | "repeated-grant" }
  | { kind: "revoke"; token: TokenPick; hint: string | null; auth: Auth }
  | { kind: "introspect"; token: TokenPick; hint: string | null; auth: Auth; client: "service" | "web-app" }
  | { kind: "userinfo"; token: TokenPick; method: "GET" | "POST"; scheme: "Bearer" | "bearer" | "DPoP" | "none" }
  | { kind: "clock"; seconds: number }
  | { kind: "discovery"; path: "/.well-known/openid-configuration" | "/.well-known/oauth-authorization-server" | "/jwks" };

/** Which captured token a step uses: the nth access or refresh token seen so far, or a token nobody issued. */
export type TokenPick = { from: "access" | "refresh"; pick: number } | { from: "garbage" };

/** The seed patch and steps of one run. */
export interface RunPlan {
  run: number;
  options: Record<string, unknown>;
  steps: StepPlan[];
}

function tokenPick(next: Next): TokenPick {
  const roll = next();
  if (roll < 0.1) return { from: "garbage" };
  return { from: roll < 0.65 ? "access" : "refresh", pick: Math.floor(next() * 8) };
}

function scope(next: Next): string | null {
  return chance(next, 0.2) ? null : pick(next, SCOPES);
}

function step(next: Next): StepPlan {
  const kinds = [
    "authorize", "authorize", "authorize", "token_code", "token_code", "token_code", "token_refresh", "token_refresh",
    "token_client_credentials", "token_malformed", "revoke", "introspect", "introspect", "userinfo", "userinfo", "clock",
    "discovery",
  ] as const;
  switch (pick(next, kinds)) {
    case "authorize": {
      const client = chance(next, 0.85) ? pick(next, ["web-app", "spa"]) : pick(next, CLIENTS);
      return {
        kind: "authorize",
        client,
        method: chance(next, 0.15) ? "POST" : "GET",
        responseType: chance(next, 0.9) ? "code" : pick(next, [null, "token", "code id_token", "CODE"]),
        redirect: chance(next, 0.85) ? "registered" : pick(next, ["other", "missing"] as const),
        scope: scope(next),
        pkce: chance(next, 0.75) ? "S256" : pick(next, ["plain", "none", "bad-method", "short"] as const),
        state: chance(next, 0.8),
        nonce: chance(next, 0.5),
        prompt: chance(next, 0.85) ? null : pick(next, ["none", "login", "consent", "select_account", "bogus"]),
        maxAge: chance(next, 0.8) ? null : pick(next, ["0", "60", "-1", "abc", "1.5", "9007199254740992"]),
        duplicate: chance(next, 0.05),
      };
    }
    case "token_code":
      return {
        kind: "token_code",
        pick: Math.floor(next() * 8),
        auth: pick(next, AUTH),
        verifier: chance(next, 0.8) ? "right" : pick(next, ["wrong", "missing"] as const),
        redirect: chance(next, 0.85) ? "right" : pick(next, ["missing", "other"] as const),
        dpop: chance(next, 0.15),
      };
    case "token_refresh":
      return {
        kind: "token_refresh",
        pick: Math.floor(next() * 8),
        auth: pick(next, AUTH),
        scope: chance(next, 0.7) ? null : pick(next, SCOPES),
        dpop: chance(next, 0.15),
      };
    case "token_client_credentials":
      return {
        kind: "token_client_credentials",
        auth: pick(next, AUTH),
        scope: scope(next),
        dpop: chance(next, 0.2),
        resource: chance(next, 0.85) ? null : pick(next, ["https://api.example", "not a uri", "https://api.example#frag"]),
      };
    case "token_malformed":
      return {
        kind: "token_malformed",
        variant: pick(next, ["unknown-grant", "no-grant", "json-body", "get", "repeated-grant"] as const),
      };
    case "revoke":
      return {
        kind: "revoke",
        token: tokenPick(next),
        hint: chance(next, 0.6) ? null : pick(next, ["access_token", "refresh_token", "bogus"]),
        auth: pick(next, AUTH),
      };
    case "introspect":
      return {
        kind: "introspect",
        token: tokenPick(next),
        hint: chance(next, 0.7) ? null : pick(next, ["access_token", "refresh_token", "bogus"]),
        auth: pick(next, AUTH),
        client: pick(next, ["service", "web-app"] as const),
      };
    case "userinfo":
      return {
        kind: "userinfo",
        token: tokenPick(next),
        method: chance(next, 0.8) ? "GET" : "POST",
        scheme: chance(next, 0.8) ? "Bearer" : pick(next, ["bearer", "DPoP", "none"] as const),
      };
    case "clock":
      return { kind: "clock", seconds: pick(next, [1, 59, 60, 61, 600, 3600, 86400]) };
    case "discovery":
      return {
        kind: "discovery",
        path: pick(next, ["/.well-known/openid-configuration", "/.well-known/oauth-authorization-server", "/jwks"] as const),
      };
  }
}

/** The run `run` of a campaign seeded with `seed`: the same arguments always give the same plan. */
export function planRun(seed: number, run: number, length: number): RunPlan {
  const next = random(seed * 100_003 + run);
  const options: Record<string, unknown> = {};
  if (chance(next, 0.3)) options.require_pkce = false;
  if (chance(next, 0.3)) options.dpop = true;
  if (chance(next, 0.2)) options.resource_indicators = ["https://api.example"];
  if (chance(next, 0.2)) options.access_token_lifetime = 60;
  if (chance(next, 0.2)) options.refresh_token_lifetime = 600;
  return { run, options, steps: Array.from({ length }, () => step(next)) };
}

/** What one harness has handed out so far in a run, in the order it was seen. */
export interface Side {
  name: string;
  target: string;
  codes: { code: string; client: string; verifier: string | null; redirect: string }[];
  access: string[];
  refresh: string[];
  generated: Map<string, string>;
}

export function newSide(name: string, target: string): Side {
  return { name, target, codes: [], access: [], refresh: [], generated: new Map() };
}

function at<T>(items: T[], index: number): T | undefined {
  return items.length === 0 ? undefined : items[index % items.length];
}

function clientAuth(auth: Auth, client: string, spec: RequestSpec, form: Record<string, string>): void {
  const secret = SECRETS[client] ?? "no-secret";
  switch (auth) {
    case "basic":
      spec.basic = { username: client, password: secret };
      return;
    case "wrong-secret":
      spec.basic = { username: client, password: `${secret}-wrong` };
      return;
    case "basic-unknown":
      spec.basic = { username: "unknown-client", password: "x" };
      return;
    case "post":
      form.client_id = client;
      form.client_secret = secret;
      return;
    case "both":
      spec.basic = { username: client, password: secret };
      form.client_id = client;
      form.client_secret = secret;
      return;
    case "none":
      form.client_id = client;
  }
}

const VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUhU8nb3eFG3o9ZaDzk1Y";
const CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URZbDB5R0DLzoQ";

let dpopKey: Promise<{ privateKey: CryptoKey; jwk: JWK }> | undefined;

async function dpopProof(method: string, url: string, accessToken?: string): Promise<string> {
  dpopKey ??= generateKeyPair("ES256", { extractable: true }).then(async ({ privateKey, publicKey }) => ({
    privateKey,
    jwk: await exportJWK(publicKey),
  }));
  const { privateKey, jwk } = await dpopKey;
  const claims: Record<string, unknown> = { htm: method, htu: url, jti: crypto.randomUUID(), iat: 0 };
  if (accessToken) {
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(accessToken));
    claims.ath = Buffer.from(digest).toString("base64url");
  }
  return await new SignJWT(claims).setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk }).sign(privateKey);
}

function tokenFor(side: Side, token: TokenPick): string {
  if (token.from === "garbage") return "not-a-token-anyone-issued";
  return at(token.from === "access" ? side.access : side.refresh, token.pick) ?? "not-a-token-anyone-issued";
}

/** The request `plan` makes against `side`, given what that side handed out earlier; `now` is the harness clock. */
export async function requestFor(plan: StepPlan, side: Side, now: number): Promise<RequestSpec | undefined> {
  switch (plan.kind) {
    case "authorize": {
      const query: Record<string, string | string[]> = {};
      if (plan.responseType !== null) query.response_type = plan.responseType;
      query.client_id = plan.duplicate ? [plan.client, plan.client] : plan.client;
      const registered = REDIRECTS[plan.client] ?? "https://rp.example/callback";
      if (plan.redirect === "registered") query.redirect_uri = registered;
      if (plan.redirect === "other") query.redirect_uri = "https://evil.example/callback";
      if (plan.scope !== null) query.scope = plan.scope;
      if (plan.state) query.state = "state-1";
      if (plan.nonce) query.nonce = "nonce-1";
      if (plan.prompt !== null) query.prompt = plan.prompt;
      if (plan.maxAge !== null) query.max_age = plan.maxAge;
      if (plan.pkce === "S256") Object.assign(query, { code_challenge: CHALLENGE, code_challenge_method: "S256" });
      if (plan.pkce === "plain") Object.assign(query, { code_challenge: VERIFIER, code_challenge_method: "plain" });
      if (plan.pkce === "bad-method") Object.assign(query, { code_challenge: CHALLENGE, code_challenge_method: "S512" });
      if (plan.pkce === "short") Object.assign(query, { code_challenge: "abc", code_challenge_method: "S256" });
      return plan.method === "GET"
        ? { path: "/authorize", query }
        : { path: "/authorize", method: "POST", form: query };
    }
    case "token_code": {
      const issued = at(side.codes, plan.pick);
      const client = issued?.client ?? "web-app";
      const form: Record<string, string> = { grant_type: "authorization_code", code: issued?.code ?? "no-code-issued" };
      if (plan.redirect === "right") form.redirect_uri = issued?.redirect ?? "https://rp.example/callback";
      if (plan.redirect === "other") form.redirect_uri = "https://rp.example/other";
      if (plan.verifier === "right" && issued?.verifier) form.code_verifier = issued.verifier;
      if (plan.verifier === "wrong") form.code_verifier = `${VERIFIER.slice(0, -1)}A`;
      const spec: RequestSpec = { path: "/token", form };
      clientAuth(client === "spa" && plan.auth !== "basic-unknown" ? "none" : plan.auth, client, spec, form);
      if (plan.dpop) spec.headers = { DPoP: await dpopProof("POST", `${side.target}/token`) };
      return spec;
    }
    case "token_refresh": {
      const form: Record<string, string> = {
        grant_type: "refresh_token",
        refresh_token: at(side.refresh, plan.pick) ?? "no-refresh-token-issued",
      };
      if (plan.scope !== null) form.scope = plan.scope;
      const spec: RequestSpec = { path: "/token", form };
      clientAuth(plan.auth, "web-app", spec, form);
      if (plan.dpop) spec.headers = { DPoP: await dpopProof("POST", `${side.target}/token`) };
      return spec;
    }
    case "token_client_credentials": {
      const form: Record<string, string> = { grant_type: "client_credentials" };
      if (plan.scope !== null) form.scope = plan.scope;
      if (plan.resource !== null) form.resource = plan.resource;
      const spec: RequestSpec = { path: "/token", form };
      clientAuth(plan.auth, "service", spec, form);
      if (plan.dpop) spec.headers = { DPoP: await dpopProof("POST", `${side.target}/token`) };
      return spec;
    }
    case "token_malformed": {
      const basic = { username: "service", password: "service-secret" };
      switch (plan.variant) {
        case "unknown-grant":
          return { path: "/token", basic, form: { grant_type: "urn:example:unknown" } };
        case "no-grant":
          return { path: "/token", basic, form: { scope: "read" } };
        case "json-body":
          return { path: "/token", basic, json: { grant_type: "client_credentials" } };
        case "get":
          return { path: "/token", basic, query: { grant_type: "client_credentials" } };
        case "repeated-grant":
          return { path: "/token", basic, form: { grant_type: ["client_credentials", "client_credentials"] } };
      }
      return undefined;
    }
    case "revoke": {
      const form: Record<string, string> = { token: tokenFor(side, plan.token) };
      if (plan.hint !== null) form.token_type_hint = plan.hint;
      const spec: RequestSpec = { path: "/revoke", form };
      clientAuth(plan.auth, "web-app", spec, form);
      return spec;
    }
    case "introspect": {
      const form: Record<string, string> = { token: tokenFor(side, plan.token) };
      if (plan.hint !== null) form.token_type_hint = plan.hint;
      const spec: RequestSpec = { path: "/introspect", form };
      clientAuth(plan.auth, plan.client, spec, form);
      return spec;
    }
    case "userinfo": {
      const token = tokenFor(side, plan.token);
      const headers: Record<string, string> = {};
      if (plan.scheme !== "none") headers.authorization = `${plan.scheme} ${token}`;
      if (plan.scheme === "DPoP") headers.DPoP = await dpopProof(plan.method, `${side.target}/userinfo`, token);
      return { path: "/userinfo", method: plan.method, headers };
    }
    case "discovery":
      return { path: plan.path };
    case "clock":
      void now;
      return undefined;
  }
}

function isJwt(value: string): boolean {
  return /^[\w-]+\.[\w-]+\.[\w-]*$/.test(value) && value.startsWith("ey");
}

function decodePart(part: string): unknown {
  try {
    return JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
  } catch {
    return "<undecodable>";
  }
}

const GENERATED = new Set(["access_token", "refresh_token", "code", "device_code", "user_code", "jti", "sid", "token"]);
const HASHES = new Set(["at_hash", "c_hash", "ath", "x5t#S256", "jkt"]);

function placeholder(side: Side, value: string): string {
  let name = side.generated.get(value);
  if (!name) {
    name = `<generated #${side.generated.size + 1}>`;
    side.generated.set(value, name);
  }
  return name;
}

/** `value` with generated values renamed in order of first appearance, JWTs decoded and free text hidden. */
export function normalizeValue(value: unknown, side: Side, key?: string): unknown {
  if (typeof value === "string") {
    if (key === "error_description") return "<text>";
    if (key !== undefined && HASHES.has(key)) return "<hash>";
    if (side.generated.has(value)) return side.generated.get(value);
    if (isJwt(value)) {
      const [header, payload] = value.split(".");
      return { $jwt: { header: normalizeValue(decodePart(header ?? ""), side), payload: normalizeValue(decodePart(payload ?? ""), side) } };
    }
    if (key !== undefined && GENERATED.has(key)) return placeholder(side, value);
    return value;
  }
  if (Array.isArray(value)) return value.map((item) => normalizeValue(item, side));
  if (typeof value === "object" && value !== null) {
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>)
        .toSorted(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
        .map(([name, item]) => [name, normalizeValue(item, side, name)]),
    );
  }
  return value;
}

function normalizeLocation(location: string, side: Side): unknown {
  const url = new URL(location, side.target);
  const params = (search: URLSearchParams): Record<string, unknown> =>
    Object.fromEntries(
      [...search.keys()].toSorted().map((name) => [name, normalizeValue(search.getAll(name).join(" | "), side, name)]),
    );
  return {
    url: url.origin === new URL(side.target).origin ? `<harness>${url.pathname}` : `${url.origin}${url.pathname}`,
    query: params(url.searchParams),
    fragment: params(new URLSearchParams(url.hash.slice(1))),
  };
}

function normalizeChallenge(value: string): unknown {
  return value
    .split(/,\s*(?=[A-Za-z]+ )/)
    .map((challenge) => {
      const [scheme = "", ...rest] = challenge.trim().split(" ");
      const params = Object.fromEntries(
        [...rest.join(" ").matchAll(/([\w-]+)="((?:[^"\\]|\\.)*)"|([\w-]+)=([^,\s]+)/g)].map((found) => {
          const name = (found[1] ?? found[3] ?? "").toLowerCase();
          return [name, name === "error_description" ? "<text>" : (found[2] ?? found[4])];
        }),
      );
      return { scheme: scheme.toLowerCase(), params };
    });
}

const COMPARED_HEADERS = ["content-type", "cache-control", "pragma", "www-authenticate", "location", "dpop-nonce", "allow"];

/** The parts of a response two implementations must agree on. */
export function normalizeSnapshot(snap: Snapshot, side: Side): Record<string, unknown> {
  const headers: Record<string, unknown> = {};
  for (const name of COMPARED_HEADERS) {
    const value = snap.headers[name];
    if (value === undefined) continue;
    const text = Array.isArray(value) ? value.join(", ") : value;
    if (name === "location") headers[name] = normalizeLocation(text, side);
    else if (name === "www-authenticate") headers[name] = normalizeChallenge(text);
    else if (name === "dpop-nonce") headers[name] = "<present>";
    else if (name === "content-type") headers[name] = text.toLowerCase().replaceAll(" ", "").split(";")[0];
    else if (name === "cache-control" || name === "pragma") headers[name] = text.toLowerCase().split(/,\s*/).toSorted();
    else if (name === "allow") {
      headers[name] = text.split(",").map((method) => method.trim()).filter((method) => method !== "HEAD").toSorted();
    } else headers[name] = text;
  }
  return {
    status: snap.status,
    headers,
    body: snap.json !== undefined ? normalizeValue(snap.json, side) : snap.text ? "<non-JSON body>" : "<empty>",
  };
}

/** Every path where `left` and `right` differ, with both values. */
export function difference(left: unknown, right: unknown, path = "$"): { path: string; left: unknown; right: unknown }[] {
  if (Object.is(left, right)) return [];
  const bothObjects =
    typeof left === "object" && left !== null && typeof right === "object" && right !== null &&
    Array.isArray(left) === Array.isArray(right);
  if (!bothObjects) return [{ path, left, right }];
  if (Array.isArray(left) && Array.isArray(right) && left.length !== right.length) return [{ path, left, right }];
  const keys = new Set([...Object.keys(left), ...Object.keys(right)]);
  return [...keys]
    .toSorted()
    .flatMap((key) =>
      difference((left as Record<string, unknown>)[key], (right as Record<string, unknown>)[key], `${path}.${key}`),
    );
}

/** Records what `side` handed out in a response, so later steps can use it. */
export function remember(plan: StepPlan, snap: Snapshot, side: Side): void {
  if (plan.kind === "authorize") {
    const location = snap.headers["location"];
    const code = typeof location === "string" ? new URL(location, side.target).searchParams.get("code") : null;
    if (code) {
      side.codes.push({
        code,
        client: plan.client,
        verifier: plan.pkce === "S256" ? VERIFIER : plan.pkce === "plain" ? VERIFIER : null,
        redirect: REDIRECTS[plan.client] ?? "https://rp.example/callback",
      });
    }
    return;
  }
  const json = snap.json as Record<string, unknown> | undefined;
  if (snap.status === 200 && json && typeof json === "object") {
    if (typeof json.access_token === "string") side.access.push(json.access_token);
    if (typeof json.refresh_token === "string") side.refresh.push(json.refresh_token);
  }
}

/** A step where the two implementations answered differently. */
export interface Diff {
  /** `<step kind>:<first differing path>`, the key a ledger entry names. */
  id: string;
  run: number;
  step: number;
  plan: StepPlan;
  options: Record<string, unknown>;
  differences: { path: string; left: unknown; right: unknown }[];
}

async function send(side: Side, spec: RequestSpec): Promise<Snapshot> {
  const response = await fetch(buildRequest(side.target, spec), { redirect: "manual" });
  const text = await response.text();
  let json: unknown;
  try {
    json = text ? JSON.parse(text) : undefined;
  } catch {
    json = undefined;
  }
  return { status: response.status, headers: headerFields(response.headers), text, json };
}

async function control(side: Side, path: string, body: unknown): Promise<void> {
  const response = await fetch(new URL(path, side.target), {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!response.ok) throw new Error(`${side.name} ${path}: ${response.status} ${await response.text()}`);
}

/** Runs one plan against both harnesses, from a fresh reset, and returns every step that differs. */
export async function runPlan(plan: RunPlan, left: Side, right: Side, seedName = "default"): Promise<Diff[]> {
  const seed = { ...loadSeed(seedName), issuer: ISSUER, options: plan.options };
  await Promise.all([left, right].map((side) => control(side, "/__conformance/reset", seed)));
  for (const side of [left, right]) {
    side.codes = [];
    side.access = [];
    side.refresh = [];
    side.generated = new Map();
  }
  const diffs: Diff[] = [];
  let now = 1_767_225_600;
  for (const [index, stepPlan] of plan.steps.entries()) {
    if (stepPlan.kind === "clock") {
      now += stepPlan.seconds;
      await Promise.all([left, right].map((side) => control(side, "/__conformance/clock", { advance: stepPlan.seconds })));
      continue;
    }
    const answers = await Promise.all(
      [left, right].map(async (side) => {
        const spec = await requestFor(stepPlan, side, now);
        if (!spec) throw new Error(`no request for ${stepPlan.kind}`);
        return await send(side, spec);
      }),
    );
    const [leftSnap, rightSnap] = answers as [Snapshot, Snapshot];
    const differences = difference(normalizeSnapshot(leftSnap, left), normalizeSnapshot(rightSnap, right));
    remember(stepPlan, leftSnap, left);
    remember(stepPlan, rightSnap, right);
    if (differences.length > 0) {
      diffs.push({
        id: `${stepPlan.kind}:${differences[0]?.path ?? "$"}`,
        run: plan.run,
        step: index,
        plan: stepPlan,
        options: plan.options,
        differences,
      });
    }
  }
  return diffs;
}

/** Diffs no ledger entry covers. */
export function untriaged(diffs: Diff[], ledger: Map<string, LedgerEntry>): Diff[] {
  return diffs.filter((diff) => !ledger.has(diff.id));
}

export function loadDifferentialLedger(): Map<string, LedgerEntry> {
  return loadLedger("differential");
}
