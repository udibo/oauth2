// Manual two-registration check for #1619. Use a private window on a trusted machine.
import { randomUUID } from "node:crypto";
import { createServer } from "node:http";
import { createInterface } from "node:readline/promises";
import { Writable } from "node:stream";
import { ExternalAuthError } from "../src/identity/external/errors.ts";
import { ExternalAuthFlow } from "../src/identity/external/flow.ts";
import { microsoftProvider } from "../src/identity/external/microsoft.ts";
import type { ExternalProfile } from "../src/identity/external/provider.ts";

let step = "setup";
const host = "localhost:43197";
const origin = "http://" + host;
const redirectUri = origin + "/callback";
const guid = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i;

function report(profile: ExternalProfile, audience: string, previous?: string) {
  const claims = profile.raw;
  const present = (key: string) => Object.hasOwn(claims, key);
  return {
    audience,
    connectorAccepted: true,
    tid: present("tid"),
    oid: present("oid"),
    email: present("email"),
    xms_edov: present("xms_edov"),
    domainFlagIsBooleanTrue: claims.xms_edov === true,
    emailStayedUnverified: profile.emailVerified === false,
    subjectMatches:
      profile.subject === [claims.tid, claims.oid].join(":").toLowerCase(),
    sameSubject:
      previous === undefined ? undefined : previous === profile.subject,
  };
}

async function run() {
  if (!process.stdin.isTTY) throw new Error();
  // Suppress terminal echo, including pasted input. No shell arguments or history.
  const input = createInterface({
    input: process.stdin,
    terminal: true,
    historySize: 0,
    output: new Writable({
      write(_data, _encoding, done) {
        done();
      },
    }),
  });
  async function ask(label: string) {
    process.stdout.write(label + " (hidden): ");
    const value = (await input.question("")).trim();
    process.stdout.write("\n");
    return value;
  }
  const audience = await ask("common, organizations or directory GUID");
  if (!["common", "organizations"].includes(audience) && !guid.test(audience))
    throw new Error();

  const flows: ExternalAuthFlow[] = [];
  let firstId = "";
  for (const name of ["A", "B"]) {
    const clientId = (await ask(name + " application ID")).toLowerCase();
    if (!guid.test(clientId) || clientId === firstId) throw new Error();
    firstId = clientId;
    const clientSecret = await ask(name + " secret value");
    if (!clientSecret) throw new Error();
    flows.push(
      new ExternalAuthFlow({
        provider: microsoftProvider({
          clientId,
          clientSecret,
          audience,
          fetch(input, init) {
            step =
              init?.method === "POST"
                ? "token"
                : step === "authorization"
                  ? "discovery"
                  : "signing keys";
            return fetch(input, init);
          },
        }),
      }),
    );
  }
  input.close();
  let previous: string | undefined;
  let pending: Awaited<ReturnType<ExternalAuthFlow["start"]>> | undefined;
  let busy = false;
  let cookie = "entra_local=" + randomUUID();
  const server = createServer(async (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
    );
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    const bound = req.headers.cookie?.split(/; */).includes(cookie);
    const deny = () => {
      res.writeHead(403).end("Request refused");
    };
    if (busy || req.headers.host !== host || !req.url) return deny();
    if (
      req.url === "/" &&
      req.method === "GET" &&
      !pending &&
      (!previous || bound)
    ) {
      if (!previous) cookie = "entra_local=" + randomUUID();
      res.setHeader("Referrer-Policy", "same-origin");
      res.setHeader(
        "Set-Cookie",
        cookie + "; HttpOnly; SameSite=Lax; Path=/; Max-Age=900",
      );
      res.end(
        '<form method="post" action="/start"><button>Sign in with registration ' +
          (previous ? "B (same account)" : "A") +
          "</button></form>",
      );
      return;
    }
    if (!bound) return deny();
    const start =
      req.url === "/start" &&
      req.method === "POST" &&
      req.headers.origin === origin &&
      !pending;
    const callback = req.method === "GET" && req.url.startsWith("/callback?");
    if (!start && !callback) return deny();
    busy = true;
    try {
      const flow = flows[previous ? 1 : 0]!;
      if (start) {
        step = "authorization";
        pending = await flow.start({ redirectUri, prompt: "select_account" });
        step = "waiting for redirect";
        res.writeHead(303, { Location: pending.url }).end();
        return;
      }
      if (!pending) return deny();
      const { transient } = pending;
      pending = undefined;
      step = "callback";
      const profile = await flow.finish({
        params: new URL(req.url, origin).searchParams,
        transient,
      });
      step = "comparison";
      console.log(report(profile, audience, previous));
      if (!previous) {
        previous = profile.subject;
        res.writeHead(303, { Location: "/" }).end();
        return;
      }
      res.setHeader("Set-Cookie", cookie + "; HttpOnly; Path=/; Max-Age=0");
      res.end("Done. Close this private window.");
      server.close();
    } catch (error) {
      res.writeHead(400).end("Sign-in failed. Close this window and restart.");
      fail(error);
    } finally {
      busy = false;
    }
  });
  step = "listen";
  server.on("error", fail);
  server.listen(43197, "127.0.0.1", () =>
    console.log("Open " + origin + " in a private window."),
  );
}

function fail(error: unknown): never {
  // Descriptions may include user data. Only retain a numeric Entra diagnostic
  // at the start of an OAuth error description, never the message or cause.
  if (error instanceof ExternalAuthError) {
    const aad = /\((AADSTS[0-9]{4,10}):/.exec(error.message)?.[1];
    const cancelled =
      step === "callback" &&
      error.message.includes('on the callback: "access_denied"');
    console.error(
      [step, error.code, cancelled ? "access_denied" : undefined, aad]
        .filter(Boolean)
        .join(" "),
    );
  } else {
    console.error(step, "local failure");
  }
  process.exit(1);
}
setTimeout(() => {
  console.error(step, "timeout");
  process.exit(1);
}, 900000).unref();
run().catch(fail);
