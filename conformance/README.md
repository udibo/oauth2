# Conformance

One protocol suite that every implementation of `@udibo/oauth2` passes, so the
TypeScript package and its ports behave the same.

| Path | Holds |
| --- | --- |
| [`HARNESS.md`](HARNESS.md) | The contract each language's harness implements so the runner can drive it over HTTP |
| [`schema/`](schema/) | JSON Schemas for the harness seed and the scenario files |
| `scenarios/` | Declarative scenarios, one file per protocol area, each case with a stable id |
| `client-scenarios/` | Client scenarios against a scripted fake authorization server |
| `bff-scenarios/` | BFF scenarios: the runner acts as a browser against a BFF harness, with fakes for the authorization server and the upstream API |
| [`fixtures/local-development.json`](fixtures/local-development.json) | Raw startup URL inputs and expected results for the loopback-only development setting |
| `vectors/` | Exact-answer fixtures for pure functions that each language loads in its unit tests |
| `contracts/` | Store contract cases that cannot be tested over HTTP, by id |
| `expected-failures/` | Each language's ledger of scenario ids it does not pass yet, with an issue for each |
| [`oidf/`](oidf/README.md) | The OpenID Foundation certification run against the TypeScript `idp dev` server |

A language reaches parity when its expected-failures ledger is empty. CI fails
on a failure that is not in the ledger and on a ledgered scenario that passes,
so the ledger only shrinks by fixing behavior. There is no way to skip a
scenario.

## Run it

Start a harness, then point the runner at the URL it prints:

```sh
(cd typescript && pnpm install && node conformance/harness.ts)
# Listening on http://127.0.0.1:53817
cd conformance/runner && pnpm install
pnpm conformance --target http://127.0.0.1:53817 --lang typescript
```

The Rust server harness runs the same way:

```sh
(cd rust && cargo run -p udibo-oauth2-conformance --bin harness)
pnpm conformance --target http://127.0.0.1:53817 --lang rust
```

A client harness runs the same way with `--client-target`:

```sh
(cd typescript && node conformance/client-harness.ts)
pnpm conformance --client-target http://127.0.0.1:53901 --lang typescript
(cd rust && cargo run -p udibo-oauth2-conformance --bin client-harness)
pnpm conformance --client-target http://127.0.0.1:53902 --lang rust
```

A BFF harness runs with `--bff-target`:

```sh
(cd typescript && node conformance/bff-harness.ts)
pnpm conformance --bff-target http://127.0.0.1:53903 --lang typescript
(cd rust && cargo run -p udibo-oauth2-conformance --bin bff-harness)
pnpm conformance --bff-target http://127.0.0.1:53904 --lang rust
(cd java && ./gradlew :conformance:installDist && conformance/build/install/conformance/bin/bff-harness)
pnpm conformance --bff-target http://127.0.0.1:53905 --lang java
```

`.github/workflows/conformance.yml` does the same and writes a summary by area
to the job. A pull request runs the jobs that read a language it changes, and
every job when it changes `conformance/`, `spec/`, the workflow or the steps its
jobs share in `.github/conformance/`, apart from
guides, READMEs and changelogs, which run none; a push to `main` runs them all. `pnpm test` and `pnpm check` in
`conformance/runner/` cover the runner itself.

## Diff two servers

Scenarios check what someone thought to write down. The differential runner
also sends the same generated request sequences (authorize, token, refresh,
client credentials, revocation, introspection, UserInfo, DPoP, malformed
requests and clock moves) to two server harnesses and compares the answers:

```sh
node src/differential-cli.ts --left http://127.0.0.1:53817 --right http://127.0.0.1:53818 --seed 1 --runs 200
```

A run is reproduced from `--seed` and its run number alone. Before comparing,
it renames generated values (codes, tokens, `jti`) in order of first
appearance, decodes JWTs, hides `error_description` text and ignores headers
that legitimately differ. Every differing step prints as `<step kind>:<first
differing path>`; the run fails on any that
[`expected-failures/differential.json`](expected-failures/differential.json)
does not list. Turn each diff into a scenario plus a fix, or list it there with
the issue that tracks it. `.github/workflows/differential-nightly.yml` runs
TypeScript against Rust and against Go every night with a new seed.

## Write a scenario

A scenario file covers one area, names a seed from `fixtures/seeds/`, and lists
scenarios with stable ids that start with the area (`token.refresh.rotation`).
A file seed can also be a mapping with `extends: <fixture>` and the fields to
change, and a scenario's own `seed` patches the file's. Mappings merge; lists
such as `clients` are replaced whole. Each step is one of:

- `request` — `method`, `path`, `query`, `headers`, `form` (a list value sends
  the parameter more than once), `json`, `basic` (client credentials) or
  `bearer`. Redirects are never followed. Add `expect` with `status`,
  `headers`, `json` and `location` (`url`, `query`, `fragment`), and `capture`
  to save `json.<path>`, `header.<name>` or `location.query.<name>` as a
  variable.
- `clock` — `{ set: <epoch s> }` or `{ advance: <s> }`.
- `login` — replaces who `/authorize` treats as signed in.
- `device` — approves or denies a device authorization by its `user_code`.
- `call` — a step from `runner/src/steps.ts` (`pkce`, `random`, `dpop_key`,
  `dpop`) for what YAML cannot say, with arguments in `with`.

`${name}` inserts a variable; `target` and `issuer` are always defined.
Expectations match the keys they name; a mapping of `$` keys is a matcher:
`$type`, `$regex`, `$absent`, `$present`, `$one_of`, `$includes`, `$not`,
`$space_set`, `$jwt` (`header` and `claims`) and `$s256` (a PKCE verifier
whose S256 challenge is the argument).

## Write a client scenario

Client scenarios live in `client-scenarios/`, with areas and ids that start
with `client.`. The runner starts a fake authorization server, whose URL is
`${issuer}`, and drives the client harness at `${target}`. Each step is one of:

- `fake` — maps routes such as `"POST /token"` to a response (`status`,
  `headers`, `json`, `text`, `delay_ms`) or a list of responses answered in
  order, the last one repeating. Discovery answers with the fake's own
  metadata until a scenario scripts it; any other unscripted route is a 404.
- `client` — a command from `HARNESS.md` (`configure`, `authorize`,
  `callback`, `refresh`, `revoke`, `request`, `reset`) with its body in
  `with`. `expect` checks `status`, `json` and `authorize_url` (`url`,
  `query`); `capture` reads `json.<path>` or `authorize_url.query.<name>`.
- `received` — a route the fake recorded. `expect` checks `count` and
  `request` (`method`, `query`, `headers`, `form`, `body`) of the last request,
  or the one at `index`.
- `clock` — the harness clock, as for server scenarios.

The expected-failures ledger holds client entries beside server ones.

## Write a cross scenario

Cross scenarios live in `cross-scenarios/`, with areas and ids that start with
`cross.`. They drive one language's client harness against a server harness,
so a client and server that each pass their own suite are shown to work
together. `pnpm conformance --target <server> --client-target <client> --lang
<name>` runs them. The runner resets the server harness to the `default` seed,
patched by the scenario's optional `seed`, and defines `${issuer}` and
`${target}` (the server harness) and `${client_target}`. Each step is one of:

- `client` — a client harness command, as in client scenarios.
- `visit` — a URL the runner GETs without following redirects, standing in for
  the browser. `expect` checks `status` and `location` (`url`, `query`);
  `capture` reads `location` or `query.<name>`.
- `clock` — the server harness clock.

Cross entries share the language's expected-failures ledger.


## Write a BFF scenario

BFF scenarios live in `bff-scenarios/`, with areas and ids that start with
`bff.`. The runner starts two fakes, the authorization server at `${issuer}`
and the upstream API at `${upstream}`, resets the BFF harness and configures
it with a default body (client `bff` with secret `bff-secret`, scope `openid
profile`, `api_upstream` `${upstream}/v1`, `refresh_skew_seconds` 60, every
other field at the library default). A scenario's `configure` mapping patches
that body; a `null` member removes a default. `${origin}` is the BFF's origin,
`${now}` and `${now_plus_hour}` follow the harness clock. A file may define
shared step lists under any other top-level key and splice them into `steps`
with YAML aliases. Each step is one of:

- `browser` — a method and path (`GET /auth/login`) the runner requests from
  the BFF as a browser, never following redirects. Each named `jar` (default
  `main`) is one browser whose cookie store applies `Set-Cookie` as browsers
  do: host-only and `Domain` cookies, `Path` matching, `Max-Age` over
  `Expires` against the harness clock, `Secure` from and to secure contexts
  (loopback counts), the `__Host-` and `__Secure-` prefix rules, `SameSite=None`
  only with `Secure`, a missing `SameSite` read as `Lax`, and deletion only of
  the cookie with the same name, domain and path. `kind` is `navigation`
  (default) or `fetch`; `initiator` is `none` (default for a navigation),
  `same-origin` (default for a fetch), `same-site` or `cross-site`. The
  request carries the `Sec-Fetch-Site`, `Sec-Fetch-Mode`, `Sec-Fetch-Dest` and
  `Origin` a browser would send and only the cookies `SameSite` allows: no
  `Strict` cookie on a cross-site request, `Lax` only on a cross-site
  top-level navigation with a safe method. `headers` adds or, with `null`,
  removes headers; `form` sends a urlencoded body and `body` a raw one.
- `follow` — requests the jar's last `Location` (on the BFF's origin) as the
  next hop of the same redirect chain, so a chain that a cross-site request
  started stays cross-site.
- `fake`, `upstream` — scripts the authorization server or the upstream fake,
  as `fake` does in client scenarios. A response may also `hold` (wait until a
  `release` step names it) or `drop` the connection. A `{ $signed: { claims,
  header, key } }` value anywhere in a script is replaced by a JWT signed with
  the key the issuer fake publishes at `/jwks` (`key: other` signs with an
  unpublished key, `key: none` makes an `alg: none` token).
- `metadata` — merges members into the issuer fake's discovery document.
- `received` — a request a fake recorded (`server: upstream` for the upstream
  fake), checked as in client scenarios.
- `wait` — `{ route, count, server }`: waits until a fake has received
  `count` requests on `route`.
- `release` — lets the responses held under that name go.
- `parallel` — runs its steps concurrently; a list inside runs in order. With
  `hold`, `wait` and `release` it makes a race deterministic.
- `plant` — `{ name, value, path, jar }`: puts a cookie in a jar as a script or
  an attacker would.
- `clock` — the harness clock.

A browser step's `expect` checks `status`, `location` (`url`, `query`; `null`
for none), `headers`, `json`, `body`, `set_cookie` (by name: `value` and
`attributes` such as `HttpOnly`, `SameSite`, `Path`, `Max-Age`), `jar` (the
jar's cookies after the response, by name), `sent_cookies` (the cookies the
request carried) and `cookie_absent` (names the jar must not hold). `capture`
reads any of those by dotted path, and `location` alone for the raw header.

Every scenario must be named in `spec/bff.yaml`, whose entries say what each
one pins. BFF entries share the language's expected-failures ledger.

The browser `BffClient` from the TypeScript package runs against each BFF
harness too: `typescript/conformance/bff-client.test.ts`, skipped unless
`UDIBO_OAUTH2_BFF_TARGET` names a running BFF harness, drives it through the
runner's cookie jar. The CI step fails when that file runs no test.
