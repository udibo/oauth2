# Conformance

One protocol suite that every implementation of `@udibo/oauth2` passes, so the
TypeScript package and its ports behave the same.

| Path | Holds |
| --- | --- |
| [`HARNESS.md`](HARNESS.md) | The contract each language's harness implements so the runner can drive it over HTTP |
| [`schema/`](schema/) | JSON Schemas for the harness seed and the scenario files |
| `scenarios/` | Declarative scenarios, one file per protocol area, each case with a stable id |
| `client-scenarios/` | Client scenarios against a scripted fake authorization server |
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

`.github/workflows/conformance.yml` does the same for every pull request and
writes a summary by area to the job. `pnpm test` and `pnpm check` in
`conformance/runner/` cover the runner itself.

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
`$space_set` and `$jwt` (`header` and `claims`).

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

