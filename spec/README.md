# Shared spec

Language-neutral facts every implementation of `@udibo/oauth2` agrees on. Each
implementation reads these files in its own tests and fails when its constants
or behavior differ.

| File | Holds |
| --- | --- |
| [`errors.yaml`](errors.yaml) | Every OAuth2 error code: HTTP status, title, default description, whether resource-server challenges name it, and the headers each kind of error response carries. |
| [`endpoints.yaml`](endpoints.yaml) | Endpoint keys, default paths, HTTP methods and the metadata field that advertises each. |
| [`defaults.yaml`](defaults.yaml) | Default lifetimes, PBKDF2 iteration counts, body and token size limits, clock skew, realm and discovery cache headers. |
| [`passkeys.yaml`](passkeys.yaml) | Passkey defaults (algorithms, challenge lifetime, per-user cap, user handle and name limits, the WebAuthn options sent to the browser) and the rules every implementation applies: a backup-eligible flag that changes is refused, and an attestation statement nobody requested is ignored. |
| [`expiry.yaml`](expiry.yaml) | When a credential has expired: a JWT `exp` compared in whole seconds and a stored expiry time compared in milliseconds, both expired at the boundary (`now >= exp`), with the sites the rule covers and those it does not, and boundary cases every implementation replays. |
| [`scope.yaml`](scope.yaml) | How a scope parses, behaves as an immutable set, which parse failure is `invalid_scope` and which is `server_error`, and how the resource server decides whether a granted scope satisfies a required one (empty requirement always met, empty or absent grant never), with cases every implementation replays. |
| [`exchange.yaml`](exchange.yaml) | What the authorization code and device code grants do with each outcome of the token store's exchange (`exchanged`, `claimed`, `refused`, and a store that fails): the one rule that settles a store's error, whether the presented code is spent, whether a replay is checked, and the error answered. |
| [`bff.yaml`](bff.yaml) | What a backend-for-frontend answers on the wire: default routes and cookie names, the CSRF default and header, the session JSON a browser client reads, redirect statuses, refusals, proxying and refresh. Each entry names the BFF conformance scenarios that check it in every language. |
| [`metadata.yaml`](metadata.yaml) | The discovery fields the authorization server advertises, the conditions under which each appears, and the order of the built-in grant types in `grant_types_supported`. |
| [`check.yaml`](check.yaml) | What a permission-check client accepts from a check endpoint's answer: a JSON object naming its subject, echoing the resource asked about, and holding `true` or `false` for every asked permission. `conformance/vectors/check-answer.json` replays each rule. |
| [`text.yaml`](text.yaml) | Text and number rules: the text-whitespace set a trim removes, how a sign-in identifier is classified, how an email is folded to its lookup key, how a form body is decoded, what a non-negative integer parameter accepts, how HTTP Basic client credentials are decoded, and which unit each length limit counts. `conformance/vectors/text.json` and `basic-auth.json` replay them. |
| [`presence.yaml`](presence.yaml) | The fields whose absence and `null` mean different things, what each state means, and the three-state form each language uses for it. Every other optional field treats `null` as absent. |
| [`identity.yaml`](identity.yaml) | The identity error codes with their HTTP status and whether they carry a retry-after, and the identity rules every implementation applies exactly: the failed-sign-in floor runs on real time, how a lockout reservation counts and locks, the order the memory lockout store evicts in, the TOTP window and replay rule, and that protection stores fail closed. Each rule names the identity scenarios that check it. |

Each file has a JSON Schema (draft 2020-12) in [`schema/`](schema/) with the
same base name. The TypeScript check is `typescript/src/spec.test.ts`: it
validates every file against its schema, then compares the package with each
file. `bff.yaml` is checked over HTTP instead: the test confirms every entry
names existing scenarios in `conformance/bff-scenarios/` and every scenario is
named, and the conformance suite runs those scenarios against each language's
BFF harness.

A change here affects every language. Land it with each implementation updated
or with an entry in that language's expected-failures ledger.
