# Conformance

One protocol suite that every implementation of `@udibo/oauth2` passes, so the
TypeScript package and its ports behave the same.

| Path | Holds |
| --- | --- |
| [`HARNESS.md`](HARNESS.md) | The contract each language's harness implements so the runner can drive it over HTTP |
| [`schema/`](schema/) | JSON Schemas for the harness seed and the scenario files |
| `scenarios/` | Declarative scenarios, one file per protocol area, each case with a stable id |
| `vectors/` | Exact-answer fixtures for pure functions that each language loads in its unit tests |
| `contracts/` | Store contract cases that cannot be tested over HTTP, by id |
| `expected-failures/` | Each language's ledger of scenario ids it does not pass yet, with an issue for each |
| [`oidf/`](oidf/README.md) | The OpenID Foundation certification run against the TypeScript `idp dev` server |

A language reaches parity when its expected-failures ledger is empty. CI fails
on a failure that is not in the ledger and on a ledgered scenario that passes,
so the ledger only shrinks by fixing behavior. There is no way to skip a
scenario.
