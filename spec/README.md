# Shared spec

Language-neutral facts every implementation of `@udibo/oauth2` agrees on. Each
implementation reads these files in its own tests and fails when its constants
or behavior differ.

| File | Holds |
| --- | --- |
| [`errors.yaml`](errors.yaml) | Every OAuth2 error code: HTTP status, title, default description, whether resource-server challenges name it, and the headers each kind of error response carries. |
| [`endpoints.yaml`](endpoints.yaml) | Endpoint keys, default paths, HTTP methods and the metadata field that advertises each. |
| [`defaults.yaml`](defaults.yaml) | Default lifetimes, PBKDF2 iteration counts, body and token size limits, clock skew, realm and discovery cache headers. |
| [`metadata.yaml`](metadata.yaml) | The discovery fields the authorization server advertises and the conditions under which each appears. |

Each file has a JSON Schema (draft 2020-12) in [`schema/`](schema/) with the
same base name. The TypeScript check is `typescript/src/spec.test.ts`: it
validates every file against its schema, then compares the package with each
file.

A change here affects every language. Land it with each implementation updated
or with an entry in that language's expected-failures ledger.
