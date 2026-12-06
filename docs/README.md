# Shared guides

These guides apply to every implementation in this repository. They describe
how to run an integration safely, not one language's API: they name things the
TypeScript way, and each language's export map translates the names
([Rust](../rust/EXPORTS.md), [Go](../go/EXPORTS.md)). Where a language
differs, the guide says so, and code blocks come in each language that has the
feature.

| Task                                                 | Guide                                                              |
| ---------------------------------------------------- | ------------------------------------------------------------------ |
| Run your app or authorization server in production   | [Deploy your application](production-deployment.md)                |
| Review the boundaries your integration enables       | [Deployment checklist](hardening-checklist.md)                     |
| Configure local, preview and production environments | [Environments](deploy-across-environments.md)                      |
| Rotate keys, move to ML-DSA, switch token formats    | [Change signing algorithms](change-signing-algorithms.md)          |
| Finish a flow a failing store left half done         | [Recover from partial failures](recover-from-partial-failures.md)  |
| Know the limits and what stays your responsibility   | [Known limitations](known-limitations.md)                          |

Each language's own guides cover its API:
[TypeScript](../typescript/docs/index.md), [Rust](../rust/docs/index.md),
[Go](../go/README.md).
