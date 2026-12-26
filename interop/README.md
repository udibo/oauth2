# Local provider interoperability

From the repository root on Linux, run one published client against all four providers.

```sh
bash interop/run.sh typescript
```

Use a disposable machine with Linux Docker host networking, Bash, Node.js 26,
npm and curl. Leave loopback ports 4444, 4445, 9100–9103, 9111 and 9121 free.
The command downloads public images and packages, uses synthetic accounts,
and discards the servers and state on exit. Never use these passwords, local
HTTP options or development servers in a deployment.

| Argument | Additional host tools |
| --- | --- |
| typescript | None |
| java | JDK 21 and Maven |
| python | Python 3.12+ with venv and pip |
| ruby | OpenSSL |
| go, rust, php, csharp | None |

The fixtures use Keycloak 26.8.4 with H2, oidc-provider 9.16.4 in Node,
Dex 2.46.1 and Ory Hydra 26.2.0 with in-memory state. The latter three
keep no durable database. Dex uses its experimental sessions flag for
server logout and refresh. The driver answers Hydra's login and consent
challenges via the local admin API. The Ruby reader uses a loopback TLS
relay for introspection with a fresh certificate trusted only in that client.

Each client signs in with S256 PKCE, verifies a signed ID token, checks
UserInfo, and exchanges two successive refresh tokens. It checks the API
with a missing, invalid and valid bearer credential, follows provider logout
to the registered return URL and signs in again after a key change without
restarting the client. Allow several minutes for Keycloak initialization,
JWKS cache expiry and Dex's timed key rollover. A failed check exits nonzero.

The browser driver uses a cookie jar and HTML forms. It never needs a hosted
account. The server images are pinned in `run.sh`, the Node packages in
`package.json` and `package-lock.json`, and the other published libraries
in the install commands, `pom.xml` and `ports/rs/Cargo.toml`. Update those
versions deliberately and rerun the affected languages when upgrading.
