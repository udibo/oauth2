# Local provider interoperability

From the repository root on Linux, choose a published client and a run.

```sh
bash interop/run.sh typescript switch
bash interop/run.sh typescript
```

## Change providers and come back

`switch` installs and builds the selected application once. It starts a local
Udibo provider from the published npm CLI and imports the Keycloak realm.
The same app signs in to Udibo, Keycloak, then Udibo again. Only the issuer
and the API's matching introspection endpoint change. Both registrations
use the same client ID, client secret, scopes and callback URLs.

The driver keeps one browser cookie jar across the three runs. Each leg must
submit the sign-in form, complete S256 PKCE, verify the ID token and UserInfo,
rotate the refresh token twice, and reach the protected API. After client
sign-out and the provider's redirect back to the app, that same API must
return 401 for the previously accepted token. A pass prints three
`HTTP API 401 after sign-out OK` lines. This checks online introspection.
An API verifying self-contained access tokens offline can still accept them
until expiry.

To check all eight applications, run them one at a time on the same machine.

```sh
for lang in typescript python java ruby php go rust csharp; do
  bash interop/run.sh "$lang" switch || exit 1
done
```

## Requirements

Use a disposable machine with Linux Docker host networking, Bash, Node.js 26,
npm and curl. Leave loopback ports 4444, 4445, 9100–9104, 9111 and 9121 free.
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

## Four-provider key rotation

With no second argument, the fixtures use Keycloak 26.8.4 with H2, oidc-provider 9.16.4 in Node,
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
