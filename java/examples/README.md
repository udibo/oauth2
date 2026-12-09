# Java examples

Runnable programs, one per common shape, with tests that run with
`./gradlew :examples:test` from `java/`. More shapes land with their features
(see udibo/oauth2#724).

| Example                       | Shape                                                                |
| ----------------------------- | -------------------------------------------------------------------- |
| [`api-service`](#api-service) | An API that accepts bearer tokens from an outside identity provider. |

## `api-service`

A standalone Spring Boot backend whose API routes are gated by OAuth2 bearer
tokens that an outside identity provider issues. Use this shape for a backend,
such as a microservice or a machine-to-machine API, that accepts tokens but
has no pages of its own. The source is in
[`src/main/java/com/udibo/oauth2/examples/apiservice`](src/main/java/com/udibo/oauth2/examples/apiservice).

### What this example includes

- An `IntrospectionTokenReader` that checks each bearer token at the identity
  provider's introspection endpoint (RFC 7662), as the `api-service` client.
  The Spring Boot starter builds the `ResourceServer` over it.
- A `SecurityFilterChain` with a different requirement per route, using
  `UdiboAuthorization` so a missing scope is answered with the resource
  server's `insufficient_scope` challenge:
  - `GET /api/public`: no token required
  - `GET /api/private`: any valid token
  - `GET /api/write`: the token must carry `write`
  - `GET /api/admin`: the token must carry `admin`
- Tests that start the service on a free port against a stand-in
  authorization server and call each route.

### Running it

The Java port has no development identity provider of its own yet. Start the
Go one, set up by [`go/examples/idp.json`](../../go/examples/idp.json), from
`go/` in its own terminal:

```bash
go run ./cmd/udibo-oauth2 idp dev --config examples/idp.json
```

Then, from `java/`:

```bash
./gradlew :examples:runApiService
```

Ask the identity provider for a token and call the API with it:

```bash
token=$(curl -s -u api-service:api-service-secret \
  -d 'grant_type=client_credentials&scope=read write' \
  http://127.0.0.1:9000/token | jq -r .access_token)
curl -H "Authorization: Bearer $token" http://127.0.0.1:8002/api/write
curl -i -H "Authorization: Bearer $token" http://127.0.0.1:8002/api/admin
```

The `write` call answers `200`. The `admin` call answers `403` with a
`WWW-Authenticate` challenge naming `insufficient_scope` and `admin`.

Every variable is optional:

| Variable          | Default                 | Meaning                                   |
| ----------------- | ----------------------- | ----------------------------------------- |
| `PORT`            | `8002`                  | Port to listen on                         |
| `HOST`            | `127.0.0.1`             | Interface to bind (an IP address)         |
| `AUTH_SERVER_URL` | `http://127.0.0.1:9000` | Issuer of the identity provider           |
| `CLIENT_ID`       | `api-service`           | Client this service introspects tokens as |
| `CLIENT_SECRET`   | `api-service-secret`    | Secret for `CLIENT_ID`; empty is refused  |

### What to change for production

- Point `AUTH_SERVER_URL` at your identity provider over HTTPS and drop
  `allowLoopbackHttp` and `allowPrivateNetwork`.
- Keep the client secret in your secret manager, not in the environment of a
  shared shell.
- If the identity provider issues JWT access tokens, set
  `udibo.oauth2.resource-server.issuer` and `audience` and drop the
  `tokenReader` bean: the starter then verifies tokens with a
  `JwksTokenReader` instead of introspecting on every request.
- Check the token's audience when one authorization server issues tokens for
  several APIs.
