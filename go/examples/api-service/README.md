# `api-service` example (Go)

A standalone backend whose API routes are gated by OAuth2 bearer tokens that
an outside identity provider issues. Use this shape for a backend, such as a
microservice or a machine-to-machine API, that accepts tokens but has no
pages of its own.

## What this example includes

- An `oauth2.IntrospectionTokenReader` that checks each bearer token at the
  identity provider's introspection endpoint (RFC 7662), as the
  `api-service` client.
- Routes with different scope requirements, each wrapped by
  `oauth2.NewResourceHandler`:
  - `GET /api/public`: no token required
  - `GET /api/private`: any valid token
  - `GET /api/write`: the token must carry `write`
  - `GET /api/admin`: the token must carry `admin`
- Tests that issue a real token from an in-memory `oauthtest` server and call
  each route.

## Running it

Start the development identity provider as the [examples README](../README.md)
describes, then, from `go/`:

```bash
go run ./examples/api-service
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

| Variable          | Default                 | Meaning                                    |
| ----------------- | ----------------------- | ------------------------------------------ |
| `PORT`            | `8002`                  | Port to listen on                          |
| `HOST`            | `127.0.0.1`             | Interface to bind                          |
| `AUTH_SERVER_URL` | `http://127.0.0.1:9000` | Issuer of the identity provider            |
| `CLIENT_ID`       | `api-service`           | Client this service introspects tokens as  |
| `CLIENT_SECRET`   | `api-service-secret`    | Secret for `CLIENT_ID`; empty is refused   |

## What to change for production

- Point `AUTH_SERVER_URL` at your identity provider over HTTPS and drop
  `AllowLoopbackHTTP`.
- Keep the client secret in your secret manager, not in the environment of a
  shared shell.
- If the service shares a database with the authorization server, implement
  `oauth2.TokenReader` over that database instead of introspecting on every
  request, or verify JWT access tokens with `oauth2.JWKSTokenReader`.
- Check the token's audience when one authorization server issues tokens for
  several APIs.
