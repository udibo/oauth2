# `api-service` example (Python)

A standalone FastAPI backend whose routes are gated by OAuth2 bearer tokens
that an outside identity provider issues. Use this shape for a backend, such
as a microservice or a machine-to-machine API, that accepts tokens but has no
pages of its own.

## What this example includes

- An `IntrospectionTokenReader` that checks each bearer token at the identity
  provider's introspection endpoint (RFC 7662), as the `api-service` client.
- Routes with different scope requirements, each behind the
  `udibo.oauth2.fastapi.protect` dependency:
  - `GET /api/public`: no token required
  - `GET /api/private`: any valid token
  - `GET /api/write`: the token must carry `write`
  - `GET /api/admin`: the token must carry `admin`
- Tests that issue real tokens from an in-memory authorization server
  (`create_memory_authorization_server`) and call each route.

## Running it

Start the development identity provider as the [examples README](../README.md)
describes, then, from `python/`:

```sh
uv run python examples/api-service/api_service.py
```

Ask the identity provider for a token and call the API with it:

```sh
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
| `HOST`            | `127.0.0.1`             | Interface to bind                         |
| `AUTH_SERVER_URL` | `http://127.0.0.1:9000` | Issuer of the identity provider           |
| `CLIENT_ID`       | `api-service`           | Client this service introspects tokens as |
| `CLIENT_SECRET`   | `api-service-secret`    | Secret for `CLIENT_ID`; empty is refused  |

`AUTH_SERVER_URL` must be `https`, except on a loopback IP address.

## What to change for production

- Point `AUTH_SERVER_URL` at your identity provider over HTTPS. The example
  lets its HTTP transport reach private addresses only when the issuer is on
  loopback; keep the default refusal everywhere else.
- Read the introspection endpoint from the provider's discovery document, or
  configure it, when it is not at `/introspect` under the issuer.
- Keep the client secret in your secret manager, not in the environment of a
  shared shell.
- If the service shares a database with the authorization server, implement
  `TokenReader` over that database instead of introspecting on every request,
  or verify JWT access tokens with `JwksTokenReader`.
- Check the token's audience when one authorization server issues tokens for
  several APIs.
