# `api-service` example (Rust)

A standalone backend service whose API routes are gated by OAuth2 bearer
tokens that an **external** identity provider issues. It is the Rust port of
the TypeScript `examples/hono/api-service`. Use this shape for a backend,
such as a microservice or an M2M API, that accepts tokens but has no frontend
of its own.

## What this example includes

- A `ResourceServer` with an `IntrospectionTokenReader` that checks bearer
  tokens against the identity provider's `/oauth2/introspect` endpoint
  (RFC 7662). It sends through `ReqwestHttpClient`.
- API routes, each with a different scope requirement, gated by
  `udibo_oauth2_axum::resource::Protect`:
  - `GET /api/public`: no token required
  - `GET /api/private`: any valid token
  - `GET /api/write`: the token must carry `write`
  - `GET /api/admin`: the token must carry `admin`
- Tests that call the routes in-process over a stub `TokenReader`, plus one
  that introspects against a local endpoint through the real HTTP client.

The TypeScript example's walkthrough page and its `/dev/*` routes, which drive
every grant type from a browser, are not ported. This example is the API
alone.

## Running it

The service points at the TypeScript `app-with-own-auth` example on port 8001
by default. Start it from `typescript/`, after `pnpm install` and
`pnpm build`:

```bash
pnpm --filter example-app-with-own-auth start
```

Then, from `rust/`:

```bash
cargo run -p example-api-service
```

It prints `Listening on http://127.0.0.1:8002`. Ask the identity provider for
a token and call the API with it:

```bash
token=$(curl -s -u spa:spa-secret \
  -d 'grant_type=client_credentials&scope=read write' \
  http://localhost:8001/oauth2/token | jq -r .access_token)
curl -H "Authorization: Bearer $token" http://localhost:8002/api/write
curl -H "Authorization: Bearer $token" http://localhost:8002/api/admin
```

The `write` call answers `200`. The `admin` call answers `403
insufficient_scope`, with a `WWW-Authenticate` challenge naming `admin`.

The configuration comes from the environment, and every variable is
optional:

| Variable          | Default                 | Meaning                                   |
| ----------------- | ----------------------- | ----------------------------------------- |
| `PORT`            | `8002`                  | Port to listen on (`0` picks a free one)  |
| `HOST`            | `127.0.0.1`             | Interface to bind                         |
| `AUTH_SERVER_URL` | `http://localhost:8001` | Origin of the identity provider           |
| `CLIENT_ID`       | `spa`                   | Client this service introspects tokens as |
| `CLIENT_SECRET`   | `spa-secret`            | Secret for `CLIENT_ID`                    |

Run the tests with `cargo test -p example-api-service`.

## What to change to make this production-ready

- Point `AUTH_SERVER_URL` at your identity provider, and give this service its
  own client for introspection rather than sharing the SPA's.
- Build the HTTP client with `ReqwestHttpClient::new()`, which refuses private
  networks, unless the identity provider is reached on a private network.
- If the service shares a database with the authorization server, implement
  `TokenReader` over that database instead of introspecting on every request.
- Check the token's audience (in `Token::claims`) when one authorization
  server issues tokens for several APIs.
