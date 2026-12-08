# `app-with-external-auth` example (Go)

One process with a page, a backend-for-frontend (BFF) and protected API
routes. Users sign in at an outside identity provider. Use this shape for a
web app that leaves accounts and sign-in to someone else.

The browser holds only an `HttpOnly` session cookie. Access and refresh
tokens stay on the server.

## What this example includes

- **BFF** at `/auth/*`, built with `bff.New`: `/auth/login`,
  `/auth/callback`, `/auth/logout` and `/auth/session`. It signs in with the
  authorization code grant and PKCE, as the confidential `web-app` client,
  and refreshes tokens on its own.
- **Protected routes** `/api/me`, `/api/write` and `/api/admin`, each wrapped
  by `Handler.Protect` with its own scope requirement. `Protect` reads the
  session's access token, so the routes see the same `oauth2.Token` a bearer
  request would produce. The token is checked by introspection.
- **Proxy** at `/remote-api/*`, which forwards to `REMOTE_API_URL` with the
  session's access token in place of the cookie. With the default settings it
  reaches the [`api-service`](../api-service/README.md) example.
- **CSRF protection.** The protected routes, `/auth/session` and every
  proxied request need the `X-CSRF` header, which a cross-site form or link
  cannot send. Unsafe requests also need a matching `Origin`.
- A one-file page at `/` that calls each route with `fetch`.
- A test that signs a browser in against an in-memory `oauthtest` issuer and
  checks each route, the CSRF rule and the proxy.

## Running it

Start the development identity provider as the [examples README](../README.md)
describes. To try the proxy too, start the `api-service` example. Then, from
`go/`:

```bash
go run ./examples/app-with-external-auth
```

Open `http://127.0.0.1:3000`, choose **Sign in** and sign in as
`alice@example.com` with the password `password`. The buttons then call each
route.

Every variable is optional:

| Variable          | Default                     | Meaning                                         |
| ----------------- | --------------------------- | ----------------------------------------------- |
| `ORIGIN`          | `http://127.0.0.1:3000`     | This app's public origin; it also sets the port |
| `AUTH_SERVER_URL` | `http://127.0.0.1:9000`     | Issuer of the identity provider                 |
| `CLIENT_ID`       | `web-app`                   | This app's client                               |
| `CLIENT_SECRET`   | `web-app-secret`            | Secret for `CLIENT_ID`; empty is refused        |
| `REMOTE_API_URL`  | `http://127.0.0.1:8002/api` | Where `/remote-api/` forwards; empty turns it off |

## What to change for production

- Serve the app over HTTPS and set `ORIGIN` to its public origin. Plain HTTP
  and cookies without `Secure` are allowed only on a literal loopback
  address.
- Replace `bff.NewMemorySessionStore` with a shared `bff.SessionStore` when
  more than one instance serves the app, and keep pending sign-ins in shared
  storage too.
- Point `AUTH_SERVER_URL` at your identity provider and register this app's
  redirect URI there as `ORIGIN` + `/auth/callback`.
- Map the identity provider's subject to your own user records in the
  `ModelLookup` instead of using it as the user ID directly.
