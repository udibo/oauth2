# `app-with-own-auth` example (Python)

One FastAPI process that is its own identity provider. It runs an
authorization server, a sign-in page, a backend-for-frontend (BFF) and
protected API routes. Use this shape when you want to own the sign-in flow
and the user data, and to issue tokens to other clients as well as power your
own pages.

## What this example includes

- **Authorization server** under `/oauth2/`: `authorize`, `token`, `revoke`,
  `introspect`, `userinfo`, `jwks` and `end_session`, with discovery under
  `/.well-known/`. Grants: authorization code with PKCE, refresh token and
  client credentials. It issues ID tokens with a signing key generated at
  start-up.
- **Sign-in page** at `/login`, over `IdentityService.sign_in`, with a
  sign-in rate limit. Two seeded users, `admin` and `user`, both with the
  password `password`, live in an in-memory user store (`users.py`). The page
  accepts only an authorize URL on this origin as its `return_to`, and
  refuses a cross-site form post.
- **Fresh sign-in for `prompt=login` and `max_age`.** The authentication hook
  counts a sign-in as fresh only for the authorize URL it was made for, and
  only for a minute.
- **Scope cap** in the token policy (`ScopeCap`): only an admin user may
  hold `admin`, so neither `user` nor a machine client gets it. Every grant
  that issues a new scope asks the policy, and a refresh can only keep or
  narrow its token's scope; taking `admin` from a user also means revoking
  their tokens. A refresh-token family lasts at most 30 days.
- **BFF** at `/auth/*`. Its client reaches the token endpoint in process
  (`LocalAuthServerTransport`), with no socket round trip. Signing out ends
  the BFF session and then, through the end-session endpoint, the identity
  provider's own session. The end-session hook ends it only for a request
  whose ID token hint names the signed-in user, so a link from another site
  cannot sign anyone out.
- **Protected routes** `/api/me`, `/api/write` and `/api/admin`. They read
  the same token store the server writes, so no introspection is needed, and
  they accept the browser session or a bearer token.
- A second client, `worker`, for the client credentials grant.
- Tests for the scope cap, fresh sign-in, the sign-in refusals and rate
  limit, sign-out, discovery and the machine client.

This app's own BFF is first party, so there is no consent page. An app that
also signs third-party clients in passes `handle_consent` to
`server.asgi_app` and records the user's decision server-side.

## Running it

From `python/`:

```sh
uv run python examples/app-with-own-auth/app_with_own_auth.py
```

Open `http://127.0.0.1:8001`, choose **Sign in** and sign in as `user` or
`admin`. As `user`, `GET /api/admin` answers `403`.

Ask for a machine token and call the API with it:

```sh
token=$(curl -s -u worker:worker-secret \
  -d 'grant_type=client_credentials&scope=read' \
  http://127.0.0.1:8001/oauth2/token | jq -r .access_token)
curl -H "Authorization: Bearer $token" http://127.0.0.1:8001/api/me
```

Every variable is optional:

| Variable         | Default                 | Meaning                                         |
| ---------------- | ----------------------- | ----------------------------------------------- |
| `ORIGIN`         | `http://127.0.0.1:8001` | Public origin and issuer; it also sets the port. Plain HTTP only on a loopback IP |
| `WEB_APP_SECRET` | `web-app-secret`        | Secret of the BFF's client                      |
| `WORKER_SECRET`  | `worker-secret`         | Secret of the `worker` client                   |

## What to change for production

- Serve over HTTPS and set `ORIGIN` to the public origin. Plain HTTP and
  cookies without `Secure` are for a literal loopback address only.
- Store users, clients, tokens, codes, refresh-token families and both kinds
  of session in a shared database when more than one instance runs, and run
  the contract suites from `udibo.oauth2.testing.contract` against your
  stores. The `udibo.oauth2.testing` services are for tests and one process.
- Load signing keys from storage and rotate them (`udibo-oauth2 oidc keygen`
  and `oidc rotate`), instead of generating one at start-up.
- Generate random client secrets and keep only their digests.
- Add sign-up, password reset and email verification through
  `IdentityService` with `DeliveryHooks`; see the
  [identity guides](../../docs/guides/add-login.md).
