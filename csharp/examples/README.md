# ASP.NET Core examples

Run these from the C# directory after the repository restore. For a complete
local check, run `dotnet run --project examples/api-service -- --smoke`.
Substitute any of the other three directory names to try another sample.
Smoke mode starts Kestrel on an ephemeral loopback port and exits after
the checks. It does not contact a live identity provider.

## Protect an API

[api-service](api-service/Program.cs) accepts a signed access token from the
configured `Issuer` origin. Set it to your HTTPS issuer. The API expects
`/api/oauth2/jwks`, audience `blog` and the `posts:read` scope. Send a bearer
credential to `GET /posts` over HTTPS. The policy distinguishes a missing
credential from a signed token with insufficient scope.

[jwt-bearer](jwt-bearer/Program.cs) uses the stock ASP.NET Core handler with
the same issuer, audience and permission. This example accepts ES256 access
tokens only and rejects proof-bound tokens. It loads a snapshot of public
keys at startup. Restart it after changing keys. Use the first example for
automatic refresh during key rotation. Both smoke tests verify a real token
issued by the test tenant, plus the two refusal responses.

## Add browser sign-in

[app-with-external-auth](app-with-external-auth/Program.cs) keeps credentials
on the server. Configure `Issuer` and `ClientId` for a public client using
authorization code and PKCE. Trust your local development certificate and
register `https://localhost:7043/auth/callback` exactly. Open
`https://localhost:7043/` and select **Sign in**. Send `x-csrf: 1` when
reading `/auth/session`. Its response contains session information without
tokens. The smoke test follows sign-in through the callback and checks the
authenticated session. The shared BFF suite also exercises rotation and
logout. Use durable stores and shared
session binding material before deploying across processes.

## Issue tokens locally

[app-with-own-auth](app-with-own-auth/Program.cs) is a development-only
issuer and API. Set `WorkerSecret` through application configuration to a
fresh random secret. Run on loopback only. A confidential client named
`worker` authenticates at `POST /token` using HTTP Basic and sends a form
with `grant_type=client_credentials`. Present the access token at
`GET /jobs`. The smoke test runs that whole sequence with a temporary
credential. All state disappears on restart.
