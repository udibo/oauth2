# Upgrading authorization code clients and servers

The default is unchanged. Use S256 for every client. Generate a fresh verifier
and state for each sign-in, store them with the pending request, send the
challenge at authorization and send the verifier when redeeming the code.

If you relaxed the default, check every registration before upgrading. Public
clients always need PKCE, even when they send a nonce. Remove the override
when all clients support PKCE.

| Language | Override to find |
| --- | --- |
| TypeScript | `requirePKCE: false` |
| Rust | `.with_require_pkce(false)` |
| Go | `PKCEOptional: true` |
| Python | `require_pkce=False` |
| Java | `.requirePkce(false)` |
| C# | `RequirePkce = false` |
| PHP | `requirePkce: false` |
| Ruby | `require_pkce: false` |

Only a confidential OpenID Connect client that authenticates at the token
endpoint may omit PKCE under this override. It must request `openid` and
send a fresh, unpredictable `nonce`. Keep that nonce with the pending request.
The server checks the saved nonce, scope and client authentication on exchange
and returns the nonce in a signed ID token. The client must verify the ID token
and compare its nonce with the pending request before using **any** tokens.
Reject a missing ID token, a missing nonce or a mismatch. Never add a nonce
parameter to the token request as a substitute for this check.

The direct generation helpers also enforce the registration, challenge,
scope and nonce requirements. In TypeScript pass `clientService` alongside
`authorizationCodeService` if you need the exception. For a PKCE request,
pass the challenge to the helper with the existing service.

Upgrade clients first. Verify server signing and issuer settings, and check
that custom stores preserve the nonce and PKCE fields. Let outstanding codes
expire before deploying the server. An ineligible request returns
`invalid_request` at authorization. Restart the flow if a stored code cannot
be redeemed. Existing wire and storage field names stay the same.

A rewrite cannot tell which deployed clients authenticate and check nonces.
Review the overrides manually. Exercise the shared authorization-code
scenarios with the public and confidential registrations you deploy.
