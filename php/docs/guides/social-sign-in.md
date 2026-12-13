# Add external sign-in

Register an HTTPS callback with your provider. Use the matching
GoogleProvider, AppleProvider, GithubProvider or DiscordProvider configuration
or configure OidcProvider for another trusted issuer. Keep provider
credentials server-side. Restrict outbound requests to trusted destinations
and configure deadlines.

1. Create ExternalAuthFlow with the provider and application clock.
   Call start with the registered callback URI. Keep the transient state
   encrypted and bound to this browser. Redirect to the returned URL.
2. Atomically take the transient state on return. Pass the original query
   string to finish. Form decoding that replaces duplicate values loses
   information the verifier needs.
3. Resolve an account by the stable provider identity. Require an
   authenticated local session and explicit confirmation before linking
   an existing account. Matching email text alone is insufficient.
4. Complete local MFA and rotate the session. On refusal, discard the
   pending flow and let the user start again.

OIDC providers verify the ID token signature and require matching subjects
when using UserInfo. Keep the issuer, callback and trusted keys under
application control. Supply shared discovery and JWKS caches in worker
deployments. See [adopting an issuer](adopt-with-your-current-provider.md).
