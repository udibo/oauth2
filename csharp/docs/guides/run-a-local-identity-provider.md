# Run the development identity provider

Use the .NET 10 SDK and the repository restore instructions. From `csharp/`
run `dotnet run --project src/Udibo.OAuth2.Cli -- idp dev --help`.
Start the provider with the same command without `--help`. The packaged
tool uses `udibo-oauth2 idp dev`. Keep the default loopback binding on
port 9000. Use only development data.

Copy the exact issuer from the startup banner. For the default public
registration set the client ID to `dev-public-client` and use
`http://localhost:3000/callback`. Loopback host spellings are distinct.
Use a local HTTP exception only for development. Sign in from a browser
and confirm the application receives the registered callback and exchanges
the code with its original PKCE verifier.

For repeatable keys generate a development key with `oidc keygen` and
supply it through `IDP_SIGNING_KEY`. Protect any administration token with
`IDP_ADMIN_TOKEN`. Never reuse a production key. Restarting clears memory
state. For deterministic tests that need no listener, use the
[in-process issuer](testing.md).
