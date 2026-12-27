# Run the development identity provider

With the .NET 10 SDK, install the tool from NuGet in an empty directory:

```sh
dotnet tool install --tool-path ./tools Udibo.OAuth2.Cli
./tools/udibo-oauth2 idp dev
```

If you have a checkout, follow the repository restore instructions and run
`dotnet run --project src/Udibo.OAuth2.Cli -- idp dev` from `csharp/` instead.
Keep the default loopback binding on
port 9000. Use only development data.

Copy the exact issuer from the startup banner. For the default public
registration set the client ID to `dev-public-client` and use
`http://localhost:3000/callback`. Loopback host spellings are distinct.
Use a local HTTP exception only for development. Sign in from a browser
and confirm the application receives the registered callback and exchanges
the code with its original PKCE verifier.

Use S256 PKCE for every client. Public clients need PKCE even with
`"requirePKCE": false`. Under that setting, only a confidential client can
[omit the challenge](https://github.com/udibo/oauth2/blob/main/docs/upgrades/authorization-code.md).
It must request and receive `openid`, send a fresh nonce, authenticate at
redemption and verify the nonce in the signed ID token before using any tokens.

For repeatable keys, run `./tools/udibo-oauth2 oidc keygen` and
supply the key through `IDP_SIGNING_KEY`. Protect any administration token with
`IDP_ADMIN_TOKEN`. Never reuse a production key. Restarting clears memory
state. For deterministic tests that need no listener, use the
[in-process issuer](testing.md).
