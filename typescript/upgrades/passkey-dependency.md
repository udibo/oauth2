# Installing passkeys with npm

Applications importing `@udibo/oauth2/identity/passkeys` must install
`@simplewebauthn/server@^14.0.3` directly before upgrading. Check the lockfile
in CI and run registration and sign-in against the deployed bundle.
The verifier is now an optional peer. No other role needs to install it.
The JSR mapping, stored credentials and ceremony formats are unchanged.
