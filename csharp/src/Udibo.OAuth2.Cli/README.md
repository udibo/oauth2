# Udibo.OAuth2.Cli

Try the local identity provider and signing key commands with the
.NET 10 SDK. From an empty directory on macOS or Linux, install the tool
in a project directory and print the help for each command.

```sh
dotnet tool install Udibo.OAuth2.Cli --version 0.1.0 --tool-path ./tools
./tools/udibo-oauth2 idp dev --help
./tools/udibo-oauth2 oidc keygen --help
./tools/udibo-oauth2 oidc rotate --help
```

These commands show the options without starting an issuer or writing
keys. Keep private keys outside the source tree.

[Run a local identity provider](https://www.udibo.com/docs/oauth2/csharp/guides/run-a-local-identity-provider) | [Examples](https://github.com/udibo/oauth2/tree/main/csharp/examples)

[Compare ways to run identity](https://www.udibo.com/docs/identity/compare#choose-how-you-want-to-run-identity).
