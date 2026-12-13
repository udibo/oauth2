# Start with OAuth 2.0 in PHP

Use 64-bit PHP 8.3 or newer with openssl, sodium and mbstring. The
Composer packages are unreleased. For a source checkout, clone
udibo/http-error alongside udibo/oauth2 and install dependencies from
the oauth2 PHP directory using Composer. The examples use Nyholm PSR-7.
Applications supply their own PSR implementations.

## Protect a route

Run the [API example](../examples/api-service/index.php) with assertions
enabled. It accepts an issued token with the required scope and returns a
Bearer challenge when the header is missing. Start with
[API protection](guides/protect-an-api.md) for an existing issuer.

## Connect an application

Run the [external issuer example](../examples/app-with-external-auth/index.php).
It uses a local fake to test the full login redirect, callback and permission
checks. For a live application, follow [sign-in](guides/add-sign-in.md).

## Issue tokens

The [local application](../examples/app-with-own-auth/index.php) registers a
service account and uses its access token at the API. See
[hosting a server](guides/host-an-authorization-server.md) for deployment
choices or [Use Udibo](guides/use-udibo.md) for managed sign-in.
