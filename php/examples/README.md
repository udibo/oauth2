# Run the PHP examples

From the PHP source directory, install the locked development dependencies
with Composer. Use only disposable credentials. The servers listen on
IPv4 loopback, use plain HTTP, and keep state in one worker. Stop them
with Ctrl+C. Keep these fixtures off public networks.

## Protect an API

Start the [local provider](../docs/guides/run-a-local-identity-provider.md)
with the default configuration. In another terminal run
`php examples/api-service/serve.php`. The service calls the provider's
introspection endpoint with the sample client credentials. Visit
http://127.0.0.1:8081/api/public to check the server. The private route
requires a bearer token, and the write and admin routes require their
corresponding scopes. The default provider does not grant either privileged
scope. The [smoke test](../scripts/web-examples.py) shows all four requests.

## Sign in with another provider

With the same provider running, run `php examples/app-with-external-auth/serve.php`
and visit http://localhost:8000. Use the hostname as written because it
is part of the registered callback. Sign in with the local test account
`alice@example.com` and its development password `password`. The callback
verifies the ID token. The page requests a session summary and never
receives access or refresh tokens.

## Run the app with its own test issuer

Run `php examples/app-with-own-auth/serve.php` and visit http://127.0.0.1:8080.
Click Sign in to run the authorization code flow and Sign out to retire
the browser session. The in-process test issuer approves a fixed test
user automatically. Real applications must supply their own login and
consent policy before granting access.

## Automated checks

Stop any sample servers and run `python3 scripts/web-examples.py`.
The script starts the development provider and all three examples. It
checks the protected resources, completes sign-in and sign-out in both
applications, and verifies access to the local reports route. Run each
directory's index.php for the corresponding in-process check without
listening sockets.
