# OAuth 2.0 for Symfony

This package is unreleased. Install udibo/oauth2-symfony with a PSR-17
implementation such as nyholm/psr7. Register
Udibo\OAuth2\Symfony\UdiboOAuth2Bundle in config/bundles.php.
Load the [example configuration](examples/config.php) under udibo_oauth2.
Bind the factory service to a complete PSR-17 implementation.

## Protect an API

Set resource_server to the service ID of your configured ResourceServer.
Configure a dedicated stateless firewall for your API paths and list
Udibo\OAuth2\Symfony\ResourceAuthenticator under custom_authenticators.
The authenticator always checks credentials. Keep public routes and sign-in
outside that firewall. Require ROLE_OAUTH2 for protected routes.

Read the verified token and permissions from the AuthenticatedContext::class
request attribute. Check permissions before returning data. Symfony receives
a user or client identifier prefixed with user: or client: and the single
ROLE_OAUTH2 role. The principal contains no token.
If the prefixed identifier exceeds Symfony's 4096-byte limit, the principal
uses sha256: followed by the hex digest of the full prefixed identifier.

## Mount a server or browser backend

Set handlers.app-oauth to a PSR-15 request handler service. Import the
[route collection](examples/routes.php) on a dedicated host. Restrict the
paths and methods when sharing a host. Each controller receives its handler
from the compiled container. Keep handlers stateless and preserve raw query,
body and cookie values through earlier listeners.

For sign-in, supply a PSR-15 pipeline that calls IdentityRoutes::process
with the authorization server as its fallback handler. Omit handlers when
protecting an API alone. Omit resource_server when only serving endpoints.

## Proxy paths

On a dedicated BFF kernel, reserve the proxy prefix across all hosts and
methods. Set proxy.prefix to the BffProxy mount (for example /api) and
proxy.handler to its configured handler name. Omit proxy on other kernels.
For malformed main requests under that prefix, the listener selects this controller
before Symfony can reject the route. Use path-based firewall rules because
these requests have no route name. The firewall and BFF still run, including
the CSRF and session checks that can return 403 or 401 before path validation.
