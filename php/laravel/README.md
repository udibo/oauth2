# OAuth 2.0 for Laravel

This package is unreleased. Install udibo/oauth2-laravel with a PSR-17
implementation such as nyholm/psr7. Laravel discovers OAuth2ServiceProvider.
Bind Psr\Http\Message\ServerRequestFactoryInterface to the complete factory.
The same object must also implement the stream, uploaded file and response
factory interfaces.

Bind Udibo\OAuth2\Resource\ResourceServer to the verifier for your API.
Apply the oauth2.resource middleware to protected routes. Read the verified
token and user from the AuthenticatedContext::class request attribute.
Check scopes and permissions before returning protected data.

The [example application routes](examples/routes.php) mount a configured
PSR-15 handler by its Laravel service name. Use a dedicated host for the
catch-all route. On a shared host, mount only the handler's paths and
methods. Register these routes outside middleware that decrypts or
rewrites cookies, consumes bodies or changes protocol fields. Keep CSRF
protection on application forms. The BFF checks its own CSRF header.

The shared server and BFF suites dispatch through these routes. The
application owns the stores and creates request-scoped handler bindings.

Laravel includes HEAD when registering GET. The handler still decides
which methods each endpoint permits. To add sign-in, compose IdentityRoutes
middleware with your authorization server using the
[identity example](examples/identity.php) and bind the resulting handler.
