# Extension points

Choose the narrowest interface your application needs. Supply dependencies
at construction. Keep request-specific data on the request, and persist
one-time state in a shared store.

| Integration | Application responsibility |
| --- | --- |
| TokenReaderInterface | Look up access tokens and return the associated client and optional user |
| ClientInterface and UserInterface | Expose an immutable registration and stable account identifiers |
| TokenPolicyInterface | Decide scope and token lifetime within configured limits |
| TokenGeneratorInterface | Generate access and refresh credentials |
| ExternalProviderInterface | Bind external sign-in to a trusted provider and callback |
| PasswordHasherInterface | Hash new passwords and verify current credentials |
| PSR-18 and PSR-17 | Send requests with redirects disabled and provide message factories |
| PSR-20 and PSR-3 | Supply a clock and a logger that excludes credential material |

Run [the test kit](guides/testing.md) for custom stores. Use two independent
database connections to check atomic consumption and rotation. Use the
contract fixtures for your own model types. Application code can inspect
OAuth2Error at the handler boundary. Keep exception causes out of responses
and logs. Treat upstream OAuth failures as upstream failures.
