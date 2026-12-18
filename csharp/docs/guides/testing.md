# Test an OAuth integration

Start with the request your API receives. Use a fresh `ManualClock` and
`MemoryAuthorizationServer<TClient, TUser>` for each test. Register a client
and a user, and give the resource server the issuer's `Tokens` store. This
lets you check scopes and expiry with the same credential the client received.
Advance the clock instead of sleeping.

To test a signed access token through ASP.NET Core,
[compare wrong audience and missing scope](protect-an-api.md#test-jwt-audience-and-scope-in-aspnet-core).
The first fails during authentication. The second reaches the route policy.

For sign-in, pass the result of `CreateHttpClient()` to the direct client's
`TrustedHttpClient` option and dispose it after the test. Call `LoginAsync`,
pass the returned URL to the issuer's `AuthorizeAsync`, then pass the redirect
location to `HandleAuthorizationCallbackAsync`. The transport refuses requests
outside the issuer's origin. Only the explicit browser step approves consent.
See the [in-process example](../../tests/LocalIssuer.cs).
For a real browser redirect, [run the development provider](run-a-local-identity-provider.md)
and register the exact loopback callback.

For a browser backend, create `BffTestSessions` with the application's
`BffOptions`. Use `CreateAuthenticatedAsync` to issue a bearer credential
that the API can look up. Use `ForceTokenExpiryAsync` to simulate the browser
backend deciding it needs a refresh. Send the returned Cookie header on the
next request. The value can change with encrypted sessions. Keep this header
out of logs. See the [cookie fixture](../../tests/BffFixtureTests.cs).

## Check a store implementation

Install `Udibo.OAuth2.Testing` in the test project. The
`Udibo.OAuth2.Testing.Contracts` namespace provides cases with an `Id`, a
`Rule` and a `RunAsync` method. For example,
`DiscoveryCacheContracts.Cases` takes a factory returning an empty cache.
Choose the coalescing profile if overlapping calls share the same load.
A failed load must reach every waiter. A later call must be able to retry.

Create an isolated backing store for each case. When a fixture asks for
another handle, open a second connection to the same data. Separate databases
would hide conflicts between writers. Use the supplied claim barrier to
suspend a transaction while another caller attempts to claim the same record.

Register one test per case. Include the case ID and profile in the test
name. If `SkipReason` is present, report it as a named skip. Run the
corresponding cases for the selected profile. Never turn a failed assertion
or cancellation into a skip.

### xUnit v3

Link [ContractAdapter.cs](../../adapters/xunit/ContractAdapter.cs) from
`tools/xunit` in the NuGet package into the test project. A static member
data source yields `ContractAdapter.Row(test)` for each case. In a theory
with discovery enumeration disabled, return `ContractAdapter.RunAsync(test)`.
This passes the current test cancellation token and reports profile skips.
See the [working theory](../../tests/DiscoveryCases.cs).

### NUnit

Use a static `TestCaseSource` returning a `TestCaseData` for each case.
Pass the case as its argument and call `SetName` with the ID and profile.
Call `Ignore(reason)` on the row for a profile skip. In the test, await
`RunAsync` with the current test's cancellation token.

### MSTest

Use `DynamicData` with a static source that yields an object array containing
each case. Set `DynamicDataDisplayName` to a method returning the ID and
profile. In the test, report `SkipReason` with `Assert.Inconclusive` before
calling `RunAsync` with `TestContext.CancellationToken`. Check that the
runner reports inconclusive rows as skipped in the CI report.

## Check application permissions

Use a fresh `FakeTenant` and its local HTTP client with `PermissionChecker`.
Seed a person with `AddUser` and assign organization permissions through
`AddMember`. Pass the wrapped access token from `SignInAsync` to
`CheckPermissionsAsync`. Check the result with `Allowed` for each permission
the operation requires. Dispose both the HTTP client and the tenant.

The [tenant adapter](../../adapters/tenant/README.md) in the testing package
runs the shared contract against the fake or another isolated fixture.
See the [test that CI runs](../../tests/TenantCases.cs).
