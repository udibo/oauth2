# Test an application

Use a real client with a private issuer in the same process. The
[sign-in example](../../examples/testing.php) uses Nyholm PSR-7 as the
factory. Install nyholm/psr7 as a development dependency. Run the example
with assertions enabled using `php -d zend.assertions=1 examples/testing.php`.

1. Set a ManualClock to the start of the test. Pass it to both the issuer
   and the client so that advancing time changes both sides of an exchange.
2. Create a MemoryAuthorizationServer with your registered callback URI, a
   client and a test user. Give DirectClient the fixture's InProcessIssuer
   transport. It sends requests only to the configured protocol endpoints.
3. Pass the login URL to authorize and the resulting Location to callback.
   Pass approve as false for a denial, or supply an AuthenticationOutcome
   for a fresh sign-in.
4. To start a BFF test after sign-in, pass the tokens to BffSessionFixture.
   Use cookie() for the current cookie value and read() to inspect the
   session. forceTokenExpiry() returns the replacement cookie for refresh
   tests. To register a bearer credential with a protected API as well,
   use BffSessionFixture::authenticated.

If you mount the issuer under a path, first
[test both routes through the PSR-15 dispatcher](host-an-authorization-server.md#mount-a-php-oauth2-server-under-a-path).
Then send the same requests through your application router. Compare the
status codes and the advertised token URL. A passing in-process check
alone cannot tell you whether a reverse proxy preserves the path.

Before and after a library upgrade, [run the machine grant test](host-an-authorization-server.md#exercise-the-machine-grant)
with the dependencies from each lock file. The test issuer grants
`reports:read` and rejects `reports:write` with `invalid_scope`.

## Check your own implementation

First [open the same client registry through two PDO connections](host-an-authorization-server.md#load-a-client-registration-from-your-own-database).
If the second connection cannot find the callback URL, check the database
path and schema before troubleshooting the authorization flow.

Install PHPUnit 12 or 13 in the test project. The
[policy contract example](../../examples/PolicyTest.php) uses the published
TokenPolicyContract trait. Run it with `vendor/bin/phpunit examples/PolicyTest.php`.
Replace the policy constructor with your implementation. For persistent
storage, use the durable contracts and open a separate connection for each
worker. Start every test with an empty store.

Before deploying a schema change, [rehearse the storage upgrade](../stability.md)
on a test database. Check refresh and rollback with the persistent
stores your workers use.

For a private client, use AuthRequestStorageContract. If clear only prunes
expired entries, use ScopedAuthRequestStorageContract and provide the
lifetime in seconds. Both contracts require an atomic take. For PDO, pair either with
DurableAuthRequestStorageContract to check independent handles too.

Use OtpStoreContract for overlapping deliveries, as in the memory and PDO
stores. Choose SingleCodeOtpStoreContract when a resend immediately replaces
the active code for that email address and purpose. If delivery then fails,
the user needs to request a new code. Both contracts overlap two requests
and verify that claiming the latest code leaves no earlier one usable.

### Grant concurrency

Use `GrantConcurrencyContract` with a fresh issuer per test. Seed a public
client with S256 and refresh rotation. Give each worker an independent store
handle. Pause the first request after it has claimed the parent and before
it inserts tokens, while the transaction is still open. For the rotation
ordering case, use the earlier barrier requested by the scheduler.
Return all generated access and refresh candidates from `grantCandidates()`,
including discarded ones. The contract checks that only the winning pair
remains live. Run the
unrelated-family cases on a backend that supports concurrent writers.
SQLite serializes writers, so our suite also runs on MariaDB, MySQL and
PostgreSQL.

### Reading the contract report

CI pairs each shared ID with its test file and method in the PHPUnit
JUnit report. Each applicable case must run with assertions. Eight cases
describe stores without binding checks, atomic callback consumption or
independent handles. The memory fixture reports those branches as skips.
CI verifies every corresponding stronger case, including the PDO worker
tests, before it accepts the report.

Run `vendor/bin/phpunit --log-junit /tmp/php-results.xml` and
`php scripts/contract-results.php /tmp/php-results.xml` from `php/`.

### Test your integration with Udibo

Use `FakeTenant` as the PSR-18 transport in tests. Provide the same issuer URL
your application uses in its test configuration, a PSR-17 factory and a clock.
Use `addApplication` to register your callback, `addUser` to seed a profile,
and `signInAs` to choose who signs in. Send the browser request to the
fixture and pass its Location header to `DirectClient::callback`. For API
tests, `issueAccessToken` supplies a credential without a browser session.

For a remote MCP server, [test the OAuth checks in PSR-15](protect-an-api.md#check-an-mcp-route-with-oauth-in-php).
Compare a token for the origin alone with one for the full resource
URL. Give both the same read scope to isolate the audience check.

### Run the tenant contract in PHPUnit

Install PHPUnit 12 or 13. Mix `Udibo\OAuth2\Testing\Contract\TenantContract`
into a test class and implement `protected function tenantFixture():
TenantContractFixtureInterface`. Return a fresh fixture for each case.
These tests create and delete accounts, sessions, grants, and organizations.
Use a disposable test application. Implement `cleanup()` to remove its data
after each test. Use `PermissionDeregistrationFixtureInterface` when your
fixture can withdraw a permission key.

The supplied [fixture](../../tests/TenantContractTest.php) uses
`FakeTenant` and `DirectClient` and needs no running service.

## Control time without sleeping

Advance a manual clock to check when a new pending login prunes an
expired one. The store takes a lifetime in milliseconds.

In an empty folder, run `composer require udibo/oauth2`. Save the following
as `pending.php` and run `php -d zend.assertions=1 pending.php`.

```php
<?php
require_once 'vendor/autoload.php';
use Udibo\OAuth2\{AuthRequestRecord, Secret};
use Udibo\OAuth2\Store\MemoryAuthRequestStorage;
use Udibo\OAuth2\Testing\ManualClock;

$clock = new ManualClock(new DateTimeImmutable());
$pending = new MemoryAuthRequestStorage($clock, ttlMs: 1000);
$pending->set('first', new AuthRequestRecord(Secret::randomToken(), $clock->now()));
$clock->advance(2);
$pending->set('second', new AuthRequestRecord(Secret::randomToken(), $clock->now()));
assert($pending->get('first') === null);
assert($pending->take('second') instanceof AuthRequestRecord);
assert($pending->take('second') === null);
```
