# Udibo.OAuth2.Testing

Use ManualClock, MemoryAuthorizationServer and FakeTenant for deterministic integration tests. Run the framework-neutral contracts against your store. The package includes source adapters under tools/xunit and tools/tenant. Memory fixtures are for tests and local development.

Targets .NET 10. Use matching Udibo.OAuth2 package versions.

[Test an integration](https://www.udibo.com/docs/oauth2/csharp/guides/testing) | [Examples](https://github.com/udibo/oauth2/tree/main/csharp/examples)

## Test an expiry boundary without sleeping

Use `ManualClock` when the code under test reads a `TimeProvider`.
This example checks both sides of a one-minute deadline.

With the .NET 10 SDK, run these commands in an empty directory.

```sh
dotnet new console --framework net10.0
dotnet add package Udibo.OAuth2.Testing --version 0.1.0
```

Replace `Program.cs` and run `dotnet run`.

```csharp
var clock = new Udibo.OAuth2.Testing.ManualClock(DateTimeOffset.UnixEpoch);
var deadline = clock.GetUtcNow().AddMinutes(1);
bool Expired(TimeProvider time) => time.GetUtcNow() >= deadline;
clock.Advance(TimeSpan.FromSeconds(59));
if (Expired(clock)) throw new InvalidOperationException("Expired early.");
clock.Advance(TimeSpan.FromSeconds(1));
if (!Expired(clock)) throw new InvalidOperationException("Still valid at expiry.");
Console.WriteLine(clock.GetUtcNow().ToUnixTimeSeconds());
```

Expect `60`. The example treats the exact deadline as expired. Advancing
this clock changes the time reported by the provider. System timers and
calls to `DateTimeOffset.UtcNow` still follow real time.

[Compare ways to run identity](https://www.udibo.com/docs/identity/compare#choose-how-you-want-to-run-identity).
