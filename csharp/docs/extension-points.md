# Choose extension points

An API can accept an `ITokenReader` over its existing session database.
Return no token for a credential you know is invalid. Allow database failures
to propagate to the boundary so an outage cannot masquerade as a sign-out.

An issuer separates policy, generation and persistence. Decide lifetimes
and allowed scope in `ITokenPolicy`, create credential material in
`ITokenGenerator` and let `ITokenStore` commit the result. Persist the
stored forms. Never put a `Secret` into a generic log or serializer.

Use the application's `TimeProvider` for absolute expiry. Tests can move
the same clock across an expiry boundary.

```csharp
var clock = new ManualClock(DateTimeOffset.UnixEpoch);
var deadline = clock.GetUtcNow().AddMinutes(1);
clock.Advance(TimeSpan.FromMinutes(1));
if (clock.GetUtcNow() < deadline) throw new InvalidOperationException();
```

Run [the storage contracts](guides/testing.md) for any replacement. Claim
a code, verify its binding and commit its tokens atomically. Treat refused
and already claimed results separately. Build any ID token before committing
the exchange so a signing failure leaves the grant usable.
