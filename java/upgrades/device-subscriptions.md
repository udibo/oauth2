# Return closeable subscriptions and require explicit device lifetimes

Recompile subscribers and custom implementations. Use `try (var sub =
client.subscribe(fn)) { ... }` to scope a listener. Existing Runnable
assignments work after recompilation. Change custom implementations to return
Subscription and adapt an old Runnable with `oldStop::run`. Implement `public
Duration lifetime() { return DEFAULT_LIFETIME; }` on a
DeviceAuthorizationService to retain 30 minutes.

The return type changed on `ClientEvents`, `ClientSession`, `OAuth2Client`
and `DirectApplicationClient`. Deploy recompiled subscribers with the new
library. An existing binary can still look for a method returning
`Runnable`. A closed subscription can receive an event already queued.
