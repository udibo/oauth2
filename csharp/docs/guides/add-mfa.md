# Require a second factor

Require recent authentication before enrolling a device. Resolve the
subject from the session, never from a form field. Share the MFA service
and its attempt limiter across sign-ins.

```csharp
var mfa = new MfaService(new() { Store = new MemoryMfaStore() });
var setup = await mfa.StartEnrollmentAsync("user-7", "Blog", "alex@example.org");
if (await mfa.IsEnrolledAsync("user-7")) throw new InvalidOperationException();
```

An enrollment is pending until `ConfirmEnrollmentAsync` verifies a code.
Render `setup.ProvisioningUri` locally in an authenticated, non-cacheable
page. Keep that secret away from logs and external image services. On
confirmation, display the recovery codes once and have the user save them
offline. Persist the active key and recovery hashes atomically.

At login, pass the submitted `Secret` to `VerifyAsync`. Continue only for a
TOTP success or consumed recovery code. A replay is a refusal. Keep the
pending sign-in separate from the authenticated session. Require fresh
authentication to replace factors or regenerate recovery codes.
