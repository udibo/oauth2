# Require a second factor

Require recent authentication before enrolling a device. Resolve the
subject from the session, never from a form field. Share the MFA service
and its attempt limiter across sign-ins.

This example uses a test clock and a simulated authenticator. In your
app, use the system clock and accept codes from the user's device.
Never generate the user's response on the server.

Use the [NuGet project](../quickstart.md#start-with-nuget) and replace `Program.cs` with this block.

```csharp
var clock = new ManualClock();
var device = new Totp(clock);
var mfa = new MfaService(new() { Store = new MemoryMfaStore(), Clock = clock });
var setup = await mfa.StartEnrollmentAsync("user-7", "Blog", "alex@example.org");
var enrollmentCode = device.GenerateCode(setup.Base32);
var confirmation = await mfa.ConfirmEnrollmentAsync("user-7", enrollmentCode);
if (confirmation is not MfaEnrollmentConfirmation.Confirmed confirmed)
    throw new InvalidOperationException();

clock.Advance(TimeSpan.FromSeconds(30));
var loginCode = device.GenerateCode(setup.Base32);
if (await mfa.VerifyAsync("user-7", loginCode) is not MfaVerification.Totp)
    throw new InvalidOperationException();

// A later login when the device is unavailable.
var recovery = await mfa.VerifyAsync("user-7", confirmed.RecoveryCodes[0]);
if (recovery is not MfaVerification.Recovery) throw new InvalidOperationException();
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

When you [add MFA to password login](add-login.md), start in a signed-out
browser. Enter a correct password followed by a reused code. Verify that
the browser still cannot open the account.
