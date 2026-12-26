# Upgrade imported passwords at sign-in

Inventory the formats and cost parameters actually present in the old
database. Register only those verifiers. Bound concurrency and memory for
the whole deployment. Reuse the same verifier instances across requests.

Use the [NuGet project](../quickstart.md#start-with-nuget) and replace `Program.cs` with this block.

```csharp
var bcrypt = LegacyPasswordVerifier.Bcrypt(maxCost: 12, maxConcurrent: 2);
var argon = LegacyPasswordVerifier.Argon2(maxMemoryKiB: 65536, maxConcurrent: 2);
ILegacyPasswordVerifier[] formats = [bcrypt, argon];
if (LegacyPasswordVerifier.Find(formats, new Secret("unknown")) != null)
    throw new InvalidOperationException();
```

Set `LegacyVerifiers` on the identity options. Implement
`ILegacyCredentialStore` on the account store. The upgrade must require
both an absent native credential and the exact imported hash originally
read. Install the replacement and consume the import in one transaction.
A concurrent password reset must win over an older sign-in attempt.

[Test with two handles to the same database](testing.md#check-a-store-implementation).
Pause the upgrade after it reads the imported hash. Reset the password
through the second handle, then resume the upgrade. Verify that only the
new password works and the account ID stays the same.

Check only the native credential once one exists. Count remaining imports
without logging passwords or hashes. Offer password reset for unsupported
formats and remove the verifier once migration is complete.
