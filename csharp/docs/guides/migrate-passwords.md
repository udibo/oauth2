# Upgrade imported passwords at sign-in

Inventory the formats and cost parameters actually present in the old
database. Register only those verifiers. Bound concurrency and memory for
the whole deployment. Reuse the same verifier instances across requests.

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

Check only the native credential once one exists. Count remaining imports
without logging passwords or hashes. Offer password reset for unsupported
formats and remove the verifier once migration is complete.
