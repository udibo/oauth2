# Upgrading signed subjects in token exchange

Issue compact signed subject tokens with a finite numeric `exp` in Unix
seconds. Configure the grant or authorization server with the keys that verify
those tokens. A store projection alone cannot establish signature, expiry or
issuer. Keep old public keys through the lifetime of existing tokens. If both
the store and signed claims restrict `may_act`, the actor must satisfy both.

Deploy the issuer change first, let old subjects expire or replace them, then
upgrade the exchange service. Treat an invalid subject as `invalid_request`.
The policy leaves opaque subjects, stored expiry fields, general JWT
verification and logout hints unchanged.

If an issuer cannot send expiry yet, name that single trusted issuer explicitly.
Use its exact signed `iss` value. The name must be nonblank. The comparison
does not trim either value, and a trailing slash matters. Set this only while
another control limits validity, and remove it when the issuer is ready.
With no exception configured, an absent expiry fails. A null, malformed or
expired value fails even for the named issuer.

| Language | Setting |
| --- | --- |
| TypeScript, PHP | `allowMissingSubjectExpiryForIssuer` |
| Go, C# | `AllowMissingSubjectExpiryForIssuer` |
| Java | `allowMissingSubjectExpiryForIssuer(...)` |
| Python, Ruby | `allow_missing_subject_expiry_for_issuer` |
| Rust | `with_allow_missing_subject_expiry_for_issuer(...)` |

Run the cases in `conformance/vectors/subject-expiry.json`. Include a subject
loaded from your store with only a subset of claims. Issuer trust cannot be
inferred by an automatic rewrite.
