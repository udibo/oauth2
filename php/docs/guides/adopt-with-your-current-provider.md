# Keep your existing provider

Start at the API boundary. Record the exact issuer, accepted audience,
access token format, algorithms and required scopes. Test a protected
route using [ResourceServer](protect-an-api.md). Verify refusal of an
expired token, an unrelated audience and a token without the required
scope before switching traffic.

For interactive login, register the callback and use
[DirectClient](add-sign-in.md) against the same issuer. Check issuer and
subject together when mapping users. Keep existing account identifiers
stable. A provider email address may change.

Roll out one application at a time. Compare status, challenge and
permission results on test accounts. Leave the original registration
available during rollback. Keep sessions associated with their issuer
and require a fresh sign-in when changing it.

If your application owns passwords, see [password migration](migrate-passwords.md).
For hosted sign-in, follow [Use Udibo](use-udibo.md).
