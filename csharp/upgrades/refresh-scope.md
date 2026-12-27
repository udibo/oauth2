# Preserve the refresh grant across narrower access requests

On `RefreshToken<TClient, TUser>`, persist `RefreshScope` atomically with
`Token.Scope` when they differ. Read the effective grant with
`row.RefreshScope ?? row.Token.Scope`.
Treat a missing value on an older record as the access scope. A narrower
access request now keeps the refresh grant available for the next rotation,
subject to current policy. Revoke the family and request fresh authorization
for a permanent reduction. Test a narrow request, an excessive request and a
subsequent refresh with no scope. The wire format is unchanged.
