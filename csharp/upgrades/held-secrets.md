# Provider session identifiers

When constructing a session, change `Sid = id` to
`Sid = id is null ? null : new Secret(id)`. The logout lookup constructor
still accepts the presented string, and the resulting criteria hold a
`Secret`. Use `criteria.Matches(data)` in custom stores. Expose an identifier
only at a lookup or serialization boundary. A session profile's repeated
`sid` is redacted in memory. The browser response and `StoredSessionData`
retain their previous JSON shapes. Check a saved session and back-channel
logout before rolling new readers and writers together.

Recompile applications and store adapters that read or initialize
`SessionData.Sid` or read `LogoutCriteria.Sid`. Both properties changed
from `string?` to `Secret?`. An assembly compiled against 0.5.0 can fail at
runtime when it calls either old getter or initializes the old property.
Rebuild and deploy those callers with the updated library.
