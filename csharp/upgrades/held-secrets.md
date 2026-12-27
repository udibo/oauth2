# Provider session identifiers

When constructing a session, change `Sid = id` to
`Sid = id is null ? null : new Secret(id)`. The logout lookup constructor
still accepts the presented string, and the resulting criteria hold a
`Secret`. Use `criteria.Matches(data)` in custom stores. Expose an identifier
only at a lookup or serialization boundary. A session profile's repeated
`sid` is redacted in memory. The browser response and `StoredSessionData`
retain their previous JSON shapes. Check a saved session and back-channel
logout before rolling new readers and writers together.
