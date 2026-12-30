# Construct encrypted cookie storage directly

`encryptedCookieAuthRequestStorage(options)` is removed from
`@udibo/oauth2/hono/bff` and `@udibo/oauth2/express/bff`. Call
`new EncryptedCookieAuthRequestStorage(options)` from the same entry point.
Options and stored cookies are unchanged.
