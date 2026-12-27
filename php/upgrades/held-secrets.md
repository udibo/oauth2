# Keep provider session identifiers wrapped

Provider session identifiers already use `Secret` on `TokenBundle`. When
the browser profile repeats that identifier in `sid`, the BFF now wraps
that copy on `SessionData::$user` too. For a custom response adapter,
use `$session->userClaims()` only when writing the browser's JSON.
Continue to use `StoredSessionData::fromSession` and `restore` for
persistence. Existing documents, cookie identifiers and back-channel
logout lookups keep their formats. TOTP bytes still use `Secret`.
