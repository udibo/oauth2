# Review the pending sign-in limit

`Udibo::OAuth2::MemoryAuthRequestStorage.new` now keeps up to 1,000
pending requests per store, up from 100. With 1,000 live requests,
the next write evicts the oldest. Expired entries go first.

If the client uses a custom clock, pass the same `clock:` to
`MemoryAuthRequestStorage` after upgrading. Otherwise the store can treat
a pending request as expired while the client still considers it live.
The old constructor does not accept `clock:`.

If you budgeted for 100 entries per client or browser session, pass
`limit: 100` explicitly. Check how many stores your process creates
before adopting the higher limit. Existing explicit limits, the
per-browser limit in `MemoryBrowserRequests`, encrypted cookie
limits and stored records stay unchanged.
