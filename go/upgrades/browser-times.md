# Use time.time for browser records and retain stored milliseconds

Use `time.Time` for creation, update and expiry times in pending requests, BFF
sessions, token bundles and external sign-in records. Replace `CreatedAt:
t.UnixMilli()` with `CreatedAt: t`. Convert optional milliseconds with
`deadline := time.UnixMilli(ms)` and use `&deadline` where a pointer is
required. Keep nil distinct from the Unix epoch. Reopen an old session and
pending request in tests. Stored values remain milliseconds.
