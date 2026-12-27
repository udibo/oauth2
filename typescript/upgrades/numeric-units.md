# Label numeric application times and preserve stored keys

Use explicit units for numeric application times. For example, replace
`interval: 5` and `expiresAt: end` in device polling with `intervalSeconds: 5`
and `expiresAtMs: end`. Keep Date fields, stored keys and wire fields
unchanged. See `docs/upgrade-to-1.0.md` in typescript/ for the
compiler-assisted rewrite. Check spreads, untyped fixtures and custom store
projections by hand.
