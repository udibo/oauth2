# Label numeric application times and preserve stored keys

Use explicit units for numeric application times. For example, replace
`interval: 5` and `expiresAt: end` in device polling with `intervalSeconds: 5`
and `expiresAtMs: end`. Keep Date fields, stored keys and wire fields
unchanged. Run the [compiler-assisted rewrite](../docs/upgrade-to-1.0.md#upgrade-in-order)
before changing the dependency. Check spreads, untyped fixtures and custom store
projections by hand.
