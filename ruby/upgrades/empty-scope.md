# Tell an empty scope from an absent one

A grant approved with no scope tokens now sends `"scope": ""` in the token response,
introspection and JWT access tokens. Before, `scope` was left out, as it still is for a grant that has no
scope at all.

- Where your code reads an absent scope as "no permissions", check for an empty one too:
  `token.scope.to_a.empty?`.
- The token readers keep an empty `scope` too. They use `scp` only when `scope` is absent, so an
  issuer that lists permissions in `scp` must leave `scope` out. An empty `scp` is an
  empty scope.
- A `scope=` parameter with no value is now treated as omitted. A refresh that sends one
  keeps the granted scope instead of dropping it.
