# Tell an empty scope from an absent one

A JWT access token for a grant approved with no scope tokens now carries `"scope": ""`.
Before, the claim was left out, as it still is for a grant that has no scope at all.

- Where your code reads an absent scope as "no permissions", check for an empty one too:
  `token.scope.as_ref().is_none_or(Scope::is_empty)`.
- The token readers keep an empty `scope` too. They use `scp` only when `scope` is absent, so an
  issuer that lists permissions in `scp` must leave `scope` out. An empty `scp` is an
  empty scope.
- `TokenBundle::scope` is `Some("")` when the server says the grant is empty.
