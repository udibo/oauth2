# Tell an empty scope from an absent one

A grant approved with no scope tokens now keeps `"scope": ""`. Before, some answers and
tokens left `scope` out, as they still do for a grant that has no scope at all.

- Where your code reads an absent scope as "no permissions", check for an empty one too:
  `token.Scope is null || token.Scope.Tokens.Count == 0`.
- The token readers keep an empty `scope` too. They use `scp` only when `scope` is absent, so an
  issuer that lists permissions in `scp` must leave `scope` out. An empty `scp` is an
  empty scope.
