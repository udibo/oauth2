# Tell an empty scope from an absent one

A JWT access token for a grant approved with no scope tokens now carries
`"scope": ""`. Before, the claim was left out, as it still is for a grant that has no scope
at all.

- Where your code reads an absent scope as "no permissions", check for an empty one too:
  `token.scope() == null || token.scope().isEmpty()`.
