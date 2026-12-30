# Tell an empty scope from an absent one

A grant approved with no scope tokens now sends `"scope": ""` in the token response
and introspection. Before, `scope` was left out, as it still is for a grant that has no
scope at all. A client that treats a missing `scope` as "you got what you asked for" now sees
that it got nothing.

- Where your code reads an absent scope as "no permissions", check for an empty one too:
  `token.Scope.Len() == 0`, not `!token.Scope.Present()`.
- A `scope=` parameter with no value is now treated as omitted. A refresh that sends one
  keeps the granted scope instead of dropping it.
