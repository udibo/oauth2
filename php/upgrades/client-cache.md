# Keep the id token key memo inside the client

Remove the named `idTokenKeyMemo` or the seventeenth positional argument from
`DirectClient`. Each client now owns its memo. To share keys deliberately,
supply an isolated, trusted PSR-16 cache as `jwksCache`. Review the lifetime
of long-running BFF workers before sharing any cache.
