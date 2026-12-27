# Name express adapter interfaces directly

Import `ExpressRequest` and `ExpressResponse` in place of `ExpressRequestLike`
and `ExpressResponseLike` from the existing adapter entry points. The
structural types are unchanged. Use `codemods/migrate-to-1.0.mjs` to rewrite
imports and retain local aliases. Check re-exports and run the type checker.
