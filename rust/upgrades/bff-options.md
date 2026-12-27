# Support extensible BFF options with builders

Construct `BffPaths`, `BffCookieOptions`, `CookieOptions`, `CsrfOptions`,
`BackchannelLogout` and `RotatedCookieGrace` with defaults and the new builder
methods or field assignments. For example, replace a paths literal with `let
mut p = BffPaths::default(); p.login = path;`. Include `..` in patterns. Run
`python3 codemods/bff.py file.rs` from rust/ to preview simple literal edits.
Follow the dependency instructions in the script. Inspect aliases, macros,
constants and non-default bases, then run rustfmt and tests.
