# Update BFF options

Construct `BffPaths`, `BffCookieOptions`, `CookieOptions`, `CsrfOptions`,
`BackchannelLogout` and `RotatedCookieGrace` with defaults and builder
methods or field assignments. For example, replace
`BffPaths { login: path, ..Default::default() }` with
`BffPaths::default().with_login(path)`. Include `..` in patterns.

For a preview from `rust/`, install `tree-sitter==0.27.0` and
`tree-sitter-rust==0.24.2` in a Python environment, then run
`python3 codemods/bff.py file.rs > proposed.rs`. Use it only where
those six unqualified names refer to the library's types. Inspect
aliases, macros, constants and non-default bases, then run `cargo fmt`
and `cargo test`. This change affects construction and pattern matching.
Keep existing cookie names, keys and settings.
