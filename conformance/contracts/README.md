# Store contract cases

Store rules such as atomic code exchange, single-winner refresh rotation,
family revocation, and OTP and lockout budgets cannot be tested over HTTP. Each
language's testing kit checks them against its own store traits instead. These
files give every rule a stable id, so every language implements the same list.

Each `*.yaml` file is one suite: the store `trait` it checks, the TypeScript
`runner` that registers it, and its `cases`. A case has:

- `id`: stable across languages. Never reuse or renumber one; retire it with
  its rule.
- `rule`: the rule in one sentence.
- `kind`: `behavior`, `race` (concurrent callers) or `fault` (a failure part
  way through).
- `guards`: for a race or fault, the bug the case catches.

`schema.json` describes the format.

## Tagging tests

A language marks the test for a case with `[contract:<id>]` in its source. In
TypeScript the tag ends the test title:

```ts
it("gives every concurrent hit its own count [contract:rate-limit-store/increment/gives-every-concurrent-hit-own]", …);
```

`untested/<language>.yaml` lists ids a language does not cover yet. The
checker, `typescript/scripts/contract-coverage.ts`, fails when a listed id has
no tag and is not in that file, when a tag names an id no suite lists, or when
an id in the file is tagged or no longer listed. TypeScript runs it in
`pnpm check`; pass `--language rust` for the Rust crate.
