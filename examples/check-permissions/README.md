# Check permissions on a post

Ada wants to edit or delete “Field notes” (`post-42`) at Northwind Press
(`org-2`). The application checks the post's owning organization with the
caller's token. This policy covers posts in that organization. For a grant
on a single post, use a registered post resource instead.

Choose [TypeScript](typescript/README.md), [Python](python/README.md) or
[Go](go/README.md). Each project calls the published client and replaces
only its HTTP transport. [cases.json](cases.json) supplies the same request
expectations and responses to all three. Each project checks the request
and prints the decisions from the SDK.

```text
post-42 write: allowed
post-42 delete: denied
post-42 check: temporarily unavailable
```

The first two lines come from one successful check. The second check gets
HTTP 503. Defer the operation until a fresh check succeeds. Neither request
changes a post or sends a token over the network.

The `versions` in `cases.json` record the published clients tested together.
Use the pins only to replay the example offline. When updating a client,
change its version in the fixture and project, regenerate any lockfile,
then run all three from a new directory.

## Verify all three projects

From this directory on Linux with Node 26, npm, Python 3.12 and Go 1.26,
choose a new directory outside any checkout. Only installation needs network
access. The verifier copies just the project files and the shared cases,
uses a fresh virtual environment and module cache, and disables Go workspaces.

```sh
work=$(mktemp -d)
node --test check.test.mjs
node verify.mjs install "$work/projects"
node verify.mjs run "$work/projects"
```

The public guides show the code between `region check-permissions` and
`endregion` in each project's main file. Edit that code, then run
`node check.mjs --write` here and `pnpm llms:generate` in `../../typescript`.
Run `node check.mjs` for a read-only comparison. To check downloaded files
and rendered code, pass an export directory as the last argument to both
verifier commands. It contains one extracted directory per language and
the corresponding `typescript.tab`, `python.tab` and `go.tab` files.
