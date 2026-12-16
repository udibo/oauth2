# Ruby releases

Before enabling releases, publish HTTP Error through its gated workflow,
replace the git pin and gemspec constraint with the released dependency,
and verify the first usable slice against the shared suites. The workflow
refuses the git dependency.

Kyle creates a RubyGems account with MFA, configures pending trusted
publishers for `udibo-oauth2`, `udibo-oauth2-identity`, `udibo-oauth2-rails`
and `udibo-oauth2-testing` for repository `udibo/oauth2`, workflow
`ruby-release.yml` and GitHub environment `rubygems`. Restrict the environment
to main and set repository variable
`RUBYGEMS_OWNER_ID` to the numeric owner ID. The `version` job pushes the
release commit and tag from the `release` environment with its `DEPLOY_KEY`,
the deploy key the main ruleset lets bypass. RubyDoc.info automatically
builds YARD from published gems. Check https://www.rubydoc.info/gems/udibo-oauth2
after release. Only Kyle turns on `RUBY_RELEASE_ENABLED`.

After successful main CI the planner reads shipped changes since the last
`ruby/vX.Y.Z` tag. Features and pre-1.0 breaking changes bump minor. Fixes,
performance changes, dependency updates and reverts bump patch. A manual
version bump requires matching skill, lock and changelog updates. All four
gems share one release. The release job tests and builds before pushing a
release commit and tag and publishing with OIDC.

The read-only verification job downloads the exact release archives
from RubyGems, compares SHA-256 digests with the local builds and
installs them into a fresh gem home. If registry propagation takes longer
than the retry window, rerun only the failed verification job. Investigate
any digest mismatch before using the release.
