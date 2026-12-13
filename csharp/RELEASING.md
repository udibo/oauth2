# NuGet releases

Keep `CSHARP_RELEASE_ENABLED` unset until Kyle approves the first 0.x release.
The five packages share a version. Only Kyle decides when to move to 1.0.

## Before enabling releases

1. Release Udibo.HttpError first. Replace the temporary feed, its source
   mapping, the CI bootstrap and the consumer's local package copy with
   the published package. Update the central version and locks, run the age
   and licence checks and install the archives into a clean application.
2. Have the TypeScript maintainers register the two workflow environments
   in the release configuration test. Restrict both GitHub environments to
   main. Configure a write-enabled deploy key as `DEPLOY_KEY` in `release`
   for the release commit and `csharp/v*` tags. Apply the repository's
   release rules to the key. Keep publishing permissions in `nuget`.
3. Kyle creates a nuget.org account with two-factor authentication. In
   Trusted Publishing, register GitHub owner `udibo`, repository `oauth2`,
   workflow `csharp-release.yml` and environment `nuget`. Set the GitHub
   variable `NUGET_USER` there to the account name. The publisher must be
   able to publish Udibo.OAuth2, Udibo.OAuth2.Identity, Udibo.OAuth2.AspNetCore,
   Udibo.OAuth2.Testing and Udibo.OAuth2.Cli.
4. XML documentation ships with the libraries. Use the NuGet Package
   Explorer web app at https://nuget.info/packages/Udibo.OAuth2 for
   package inspection. For the API reference, configure GitHub Pages with
   a DocFX build from the four library projects on C# release tags. Serve
   the generated site under `https://udibo.github.io/oauth2/csharp/`.
   Verify the published URL before entering it in the languages manifest.
5. Kyle sets the repository variable `CSHARP_RELEASE_ENABLED` to `true`.
   Dispatch the release workflow on main for the first release or wait
   for a successful main C# CI run.

## How the workflow chooses a version

The planner reads shipped-file commits since the latest merged C# tag.
Features and pre-1.0 breaking changes bump the minor version. Fixes,
performance improvements, reverts and dependency updates bump the patch.
A larger version in Directory.Build.props with matching CHANGELOG.md notes
takes precedence. The planner updates the skill pin and local project
references in the locks. Locked restore checks all dependencies.

The workflow pushes the release commit and tag together, then packs from
that revision. It checks the archives and symbols, publishes with NuGet
Trusted Publishing and attaches the CycloneDX inventory to the GitHub
release. If publication is interrupted, check the registry and rerun the
failed publish job for that revision. Never push a release tag or publish
by hand.
