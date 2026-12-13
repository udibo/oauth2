# NuGet release setup

The port is unreleased. Keep CSHARP_RELEASE_ENABLED unset. Kyle creates a
nuget.org account with 2FA, sets up Trusted Publishing for udibo/oauth2
with csharp-release.yml in the nuget GitHub environment and supplies NUGET_USER.
Restrict that environment to main. The release bot needs permission to push
release commits and csharp/vX.Y.Z tags. XML documentation accompanies the
assemblies. The public reference host is pending.

Before enabling releases, replace the pinned HTTP error feed with its
published version, activate the release workflow with the TypeScript owner's
environment allowlist change, and check the clean consumer. The release
planner uses shipped-file Conventional Commits or a manually increased
version with release notes. Never publish by hand.

Use the repository's existing release environment and DEPLOY_KEY for
atomic main and tag pushes. The nuget environment needs NUGET_USER as an
environment variable and a Trusted Publishing policy naming the owner,
repository, workflow and environment exactly. Restrict both environments
to main. Only the publish job can obtain the short-lived OIDC credential.
The version job refuses the local feed. NuGet lock files record dependency
versions independently of the package version. Locked restore checks that
they still apply to the release commit.
