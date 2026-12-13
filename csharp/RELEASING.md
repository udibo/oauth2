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
