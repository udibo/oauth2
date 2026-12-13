# C# decisions

The [cross-language rules](../PORTING.md) and [plan](https://github.com/udibo/oauth2/issues/691)
govern this port. No behavior divergences are recorded.

| Choice | Reason |
| --- | --- |
| .NET 10 and C# 14, nullable enabled | The supported LTS supplies TimeProvider and the required cryptographic APIs. |
| Separate core, identity, ASP.NET Core, testing and tool packages | Applications install only the dependencies for their role. Projects stay unpackable until they contain usable code. |
| System.Net.Http in the core | Allows in-process testing with an HttpMessageHandler. ASP.NET Core maps the host request. |
| Task with a trailing optional CancellationToken | Callers can cancel individual waits. Library awaits use ConfigureAwait(false). |
| Scope as a sealed value with ordered tokens and ordinal set equality | First-seen wire order survives deduplication. FormatException reports syntax errors to .NET callers. |
| ManualClock derives from TimeProvider | A lock keeps UTC and elapsed readings consistent. Set changes wall time without reversing elapsed time. System timers remain real. |
| Pinned temporary feed | Before the first HTTP error release, CI builds the same commit and normalizes ZIP timestamps to reproduce locked NuGet hashes. |
| Sealed Secret with explicit Expose and Matches | Generic formatting and JSON always redact. Strict UTF-8 rejects malformed text before a fixed-time comparison. Empty credentials never match. |
| BasicAuth.ParseOrNull and Encode | A nullable result handles malformed input without exceptions. Encoding returns a Secret so diagnostic output cannot disclose the Authorization header. |
| Pkce uses S256 | The default method is the only one the core verifier accepts. Challenges compare as exact ASCII text. |
| Roslyn analyzer built against the pinned SDK | Conversion operations reveal implicit object and interface sinks, including dictionary assignments. The BCL null guard is safe. |
