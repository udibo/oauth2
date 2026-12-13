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
| OAuth2Exception and separate sealed UpstreamOAuth2Exception | Only local codes in the catalog can become responses. Unknown upstream codes stay diagnostic data. An exception carrying a request cancellation propagates with its original stack. |
| ErrorUri is exact text | Converting a wire value through System.Uri can normalize its spelling. Problem Details includes both type and error_uri. |
| Readonly record structs for protocol values | Equality compares exact wire text. The default struct is never a recognized value. |
| Presence of T | The zero value means absent. A separate null value supports fields that distinguish omitted members from JSON null. |
| Expiry receives TimeProvider and TimeSpan | Stored instants compare in epoch milliseconds. JWT expiry compares whole current seconds with an unrounded NumericDate. |
| Disposable JwsKey and SealKey | Native providers own key material and may lack thread safety. Locks serialize use and disposal. Separate imports enforce signing and verification key operations. |
| Strict compact JWT validation | Canonical base64url, eager string validation and duplicate checks keep parsing independent of platform decoder defaults. A missing optional expiry differs from a malformed one. |
| ML-DSA through the platform provider | Import fails immediately when the host lacks support. No algorithm fallback is permitted. |
| ResourceIndicator validates original text | System.Uri normalizes case and imposes transport port limits. RFC 8707 requires preserving the exact URI, including a syntactically valid empty port. |
| PublicNetwork.CreateHandler returns an owned handler for HttpClient | SocketsHttpHandler resolves once per TCP connection and dials only approved IP endpoints. The original host stays available for TLS. Proxies, cookies, redirects and HTTP/3 upgrades could bypass destination or credential controls. |
