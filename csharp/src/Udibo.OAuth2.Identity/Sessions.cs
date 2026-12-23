namespace Udibo.OAuth2.Identity;

/// <summary>Immediate session revocation for credential changes and account management. Count only sessions that were live.</summary>
/// <example><code>
/// static Task&lt;int&gt; SignOutEverywhereAsync(IRevocableSessionService sessions, string id) =&gt;
///     sessions.RevokeAllByUserAsync(id);
/// </code></example>
public interface IRevocableSessionService
{
    /// <summary>End all sessions owned by this account and return the number newly revoked.</summary>
    Task<int> RevokeAllByUserAsync(string userId, CancellationToken cancellationToken = default);
    /// <summary>End all sessions of this account except the one with the specified public record ID. A foreign ID exempts none.</summary>
    Task<int> RevokeOthersAsync(string userId, string keepSessionId, CancellationToken cancellationToken = default);
}

/// <summary>Optional session management capability. Listing and revocation must use the same authoritative records.</summary>
/// <example><code>
/// static Task&lt;IReadOnlyList&lt;SessionSummary&gt;&gt; ListAsync(IListableSessionService sessions, string id) =&gt;
///     sessions.ListByUserAsync(id);
/// </code></example>
public interface IListableSessionService : IRevocableSessionService
{
    /// <summary>Return only this user's live sessions, most recently active first. Exclude expired, idle and revoked sessions.</summary>
    Task<IReadOnlyList<SessionSummary>> ListByUserAsync(string userId, CancellationToken cancellationToken = default);
}

/// <summary>Public information about one live session.</summary>
/// <param name="Id">Stable non-secret record identifier separate from any cookie or cookie hash.</param>
/// <param name="CreatedAt">Session creation time.</param>
/// <param name="LastSeenAt">Last recorded activity.</param>
/// <example><code>
/// static Task&lt;IReadOnlyList&lt;SessionSummary&gt;&gt; ListAsync(IListableSessionService sessions, string id) =&gt;
///     sessions.ListByUserAsync(id);
/// </code></example>
public sealed record SessionSummary(string Id, DateTimeOffset CreatedAt, DateTimeOffset LastSeenAt)
{
    /// <summary>Optional untrusted browser description. Escape before displaying.</summary>
    public string? UserAgent { get; init; }
    /// <summary>Optional coarse location label. Omit when only a raw address is available.</summary>
    public string? Location { get; init; }
}

/// <summary>Helpers for account security screens and reauthentication.</summary>
/// <example><code>
/// static bool Recent(DateTimeOffset authenticated, TimeProvider clock) =&gt;
///     IdentitySessions.IsRecentlyAuthenticated(authenticated, TimeSpan.FromMinutes(5), clock);
/// </code></example>
public static class IdentitySessions
{
    /// <summary>Check a positive authentication timestamp against a symmetric time window. Prompt again when it is unknown or outside that window.</summary>
    public static bool IsRecentlyAuthenticated(DateTimeOffset authenticatedAt, TimeSpan maxAge, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(clock);
        return authenticatedAt > DateTimeOffset.UnixEpoch && (clock.GetUtcNow() - authenticatedAt).Duration() <= maxAge;
    }
}
