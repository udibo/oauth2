using Udibo.OAuth2.Identity;
using Udibo.OAuth2.Testing;
using Udibo.OAuth2.Testing.Contracts;

namespace Udibo.OAuth2.Tests;

internal sealed class AccountSessions : IIdentitySessionFixture, IListableSessionService
{
    private readonly Lock gate = new();
    private readonly Dictionary<string, (string Owner, SessionSummary Row, IdentitySessionState State)> entries = new(StringComparer.Ordinal);
    public IRevocableSessionService Service => this;
    public TimeProvider Clock { get; } = new ManualClock(DateTimeOffset.UnixEpoch.AddDays(1));
    public string UserId => "primary";
    public string OtherUserId => "other";
    public string SessionId(int sequence) => $"public-{sequence}";
    public Task AddSessionAsync(string userId, SessionSummary summary, IdentitySessionState state, CancellationToken cancellationToken = default)
    {
        lock (gate) entries.Add(summary.Id, (userId, summary, state));
        return Task.CompletedTask;
    }
    public Task<bool> IsLiveAsync(string sessionId, CancellationToken cancellationToken = default)
    {
        lock (gate) return Task.FromResult(entries.TryGetValue(sessionId, out var data) && data.State == IdentitySessionState.Live);
    }
    private Task<int> EndAsync(string userId, string? keep, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        lock (gate)
        {
            var active = entries.Values.Where(item => item.Owner == userId && item.State == IdentitySessionState.Live && item.Row.Id != keep).ToArray();
            foreach (var item in active) entries[item.Row.Id] = (item.Owner, item.Row, IdentitySessionState.Revoked);
            return Task.FromResult(active.Length);
        }
    }
    public Task<int> RevokeAllByUserAsync(string userId, CancellationToken cancellationToken = default) => EndAsync(userId, null, cancellationToken);
    public Task<int> RevokeOthersAsync(string userId, string keepSessionId, CancellationToken cancellationToken = default) => EndAsync(userId, keepSessionId, cancellationToken);
    public Task<IReadOnlyList<SessionSummary>> ListByUserAsync(string userId, CancellationToken cancellationToken = default)
    {
        lock (gate) return Task.FromResult<IReadOnlyList<SessionSummary>>(entries.Values.Where(item => item.Owner == userId && item.State == IdentitySessionState.Live).Select(item => item.Row).OrderByDescending(row => row.LastSeenAt).ToArray());
    }
    public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    internal static Task<IIdentitySessionFixture> CreateAsync(CancellationToken cancellationToken) => Task.FromResult<IIdentitySessionFixture>(new AccountSessions());
}
