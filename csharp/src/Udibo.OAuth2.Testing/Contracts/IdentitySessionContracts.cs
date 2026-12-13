using Udibo.OAuth2.Identity;
namespace Udibo.OAuth2.Testing.Contracts;

/// <summary>State the fixture must represent when seeding a session.</summary>
/// <example><code>
/// static bool IsActive(IdentitySessionState state) =&gt; state == IdentitySessionState.Live;
/// </code></example>
public enum IdentitySessionState
{
    /// <summary>Currently usable.</summary>
    Live,
    /// <summary>Explicitly ended.</summary>
    Revoked,
    /// <summary>Past its absolute deadline.</summary>
    Expired,
    /// <summary>Past its inactivity deadline.</summary>
    IdleTimedOut
}

/// <summary>Administrative operations on an isolated empty session service.</summary>
/// <example><code>
/// static async Task CheckAsync(
///     Func&lt;CancellationToken, Task&lt;IIdentitySessionFixture&gt;&gt; create, CancellationToken ct)
/// {
///     foreach (var test in IdentitySessionContracts.Revocation(create))
///         if (test.SkipReason is null) await test.RunAsync(ct);
/// }
/// </code></example>
public interface IIdentitySessionFixture : IAsyncDisposable
{
    /// <summary>Authoritative session service under test.</summary>
    IRevocableSessionService Service { get; }
    /// <summary>Clock shared with the service.</summary>
    TimeProvider Clock { get; }
    /// <summary>Primary owner.</summary>
    string UserId { get; }
    /// <summary>Another owner for isolation checks.</summary>
    string OtherUserId { get; }
    /// <summary>Return distinct stable non-secret IDs for sequences 1 through 7 and 99.</summary>
    string SessionId(int sequence);
    /// <summary>Seed a session with the requested state.</summary>
    Task AddSessionAsync(string userId, SessionSummary summary, IdentitySessionState state, CancellationToken cancellationToken = default);
    /// <summary>Read liveness independently of the listing API.</summary>
    Task<bool> IsLiveAsync(string sessionId, CancellationToken cancellationToken = default);
}

/// <summary>Shared contracts for application-managed sessions.</summary>
/// <example><code>
/// static IReadOnlyList&lt;ContractCase&gt; Suite(
///     Func&lt;CancellationToken, Task&lt;IIdentitySessionFixture&gt;&gt; create) =&gt;
///     IdentitySessionContracts.Revocation(create);
/// </code></example>
public static class IdentitySessionContracts
{
    /// <summary>Run revocation contracts with a separate fixture for each case.</summary>
    public static IReadOnlyList<ContractCase> Revocation(Func<CancellationToken, Task<IIdentitySessionFixture>> create) => Cases(create, false);
    /// <summary>Run listing contracts against fixtures with IListableSessionService.</summary>
    public static IReadOnlyList<ContractCase> Listing(Func<CancellationToken, Task<IIdentitySessionFixture>> create) => Cases(create, true);
    private static System.Collections.ObjectModel.ReadOnlyCollection<ContractCase> Cases(Func<CancellationToken, Task<IIdentitySessionFixture>> create, bool list)
    {
        ArgumentNullException.ThrowIfNull(create);
        ContractCase Case(string tag, string rule, Func<Scenario, Task<bool>> check) => new(tag, rule, async ct =>
        {
            var fixture = await create(ct).ConfigureAwait(false);
            await using (fixture.ConfigureAwait(false))
            {
                if (fixture.UserId == fixture.OtherUserId || list && fixture.Service is not IListableSessionService) throw new InvalidOperationException("Invalid identity session fixture.");
                if (!await check(new(fixture, ct)).ConfigureAwait(false)) throw new InvalidOperationException(rule);
            }
        });
        if (!list) return Array.AsReadOnly<ContractCase>([
            Case("[contract:revocable-session-service/reports-zero-users-without-sessions]",
                "Reports zero for users without sessions",
                s=>s.EmptyAsync()),
            Case("[contract:revocable-session-service/revokes-all-selected-users-sessions]",
                "Revokes all of the selected user's sessions immediately and only once",
                s=>s.RevokeAsync(0)),
            Case("[contract:revocable-session-service/keeps-only-selected-current-session]",
                "Keeps only the selected current session and preserves another user's sessions",
                s=>s.RevokeAsync(2)),
            Case("[contract:revocable-session-service/foreign-keepsessionid-cannot-exempt-selected]",
                "A foreign keepSessionId cannot exempt the selected user's sessions",
                s=>s.RevokeAsync(4)),
            Case("[contract:revocable-session-service/does-not-double-count-concurrent]",
                "Does not double-count concurrent revocations",
                s=>s.RaceAsync())
        ]);
        return Array.AsReadOnly<ContractCase>([
            Case("[contract:listable-session-service/returns-empty-list-user-without]",
                "Returns an empty list for a user without live sessions",
                s=>s.NoRowsAsync()),
            Case("[contract:listable-session-service/lists-only-owners-live-sessions]",
                "Lists only the owner's live sessions in most-recently-active order",
                s=>s.RowsAsync()),
            Case("[contract:listable-session-service/removes-revoked-sessions-from-authoritative]",
                "Removes revoked sessions from the authoritative list immediately",
                s=>s.UpdatedAsync())
        ]);
    }

    private sealed class Scenario(IIdentitySessionFixture f, CancellationToken ct)
    {
        private readonly DateTimeOffset now = DateTimeOffset.FromUnixTimeMilliseconds(f.Clock.GetUtcNow().ToUnixTimeMilliseconds());
        private SessionSummary Row(int index, int age = 30) => new(f.SessionId(index), now.AddMinutes(-1), now.AddSeconds(-age));
        private Task AddAsync(int index) => f.AddSessionAsync(index == 4 ? f.OtherUserId : f.UserId, Row(index), IdentitySessionState.Live, ct);
        private Task<bool> LiveAsync(int index) => f.IsLiveAsync(f.SessionId(index), ct);
        private Task<int> AllAsync() => f.Service.RevokeAllByUserAsync(f.UserId, ct);
        private Task<int> OthersAsync(int index) => f.Service.RevokeOthersAsync(f.UserId, f.SessionId(index), ct);
        private Task<IReadOnlyList<SessionSummary>> ListAsync(bool other = false) => ((IListableSessionService)f.Service).ListByUserAsync(other ? f.OtherUserId : f.UserId, ct);
        private async Task SeedAsync()
        {
            for (int i = 1; i <= 4; i++) await AddAsync(i).ConfigureAwait(false);
        }
        internal async Task<bool> EmptyAsync() => await AllAsync().ConfigureAwait(false) == 0 && await OthersAsync(99).ConfigureAwait(false) == 0;
        internal async Task<bool> RevokeAsync(int keep)
        {
            await SeedAsync().ConfigureAwait(false);
            Task<int> RunAsync() => keep == 0 ? AllAsync() : OthersAsync(keep);
            if (await RunAsync().ConfigureAwait(false) != (keep == 2 ? 2 : 3)) return false;
            for (int i = 1; i <= 4; i++) if (await LiveAsync(i).ConfigureAwait(false) != (i == 4 || i == keep)) return false;
            return await RunAsync().ConfigureAwait(false) == 0;
        }
        internal async Task<bool> RaceAsync()
        {
            await SeedAsync().ConfigureAwait(false);
            var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var calls = Enumerable.Range(0, 8).Select(async _ => { await start.Task.ConfigureAwait(false); return await AllAsync().ConfigureAwait(false); }).ToArray();
            start.SetResult();
            var counts = await Task.WhenAll(calls).ConfigureAwait(false);
            if (counts.Sum() != 3 || counts.Any(x => x < 0)) return false;
            for (int i = 1; i <= 4; i++) if (await LiveAsync(i).ConfigureAwait(false) != (i == 4)) return false;
            return true;
        }
        internal async Task<bool> NoRowsAsync() => (await ListAsync().ConfigureAwait(false)).Count == 0;
        private async Task<bool> OtherAsync() => (await ListAsync(true).ConfigureAwait(false)) is [var row] && row.Id == f.SessionId(4);
        internal async Task<bool> RowsAsync()
        {
            var newest = Row(2, 1) with { UserAgent = "contract-browser", Location = "Example City, US" };
            var middle = Row(3, 2);
            var oldest = Row(1);
            foreach (var item in new[] { oldest, newest, middle }) await f.AddSessionAsync(f.UserId, item, IdentitySessionState.Live, ct).ConfigureAwait(false);
            int index = 5;
            foreach (var state in new[] { IdentitySessionState.Revoked, IdentitySessionState.Expired, IdentitySessionState.IdleTimedOut })
                await f.AddSessionAsync(f.UserId, Row(index++), state, ct).ConfigureAwait(false);
            await AddAsync(4).ConfigureAwait(false);
            var rows = await ListAsync().ConfigureAwait(false);
            if (rows.Count != 3) return false;
            index = 0;
            foreach (var wanted in new[] { newest, middle, oldest })
            {
                var found = rows[index++];
                if (found.Id != wanted.Id || found.CreatedAt != wanted.CreatedAt || found.LastSeenAt != wanted.LastSeenAt ||
                    found.UserAgent != null && found.UserAgent != wanted.UserAgent || found.Location != null && found.Location != wanted.Location) return false;
            }
            return await OtherAsync().ConfigureAwait(false);
        }
        internal async Task<bool> UpdatedAsync()
        {
            foreach (var index in new[] { 1, 2, 4 }) await AddAsync(index).ConfigureAwait(false);
            return await OthersAsync(1).ConfigureAwait(false) == 1 && (await ListAsync().ConfigureAwait(false)) is [var row] && row.Id == f.SessionId(1) &&
                !await LiveAsync(2).ConfigureAwait(false) && await AllAsync().ConfigureAwait(false) == 1 && await NoRowsAsync().ConfigureAwait(false) && await OtherAsync().ConfigureAwait(false);
        }
    }
}
