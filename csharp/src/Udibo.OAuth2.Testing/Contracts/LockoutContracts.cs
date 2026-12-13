using Udibo.OAuth2.Identity;
namespace Udibo.OAuth2.Testing.Contracts;

/// <summary>Fresh account lockout storage.</summary>
/// <param name="Store">Store under test.</param>
/// <param name="Clock">Time source used by the store.</param>
/// <param name="Cleanup">Optional asynchronous fixture teardown.</param>
/// <example><code>
/// static async Task CheckAsync(
///     Func&lt;CancellationToken, Task&lt;LockoutFixture&gt;&gt; create, CancellationToken ct)
/// {
///     foreach (var test in LockoutContracts.Cases(create))
///         if (test.SkipReason is null) await test.RunAsync(ct);
/// }
/// </code></example>
public sealed record LockoutFixture(ILockoutStore Store, TimeProvider Clock, Func<Task>? Cleanup = null)
{
    /// <summary>Primary account identifier accepted by the fixture.</summary>
    public string UserId { get; init; } = "one";
    /// <summary>Another user in the same store, for isolation checks.</summary>
    public string OtherUserId { get; init; } = "two";
}

/// <summary>Framework-neutral account lockout storage contracts.</summary>
/// <example><code>
/// static IReadOnlyList&lt;ContractCase&gt; Suite(
///     Func&lt;CancellationToken, Task&lt;LockoutFixture&gt;&gt; create) =&gt;
///     LockoutContracts.Cases(create);
/// </code></example>
public static class LockoutContracts
{
    /// <summary>Creates the shared account lockout cases. Each requires fresh state.</summary>
    public static IReadOnlyList<ContractCase> Cases(Func<CancellationToken, Task<LockoutFixture>> create)
    {
        ArgumentNullException.ThrowIfNull(create);
        ContractCase Case(string tag, string rule, Func<Scenario, Task<bool>> test) => new(tag, rule, async ct =>
        {
            var f = await create(ct).ConfigureAwait(false);
            try
            {
                if (!await test(new Scenario(f, ct)).ConfigureAwait(false)) throw new InvalidOperationException(rule);
            }
            finally { if (f.Cleanup != null) await f.Cleanup().ConfigureAwait(false); }
        });
        return Array.AsReadOnly<ContractCase>([
            Case("[contract:lockout-store/get/returns-undefined-account-no-record]",
                "get: returns undefined for an account with no record",
                s=>s.MissingAsync()),
            Case("[contract:lockout-store/increment/records-first-failure]",
                "increment: records the first failure as one",
                s=>s.CountedAsync(1)),
            Case("[contract:lockout-store/increment/adds-failure-per-call]",
                "increment: adds one failure per call",
                s=>s.CountedAsync(3)),
            Case("[contract:lockout-store/increment/counts-each-account-own]",
                "increment: counts each account on its own",
                s=>s.SeparateAsync()),
            Case("[contract:lockout-store/increment/keeps-active-lock-counting-failure]",
                "increment: keeps an active lock while counting the failure",
                s=>s.HistoryAsync(false)),
            Case("[contract:lockout-store/increment/starts-fresh-count-once-lock]",
                "increment: starts a fresh count once the lock has expired",
                s=>s.HistoryAsync(true)),
            Case("[contract:lockout-store/increment/gives-every-concurrent-failure-own]",
                "increment: gives every concurrent failure its own count",
                s=>s.AddsAsync(false)),
            Case("[contract:lockout-store/increment/gives-every-concurrent-attempt-against]",
                "increment: gives every concurrent attempt against an active lock its own count",
                s=>s.AddsAsync(true)),
            Case("[contract:lockout-store/set/persists-record-given]",
                "set: persists the record as given",
                s=>s.ReplaceAsync(false)),
            Case("[contract:lockout-store/set/replaces-record-was-already-there]",
                "set: replaces a record that was already there",
                s=>s.ReplaceAsync(true)),
            Case("[contract:lockout-store/lock/locks-account-count-stands-keeping]",
                "lock: locks the account while its count stands, keeping the count",
                s=>s.LockCountAsync(3)),
            Case("[contract:lockout-store/lock/locks-later-attempts-counted-past]",
                "lock: locks when later attempts counted past the lock's own count",
                s=>s.LockCountAsync(4)),
            Case("[contract:lockout-store/lock/leaves-active-locks-end-alone]",
                "lock: leaves an active lock's end alone and reports it",
                s=>s.ExistingAsync(false)),
            Case("[contract:lockout-store/lock/gives-concurrent-locks-end]",
                "lock: gives concurrent locks one end",
                s=>s.LocksAsync()),
            Case("[contract:lockout-store/lock/replaces-lock-has-expired]",
                "lock: replaces a lock that has expired",
                s=>s.ExistingAsync(true)),
            Case("[contract:lockout-store/lock/refuses-once-account-was-cleared]",
                "lock: refuses once the account was cleared",
                s=>s.ResetAsync(false)),
            Case("[contract:lockout-store/lock/refuses-once-fresh-count-started]",
                "lock: refuses once a fresh count started below the lock's count",
                s=>s.ResetAsync(true)),
            Case("[contract:lockout-store/lock/locks-only-account-given]",
                "lock: locks only the account it is given",
                s=>s.IsolationAsync("lock")),
            Case("[contract:lockout-store/release/takes-back-counted-attempt]",
                "release: takes back one counted attempt",
                s=>s.ReleaseAsync(2,false)),
            Case("[contract:lockout-store/release/leaves-no-count-behind-last]",
                "release: leaves no count behind for the last attempt",
                s=>s.ReleaseAsync(1,false)),
            Case("[contract:lockout-store/release/never-takes-count-below-zero]",
                "release: never takes the count below zero",
                s=>s.ReleaseAsync(0,false)),
            Case("[contract:lockout-store/release/drops-lock-once-count-falls]",
                "release: drops the lock once the count falls below maxAttempts",
                s=>s.ReleaseAsync(3,true)),
            Case("[contract:lockout-store/release/keeps-lock-count-still-reaches]",
                "release: keeps the lock while the count still reaches maxAttempts",
                s=>s.ReleaseAsync(4,true)),
            Case("[contract:lockout-store/release/takes-back-exactly-attempt-per]",
                "release: takes back exactly one attempt per release among concurrent attempts",
                s=>s.ReleasesAsync(true)),
            Case("[contract:lockout-store/release/takes-back-attempt-per-concurrent]",
                "release: takes back one attempt per concurrent release",
                s=>s.ReleasesAsync(false)),
            Case("[contract:lockout-store/release/leaves-record-whose-lock-has]",
                "release: leaves a record whose lock has expired as it is",
                s=>s.ExpiredAsync()),
            Case("[contract:lockout-store/release/releases-only-account-given]",
                "release: releases only the account it is given",
                s=>s.IsolationAsync("release")),
            Case("[contract:lockout-store/clear/drops-accounts-failures-lock]",
                "clear: drops the account's failures and lock",
                s=>s.ClearAsync(true)),
            Case("[contract:lockout-store/clear/clears-only-account-given]",
                "clear: clears only the account it is given",
                s=>s.IsolationAsync("clear")),
            Case("[contract:lockout-store/clear/no-op-account-no-record]",
                "clear: is a no-op for an account with no record",
                s=>s.ClearAsync(false))
        ]);
    }

    private sealed class Scenario(LockoutFixture fixture, CancellationToken ct)
    {
        private readonly ILockoutStore store = fixture.Store;
        private readonly string user = fixture.UserId;
        private readonly string other = fixture.OtherUserId;
        private readonly DateTimeOffset now = DateTimeOffset.FromUnixTimeMilliseconds(fixture.Clock.GetUtcNow().ToUnixTimeMilliseconds());
        private DateTimeOffset End => now.AddMinutes(1);
        private Task<LockoutRecord?> ReadAsync(string? id = null) => store.GetAsync(id ?? user, now, ct);
        private Task<LockoutRecord> AddAsync(string? id = null) => store.IncrementAsync(id ?? user, now, ct);
        private Task SetAsync(LockoutRecord item) => store.SetAsync(user, item, ct);
        private async Task CountAsync(int count)
        {
            for (int i = 0; i < count; i++) await AddAsync().ConfigureAwait(false);
        }
        private async Task<T[]> RaceAsync<T>(int count, Func<int, Task<T>> action)
        {
            var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var tasks = Enumerable.Range(0, count).Select(async i =>
            {
                await start.Task.WaitAsync(ct).ConfigureAwait(false);
                return await action(i).ConfigureAwait(false);
            }).ToArray();
            start.SetResult();
            return await Task.WhenAll(tasks).ConfigureAwait(false);
        }
        internal async Task<bool> MissingAsync() => await ReadAsync().ConfigureAwait(false) == null;
        internal async Task<bool> CountedAsync(int count)
        {
            for (int i = 1; i <= count; i++) if (await AddAsync().ConfigureAwait(false) != new LockoutRecord(i)) return false;
            return await ReadAsync().ConfigureAwait(false) == new LockoutRecord(count);
        }
        internal async Task<bool> SeparateAsync()
        {
            await CountAsync(2).ConfigureAwait(false);
            return await AddAsync(other).ConfigureAwait(false) == new LockoutRecord(1) && await ReadAsync().ConfigureAwait(false) == new LockoutRecord(2);
        }
        internal async Task<bool> HistoryAsync(bool expired)
        {
            await SetAsync(new(3, expired ? now : End)).ConfigureAwait(false);
            var expected = expired ? new LockoutRecord(1) : new LockoutRecord(4, End);
            return await AddAsync().ConfigureAwait(false) == expected && await ReadAsync().ConfigureAwait(false) == expected;
        }
        internal async Task<bool> AddsAsync(bool active)
        {
            int start = active ? 3 : 0;
            int n = active ? 4 : 5;
            DateTimeOffset? deadline = active ? End : null;
            if (active) await SetAsync(new(start, deadline)).ConfigureAwait(false);
            var results = await RaceAsync(n, _ => AddAsync()).ConfigureAwait(false);
            return results.All(x => x.LockedUntil == deadline) && results.Select(x => x.Failures).Order().SequenceEqual(Enumerable.Range(start + 1, n)) &&
                await ReadAsync().ConfigureAwait(false) == new LockoutRecord(n + start, deadline);
        }
        internal async Task<bool> ReplaceAsync(bool existing)
        {
            if (existing) await AddAsync().ConfigureAwait(false);
            var expected = existing ? new LockoutRecord(4) : new LockoutRecord(3, End);
            await SetAsync(expected).ConfigureAwait(false);
            return await ReadAsync().ConfigureAwait(false) == expected;
        }
        private Task<DateTimeOffset?> LockAsync(int count = 3) => store.LockAsync(user, count, End, now, ct);
        internal async Task<bool> LockCountAsync(int count)
        {
            await CountAsync(count).ConfigureAwait(false);
            return await LockAsync().ConfigureAwait(false) == End && await ReadAsync().ConfigureAwait(false) == new LockoutRecord(count, End);
        }
        internal async Task<bool> ExistingAsync(bool expired)
        {
            var prior = expired ? now.AddSeconds(-1) : End.AddSeconds(-1);
            var expected = expired ? End : prior;
            if (expired) await SetAsync(new(4, prior)).ConfigureAwait(false);
            else
            {
                await CountAsync(4).ConfigureAwait(false);
                if (await store.LockAsync(user, 3, prior, now, ct).ConfigureAwait(false) != prior) return false;
            }
            return await LockAsync(4).ConfigureAwait(false) == expected && await ReadAsync().ConfigureAwait(false) == new LockoutRecord(4, expected);
        }
        internal async Task<bool> LocksAsync()
        {
            await CountAsync(6).ConfigureAwait(false);
            var ends = await RaceAsync(4, i => store.LockAsync(user, 3 + i, End.AddMilliseconds(i), now.AddMilliseconds(i), ct)).ConfigureAwait(false);
            var locked = (await ReadAsync().ConfigureAwait(false))?.LockedUntil;
            return locked != null && ends.All(x => x == locked);
        }
        internal async Task<bool> ResetAsync(bool fresh)
        {
            await CountAsync(3).ConfigureAwait(false);
            await store.ClearAsync(user, ct).ConfigureAwait(false);
            if (fresh) await AddAsync().ConfigureAwait(false);
            return await LockAsync().ConfigureAwait(false) == null && await ReadAsync().ConfigureAwait(false) == (fresh ? new LockoutRecord(1) : null);
        }
        internal async Task<bool> IsolationAsync(string operation)
        {
            await CountAsync(3).ConfigureAwait(false);
            await AddAsync(other).ConfigureAwait(false);
            switch (operation)
            {
                case "lock": await LockAsync().ConfigureAwait(false); break;
                case "release": await store.ReleaseAsync(user, 3, now, ct).ConfigureAwait(false); break;
                default: await store.ClearAsync(user, ct).ConfigureAwait(false); break;
            }
            return await ReadAsync(other).ConfigureAwait(false) == new LockoutRecord(1);
        }
        internal async Task<bool> ReleaseAsync(int count, bool active)
        {
            if (!active)
            {
                await CountAsync(count).ConfigureAwait(false);
                await store.ReleaseAsync(user, 3, now, ct).ConfigureAwait(false);
                if (count == 0) await store.ReleaseAsync(user, 3, now, ct).ConfigureAwait(false);
                var remaining = Math.Max(count - 1, 0);
                return ((await ReadAsync().ConfigureAwait(false))?.Failures ?? 0) == remaining &&
                    (await AddAsync().ConfigureAwait(false)).Failures == remaining + 1;
            }
            await SetAsync(new(count, End)).ConfigureAwait(false);
            await store.ReleaseAsync(user, 3, now, ct).ConfigureAwait(false);
            return await ReadAsync().ConfigureAwait(false) == new LockoutRecord(count - 1, count > 3 ? End : null);
        }
        internal async Task<bool> ReleasesAsync(bool mixed)
        {
            await CountAsync(5).ConfigureAwait(false);
            await RaceAsync(mixed ? 6 : 3, async i =>
            {
                if (i < 3) await store.ReleaseAsync(user, 100, now, ct).ConfigureAwait(false);
                else await AddAsync().ConfigureAwait(false);
                return true;
            }).ConfigureAwait(false);
            return await ReadAsync().ConfigureAwait(false) == new LockoutRecord(mixed ? 5 : 2);
        }
        internal async Task<bool> ExpiredAsync()
        {
            await SetAsync(new(3, now.AddSeconds(-1))).ConfigureAwait(false);
            await store.ReleaseAsync(user, 3, now, ct).ConfigureAwait(false);
            return await AddAsync().ConfigureAwait(false) == new LockoutRecord(1);
        }
        internal async Task<bool> ClearAsync(bool existing)
        {
            if (existing) await SetAsync(new(3, End)).ConfigureAwait(false);
            await store.ClearAsync(user, ct).ConfigureAwait(false);
            return await MissingAsync().ConfigureAwait(false) && (!existing || (await AddAsync().ConfigureAwait(false)).Failures == 1);
        }
    }
}
