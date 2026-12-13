using System.Text.Json.Nodes;
namespace Udibo.OAuth2.Testing.Contracts;

/// <summary>Isolated persistence for one contract check.</summary>
/// <param name="Store">Session backend.</param>
/// <param name="Cleanup">Optional teardown.</param>
/// <example><code>
/// static async Task CheckAsync(
///     Func&lt;ManualClock, TimeSpan?, CancellationToken, Task&lt;SessionStoreFixture&gt;&gt; create, CancellationToken ct)
/// {
///     foreach (var test in SessionStoreContracts.Cases(create))
///         if (test.SkipReason is null) await test.RunAsync(ct);
/// }
/// </code></example>
public sealed record SessionStoreFixture(ISessionStore Store, Func<Task>? Cleanup = null);

/// <summary>Portable session and refresh concurrency contracts.</summary>
/// <example><code>
/// static IReadOnlyList&lt;ContractCase&gt; Suite(
///     Func&lt;ManualClock, TimeSpan?, CancellationToken, Task&lt;SessionStoreFixture&gt;&gt; create) =&gt;
///     SessionStoreContracts.Cases(create);
/// </code></example>
public static class SessionStoreContracts
{
    /// <summary>Build checks for a backend. Enable locking for IRefreshLockStore, stateless for cookie-only stores
    /// and bounded for IBoundedSessionStore. The factory receives a clock to use and an optional requested maximum age.</summary>
    public static IReadOnlyList<ContractCase> Cases(Func<ManualClock, TimeSpan?, CancellationToken, Task<SessionStoreFixture>> create, bool locking = false, bool stateless = false, bool bounded = false)
    {
        ArgumentNullException.ThrowIfNull(create);
        ContractCase Case(string tag, string rule, Func<Scenario, Task<bool>> run) => new(tag, rule, async ct =>
        {
            var clock = new ManualClock(DateTimeOffset.FromUnixTimeSeconds(1800000000));
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(15));
            var fixture = await create(clock, bounded ? Age : null, timeout.Token).ConfigureAwait(false);
            try
            {
                if ((fixture.Store is IRefreshLockStore) != locking || (fixture.Store is IBoundedSessionStore) != bounded ||
                !await run(new(fixture.Store, clock, timeout.Token)).WaitAsync(timeout.Token).ConfigureAwait(false)) throw new InvalidOperationException(rule);
            }
            finally { if (fixture.Cleanup != null) await fixture.Cleanup().ConfigureAwait(false); }
        });
        List<ContractCase> cases = [
            Case("[contract:session-store/create-returns-non-empty-cookie]",
                "Create returns a non-empty cookie value",
                s=>s.CookieAsync()),
            Case("[contract:session-store/read-returns-null-unknown-cookie]",
                "Read returns null for an unknown cookie value",
                s=>s.UnknownAsync()),
            Case("[contract:session-store/create-read-round-trips-session]",
                "Create + read round-trips the session data",
                s=>s.LoadAsync(false)),
            Case("[contract:session-store/preserves-createdat-which-carries-sessions]",
                "Preserves createdAt, which carries the session's absolute age",
                s=>s.LoadAsync(true)),
            Case("[contract:session-store/update-reflects-changes-subsequent-read]",
                "Update reflects changes on subsequent read",
                s=>s.UpdateAsync()),
            Case("[contract:session-store/never-advertises-max-age-without]",
                "Never advertises a max age without proving it enforces one",
                s=>s.CapabilityAsync())
        ];
        if (!stateless) cases.Add(Case("[contract:session-store/destroy-removes-session]",
                "Destroy removes the session",
                s => s.DestroyAsync()));
        if (locking) cases.AddRange([
Case("[contract:session-store/withrefreshlock-runs-refresh-session-time]",
                "WithRefreshLock runs one refresh of a session at a time",
                s=>s.ParallelAsync(false,false)),
Case("[contract:session-store/withrefreshlock-does-not-hold-up]",
                "WithRefreshLock does not hold up another session's refresh",
                s=>s.ParallelAsync(true,false)),
Case("[contract:session-store/withrefreshlock-lets-refresh-read-update]",
                "WithRefreshLock lets the refresh read and update the session it locks",
                s=>s.InsideAsync(0)),
Case("[contract:session-store/withrefreshlock-lets-refresh-destroy-session]",
                "WithRefreshLock lets the refresh destroy the session it locks",
                s=>s.InsideAsync(1)),
Case("[contract:session-store/withrefreshlock-runs-refresh-was-waiting]",
                "WithRefreshLock runs a refresh that was waiting when the holder threw",
                s=>s.ParallelAsync(false,true)),
Case("[contract:session-store/withrefreshlock-releases-lock-refresh-throws]",
                "WithRefreshLock releases the lock when the refresh throws",
                s=>s.ThrowsAsync()),
Case("[contract:session-store/withrefreshlock-passes-lease-writes-session]",
                "WithRefreshLock passes a lease that writes the session while the lock is held",
                s=>s.InsideAsync(2)),
Case("[contract:session-store/withrefreshlocks-lease-refuses-write-or]",
                "WithRefreshLock's lease refuses to write or destroy once its call has settled",
                s=>s.StaleAsync(false)),
Case("[contract:session-store/withrefreshlocks-lease-cannot-act-later]",
                "WithRefreshLock's lease cannot act while a later call holds the lock",
                s=>s.StaleAsync(true)),
Case("[contract:session-store/withrefreshlocks-lease-destroys-session-only]",
                "WithRefreshLock's lease destroys the session only while it stores the given refresh token",
                s=>s.InsideAsync(3)),
Case("[contract:session-store/withrefreshlocks-lease-never-restores-destroyed]",
                "WithRefreshLock's lease never restores a destroyed session",
                s=>s.InsideAsync(4))
        ]);
        if (bounded) cases.AddRange([
Case("[contract:session-store/reports-max-age-was-built]",
                "Reports the max age it was built with, so a BFF can outlive it",
                s=>s.CapabilityAsync()),
Case("[contract:session-store/stops-reading-session-older-than]",
                "Stops reading a session older than the max age it enforces",
                s=>s.ExpiryAsync())
        ]);
        return cases.AsReadOnly();
    }
    private static readonly TimeSpan Age = TimeSpan.FromMinutes(1);
    private sealed class Scenario(ISessionStore store, ManualClock clock, CancellationToken ct)
    {
        private readonly SessionData data = new(new(new("access-0"), TokenScheme.Bearer), clock.GetUtcNow().AddSeconds(-1)) { RefreshToken = new("refresh-0"), User = new() { ["sub"] = "u1" } };
        private SessionData Updated => data with { Tokens = new(new("access-1"), TokenScheme.Bearer), RefreshToken = new("refresh-1"), User = new() { ["sub"] = "u1", ["role"] = "admin" }, UpdatedAt = clock.GetUtcNow() };
        private Task<Secret> CreateAsync() => store.CreateAsync(data, ct);
        private Task<SessionData?> ReadAsync(Secret id) => store.ReadAsync(id, ct);
        private Task<T> LockAsync<T>(Secret id, Func<IRefreshLease, Task<T>> action) => ((IRefreshLockStore)store).WithRefreshLockAsync(id, (lease, _) => action(lease), ct);
        private static TaskCompletionSource Signal() => new(TaskCreationOptions.RunContinuationsAsynchronously);
        public async Task<bool> CookieAsync() => (await CreateAsync().ConfigureAwait(false)).Expose().Length > 0;
        public async Task<bool> UnknownAsync() => await ReadAsync(new("unknown")).ConfigureAwait(false) == null;
        public async Task<bool> LoadAsync(bool age)
        {
            var read = await ReadAsync(await CreateAsync().ConfigureAwait(false)).ConfigureAwait(false);
            return read != null && (age ? read.CreatedAt == data.CreatedAt : read.Tokens.AccessToken.Matches(data.Tokens.AccessToken) && read.RefreshToken?.Matches(data.RefreshToken!) == true && JsonNode.DeepEquals(data.User, read.User));
        }
        public async Task<bool> UpdateAsync()
        {
            var id = await CreateAsync().ConfigureAwait(false);
            var next = await store.UpdateAsync(id, Updated, ct).ConfigureAwait(false);
            return JsonNode.DeepEquals((await ReadAsync(next).ConfigureAwait(false))?.User, Updated.User);
        }
        public async Task<bool> DestroyAsync()
        {
            var id = await CreateAsync().ConfigureAwait(false);
            await store.DestroyAsync(id, ct).ConfigureAwait(false);
            return await ReadAsync(id).ConfigureAwait(false) == null;
        }
        public Task<bool> CapabilityAsync() => Task.FromResult(store is not IBoundedSessionStore bounded || bounded.MaxAge == Age);
        public async Task<bool> ExpiryAsync()
        {
            var id = await CreateAsync().ConfigureAwait(false);
            if (await ReadAsync(id).ConfigureAwait(false) == null) return false;
            clock.Advance(Age + TimeSpan.FromMilliseconds(500));
            return await ReadAsync(id).ConfigureAwait(false) == null;
        }
        public async Task<bool> ParallelAsync(bool different, bool fail)
        {
            var id = await CreateAsync().ConfigureAwait(false);
            var other = different ? await CreateAsync().ConfigureAwait(false) : id;
            var entered = Signal();
            var release = Signal();
            int active = 0;
            var sentinel = new IOException();
            var first = LockAsync(id, async _ =>
            {
                Interlocked.Increment(ref active);
                entered.SetResult();
                try { await release.Task.WaitAsync(ct).ConfigureAwait(false); }
                finally { Interlocked.Decrement(ref active); }
                if (fail) throw sentinel;
                return true;
            });
            await entered.Task.WaitAsync(ct).ConfigureAwait(false);
            var next = LockAsync(other, _ => Task.FromResult(Volatile.Read(ref active) == (different ? 1 : 0)));
            bool valid = true;
            try
            {
                if (different) valid = await next.ConfigureAwait(false);
                else valid = await Task.WhenAny(next, Task.Delay(50, ct)).ConfigureAwait(false) != next;
            }
            finally { release.TrySetResult(); }
            try { valid &= await first.ConfigureAwait(false) && !fail; }
            catch (IOException e) when (fail && ReferenceEquals(e, sentinel)) { }
            return valid && await next.ConfigureAwait(false);
        }
        public async Task<bool> ThrowsAsync()
        {
            var id = await CreateAsync().ConfigureAwait(false);
            var sentinel = new IOException();
            try { await LockAsync<bool>(id, _ => throw sentinel).ConfigureAwait(false); return false; }
            catch (IOException e) when (ReferenceEquals(e, sentinel)) { return await LockAsync(id, _ => Task.FromResult(true)).ConfigureAwait(false); }
        }
        private static async Task<bool> RefusedAsync(Func<Task<Secret>> action)
        {
            try { await action().ConfigureAwait(false); return false; }
            catch (OAuth2Exception ex) when (ex.Code == ErrorCode.InvalidGrant) { return true; }
        }
        public async Task<bool> StaleAsync(bool later)
        {
            var id = await CreateAsync().ConfigureAwait(false);
            var stale = await LockAsync(id, Task.FromResult).ConfigureAwait(false);
            async Task<bool> CheckAsync() => await RefusedAsync(() => stale.UpdateAsync(Updated, ct)).ConfigureAwait(false) &&
                !await stale.DestroyAsync(data.RefreshToken!, ct).ConfigureAwait(false) &&
                (await ReadAsync(id).ConfigureAwait(false))?.RefreshToken?.Matches(data.RefreshToken!) == true;
            if (!later) return await CheckAsync().ConfigureAwait(false);
            bool current = await LockAsync(id, async lease => await CheckAsync().ConfigureAwait(false) && id.Matches(await lease.UpdateAsync(Updated, ct).ConfigureAwait(false))).ConfigureAwait(false);
            return current && Rotated(await ReadAsync(id).ConfigureAwait(false));
        }
        private bool Rotated(SessionData? value) => value != null && value.Tokens.AccessToken.Matches(Updated.Tokens.AccessToken) && value.RefreshToken?.Matches(Updated.RefreshToken!) == true;
        public async Task<bool> InsideAsync(int mode)
        {
            var id = await CreateAsync().ConfigureAwait(false);
            bool persisted = await LockAsync(id, async lease =>
            {
                if (await ReadAsync(id).ConfigureAwait(false) == null) return false;
                if (mode is 1 or 4)
                {
                    await store.DestroyAsync(id, ct).ConfigureAwait(false);
                    if (mode == 4 && !await RefusedAsync(() => lease.UpdateAsync(Updated, ct)).ConfigureAwait(false)) return false;
                    return await ReadAsync(id).ConfigureAwait(false) == null;
                }
                var updated = mode == 0 ? await store.UpdateAsync(id, Updated, ct).ConfigureAwait(false) : await lease.UpdateAsync(Updated, ct).ConfigureAwait(false);
                if (!id.Matches(updated) || !Rotated(await ReadAsync(id).ConfigureAwait(false))) return false;
                return mode != 3 || !await lease.DestroyAsync(data.RefreshToken!, ct).ConfigureAwait(false) && Rotated(await ReadAsync(id).ConfigureAwait(false)) && await lease.DestroyAsync(Updated.RefreshToken!, ct).ConfigureAwait(false) && await ReadAsync(id).ConfigureAwait(false) == null;
            }).ConfigureAwait(false);
            var final = await ReadAsync(id).ConfigureAwait(false);
            return persisted && (mode is 0 or 2 ? Rotated(final) : final == null);
        }
    }
}
