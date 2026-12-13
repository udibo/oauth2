namespace Udibo.OAuth2.Identity;

/// <summary>Consecutive attempts and an optional lock deadline.</summary>
/// <param name="Failures">Number of reservations, including failures.</param>
/// <param name="LockedUntil">Exclusive lock deadline.</param>
/// <example><code>
/// static Task&lt;LockoutRecord?&gt; InspectAsync(ILockoutStore store, string id, TimeProvider clock) =&gt;
///     store.GetAsync(id, clock.GetUtcNow());
/// </code></example>
public sealed record LockoutRecord(int Failures, DateTimeOffset? LockedUntil = null);

/// <summary>Current account lock state.</summary>
/// <param name="Failures">Count in storage.</param>
/// <param name="LockedUntil">Active lock deadline or null.</param>
/// <param name="JustLocked">Admit the threshold attempt. Release and refuse subsequent locked reservations without checking passwords.</param>
/// <example><code>
/// static Task&lt;LockoutStatus&gt; InspectAsync(IAccountLockout lockout, string id) =&gt; lockout.StatusAsync(id);
/// </code></example>
public sealed record LockoutStatus(int Failures, DateTimeOffset? LockedUntil, bool JustLocked = false)
{
    /// <summary>Whether the account was locked at the time of this observation.</summary>
    public bool Locked { get; init; } = LockedUntil.HasValue;
}

/// <summary>Atomic, per-account operations for lockout enforcement. Use a shared implementation across workers.</summary>
/// <example><code>
/// static Task&lt;LockoutRecord?&gt; InspectAsync(ILockoutStore store, string id, TimeProvider clock) =&gt;
///     store.GetAsync(id, clock.GetUtcNow());
/// </code></example>
public interface ILockoutStore
{
    /// <summary>Read the retained record, if any.</summary>
    Task<LockoutRecord?> GetAsync(string userId, DateTimeOffset now, CancellationToken cancellationToken = default);
    /// <summary>Increment, retaining any active lock and counting fresh after lock expiry.</summary>
    Task<LockoutRecord> IncrementAsync(string userId, DateTimeOffset now, CancellationToken cancellationToken = default);
    /// <summary>Replace a record without moving its last failure time.</summary>
    Task SetAsync(string userId, LockoutRecord record, CancellationToken cancellationToken = default);
    /// <summary>Apply a deadline only if the live count still stands. Return the active deadline or null on a lost race.</summary>
    Task<DateTimeOffset?> LockAsync(string userId, int failures, DateTimeOffset lockedUntil, DateTimeOffset now, CancellationToken cancellationToken = default);
    /// <summary>Release one reservation and unlock if the count drops below the threshold.</summary>
    Task ReleaseAsync(string userId, int maxAttempts, DateTimeOffset now, CancellationToken cancellationToken = default);
    /// <summary>Drop all failures and the lock.</summary>
    Task ClearAsync(string userId, CancellationToken cancellationToken = default);
}

/// <summary>Account admission policy. Reserve before consulting a password verifier.</summary>
/// <example><code>
/// static Task&lt;LockoutStatus&gt; InspectAsync(IAccountLockout lockout, string id) =&gt; lockout.StatusAsync(id);
/// </code></example>
public interface IAccountLockout
{
    /// <summary>Observe the lock without reserving.</summary>
    Task<LockoutStatus> StatusAsync(string userId, CancellationToken cancellationToken = default);
    /// <summary>Reserve one attempt atomically before verification.</summary>
    Task<LockoutStatus> ReserveAttemptAsync(string userId, CancellationToken cancellationToken = default);
    /// <summary>Undo an attempt whose password was never checked.</summary>
    Task<bool> ReleaseAttemptAsync(string userId, CancellationToken cancellationToken = default);
    /// <summary>Clear the count after authentication or authorized recovery.</summary>
    Task ResetAsync(string userId, CancellationToken cancellationToken = default);
}

/// <summary>Consecutive failure lockout, defaulting to ten attempts and fifteen minutes.</summary>
/// <example><code>
/// static IAccountLockout ForTests() =&gt; new DefaultAccountLockout(new MemoryLockoutStore());
/// </code></example>
public sealed class DefaultAccountLockout : IAccountLockout
{
    private readonly ILockoutStore store;
    private readonly int threshold;
    private readonly TimeSpan duration;
    private readonly TimeProvider clock;
    /// <summary>Use the same clock across the policy and its storage. TimeSpan.MaxValue locks through the last representable instant.</summary>
    public DefaultAccountLockout(ILockoutStore store, TimeProvider? clock = null, int maxAttempts = IdentityDefaults.LockoutMaxAttempts, TimeSpan? lockDuration = null)
    {
        this.store = store ?? throw new ArgumentNullException(nameof(store));
        this.clock = clock ?? TimeProvider.System;
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxAttempts);
        threshold = maxAttempts;
        duration = lockDuration ?? TimeSpan.FromMilliseconds(IdentityDefaults.LockoutDurationMs);
        if (duration < TimeSpan.FromMilliseconds(1)) throw new ArgumentOutOfRangeException(nameof(lockDuration));
    }

    /// <inheritdoc/>
    public async Task<LockoutStatus> StatusAsync(string userId, CancellationToken cancellationToken = default)
    {
        var now = clock.GetUtcNow();
        var record = await store.GetAsync(userId, now, cancellationToken).ConfigureAwait(false);
        return new(record?.Failures ?? 0, record?.LockedUntil > now ? record.LockedUntil : null);
    }

    /// <summary>Count a failure when no reservation was made.</summary>
    public Task<LockoutStatus> RecordFailureAsync(string userId, CancellationToken cancellationToken = default) => ReserveAttemptAsync(userId, cancellationToken);
    /// <inheritdoc/>
    public async Task<LockoutStatus> ReserveAttemptAsync(string userId, CancellationToken cancellationToken = default)
    {
        var now = clock.GetUtcNow();
        var deadline = duration >= DateTimeOffset.MaxValue - now ? DateTimeOffset.MaxValue : now + duration;
        for (int attempt = 0; ; attempt++)
        {
            var record = await store.IncrementAsync(userId, now, cancellationToken).ConfigureAwait(false);
            if (record.LockedUntil > now) return new(record.Failures, record.LockedUntil);
            if (record.Failures < threshold) return new(record.Failures, null);
            var end = await store.LockAsync(userId, record.Failures, deadline, now, cancellationToken).ConfigureAwait(false);
            if (end.HasValue) return new(record.Failures, end, record.Failures == threshold);
            if (attempt == 1) return new(record.Failures, null);
        }
    }

    /// <inheritdoc/>
    public async Task<bool> ReleaseAttemptAsync(string userId, CancellationToken cancellationToken = default)
    {
        await store.ReleaseAsync(userId, threshold, clock.GetUtcNow(), cancellationToken).ConfigureAwait(false);
        return true;
    }
    /// <inheritdoc/>
    public Task ResetAsync(string userId, CancellationToken cancellationToken = default) => store.ClearAsync(userId, cancellationToken);
}

/// <summary>Bounded, process-local lockout tracking. Active locks survive idle expiry.</summary>
/// <example><code>
/// static IAccountLockout ForTests() =&gt; new DefaultAccountLockout(new MemoryLockoutStore());
/// </code></example>
public sealed class MemoryLockoutStore : ILockoutStore
{
    private sealed record Entry(LockoutRecord Record, DateTimeOffset Touched, long Order);
    private readonly Lock gate = new();
    private readonly Dictionary<string, Entry> entries = new(StringComparer.Ordinal);
    private readonly TimeProvider clock;
    private readonly TimeSpan ttl;
    private readonly int capacity;
    private long order;
    private int writes;
    /// <summary>Keep up to ten thousand accounts and expire idle unlocked records after one day by default. Use TimeSpan.MaxValue and int.MaxValue for unbounded storage.</summary>
    public MemoryLockoutStore(TimeProvider? clock = null, TimeSpan? timeToLive = null, int maxEntries = IdentityDefaults.LockoutStoreMaxEntries)
    {
        this.clock = clock ?? TimeProvider.System;
        ttl = timeToLive ?? TimeSpan.FromMilliseconds(IdentityDefaults.LockoutStoreTtlMs);
        if (ttl < TimeSpan.FromMilliseconds(1)) throw new ArgumentOutOfRangeException(nameof(timeToLive));
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxEntries);
        capacity = maxEntries;
    }
    /// <summary>Number of retained records, including idle entries awaiting collection.</summary>
    public int Count { get { lock (gate) return entries.Count; } }
    private bool Expired(Entry entry, DateTimeOffset now) => !(entry.Record.LockedUntil > now) && now - entry.Touched >= ttl;
    private void Write(string id, LockoutRecord record, DateTimeOffset now)
    {
        entries[id] = new(record, now, entries.TryGetValue(id, out var previous) ? previous.Order : ++order);
        if (++writes < 1000 && entries.Count <= capacity) return;
        writes = 0;
        foreach (var pair in entries) if (Expired(pair.Value, now)) entries.Remove(pair.Key);
        if (entries.Count <= capacity) return;
        var victim = entries.Where(pair => pair.Key != id).MinBy(pair =>
        {
            var item = pair.Value;
            return item.Record.LockedUntil > now ? (1, item.Record.LockedUntil.Value, 0, DateTimeOffset.MinValue, item.Order) : (0, DateTimeOffset.MinValue, item.Record.Failures, item.Touched, item.Order);
        });
        entries.Remove(victim.Key);
    }
    /// <inheritdoc/>
    public Task<LockoutRecord?> GetAsync(string userId, DateTimeOffset now, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate)
        {
            if (entries.TryGetValue(userId, out var entry) && Expired(entry, now)) { entries.Remove(userId); entry = null; }
            return Task.FromResult(entry?.Record);
        }
    }
    /// <inheritdoc/>
    public Task<LockoutRecord> IncrementAsync(string userId, DateTimeOffset now, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate)
        {
            var next = entries.TryGetValue(userId, out var entry) && !Expired(entry, now) && !(entry.Record.LockedUntil <= now)
                ? new LockoutRecord(checked(entry.Record.Failures + 1), entry.Record.LockedUntil) : new LockoutRecord(1);
            Write(userId, next, now);
            return Task.FromResult(next);
        }
    }
    /// <inheritdoc/>
    public Task SetAsync(string userId, LockoutRecord record, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(record);
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate) Write(userId, record, entries.TryGetValue(userId, out var entry) ? entry.Touched : clock.GetUtcNow());
        return Task.CompletedTask;
    }
    /// <inheritdoc/>
    public Task<DateTimeOffset?> LockAsync(string userId, int failures, DateTimeOffset lockedUntil, DateTimeOffset now, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate)
        {
            if (!entries.TryGetValue(userId, out var entry) || Expired(entry, now) || entry.Record.Failures < failures) return Task.FromResult<DateTimeOffset?>(null);
            if (entry.Record.LockedUntil > now) return Task.FromResult(entry.Record.LockedUntil);
            entries[userId] = entry with { Record = entry.Record with { LockedUntil = lockedUntil } };
            return Task.FromResult<DateTimeOffset?>(lockedUntil);
        }
    }
    /// <inheritdoc/>
    public Task ReleaseAsync(string userId, int maxAttempts, DateTimeOffset now, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate)
        {
            if (!entries.TryGetValue(userId, out var entry) || Expired(entry, now) || entry.Record.LockedUntil <= now) return Task.CompletedTask;
            int failures = entry.Record.Failures - 1;
            if (failures <= 0) entries.Remove(userId);
            else entries[userId] = entry with { Record = new(failures, failures >= maxAttempts ? entry.Record.LockedUntil : null) };
        }
        return Task.CompletedTask;
    }
    /// <inheritdoc/>
    public Task ClearAsync(string userId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate) entries.Remove(userId);
        return Task.CompletedTask;
    }
}
