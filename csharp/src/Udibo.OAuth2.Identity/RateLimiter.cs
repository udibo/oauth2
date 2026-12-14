namespace Udibo.OAuth2.Identity;

/// <summary>One fixed-window counter observation.</summary>
/// <param name="Count">Hits including this attempt.</param>
/// <param name="ResetAt">Exclusive end of the window.</param>
/// <example><code>
/// static long Attempts(RateLimitCounter counter) =&gt; counter.Count;
/// </code></example>
public sealed record RateLimitCounter(long Count, DateTimeOffset ResetAt);

/// <summary>Storage shared by all workers enforcing a given limit.</summary>
/// <example><code>
/// static IRateLimitStore ForTests() =&gt; new MemoryRateLimitStore();
/// </code></example>
public interface IRateLimitStore
{
    /// <summary>Increment the counter atomically, opening a new window only on the first hit or after expiry.</summary>
    Task<RateLimitCounter> IncrementAsync(string key, TimeSpan window, DateTimeOffset now, CancellationToken cancellationToken = default);
    /// <summary>Forget only the supplied key.</summary>
    Task ResetAsync(string key, CancellationToken cancellationToken = default);
}

/// <summary>Decision for one attempt.</summary>
/// <param name="Allowed">Whether to admit the request.</param>
/// <param name="Remaining">Attempts still available in the window.</param>
/// <param name="ResetAt">When the key can start a new window.</param>
/// <param name="RetryAfter">Wait time for a denied request, otherwise zero.</param>
/// <example><code>
/// static Task&lt;RateLimitResult&gt; CheckAsync(IRateLimiter limiter, string subject) =&gt;
///     limiter.CheckAsync(subject);
/// </code></example>
public sealed record RateLimitResult(bool Allowed, long Remaining, DateTimeOffset ResetAt, TimeSpan RetryAfter);

/// <summary>Application rate limit policy.</summary>
/// <example><code>
/// static Task&lt;RateLimitResult&gt; CheckAsync(IRateLimiter limiter, string subject) =&gt;
///     limiter.CheckAsync(subject);
/// </code></example>
public interface IRateLimiter
{
    /// <summary>Count one attempt and report the remaining allowance.</summary>
    Task<RateLimitResult> CheckAsync(string key, CancellationToken cancellationToken = default);
    /// <summary>Clear one key after an authorized reset.</summary>
    Task ResetAsync(string key, CancellationToken cancellationToken = default);
}

/// <summary>Fixed-window limiter allowing ten attempts per fifteen minutes by default.</summary>
/// <example><code>
/// static Task&lt;RateLimitResult&gt; CheckAsync(DefaultRateLimiter limiter, string subject) =&gt; limiter.CheckAsync(subject);
/// </code></example>
public sealed class DefaultRateLimiter : IRateLimiter
{
    private readonly TimeProvider clock;
    private readonly IRateLimitStore store;
    private readonly TimeSpan window;
    private readonly int limit;
    /// <summary>Use a dedicated key space or store for each independent limit. Windows start at one millisecond. TimeSpan.MaxValue stays open through the last representable instant.</summary>
    public DefaultRateLimiter(IRateLimitStore store, TimeProvider? clock = null, int limit = IdentityDefaults.RateLimit, TimeSpan? window = null)
    {
        this.store = store ?? throw new ArgumentNullException(nameof(store));
        this.clock = clock ?? TimeProvider.System;
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(limit);
        this.limit = limit;
        this.window = window ?? TimeSpan.FromMilliseconds(IdentityDefaults.RateWindowMs);
        if (this.window < TimeSpan.FromMilliseconds(1)) throw new ArgumentOutOfRangeException(nameof(window));
    }
    /// <inheritdoc/>
    public async Task<RateLimitResult> CheckAsync(string key, CancellationToken cancellationToken = default)
    {
        var now = clock.GetUtcNow();
        var bucket = await store.IncrementAsync(key, window, now, cancellationToken).ConfigureAwait(false);
        if (bucket.Count < 1 || bucket.ResetAt <= now) throw new InvalidOperationException("Invalid rate limit observation.");
        var allowed = bucket.Count <= limit;
        return new(allowed, Math.Max(0, limit - bucket.Count), bucket.ResetAt, allowed ? TimeSpan.Zero : bucket.ResetAt - now);
    }
    /// <inheritdoc/>
    public Task ResetAsync(string key, CancellationToken cancellationToken = default) => store.ResetAsync(key, cancellationToken);
}

/// <summary>Process-local rate counters capped at ten thousand keys. Evicts the least used windows first.</summary>
/// <example><code>
/// static IRateLimitStore ForTests() =&gt; new MemoryRateLimitStore();
/// </code></example>
public sealed class MemoryRateLimitStore : IRateLimitStore
{
    private readonly Lock gate = new();
    private readonly Dictionary<string, (RateLimitCounter Value, long Order)> buckets = new(StringComparer.Ordinal);
    private int writes;
    private long order;
    /// <summary>Retained windows including expired keys awaiting collection.</summary>
    public int Count { get { lock (gate) return buckets.Count; } }
    /// <inheritdoc/>
    public Task<RateLimitCounter> IncrementAsync(string key, TimeSpan window, DateTimeOffset now, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ArgumentOutOfRangeException.ThrowIfLessThan(window, TimeSpan.FromMilliseconds(1));
        now = now.ToUniversalTime();
        lock (gate)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var exists = buckets.TryGetValue(key, out var prior);
            var next = exists && prior.Value.ResetAt > now ? new RateLimitCounter(checked(prior.Value.Count + 1), prior.Value.ResetAt) :
                new RateLimitCounter(1, window >= DateTimeOffset.MaxValue - now ? DateTimeOffset.MaxValue : now + window);
            buckets[key] = (next, exists ? prior.Order : ++order);
            if (++writes >= 1000 || buckets.Count > IdentityDefaults.RateStoreMaxEntries)
            {
                writes = 0;
                foreach (var item in buckets) if (item.Value.Value.ResetAt <= now) buckets.Remove(item.Key);
                if (buckets.Count > IdentityDefaults.RateStoreMaxEntries)
                {
                    var victims = buckets.OrderBy(x => x.Value.Value.Count).ThenBy(x => x.Value.Value.ResetAt).ThenBy(x => x.Value.Order)
                        .Take(buckets.Count - 9000).Select(x => x.Key).ToArray();
                    foreach (var victim in victims) buckets.Remove(victim);
                }
            }
            return Task.FromResult(next);
        }
    }
    /// <inheritdoc/>
    public Task ResetAsync(string key, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (gate) { cancellationToken.ThrowIfCancellationRequested(); buckets.Remove(key); }
        return Task.CompletedTask;
    }
}
