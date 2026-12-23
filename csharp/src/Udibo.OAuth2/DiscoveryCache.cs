using System.Text.Json;

namespace Udibo.OAuth2;

/// <summary>A discovery document and its own freshness deadline.</summary>
/// <example><code>
/// static Task&lt;DiscoveryCacheEntry&gt; ReadAsync(IDiscoveryCache cache, string issuer,
///     Func&lt;CancellationToken, Task&lt;System.Text.Json.JsonElement&gt;&gt; load) =&gt; cache.ResolveAsync(issuer, load);
/// </code></example>
public sealed class DiscoveryCacheEntry
{
    /// <summary>Copies the document so it remains readable after the caller disposes its JsonDocument.</summary>
    public DiscoveryCacheEntry(JsonElement metadata, DateTimeOffset? expiresAt)
    {
        if (metadata.ValueKind != JsonValueKind.Object) throw new ArgumentException("Expected an issuer metadata object.", nameof(metadata));
        Metadata = metadata.Clone();
        ExpiresAt = expiresAt;
    }

    /// <summary>Read-only metadata previously validated by the loader.</summary>
    public JsonElement Metadata { get; }
    /// <summary>First stale instant, or null if the entry never expires.</summary>
    public DateTimeOffset? ExpiresAt { get; }
}

/// <summary>An issuer-keyed cache shared across clients in one trust domain.</summary>
/// <example><code>
/// static Task&lt;DiscoveryCacheEntry&gt; ReadAsync(IDiscoveryCache cache, string issuer,
///     Func&lt;CancellationToken, Task&lt;System.Text.Json.JsonElement&gt;&gt; load) =&gt; cache.ResolveAsync(issuer, load);
/// </code></example>
public interface IDiscoveryCache
{
    /// <summary>Returns a fresh entry or calls the loader. Validate metadata and enforce a deadline in the loader.</summary>
    Task<DiscoveryCacheEntry> ResolveAsync(string issuer, Func<CancellationToken, Task<JsonElement>> loadAsync,
        CancellationToken cancellationToken = default);
}

/// <summary>Bounded least-recently-used cache. Overlapping lookups share a result or failure.
/// Cancelling a wait does not cancel the shared operation.</summary>
/// <example><code>
/// static IDiscoveryCache ForTests(TimeProvider clock) =&gt; new MemoryDiscoveryCache(clock);
/// </code></example>
public sealed class MemoryDiscoveryCache : IDiscoveryCache
{
    private readonly TimeProvider clock;
    private readonly TimeSpan ttl;
    private readonly int maxEntries;
    private readonly Lock gate = new();
    private readonly Dictionary<string, (DiscoveryCacheEntry Entry, LinkedListNode<string> Node)> entries = new(StringComparer.Ordinal);
    private readonly LinkedList<string> recency = new();
    private readonly Dictionary<string, TaskCompletionSource<DiscoveryCacheEntry>> pending = new(StringComparer.Ordinal);

    /// <summary>Creates a cache with a one-hour lifetime and capacity of 100 issuers by default.
    /// Use Timeout.InfiniteTimeSpan to disable time-based expiry.</summary>
    public MemoryDiscoveryCache(TimeProvider? clock = null, TimeSpan? lifetime = null, int maxEntries = 100)
    {
        this.clock = clock ?? TimeProvider.System;
        ttl = lifetime ?? TimeSpan.FromHours(1);
        if (ttl != Timeout.InfiniteTimeSpan && ttl < TimeSpan.FromMilliseconds(1))
            throw new ArgumentOutOfRangeException(nameof(lifetime));
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxEntries);
        this.maxEntries = maxEntries;
    }

    private static string Key(string issuer)
    {
        ArgumentException.ThrowIfNullOrEmpty(issuer);
        string key = issuer.EndsWith('/') ? issuer[..^1] : issuer;
        if (key.AsSpan().Trim('/').IsEmpty) throw new ArgumentException("Missing issuer.", nameof(issuer));
        return key;
    }

    /// <inheritdoc/>
    public Task<DiscoveryCacheEntry> ResolveAsync(string issuer, Func<CancellationToken, Task<JsonElement>> loadAsync,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(loadAsync);
        cancellationToken.ThrowIfCancellationRequested();
        string key = Key(issuer);
        TaskCompletionSource<DiscoveryCacheEntry> source;
        lock (gate)
        {
            if (entries.TryGetValue(key, out var existing))
            {
                if (!Expiry.IsExpired(clock, existing.Entry.ExpiresAt))
                {
                    recency.Remove(existing.Node);
                    recency.AddLast(existing.Node);
                    return Task.FromResult(existing.Entry);
                }
                Remove(key);
            }
            if (pending.TryGetValue(key, out var active)) return active.Task.WaitAsync(cancellationToken);
            source = new(TaskCreationOptions.RunContinuationsAsynchronously);
            pending.Add(key, source);
        }
        _ = PopulateAsync(key, loadAsync, source);
        return source.Task.WaitAsync(cancellationToken);
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1031", Justification = "Complete all waiters with the original loader exception.")]
    private async Task PopulateAsync(string key, Func<CancellationToken, Task<JsonElement>> loadAsync,
        TaskCompletionSource<DiscoveryCacheEntry> source)
    {
        try
        {
            var metadata = await loadAsync(CancellationToken.None).ConfigureAwait(false);
            var now = clock.GetUtcNow();
            var entry = new DiscoveryCacheEntry(metadata, ttl == Timeout.InfiniteTimeSpan ? null :
                ttl > DateTimeOffset.MaxValue - now ? DateTimeOffset.MaxValue : now + ttl);
            lock (gate)
            {
                if (entries.Count >= maxEntries)
                {
                    foreach (var pair in entries)
                        if (pair.Value.Entry.ExpiresAt is { } end && end.ToUnixTimeMilliseconds() <= now.ToUnixTimeMilliseconds()) Remove(pair.Key);
                    if (entries.Count >= maxEntries) Remove(recency.First!.Value);
                }
                entries.Add(key, (entry, recency.AddLast(key)));
                pending.Remove(key);
                source.SetResult(entry);
            }
        }
        catch (Exception exception)
        {
            lock (gate)
            {
                pending.Remove(key);
                if (exception is OperationCanceledException canceled) source.SetCanceled(canceled.CancellationToken);
                else
                {
                    source.SetException(exception);
                    _ = source.Task.Exception; // Observe failures even if every waiter has cancelled.
                }
            }
        }
    }

    private void Remove(string key)
    {
        if (entries.Remove(key, out var item)) recency.Remove(item.Node);
    }

    /// <summary>Drops a stored entry. A pending load can still populate it.</summary>
    public void Delete(string issuer)
    {
        lock (gate) Remove(Key(issuer));
    }

    /// <summary>Drops stored entries without cancelling pending loads.</summary>
    public void Clear()
    {
        lock (gate)
        {
            entries.Clear();
            recency.Clear();
        }
    }
}
