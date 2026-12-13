using System.Text.Json;

namespace Udibo.OAuth2.Testing.Contracts;

/// <summary>Contract tests for issuer metadata caches. Supply a factory returning an empty cache each time.</summary>
/// <example><code>
/// static IReadOnlyList&lt;ContractCase&gt; Suite(
///     Func&lt;IDiscoveryCache&gt; create) =&gt;
///     DiscoveryCacheContracts.Cases(create);
/// </code></example>
public static class DiscoveryCacheContracts
{
    private const string Issuer = "https://issuer.example";
    private static readonly JsonElement First = JsonElement.Parse("""{"issuer":"https://issuer.example","authorization_endpoint":"https://issuer.example/authorize","token_endpoint":"https://issuer.example/token","version":1}""");
    private static readonly JsonElement Second = JsonElement.Parse("""{"issuer":"https://issuer.example","authorization_endpoint":"https://issuer.example/authorize","token_endpoint":"https://issuer.example/token","version":2}""");

    /// <summary>Returns common tests plus the selected overlap profile. The default checks coalesced loads.</summary>
    public static IReadOnlyList<ContractCase> Cases(Func<IDiscoveryCache> create, bool coalescesLoads = true)
    {
        ArgumentNullException.ThrowIfNull(create);
        var cases = new List<ContractCase>
        {
            new("[contract:discovery-cache/serves-fresh-entry-without-loading]",
                "Serves a fresh entry without loading again", ct => FreshAsync(create(),ct)),
            new("[contract:discovery-cache/does-not-keep-failed-load]",
                "Does not keep a failed load, so the next call loads again", ct => RetryAsync(create(),ct))
        };
        if (coalescesLoads)
        {
            cases.Add(new("[contract:discovery-cache/gives-overlapping-caller-loads-metadata]",
                "Gives a caller that overlaps a load on the same issuer that load's metadata, with one load",
                ct => OverlapAsync(create(), Overlap.Success, ct)));
            cases.Add(new("[contract:discovery-cache/gives-overlapping-caller-failed-loads]",
                "Gives a caller that overlaps a failed load on the same issuer that load's error, with one load, and loads again for a call made after it",
                ct => OverlapAsync(create(), Overlap.Failure, ct)));
            cases.Add(new("[contract:discovery-cache/cancelling-follower-preserves-load]",
                "Keeps the shared load for its first caller when a caller that joined it stops waiting: the first caller gets the metadata, a later lookup hits the cache, and the issuer is loaded once",
                ct => OverlapAsync(create(), Overlap.Cancel, ct)));
        }
        else cases.Add(new("[contract:discovery-cache/loads-not-coalesced-overlapping-callers]",
            "Loads are not coalesced — callers overlapping one cold issuer each load, and can get different results (coalescesLoads: false)",
            ct => OverlapAsync(create(), Overlap.Separate, ct)));
        return cases.AsReadOnly();
    }

    private enum Overlap { Success, Failure, Cancel, Separate }

    private static void Require(bool condition)
    {
        if (!condition) throw new InvalidOperationException("Discovery cache violated its contract.");
    }

    private static async Task FreshAsync(IDiscoveryCache cache, CancellationToken ct)
    {
        int loads = 0;
        Task<JsonElement> Load(CancellationToken _) => Task.FromResult(Interlocked.Increment(ref loads) == 1 ? First : Second);
        var first = await cache.ResolveAsync(Issuer, Load, ct).ConfigureAwait(false);
        var next = await cache.ResolveAsync(Issuer, Load, ct).ConfigureAwait(false);
        Require(loads == 1 && JsonElement.DeepEquals(first.Metadata, First) && JsonElement.DeepEquals(next.Metadata, First));
    }

    private static async Task ExpectFailureAsync(Task<DiscoveryCacheEntry> task, Exception failure, CancellationToken ct)
    {
        try { await task.WaitAsync(ct).ConfigureAwait(false); }
        catch (Exception error) when (ReferenceEquals(error, failure)) { return; }
        throw new InvalidOperationException("Expected the original discovery failure.");
    }

    private static async Task RetryAsync(IDiscoveryCache cache, CancellationToken ct)
    {
        var failure = new InvalidOperationException("Discovery failed.");
        await ExpectFailureAsync(cache.ResolveAsync(Issuer, _ => Task.FromException<JsonElement>(failure), ct), failure, ct).ConfigureAwait(false);
        var retry = await cache.ResolveAsync(Issuer, _ => Task.FromResult(Second), ct).ConfigureAwait(false);
        Require(JsonElement.DeepEquals(retry.Metadata, Second));
    }

    private static async Task OverlapAsync(IDiscoveryCache cache, Overlap mode, CancellationToken ct)
    {
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var second = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var failure = new InvalidOperationException("Discovery failed.");
        int loads = 0;
        async Task<JsonElement> Load(CancellationToken token)
        {
            if (Interlocked.Increment(ref loads) > 1)
            {
                second.TrySetResult();
                return Second;
            }
            started.SetResult();
            await release.Task.WaitAsync(token).ConfigureAwait(false);
            if (mode == Overlap.Failure) throw failure;
            return First;
        }
        var token = ct;
        var leader = cache.ResolveAsync(Issuer, Load, token);
        using var follower = CancellationTokenSource.CreateLinkedTokenSource(token);
        Task<DiscoveryCacheEntry> joined;
        try
        {
            await started.Task.WaitAsync(token).ConfigureAwait(false);
            joined = cache.ResolveAsync(Issuer, Load, follower.Token);
            if (mode == Overlap.Separate) await second.Task.WaitAsync(token).ConfigureAwait(false);
            else for (int turn = 0; turn < 8; turn++)
                await Task.CompletedTask.ConfigureAwait(ConfigureAwaitOptions.ForceYielding);
            if (mode == Overlap.Cancel)
            {
                await follower.CancelAsync().ConfigureAwait(false);
                try
                {
                    await joined.WaitAsync(token).ConfigureAwait(false);
                    throw new InvalidOperationException("Expected the follower to cancel.");
                }
                catch (OperationCanceledException) when (!token.IsCancellationRequested) { }
            }
        }
        finally { release.TrySetResult(); }
        if (mode == Overlap.Failure)
        {
            await ExpectFailureAsync(leader, failure, token).ConfigureAwait(false);
            await ExpectFailureAsync(joined, failure, token).ConfigureAwait(false);
            Require(loads == 1);
            var retry = await cache.ResolveAsync(Issuer, Load, token).ConfigureAwait(false);
            Require(loads == 2 && JsonElement.DeepEquals(retry.Metadata, Second));
            return;
        }
        var result = await leader.WaitAsync(token).ConfigureAwait(false);
        Require(JsonElement.DeepEquals(result.Metadata, First));
        if (mode == Overlap.Cancel) joined = cache.ResolveAsync(Issuer, Load, token);
        var other = await joined.WaitAsync(token).ConfigureAwait(false);
        bool separate = mode == Overlap.Separate;
        Require(loads == (separate ? 2 : 1) && JsonElement.DeepEquals(other.Metadata, separate ? Second : First));
    }
}
