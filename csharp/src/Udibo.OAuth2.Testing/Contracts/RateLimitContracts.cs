using Udibo.OAuth2.Identity;
namespace Udibo.OAuth2.Testing.Contracts;

/// <summary>Fresh rate limit storage.</summary>
/// <param name="Store">Store under test.</param>
/// <param name="Clock">Time source used by the store.</param>
/// <param name="Cleanup">Optional asynchronous fixture teardown.</param>
/// <example><code>
/// static async Task CheckAsync(
///     Func&lt;CancellationToken, Task&lt;RateLimitFixture&gt;&gt; create, CancellationToken ct)
/// {
///     foreach (var test in RateLimitContracts.Cases(create))
///         if (test.SkipReason is null) await test.RunAsync(ct);
/// }
/// </code></example>
public sealed record RateLimitFixture(IRateLimitStore Store, TimeProvider Clock, Func<Task>? Cleanup = null)
{
    /// <summary>Primary counter key accepted by the fixture.</summary>
    public string Key { get; init; } = "one";
    /// <summary>Another key in the same store, for isolation checks.</summary>
    public string OtherKey { get; init; } = "two";
    /// <summary>Maximum reset time rounding allowed by a backend. Defaults to one second.</summary>
    public TimeSpan Tolerance { get; init; } = TimeSpan.FromSeconds(1);
}

/// <summary>Framework-neutral rate limit storage contracts.</summary>
/// <example><code>
/// static IReadOnlyList&lt;ContractCase&gt; Suite(
///     Func&lt;CancellationToken, Task&lt;RateLimitFixture&gt;&gt; create) =&gt;
///     RateLimitContracts.Cases(create);
/// </code></example>
public static class RateLimitContracts
{
    /// <summary>Creates the shared rate limit cases. Each requires fresh state.</summary>
    public static IReadOnlyList<ContractCase> Cases(Func<CancellationToken, Task<RateLimitFixture>> create)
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
            Case("[contract:rate-limit-store/increment/opens-window-count-1-ends]",
                "increment: opens a window at count 1 that ends one window from now",
                s=>s.StartAsync()),
            Case("[contract:rate-limit-store/increment/counts-up-within-window-without]",
                "increment: counts up within the window without moving its end",
                s=>s.FixedAsync()),
            Case("[contract:rate-limit-store/increment/opens-fresh-window-once-previous]",
                "increment: opens a fresh window once the previous one has lapsed",
                s=>s.ExpiredAsync()),
            Case("[contract:rate-limit-store/increment/counts-each-key-own]",
                "increment: counts each key on its own",
                s=>s.SeparateAsync(false)),
            Case("[contract:rate-limit-store/increment/gives-every-concurrent-hit-own]",
                "increment: gives every concurrent hit its own count",
                s=>s.RaceAsync()),
            Case("[contract:rate-limit-store/reset/sends-key-back-fresh-window]",
                "reset: sends the key back to a fresh window",
                s=>s.ResetAsync(true)),
            Case("[contract:rate-limit-store/reset/clears-only-key-given]",
                "reset: clears only the key it is given",
                s=>s.SeparateAsync(true)),
            Case("[contract:rate-limit-store/reset/no-op-key-no-counter]",
                "reset: is a no-op for a key with no counter",
                s=>s.ResetAsync(false))
        ]);
    }
    private sealed class Scenario(RateLimitFixture fixture, CancellationToken ct)
    {
        private readonly DateTimeOffset now = DateTimeOffset.FromUnixTimeMilliseconds(fixture.Clock.GetUtcNow().ToUnixTimeMilliseconds());
        private static readonly TimeSpan Window = TimeSpan.FromMinutes(1);
        private Task<RateLimitCounter> HitAsync(DateTimeOffset? at = null, string? key = null) => fixture.Store.IncrementAsync(key ?? fixture.Key, Window, at ?? now, ct);
        private bool Fresh(RateLimitCounter result, DateTimeOffset start) => result.Count == 1 && (result.ResetAt - (start + Window)).Duration() <= fixture.Tolerance;
        internal async Task<bool> StartAsync() => Fresh(await HitAsync().ConfigureAwait(false), now);
        internal async Task<bool> FixedAsync()
        {
            var first = await HitAsync().ConfigureAwait(false);
            var second = await HitAsync(now.AddMilliseconds(10)).ConfigureAwait(false);
            var third = await HitAsync(now.AddMilliseconds(20)).ConfigureAwait(false);
            return second == new RateLimitCounter(2, first.ResetAt) && third == new RateLimitCounter(3, first.ResetAt);
        }
        internal async Task<bool> ExpiredAsync()
        {
            var at = (await HitAsync().ConfigureAwait(false)).ResetAt.AddMilliseconds(1);
            return Fresh(await HitAsync(at).ConfigureAwait(false), at);
        }
        internal async Task<bool> SeparateAsync(bool reset)
        {
            await HitAsync().ConfigureAwait(false);
            if (!reset) await HitAsync().ConfigureAwait(false);
            var other = await HitAsync(key: fixture.OtherKey).ConfigureAwait(false);
            if (reset) await fixture.Store.ResetAsync(fixture.Key, ct).ConfigureAwait(false);
            return other.Count == 1 && (await HitAsync(key: fixture.OtherKey).ConfigureAwait(false)).Count == 2 &&
                (await HitAsync().ConfigureAwait(false)).Count == (reset ? 1 : 3);
        }
        internal async Task<bool> RaceAsync()
        {
            var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var tasks = Enumerable.Range(0, 5).Select(async _ =>
            {
                await start.Task.WaitAsync(ct).ConfigureAwait(false);
                return (await HitAsync().ConfigureAwait(false)).Count;
            }).ToArray();
            start.SetResult();
            var counts = await Task.WhenAll(tasks).ConfigureAwait(false);
            return counts.Order().SequenceEqual([1L, 2, 3, 4, 5]) && (await HitAsync().ConfigureAwait(false)).Count == 6;
        }
        internal async Task<bool> ResetAsync(bool existing)
        {
            if (existing)
            {
                await HitAsync().ConfigureAwait(false);
                await HitAsync().ConfigureAwait(false);
            }
            await fixture.Store.ResetAsync(fixture.Key, ct).ConfigureAwait(false);
            return await StartAsync().ConfigureAwait(false);
        }
    }
}
