namespace Udibo.OAuth2.Testing.Contracts;

/// <summary>Fresh proof replay storage.</summary>
/// <param name="Store">Store under test.</param>
/// <param name="Clock">Time source used by the store.</param>
/// <param name="Cleanup">Optional asynchronous fixture teardown.</param>
/// <example><code>
/// static IEnumerable&lt;ContractCase&gt; Rows(
///     Func&lt;CancellationToken, Task&lt;DpopReplayFixture&gt;&gt; create) =&gt;
///     DpopReplayContracts.Cases(create);
/// </code></example>
public sealed record DpopReplayFixture(IDpopReplayStore Store, TimeProvider Clock, Func<Task>? Cleanup = null);

/// <summary>Framework-neutral replay contracts for proof identifiers scoped to signing keys.</summary>
/// <example><code>
/// static IReadOnlyList&lt;ContractCase&gt; Suite(
///     Func&lt;CancellationToken, Task&lt;DpopReplayFixture&gt;&gt; create) =&gt;
///     DpopReplayContracts.Cases(create);
/// </code></example>
public static class DpopReplayContracts
{
    /// <summary>Creates the shared DPoP replay cases. Each requires fresh state.</summary>
    public static IReadOnlyList<ContractCase> Cases(Func<CancellationToken, Task<DpopReplayFixture>> create)
    {
        ArgumentNullException.ThrowIfNull(create);
        ContractCase Case(string tag, string rule, Func<Scenario, Task<bool>> test) =>
            ContractCase.For(tag, rule, create, f => f.Cleanup, (f, ct) => test(new(f, ct)));
        return Array.AsReadOnly<ContractCase>([
            Case("[contract:dpop-replay-store/spends-key-once]",
                "Spends a key once",
                s=>s.OnceAsync()),
            Case("[contract:dpop-replay-store/spends-distinct-keys-independently]",
                "Spends distinct keys independently",
                s=>s.DistinctAsync()),
            Case("[contract:dpop-replay-store/lets-exactly-concurrent-spends-key]",
                "Lets exactly one of concurrent spends of one key succeed",
                s=>s.RaceAsync()),
            Case("[contract:dpop-replay-store/spends-key-again-once-record]",
                "Spends a key again once its record has expired",
                s=>s.ExpiredAsync())
        ]);
    }
    private sealed class Scenario(DpopReplayFixture fixture, CancellationToken ct)
    {
        private Task<bool> SpendAsync(string key) => fixture.Store.SpendAsync(key, fixture.Clock.GetUtcNow().AddMinutes(1), ct);
        internal async Task<bool> OnceAsync() => await SpendAsync("jkt:jti-1").ConfigureAwait(false) && !await SpendAsync("jkt:jti-1").ConfigureAwait(false);
        internal async Task<bool> DistinctAsync() => await SpendAsync("jkt:jti-1").ConfigureAwait(false) && await SpendAsync("jkt:jti-2").ConfigureAwait(false) && await SpendAsync("other:jti-1").ConfigureAwait(false);
        internal async Task<bool> RaceAsync() =>
            (await ContractCase.RaceAsync(16, _ => SpendAsync("jkt:race"), ct).ConfigureAwait(false)).Count(won => won) == 1;
        internal async Task<bool> ExpiredAsync() => await fixture.Store.SpendAsync("jkt:expired", fixture.Clock.GetUtcNow().AddSeconds(-1), ct).ConfigureAwait(false) && await SpendAsync("jkt:expired").ConfigureAwait(false);
    }
}
