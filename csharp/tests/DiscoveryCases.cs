using System.Text.Json;
using Udibo.OAuth2.Testing;
using Udibo.OAuth2.Testing.Contracts;
using Xunit;
using YamlDotNet.RepresentationModel;

namespace Udibo.OAuth2.Tests;

public sealed class DiscoveryCases
{
    public static IEnumerable<TheoryDataRow<ContractCase>> Fixtures()
    {
        foreach (bool shared in new[] { false, true })
        {
            foreach (var test in AuthRequestContracts.Cases(_ =>
            {
                var clock = new ManualClock(DateTimeOffset.FromUnixTimeSeconds(1700000000));
                var store = new MemoryAuthRequestStorage(clock, shared: shared);
                return Task.FromResult(new AuthRequestFixture(new(store), ct => Task.FromResult(new AuthRequestHandle(store.OpenHandle())), clock));
            }, shared)) yield return new TheoryDataRow<ContractCase>(test).WithTestDisplayName(test.Id + (shared ? " shared" : " private"));
        }
        foreach (var single in new[] { false, true }) foreach (var test in OtpContracts.Cases(_ => Task.FromResult(new OtpFixture(new Identity.MemoryOtpStore(single), new ManualClock(DateTimeOffset.UnixEpoch.AddDays(1)))), single)) yield return new TheoryDataRow<ContractCase>(test).WithTestDisplayName(test.Id + (single ? " single" : " multiple"));
        foreach (var test in SessionStoreContracts.Cases((clock, _, _) => Task.FromResult(new SessionStoreFixture(new MemorySessionStore(clock))), locking: true)) yield return new TheoryDataRow<ContractCase>(test).WithTestDisplayName(test.Id + " memory");
        foreach (var test in SessionStoreContracts.Cases((clock, age, _) => { var store = new EncryptedCookieSessionStore(new("test-session-key-material"), clock: clock, maxAge: age); return Task.FromResult(new SessionStoreFixture(store, () => { store.Dispose(); return Task.CompletedTask; })); }, stateless: true, bounded: true)) yield return new TheoryDataRow<ContractCase>(test).WithTestDisplayName(test.Id + " cookie");
        foreach (var test in PasskeyContracts.Credentials(_ => Task.FromResult(new PasskeyFixture<Identity.IPasskeyStore>(new Identity.MemoryPasskeyStore(), TimeProvider.System))).Concat(PasskeyContracts.Challenges(_ => Task.FromResult(new PasskeyFixture<Identity.IPasskeyChallengeStore>(new Identity.MemoryPasskeyChallengeStore(), TimeProvider.System))))) yield return new TheoryDataRow<ContractCase>(test).WithTestDisplayName(test.Id);
        foreach (var test in MfaContracts.Cases(_ => Task.FromResult(new MfaFixture(new Identity.MemoryMfaStore())))) yield return new TheoryDataRow<ContractCase>(test).WithTestDisplayName(test.Id);
        foreach (var test in TokenFlowContracts.Cases(_ => Task.FromResult(new TokenFlowFixture(new Identity.MemoryTokenFlowStore(), new ManualClock(DateTimeOffset.UnixEpoch.AddDays(1)))))) yield return new TheoryDataRow<ContractCase>(test).WithTestDisplayName(test.Id);
        foreach (var test in IdentitySessionContracts.Revocation(AccountSessions.CreateAsync).Concat(IdentitySessionContracts.Listing(AccountSessions.CreateAsync))) yield return new TheoryDataRow<ContractCase>(test).WithTestDisplayName(test.Id);
        foreach (var test in IdentityControl.AccountCases()) yield return new TheoryDataRow<ContractCase>(test).WithTestDisplayName(test.Id);
        foreach (var test in RateLimitContracts.Cases(_ => Task.FromResult(new RateLimitFixture(new Identity.MemoryRateLimitStore(), new ManualClock(DateTimeOffset.UnixEpoch)) { Tolerance = TimeSpan.Zero }))) yield return new TheoryDataRow<ContractCase>(test).WithTestDisplayName(test.Id);
        foreach (var test in LockoutContracts.Cases(_ => { var clock = new ManualClock(DateTimeOffset.UnixEpoch); return Task.FromResult(new LockoutFixture(new Identity.MemoryLockoutStore(clock), clock)); })) yield return new TheoryDataRow<ContractCase>(test).WithTestDisplayName(test.Id);
        foreach (var test in DpopReplayContracts.Cases(_ =>
        {
            var clock = new ManualClock(DateTimeOffset.UnixEpoch);
            return Task.FromResult(new DpopReplayFixture(new MemoryDpopReplayStore(clock), clock));
        })) yield return new TheoryDataRow<ContractCase>(test).WithTestDisplayName(test.Id);
        foreach (var test in AccountCases.Cases()) yield return new TheoryDataRow<ContractCase>(test).WithTestDisplayName(test.Id);
        foreach (var test in DiscoveryCacheContracts.Cases(() => new MemoryDiscoveryCache()))
            yield return new TheoryDataRow<ContractCase>(test).WithTestDisplayName(test.Id);
        foreach (var test in DiscoveryCacheContracts.Cases(() => new IndependentCache(), false))
            yield return new TheoryDataRow<ContractCase>(test).WithTestDisplayName(test.Id + " independent");
    }

    [Theory(DisableDiscoveryEnumeration = true)]
    [MemberData(nameof(Fixtures))]
    public async Task ContractAsync(ContractCase test)
    {
        ArgumentNullException.ThrowIfNull(test);
        Assert.Equal(test.Id, test.ToString());
        if (test.SkipReason is { } reason) Assert.Skip(reason);
        await test.RunAsync(TestContext.Current.CancellationToken);
    }

    [Fact]
    public void Inventory()
    {
        string directory = Path.Combine(AppContext.BaseDirectory, "contracts");
        static YamlNode Read(string file)
        {
            using var reader = File.OpenText(file);
            var data = new YamlStream();
            data.Load(reader);
            return Assert.Single(data.Documents).RootNode;
        }
        var expected = Directory.GetFiles(directory, "*.yaml")
            .SelectMany(file => ((YamlSequenceNode)Read(file)["cases"]).Children)
            .ToDictionary(row => row["id"].ToString(), row => row["rule"].ToString(), StringComparer.Ordinal);
        var ledger = Read(Path.Combine(directory, "untested", "csharp.yaml"));
        var pending = (YamlSequenceNode)ledger["ids"];
        var profiles = ((YamlSequenceNode)ledger["inapplicable"]).Children.ToDictionary(row => row["id"].ToString(), row => row["reason"].ToString(), StringComparer.Ordinal);
        foreach (var item in pending.Children) Assert.True(expected.Remove(item.ToString()), item.ToString());
        var actual = Fixtures().Select(row => row.Data).DistinctBy(test => test.Id);
        foreach (var test in actual)
        {
            Assert.True(expected.Remove(test.Id, out var rule), test.Id);
            Assert.Equal(rule, test.Rule);
            profiles.Remove(test.Id, out var reason);
            Assert.Equal(reason, test.SkipReason);
        }
        Assert.Empty(expected);
        Assert.Empty(profiles);
    }

    private sealed class IndependentCache : IDiscoveryCache
    {
        private readonly System.Collections.Concurrent.ConcurrentDictionary<string, DiscoveryCacheEntry> entries = new();
        public async Task<DiscoveryCacheEntry> ResolveAsync(string issuer, Func<CancellationToken, Task<JsonElement>> loadAsync, CancellationToken cancellationToken = default)
        {
            if (entries.TryGetValue(issuer, out var hit)) return hit;
            var entry = new DiscoveryCacheEntry(await loadAsync(cancellationToken).ConfigureAwait(false), null);
            entries[issuer] = entry;
            return entry;
        }
    }

    [Fact]
    public async Task LeaderCancellationAsync()
    {
        var cache = new MemoryDiscoveryCache();
        using var cts = new CancellationTokenSource();
        var load = new TaskCompletionSource<JsonElement>(TaskCreationOptions.RunContinuationsAsynchronously);
        var leader = cache.ResolveAsync("a", _ => load.Task, cts.Token);
        var follower = cache.ResolveAsync("a/", _ => throw new InvalidOperationException(), TestContext.Current.CancellationToken);
        await cts.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => leader);
        load.SetResult(JsonElement.Parse("{}"));
        var result = await follower.ConfigureAwait(true);
        Assert.Same(result, await cache.ResolveAsync("a", _ => throw new InvalidOperationException(), TestContext.Current.CancellationToken));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cache.ResolveAsync("other", _ => Task.FromCanceled<JsonElement>(cts.Token), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task CapacityAsync()
    {
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var cache = new MemoryDiscoveryCache(clock, TimeSpan.FromSeconds(1), 2);
        int calls = 0;
        Task<DiscoveryCacheEntry> Get(string issuer) => cache.ResolveAsync(issuer, _ =>
        {
            calls++;
            return Task.FromResult(JsonElement.Parse("{}"));
        }, TestContext.Current.CancellationToken);
        await Get("a"); await Get("b"); await Get("a"); await Get("c"); await Get("b");
        Assert.Equal(4, calls);
        clock.Advance(TimeSpan.FromSeconds(1));
        await Get("d"); await Get("b");
        Assert.Equal(6, calls);
        clock.Advance(TimeSpan.FromSeconds(1));
        await Get("b");
        cache.Delete("b/");
        await Get("b");
        cache.Clear();
        await Get("b");
        Assert.Equal(9, calls);
        Assert.Throws<ArgumentOutOfRangeException>(() => new MemoryDiscoveryCache(clock, TimeSpan.Zero));
        Assert.Throws<ArgumentException>(() => cache.Delete("///"));
        await Assert.ThrowsAsync<ArgumentException>(() => cache.ResolveAsync("bad", _ => Task.FromResult(JsonElement.Parse("[]")), TestContext.Current.CancellationToken));
    }
}
