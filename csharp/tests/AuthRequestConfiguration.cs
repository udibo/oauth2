using System.Text.Json;
using System.Text.Json.Nodes;
using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class AuthRequestConfiguration
{
    [Fact]
    public async Task CustomLifetimeSurvivesIndependentHandles()
    {
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var lifetime = TimeSpan.FromMinutes(14);
        var store = new MemoryAuthRequestStorage(clock, lifetime: lifetime);
        var start = new AuthRequestRecord(Pkce.GenerateVerifier(), clock.GetUtcNow());
        await store.SetAsync("state", start, ct);
        clock.Advance(TimeSpan.FromMinutes(12));
        Assert.False(start.IsLive(clock));
        Assert.True(start.IsLive(clock, lifetime));
        Assert.NotNull(await store.OpenHandle().GetAsync("state", ct));
        clock.Advance(TimeSpan.FromMinutes(2));
        Assert.Null(await store.TakeAsync("state", ct));
        Assert.True(start.IsLive(clock, Timeout.InfiniteTimeSpan));
        Assert.Throws<ArgumentOutOfRangeException>(() => new MemoryAuthRequestStorage(lifetime: TimeSpan.Zero));
        Assert.Throws<ArgumentOutOfRangeException>(() => new DirectClient(new()
        {
            ClientId = "rp",
            Issuer = new("https://issuer.example"),
            AuthRequestLifetime = TimeSpan.Zero
        }));
    }

    [Fact]
    public void PersistenceIsExplicitAndCaseSensitive()
    {
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var request = new AuthRequestRecord(new("verifier"), clock.GetUtcNow())
        {
            ReplacesSession = new("session"),
            MaxAge = Presence<long>.Null,
            Scope = Scope.Parse("openid profile"),
            ReturnTo = "/",
            ScopeForwarded = false
        };
        var stored = request.ToStored();
        Assert.DoesNotContain("verifier", stored.ToString()!, StringComparison.Ordinal);
        Assert.Equal("{}", JsonSerializer.Serialize(stored));
        var wire = stored.ExposeJson();
        var decoded = StoredAuthRequestRecord.FromJson(JsonNode.Parse(wire.ToJsonString())!.AsObject()).Restore();
        Assert.True(decoded.CodeVerifier.Matches(request.CodeVerifier));
        Assert.True(decoded.ReplacesSession!.Matches(request.ReplacesSession!));
        Assert.Equal(Presence<long>.Null, decoded.MaxAge);
        Assert.False(decoded.ScopeForwarded);
        Assert.Equal(request.Scope, decoded.Scope);
        Assert.Equal(request.ReturnTo, decoded.ReturnTo);
        wire.Remove("maxAge");
        foreach (var name in new[] { "returnTo", "scope", "scopeForwarded", "replacesSession" }) wire[name] = null;
        var optional = StoredAuthRequestRecord.FromJson(wire).Restore();
        Assert.Null(optional.Scope);
        Assert.Null(optional.ReturnTo);
        Assert.Null(optional.ScopeForwarded);
        Assert.Null(optional.ReplacesSession);
        Assert.False(StoredAuthRequestRecord.FromJson(wire).Restore().MaxAge.IsPresent);
        wire["maxAge"] = 0;
        Assert.Equal(0, StoredAuthRequestRecord.FromJson(wire).Restore().MaxAge.Value);
        wire["maxAge"] = -1;
        Assert.Throws<ArgumentOutOfRangeException>(() => StoredAuthRequestRecord.FromJson(wire));
        wire["maxAge"] = 9007199254740992L;
        Assert.Throws<ArgumentOutOfRangeException>(() => StoredAuthRequestRecord.FromJson(wire));
        wire["maxAge"] = "1";
        Assert.Throws<JsonException>(() => StoredAuthRequestRecord.FromJson(wire));
        Assert.Throws<JsonException>(() => StoredAuthRequestRecord.FromJson(new(new JsonNodeOptions { PropertyNameCaseInsensitive = true })));
        Assert.Throws<ArgumentException>(() => new AuthRequestRecord(new(""), clock.GetUtcNow()));
        Assert.Throws<ArgumentException>(() => new AuthRequestRecord(new("a"), clock.GetUtcNow()) { ReplacesSession = new("") });
        clock.Advance(AuthRequestRecord.Lifetime);
        Assert.False(decoded.IsLive(clock));
    }

    [Fact]
    public async Task ClockAndCapacityAreScopedToTheClientAsync()
    {
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var ct = TestContext.Current.CancellationToken;
        Assert.Throws<ArgumentOutOfRangeException>(() => new MemoryAuthRequestStorage(maxEntries: 0));
        var store = new MemoryAuthRequestStorage(clock, 2, true);
        var other = store.OpenHandle();
        var record = new AuthRequestRecord(new("v"), clock.GetUtcNow());
        await store.SetAsync("one", record, ct);
        await store.SetAsync("two", record, ct);
        await store.SetAsync("one", record, ct);
        await store.SetAsync("three", record, ct);
        Assert.Null(await other.GetAsync("two", ct));
        await other.ClearAsync(ct);
        Assert.Same(record, await store.GetAsync("one", ct));
        await Assert.ThrowsAsync<OperationCanceledException>(() => other.TakeAsync("one", new(true)));
        Assert.Same(record, await other.TakeAsync("one", ct));
        await store.DeleteAsync("three", ct);
        var separate = new MemoryAuthRequestStorage(clock);
        await separate.SetAsync("one", record, ct);
        await separate.ClearAsync(ct);
        Assert.Null(await separate.GetAsync("one", ct));
        await store.SetAsync("expiring", record, ct);
        clock.Advance(AuthRequestRecord.Lifetime);
        await store.ClearAsync(ct);
        await store.SetAsync("expired", record, ct);
        Assert.Null(await store.GetAsync("expired", ct));
        await Assert.ThrowsAsync<ArgumentException>(() => store.SetAsync(Secret.Placeholder, record, ct));
    }
}
