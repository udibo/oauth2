using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class DpopConfiguration
{
    private sealed class PausedStore(ManualClock clock) : IDpopReplayStore
    {
        public async Task<bool> SpendAsync(string key, DateTimeOffset expiresAt, CancellationToken cancellationToken = default)
        {
            await Task.Yield();
            cancellationToken.ThrowIfCancellationRequested();
            clock.Advance(TimeSpan.FromSeconds(121));
            return true;
        }
    }

    [Fact]
    public async Task ProofCanExpireWhileAwaitingCommitAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var replay = new PausedStore(clock);
        var verifier = new DpopVerifier(replay, clock);
        var config = System.Text.Json.JsonElement.Parse(Replay.Load("vectors", "jws.json")).GetProperty("keys").GetProperty("es256-a");
        using var key = DpopKey.ImportPrivate(new(config.GetRawText()), clock);
        var target = new DpopTarget(new HttpMethod("Custom"), new("https://example.org/api")) { Binding = new(key.Thumbprint) };
        using var request = new HttpRequestMessage(target.Method, target.Url);
        await Assert.ThrowsAsync<OAuth2Exception>(() => verifier.VerifyAsync(request, target, cancellationToken: ct));
        request.Headers.TryAddWithoutValidation("DPoP", key.CreateProof(target).Expose());
        var failure = await Assert.ThrowsAsync<OAuth2Exception>(() => verifier.VerifyAsync(request, target, cancellationToken: ct));
        Assert.Equal(ErrorCode.InvalidDPoPProof, failure.Code);
        Assert.Equal(121, clock.GetUtcNow().ToUnixTimeSeconds());
        Assert.Throws<ArgumentException>(() => DpopKey.ImportPrivate(new("{}"), clock));
    }

    private sealed class Nonces : IDpopNoncePolicy
    {
        public Task<bool> RequiredAsync(IClient? client, CancellationToken cancellationToken = default) => Task.FromResult(true);
        public Task<string> IssueAsync(CancellationToken cancellationToken = default) => Task.FromResult("retry");
        public Task<bool> CheckAsync(string nonce, CancellationToken cancellationToken = default) => Task.FromResult(nonce == "retry");
    }

    [Fact]
    public async Task PlatformKeyAndHttpHeadersAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        using var key = DpopKey.Generate(clock);
        Assert.False(key.PublicJwk.TryGetProperty("d", out _));
        var target = new DpopTarget(HttpMethod.Get, new("https://example.org:443/api?x=1")) { AccessToken = new("access") };
        using var request = new HttpRequestMessage(HttpMethod.Get, target.Url);
        var verifier = new DpopVerifier(new MemoryDpopReplayStore(clock), clock, new Nonces());
        Assert.Null(await verifier.VerifyAsync(request, target, cancellationToken: ct));
        void Replace(string value)
        {
            request.Headers.Remove("DPoP");
            Assert.True(request.Headers.TryAddWithoutValidation("DPoP", value));
        }
        Replace(key.CreateProof(target).Expose());
        var challenge = await Assert.ThrowsAsync<OAuth2Exception>(() => verifier.VerifyAsync(request, target, cancellationToken: ct));
        Assert.Equal(ErrorCode.UseDPoPNonce, challenge.Code);
        using var response = challenge.ToOAuth2Response();
        var nonce = Assert.Single(response.Headers.GetValues("DPoP-Nonce"));
        var signed = key.CreateProof(target, nonce);
        Replace(signed.Expose());
        var verified = await verifier.VerifyAsync(request, target, cancellationToken: ct);
        Assert.NotNull(verified);
        Assert.Equal(key.Thumbprint, verified.Thumbprint);
        Assert.Equal(verified.Thumbprint, Jwk.Thumbprint(verified.PublicJwk));
        Assert.Equal(ErrorCode.InvalidDPoPProof, (await Assert.ThrowsAsync<OAuth2Exception>(() => verifier.VerifyAsync(request, target, cancellationToken: ct))).Code);
        request.Headers.TryAddWithoutValidation("DPoP", signed.Expose());
        await Assert.ThrowsAsync<OAuth2Exception>(() => verifier.VerifyAsync(request, target, cancellationToken: ct));
        foreach (string invalid in new[] { "a.bc.de", "e30.e30.AA", "_w.e30.AA", new string('x', 8193), signed.Expose() + "=" })
        {
            Replace(invalid);
            await Assert.ThrowsAsync<OAuth2Exception>(() => verifier.VerifyAsync(request, target, cancellationToken: ct));
        }
        Replace(key.CreateProof(target, nonce).Expose());
        clock.Advance(TimeSpan.FromMinutes(2));
        await Assert.ThrowsAsync<OAuth2Exception>(() => verifier.VerifyAsync(request, target, cancellationToken: ct));
    }

    [Fact]
    public async Task FullStoreRetainsLiveProofsAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var store = new MemoryDpopReplayStore(clock, 1);
        var until = clock.GetUtcNow().AddSeconds(2);
        Assert.True(await store.SpendAsync("a", until, ct));
        Assert.False(await store.SpendAsync("b", until, ct));
        Assert.False(await store.SpendAsync("a", until, ct));
        clock.Advance(TimeSpan.FromSeconds(2));
        Assert.True(await store.SpendAsync("b", until.AddSeconds(1), ct));
        Assert.Throws<ArgumentOutOfRangeException>(() => new MemoryDpopReplayStore(maxEntries: 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => new DpopVerifier(store, maxAge: TimeSpan.FromSeconds(-1)));
        Assert.Throws<ArgumentOutOfRangeException>(() => new DpopVerifier(store, maxFuture: TimeSpan.FromSeconds(-1)));
        Assert.Throws<ArgumentException>(() => new DpopTarget(HttpMethod.Get, new("file:///api")));
        Assert.Throws<ArgumentException>(() => new DpopTarget(HttpMethod.Get, new("https://example.org")) { AccessToken = new("") });
    }
}
