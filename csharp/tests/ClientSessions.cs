using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class ClientSessions
{
    [Fact]
    public async Task SessionDisplayAndHeaderLifetimes()
    {
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        using var key = DpopKey.Generate(clock);
        var storage = new MemoryTokenStorage();
        var refresh = new MemoryRefreshTokenStorage();
        var client = new DirectClient(new()
        {
            Issuer = new("https://issuer.example"),
            ClientId = "app",
            TokenStorage = storage,
            RefreshTokenStorage = refresh,
            Clock = clock,
            ProofKey = key
        });
        var events = new List<ClientEventArgs>();
        client.SessionChanged += (_, evt) => events.Add(evt);
        Assert.False((await client.GetSessionAsync(ct)).IsAuthenticated);
        Assert.Null(await client.GetUserAsync(ct));
        Assert.False((await client.RenewSessionAsync(ct)).IsAuthenticated);
        Assert.Empty(events);
        await refresh.SetAsync(new("refresh"), ct);
        var renewable = await client.GetSessionAsync(ct);
        Assert.True(renewable.IsAuthenticated);
        Assert.Null(renewable.User);
        Assert.Equal(0, renewable.SessionExpiresIn);
        await refresh.ClearAsync(ct);
        var token = new Secret("access");
        var api = new Uri("https://api.example/items");
        await storage.SetAsync(new(token, TokenScheme.Bearer), ct);
        var headers = await client.GetAuthorizationHeadersAsync(HttpMethod.Get, api, ct);
        Assert.True(headers.Authorization.MatchesPresented("Bearer access"));
        Assert.Null(headers.DPoP);
        Assert.Null((await client.GetSessionAsync(ct)).SessionExpiresIn);
        await storage.SetAsync(new(token, TokenScheme.DPoP) { AccessTokenExpiresAt = clock.GetUtcNow().AddMinutes(1) }, ct);
        Assert.Equal(60, (await client.GetSessionAsync(ct)).SessionExpiresIn);
        Assert.True(token.Matches(await client.GetAccessTokenAsync(ct)));
        var first = await client.GetAuthorizationHeadersAsync(HttpMethod.Get, api, ct);
        var second = await client.GetAuthorizationHeadersAsync(HttpMethod.Get, api, ct);
        Assert.NotNull(first.DPoP);
        Assert.NotNull(second.DPoP);
        Assert.False(first.DPoP.Matches(second.DPoP));
        Assert.True(first.Authorization.MatchesPresented("DPoP access"));
        clock.Advance(TimeSpan.FromSeconds(30));
        await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => client.GetAccessTokenAsync(ct));
        clock.Advance(TimeSpan.FromSeconds(30));
        Assert.False((await client.GetSessionAsync(ct)).IsAuthenticated);
        events.Clear();
        await storage.SetAsync(new(token, TokenScheme.Bearer) { IdToken = new("malformed") }, ct);
        Assert.False((await client.GetSessionAsync(ct)).IsAuthenticated);
        Assert.IsType<ClientEventArgs.Failed>(Assert.Single(events));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.RenewSessionAsync(new(true)));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.GetSessionAsync(new(true)));
        await Assert.ThrowsAsync<ArgumentException>(() => client.GetAuthorizationHeadersAsync(HttpMethod.Post, new("http://example.com"), ct));
    }
}
