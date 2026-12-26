using System.Text.Json;
using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class ClientSessions
{
    private sealed class PausedCache : IDiscoveryCache
    {
        internal int Calls { get; private set; }
        internal TaskCompletionSource<DiscoveryCacheEntry> Next { get; set; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public Task<DiscoveryCacheEntry> ResolveAsync(string issuer, Func<CancellationToken, Task<JsonElement>> loadAsync,
            CancellationToken cancellationToken = default)
        {
            ++Calls;
            return Next.Task.WaitAsync(cancellationToken);
        }
    }

    [Fact]
    public async Task DisposalRemovesOnlyItsOwnRegistration()
    {
        var ct = TestContext.Current.CancellationToken;
        var client = new DirectClient(new()
        {
            Issuer = new("https://issuer.example"),
            ClientId = "app",
            Endpoints = new() { Token = new("https://issuer.example/token") }
        });
        var events = new List<string>();
        EventHandler<ClientEventArgs> listener = (_, _) => events.Add("scoped");
        Assert.Throws<ArgumentNullException>(() => client.Subscribe(null!));
        using var first = client.Subscribe(listener);
        client.SessionChanged += (_, _) => events.Add("event");
        using var second = client.Subscribe(listener);
        await client.LogoutAsync(cancellationToken: ct);
        Assert.Equal(["scoped", "event", "scoped"], events);
        events.Clear();
        first.Dispose();
        first.Dispose();
        await client.LogoutAsync(cancellationToken: ct);
        Assert.Equal(["event", "scoped"], events);
        events.Clear();
        second.Dispose();
        await client.LogoutAsync(cancellationToken: ct);
        Assert.Equal(["event"], events);
    }

    [Fact]
    public async Task ClientSharesCustomCacheLoadsAndRetainsLastGoodSnapshot()
    {
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var cache = new PausedCache();
        var issuer = new Uri("https://issuer.example");
        var client = new DirectClient(new() { Issuer = issuer, ClientId = "app", Clock = clock, DiscoveryCache = cache });
        using var cancel = new CancellationTokenSource();
        var first = client.DiscoverAsync(cancel.Token);
        var second = client.DiscoverAsync(ct);
        await cancel.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first);
        cache.Next.SetResult(new(JsonElement.Parse("""{"issuer":"https://issuer.example","authorization_endpoint":"https://issuer.example/start"}"""),
            clock.GetUtcNow().AddSeconds(1)));
        var document = await second.ConfigureAwait(true);
        Assert.Equal(document, await client.DiscoverAsync(ct));
        Assert.Equal(1, cache.Calls);
        clock.Advance(TimeSpan.FromSeconds(1));
        cache.Next = new(TaskCreationOptions.RunContinuationsAsynchronously);
        var left = client.DiscoverAsync(ct);
        var right = client.DiscoverAsync(ct);
        var failure = new IOException();
        cache.Next.SetException(failure);
        Assert.Same(failure, await Assert.ThrowsAsync<IOException>(() => left));
        Assert.Same(failure, await Assert.ThrowsAsync<IOException>(() => right));
        Assert.Equal(2, cache.Calls);
        Assert.Equal(document, client.Metadata);
        cache.Next = new(TaskCreationOptions.RunContinuationsAsynchronously);
        cache.Next.SetCanceled(ct);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.DiscoverAsync(ct));
        var explicitClient = new DirectClient(new() { Issuer = issuer, ClientId = "app", Endpoints = new() { Token = new(issuer, "/token") } });
        await Assert.ThrowsAsync<InvalidOperationException>(() => explicitClient.DiscoverAsync(ct));
        Assert.Throws<FormatException>(() => DirectClient.DecodeUnverifiedIdToken(new("invalid")));
        Assert.Throws<FormatException>(() => DirectClient.DecodeUnverifiedIdToken(new("e30.W10.c2ln")));
        Assert.Throws<FormatException>(() => DirectClient.DecodeUnverifiedIdToken(new("e30.eA.c2ln")));
    }

    [Fact]
    public async Task DiscoverySnapshotRetainsMetadataAcrossCancellation()
    {
        var ct = TestContext.Current.CancellationToken;
        using var tenant = new FakeTenant();
        using var http = tenant.CreateHttpClient();
        var callback = new Uri("https://app.example/callback");
        var app = tenant.AddClient(callback, confidential: false);
        tenant.SignInAs(tenant.AddUser([]));
        var client = new DirectClient(new()
        {
            Issuer = tenant.Issuer,
            ClientId = app.Id,
            RedirectUri = callback,
            Scope = Scope.Parse("openid"),
            TrustedHttpClient = http
        });
        Assert.Equal(app.Id, client.ClientId);
        Assert.Equal(callback, client.RedirectUri);
        Assert.False(client.UsesDpop);
        Assert.Null(client.Metadata);
        Assert.Null(client.AuthorizationEndpoint);
        Assert.Null(client.EndSessionEndpoint);
        var document = await client.DiscoverAsync(ct);
        Assert.Equal(document.GetProperty("authorization_endpoint").GetString(), client.AuthorizationEndpoint?.OriginalString);
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.DiscoverAsync(cancelled.Token));
        Assert.Equal(document, client.Metadata);
        var login = await client.LoginAsync(cancellationToken: ct);
        using var browser = await http.GetAsync(login.Url, ct);
        var result = await client.HandleAuthorizationCallbackAsync(browser.Headers.Location!, ct);
        var id = Assert.IsType<Secret>(result.Tokens.IdToken);
        Assert.Equal(app.Id, DirectClient.DecodeUnverifiedIdToken(id).GetProperty("aud").GetString());
    }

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
