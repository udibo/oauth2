using System.Text.Json;
using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class IssuerKeyCacheCases
{
    private sealed class Handler : HttpMessageHandler
    {
        internal TaskCompletionSource Ready { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal int Calls;
        internal string Document = """{"keys":[{"kty":"EC","crv":"P-256","kid":"first","alg":"ES256"}]}""";
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref Calls);
            await Ready.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            return new() { Content = new StringContent(Document) };
        }
    }

    [Fact]
    public async Task VerifyProviderSessionAndClearLocalStorage()
    {
        var ct = TestContext.Current.CancellationToken;
        using var handler = new Handler();
        using var http = new HttpClient(handler, false);
        var key = SigningKey.Generate();
        handler.Document = "{\"keys\":[" + key.PublicJwk.GetRawText() + "]}";
        handler.Ready.SetResult();
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var tokens = new MemoryTokenStorage();
        var refresh = new MemoryRefreshTokenStorage();
        await tokens.SetAsync(new(new("access"), TokenScheme.Bearer) { IdToken = new("signed") }, ct);
        await refresh.SetAsync(new("refresh"), ct);
        var issuer = new Uri("https://issuer.example");
        var client = new DirectClient(new()
        {
            Issuer = issuer,
            ClientId = "rp",
            TrustedHttpClient = http,
            Clock = clock,
            TokenStorage = tokens,
            RefreshTokenStorage = refresh,
            Endpoints = new() { Jwks = new(issuer, "/keys"), EndSession = new(issuer, "/end?existing=1&id_token_hint=old") }
        });
        var claims = System.Text.Json.Nodes.JsonNode.Parse("""{"iss":"https://issuer.example","aud":"rp","iat":0,"exp":600,"sid":"session","jti":"unique","events":{"http://schemas.openid.net/event/backchannel-logout":{}}}""")!.AsObject();
        var jwt = key.Sign(claims, "logout+jwt");
        var result = await client.VerifyLogoutTokenAsync(jwt, ct);
        Assert.Null(result.Subject);
        Assert.Equal("session", result.SessionId?.Expose());
        Assert.Equal("unique", result.TokenId);
        Assert.Equal(600 + ProtocolDefaults.IdTokenClockTolerance, result.ExpiresAt.ToUnixTimeSeconds());
        claims["nonce"] = "unexpected";
        await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => client.VerifyLogoutTokenAsync(key.Sign(claims, "JWT"), ct));
        var redirect = await client.LogoutAsync(new Uri("https://rp.example/done"), ct);
        Assert.NotNull(redirect);
        Assert.Contains("existing=1&id_token_hint=signed&post_logout_redirect_uri=", redirect.Expose(), StringComparison.Ordinal);
        Assert.Null(await refresh.GetAsync(ct));
        Assert.Null(await tokens.GetAsync(ct));
    }

    [Fact]
    public async Task CancellationRotationAndFailureBackoffAsync()
    {
        using var handler = new Handler();
        using var client = new HttpClient(handler, false);
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var cache = new IssuerKeyCache(new(client, clock, null), new Uri("https://issuer.example/keys"), clock);
        var first = JsonElement.Parse("""{"kid":"first","alg":"ES256"}""");
        var next = JsonElement.Parse("""{"kid":"next","alg":"ES256"}""");
        var token = TestContext.Current.CancellationToken;
        using var cancelled = CancellationTokenSource.CreateLinkedTokenSource(token);
        var wait = cache.GetAsync(first, cancelled.Token);
        var shared = cache.GetAsync(first, token);
        await cancelled.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => wait);
        handler.Ready.SetResult();
        var keys = await shared.ConfigureAwait(true);
        Assert.Equal(keys, await cache.GetAsync(next, token));
        Assert.Equal(1, handler.Calls);
        clock.Advance(TimeSpan.FromSeconds(30));
        Assert.Equal(keys, await cache.GetAsync(first, token));
        handler.Document = "{}";
        await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => cache.GetAsync(next, token));
        Assert.Equal(keys, await cache.GetAsync(first, token));
        Assert.Equal(2, handler.Calls);
        clock.Advance(TimeSpan.FromHours(1));
        for (var i = 0; i < 2; i++) await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => cache.GetAsync(first, token));
        Assert.Equal(3, handler.Calls);
        clock.Advance(TimeSpan.FromSeconds(30));
        handler.Document = """{"keys":[{"kid":"next"}]}""";
        Assert.Equal("next", (await cache.GetAsync(next, token))[0].GetProperty("kid").GetString());
        Assert.Equal(4, handler.Calls);
    }
}
