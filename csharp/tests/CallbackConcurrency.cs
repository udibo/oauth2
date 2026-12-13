using System.Text.Json;
using System.Text.Json.Nodes;
using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class CallbackConcurrency
{
    private sealed class Provider : HttpMessageHandler
    {
        internal readonly TaskCompletionSource Ready = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal int Requests;
        internal bool Refuse;
        internal string? Identity;
        internal string? Keys;
        internal string? Metadata;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.Method == HttpMethod.Get) return new() { Content = new StringContent(request.RequestUri!.AbsolutePath == "/keys" ? Keys! : Metadata!) };
            Interlocked.Increment(ref Requests);
            await Ready.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            if (Refuse && Requests == 1) return new(System.Net.HttpStatusCode.BadRequest) { Content = new StringContent("""{"error":"invalid_grant"}""") };
            var body = new JsonObject { ["access_token"] = "at", ["refresh_token"] = "rt", ["token_type"] = "Bearer" };
            if (Identity != null) body["id_token"] = Identity;
            return new() { Content = new StringContent(body.ToJsonString()) };
        }
    }
    private static readonly Uri Callback = new("https://rp.example/callback");
    private static DirectClient Create(HttpClient http, ITokenStorage tokens, IRefreshTokenStorage refresh, bool discover = false, IAuthRequestStorage? pending = null, Uri? redirect = null) => new(new()
    {
        Issuer = new("https://issuer.example"),
        ClientId = "client",
        RedirectUri = redirect ?? Callback,
        AuthRequestStorage = pending,
        TrustedHttpClient = http,
        TokenStorage = tokens,
        RefreshTokenStorage = refresh,
        Clock = new ManualClock(DateTimeOffset.UnixEpoch),
        Endpoints = discover ? null : new() { Authorization = new("https://issuer.example/auth"), Token = new("https://issuer.example/token"), Jwks = new("https://issuer.example/keys") }
    });

    [Fact]
    public async Task CancellingOneCallbackWaitDoesNotConsumeAnotherAsync()
    {
        using var handler = new Provider();
        using var http = new HttpClient(handler, false);
        var tokens = new MemoryTokenStorage();
        var refresh = new MemoryRefreshTokenStorage();
        var client = Create(http, tokens, refresh);
        var ct = TestContext.Current.CancellationToken;
        var login = await client.LoginAsync(new() { ReturnTo = "//foreign.example" }, ct);
        Uri Response(string query) => new(Callback, "?code=code&state=" + login.State + query);
        foreach (var query in new[] { "&iss=wrong", "&state=again", "&code=again", "&error=invalid_request" })
            await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => client.HandleAuthorizationCallbackAsync(Response(query), ct));
        Assert.Equal(0, handler.Requests);
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var first = client.HandleAuthorizationCallbackAsync(Response(""), cancellation.Token);
        var second = client.HandleAuthorizationCallbackAsync(Response(""), ct);
        await cancellation.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first);
        handler.Ready.SetResult();
        var result = await second.ConfigureAwait(true);
        Assert.Equal("/", result.ReturnTo);
        Assert.Same(result.Tokens, await tokens.GetAsync(ct));
        Assert.Equal("rt", (await refresh.GetAsync(ct))?.Expose());
        await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => client.HandleAuthorizationCallbackAsync(Response(""), ct));
        Assert.Equal(1, handler.Requests);
    }

    [Fact]
    public async Task DiscoveredKeyAndPendingStateAcrossAsyncBoundariesAsync()
    {
        var key = JsonElement.Parse(Replay.Load("vectors", "jws.json")).GetProperty("keys").GetProperty("es256-a");
        using var signer = JwsKey.ImportPrivate(new(key.GetRawText()));
        var publicKey = JsonNode.Parse(key.GetRawText())!.AsObject();
        publicKey.Remove("d");
        using var handler = new Provider
        {
            Keys = "{\"keys\":[" + publicKey.ToJsonString() + "]}",
            Metadata = """{"issuer":"https://issuer.example","authorization_endpoint":"https://issuer.example/auth","token_endpoint":"https://issuer.example/token","jwks_uri":"https://issuer.example/keys","id_token_signing_alg_values_supported":["ES256"],"authorization_response_iss_parameter_supported":true}"""
        };
        handler.Ready.SetResult();
        using var http = new HttpClient(handler, false);
        var tokens = new MemoryTokenStorage();
        var client = Create(http, tokens, new MemoryRefreshTokenStorage(), true);
        var ct = TestContext.Current.CancellationToken;
        foreach (var age in new int?[] { null, -661, 0 })
        {
            var login = await client.LoginAsync(new() { Scope = Scope.Parse("openid"), ExtraParameters = new Dictionary<string, string> { { "max_age", "0" } } }, ct);
            var callback = new Uri(Callback, "?iss=https://issuer.example&code=code&state=" + login.State);
            var claims = JsonNode.Parse("""{"iss":"https://issuer.example","sub":"subject","aud":"client","iat":0,"exp":120}""")!.AsObject();
            if (age.HasValue) claims["auth_time"] = age.Value;
            handler.Identity = signer.Sign(JsonElement.Parse("""{"alg":"ES256"}"""), JsonElement.Parse(claims.ToJsonString())).Expose();
            if (age == 0)
            {
                var result = await client.HandleAuthorizationCallbackAsync(callback, ct);
                Assert.Equal(handler.Identity, result.Tokens.IdToken?.Expose());
            }
            else
            {
                var refusal = await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => client.HandleAuthorizationCallbackAsync(callback, ct));
                Assert.True(refusal.RequiresFreshLogin);
                Assert.Null(await tokens.GetAsync(ct));
            }
        }
    }

    private sealed class FailedRefresh : IRefreshTokenStorage
    {
        internal int Clears;
        public Task ClearAsync(CancellationToken cancellationToken = default) { Clears++; return Task.CompletedTask; }
        public Task<Secret?> GetAsync(CancellationToken cancellationToken = default) => Task.FromResult<Secret?>(null);
        public Task SetAsync(Secret value, CancellationToken cancellationToken = default) => throw new IOException("write refused");
    }

    [Fact]
    public async Task FailedSecondWriteAndFixedQueryAsync()
    {
        using var handler = new Provider();
        using var http = new HttpClient(handler, false);
        handler.Ready.SetResult();
        var storage = new MemoryTokenStorage();
        var failed = new FailedRefresh();
        var client = Create(http, storage, failed, redirect: new(Callback, "?lang=en"));
        var ct = TestContext.Current.CancellationToken;
        var login = await client.LoginAsync(cancellationToken: ct);
        Uri Response(string prefix) => new(Callback, "?" + prefix + "code=one&state=" + login.State);
        foreach (var query in new[] { "", "lang=fr&", "lang=en&lang=en&" })
            await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => client.HandleAuthorizationCallbackAsync(Response(query), ct));
        await Assert.ThrowsAsync<IOException>(() => client.HandleAuthorizationCallbackAsync(Response("lang=en&"), ct));
        Assert.Null(await storage.GetAsync(ct));
        Assert.Equal(2, failed.Clears);
        Assert.Equal("/", RedirectUris.SafeReturnTo("/a/..//other.example"));
        Assert.Equal("/home", RedirectUris.SafeReturnTo("/home"));
        Assert.Equal("/authorize?state=x", RedirectUris.LoginContinuation("/authorize?state=x", new Uri("/authorize", UriKind.Relative)));
        Assert.Equal("/auth/login?return_to=%2Fe%20!()*", RedirectUris.LoginContinuation("/e !()*", new Uri("https://app.example/authorize")));
        Assert.Throws<ArgumentOutOfRangeException>(() => RedirectUris.SafeReturnTo(null, maxLength: -1));
    }

    private sealed class DelayedTake : IAuthRequestStorage
    {
        private readonly MemoryAuthRequestStorage inner = new(new ManualClock(DateTimeOffset.UnixEpoch));
        internal readonly TaskCompletionSource Resume = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int count;
        public async Task<AuthRequestRecord?> TakeAsync(string state, CancellationToken cancellationToken = default)
        {
            if (Interlocked.Increment(ref count) == 1) await Resume.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            return await inner.TakeAsync(state, cancellationToken).ConfigureAwait(false);
        }
        public Task SetAsync(string state, AuthRequestRecord value, CancellationToken cancellationToken = default) => inner.SetAsync(state, value, cancellationToken);
        public Task<AuthRequestRecord?> GetAsync(string state, CancellationToken cancellationToken = default) => inner.GetAsync(state, cancellationToken);
        public Task ClearAsync(CancellationToken cancellationToken = default) => inner.ClearAsync(cancellationToken);
        public Task DeleteAsync(string state, CancellationToken cancellationToken = default) => inner.DeleteAsync(state, cancellationToken);
    }

    [Fact]
    public async Task OlderReadCannotSupersedeNewSessionAsync()
    {
        using var handler = new Provider();
        using var http = new HttpClient(handler, false);
        handler.Ready.SetResult();
        var storage = new MemoryTokenStorage();
        var delayed = new DelayedTake();
        var client = Create(http, storage, new MemoryRefreshTokenStorage(), pending: delayed);
        var ct = TestContext.Current.CancellationToken;
        async Task<AuthorizationCallbackResult> SignInAsync()
        {
            var login = await client.LoginAsync(cancellationToken: ct).ConfigureAwait(true);
            return await client.HandleAuthorizationCallbackAsync(new(Callback, "?code=c&state=" + login.State), ct).ConfigureAwait(true);
        }
        var first = SignInAsync();
        var second = await SignInAsync();
        delayed.Resume.SetResult();
        await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => first);
        Assert.Same(second.Tokens, await storage.GetAsync(ct));
        Assert.Equal(1, handler.Requests);
    }
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task InvalidCallbackCannotForkRefreshAsync(bool refused)
    {
        using var handler = new Provider { Refuse = refused };
        using var http = new HttpClient(handler, false);
        var storage = new MemoryTokenStorage();
        var refresh = new MemoryRefreshTokenStorage();
        var ct = TestContext.Current.CancellationToken;
        await refresh.SetAsync(new("old"), ct);
        await storage.SetAsync(new(new("access"), TokenScheme.Bearer), ct);
        var client = Create(http, storage, refresh);
        using var cancelled = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var notifications = new List<ClientEventArgs>();
        client.SessionChanged += static (_, _) => throw new InvalidOperationException();
        client.SessionChanged += (_, e) => notifications.Add(e);
        var first = client.RefreshAsync(cancellationToken: cancelled.Token);
        await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => client.HandleAuthorizationCallbackAsync(new(Callback, "?code=c&state=missing"), ct));
        var second = client.RefreshAsync(cancellationToken: ct);
        await Assert.ThrowsAsync<InvalidOperationException>(() => client.RefreshAsync(Scope.Parse("a"), ct));
        await cancelled.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first);
        handler.Ready.SetResult();
        if (refused)
        {
            await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => second);
            Assert.Null(await storage.GetAsync(ct));
            Assert.True(await refresh.GetAsync(ct) is null);
        }
        else Assert.Equal("at", (await second.ConfigureAwait(true)).AccessToken.Expose());
        Assert.Single(notifications);
        if (refused) Assert.Equal(LogoutReason.InvalidGrant, Assert.IsType<ClientEventArgs.LoggedOut>(notifications[0]).Reason);
        else Assert.Same(await storage.GetAsync(ct), Assert.IsType<ClientEventArgs.TokenRefreshed>(notifications[0]).Tokens);
        Assert.Equal(1, handler.Requests);
    }
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ReplacementDuringInvalidGrantAsync(bool sameSubject)
    {
        using var handler = new Provider { Refuse = true };
        using var http = new HttpClient(handler, false);
        var storage = new MemoryTokenStorage();
        var refresh = new MemoryRefreshTokenStorage();
        var ct = TestContext.Current.CancellationToken;
        static TokenBundle Stored(string subject)
        {
            var claims = new JsonObject { ["iss"] = "https://issuer.example", ["sub"] = subject };
            var payload = System.Buffers.Text.Base64Url.EncodeToString(System.Text.Encoding.UTF8.GetBytes(claims.ToJsonString()));
            return new(new("previous"), TokenScheme.Bearer) { IdToken = new("header." + payload + ".signature") };
        }
        await storage.SetAsync(Stored("alice"), ct);
        await refresh.SetAsync(new("previous"), ct);
        var client = Create(http, storage, refresh);
        var rotation = client.RefreshAsync(cancellationToken: ct);
        Assert.Equal(1, handler.Requests);
        var newer = Stored(sameSubject ? "alice" : "other");
        await storage.SetAsync(newer, ct);
        await refresh.SetAsync(new("replacement"), ct);
        handler.Ready.SetResult();
        if (sameSubject)
        {
            Assert.Equal("at", (await rotation.ConfigureAwait(true)).AccessToken.Expose());
            Assert.Equal(2, handler.Requests);
        }
        else
        {
            await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => rotation);
            Assert.Equal(1, handler.Requests);
            Assert.Same(newer, await storage.GetAsync(ct));
        }
    }

    [Fact]
    public async Task RestorationEventOrderAndIssuerRefusal()
    {
        using var handler = new Provider();
        handler.Ready.SetResult();
        using var http = new HttpClient(handler, false);
        var ct = TestContext.Current.CancellationToken;
        var refresh = new MemoryRefreshTokenStorage();
        await refresh.SetAsync(new("restorable"), ct);
        var client = Create(http, new MemoryTokenStorage(), refresh);
        var events = new List<ClientEventArgs>();
        client.SessionChanged += (_, e) => events.Add(e);
        var saved = await client.RefreshAsync(cancellationToken: ct);
        Assert.Equal(2, events.Count);
        Assert.Same(saved, Assert.IsType<ClientEventArgs.TokenRefreshed>(events[0]).Tokens);
        Assert.Same(saved, Assert.IsType<ClientEventArgs.Authenticated>(events[1]).Tokens);
        var failure = await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() =>
            client.HandleAuthorizationCallbackAsync(new(Callback, "?code=c&state=a&iss=https://other.example"), ct));
        Assert.Same(failure, Assert.IsType<ClientEventArgs.Failed>(events[2]).Error);
    }

    [Fact]
    public async Task BrowserOriginIsPinnedToPendingStateAndRefreshIdentity()
    {
        var ct = TestContext.Current.CancellationToken;
        var key = SigningKey.Generate();
        using var handler = new Provider { Keys = """{"keys":[""" + key.PublicJwk.GetRawText() + "]}" };
        handler.Ready.SetResult();
        using var http = new HttpClient(handler, false);
        var binding = Secret.RandomToken();
        var storage = new MemoryAuthRequestStorage(new ManualClock(DateTimeOffset.UnixEpoch));
        DirectClient At(Uri? origin) => new(new()
        {
            ClientId = "client",
            Clock = new ManualClock(DateTimeOffset.UnixEpoch),
            Issuer = new("https://issuer.example/realm"),
            RedirectUri = Callback,
            AuthorizationOrigin = origin,
            TrustedHttpClient = http,
            SessionBinding = binding,
            AuthRequestStorage = storage,
            Endpoints = new() { Authorization = new("https://issuer.example/auth"), Token = new("https://issuer.example/token"), Jwks = new("https://issuer.example/keys") }
        });
        Assert.Throws<ArgumentException>(() => At(new("https://browser.example/path")));
        Assert.Throws<ArgumentException>(() => At(new("http://browser.example")));
        var client = At(new("https://browser.example"));
        var login = await client.LoginAsync(cancellationToken: ct);
        Assert.Equal("https://browser.example/auth", login.Url.GetLeftPart(UriPartial.Path));
        Assert.Contains("redirect_uri=https%3A%2F%2Fbrowser.example%2Fcallback", login.Url.Query, StringComparison.Ordinal);
        Assert.NotEqual(client.RequestKey(login.State), At(null).RequestKey(login.State));
        var callback = new Uri("https://browser.example/callback?iss=https://browser.example/realm&code=c&state=" + login.State);
        await client.VerifyAuthorizationResponseIssuerAsync(callback, ct);
        await client.VerifyAuthorizationResponseIssuerFieldsAsync([new("iss", "https://browser.example/realm")], ct);
        await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => At(null).VerifyAuthorizationResponseIssuerAsync(callback, ct));
        await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => client.VerifyAuthorizationResponseIssuerAsync(new Uri(callback + "&iss=https://browser.example/realm"), ct));
        string Sign(string issuer) => key.Sign(new JsonObject { ["iss"] = issuer, ["sub"] = "subject", ["aud"] = "client", ["iat"] = 0, ["exp"] = 120 }, "JWT").Expose();
        handler.Identity = Sign("https://browser.example/realm");
        var result = await client.HandleAuthorizationCallbackAsync(callback, ct);
        Assert.Equal(handler.Identity, result.Tokens.IdToken?.Expose());
        handler.Identity = Sign("https://issuer.example/realm");
        await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => client.RefreshAsync(cancellationToken: ct));
    }
}
