using System.Net;
using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class LocalIssuer
{
    private sealed class Behind : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.UtcNow.AddMinutes(-5);
    }

    private sealed record Client(string Id) : IClient
    {
        public IReadOnlySet<GrantType> Grants { get; } = new HashSet<GrantType> { GrantType.AuthorizationCode, GrantType.RefreshToken };
        public IReadOnlyList<string> RedirectUris { get; } = ["https://app.example/callback"];
    }
    private sealed record User(string Id) : IUser;
    [Fact]
    public async Task InProcessClientAndBrowserAreSeparate()
    {
        var ct = TestContext.Current.CancellationToken;
        var signing = new SigningKeys([SigningKey.Generate()]);
        var issuer = new MemoryAuthorizationServer<Client, User>(new()
        {
            SigningKeys = signing,
            Endpoints = new() { Jwks = new("http://localhost/keys"), UserInfo = new("http://localhost/userinfo") },
            Clients = [(new("app"), null, null)],
            Users = [(new("u"), "user", new("pw"))]
        });
        using var http = issuer.CreateHttpClient();
        var tokens = new MemoryTokenStorage();
        var refresh = new MemoryRefreshTokenStorage();
        var client = new DirectClient(new()
        {
            ClientId = "app",
            Scope = Scope.Parse("openid"),
            Issuer = issuer.Issuer,
            RedirectUri = new("https://app.example/callback"),
            TrustedHttpClient = http,
            TokenStorage = tokens,
            RefreshTokenStorage = refresh
        });
        var events = new List<ClientEventArgs>();
        void Collect(object? sender, ClientEventArgs e) => events.Add(e);
        client.SessionChanged += Collect;
        var login = await client.LoginAsync(cancellationToken: ct);
        Assert.Equal("/oauth2/authorize", login.Url.AbsolutePath);
        await Assert.ThrowsAsync<InvalidOperationException>(() => http.GetAsync(login.Url, ct));
        using var approval = await issuer.AuthorizeAsync(login.Url, cancellationToken: ct);
        var result = await client.HandleAuthorizationCallbackAsync(approval.Headers.Location!, ct);
        Assert.Same(result.Tokens, await tokens.GetAsync(ct));
        var verified = await client.VerifyIdTokenAsync(Assert.IsType<Secret>(result.Tokens.IdToken), ct);
        Assert.Equal(verified.GetProperty("sub").GetString(), (await client.GetUserAsync(ct))?.GetProperty("sub").GetString());
        DirectClient Pinned(SigningKeys keys, Uri? expected = null, TimeProvider? clock = null)
        {
            using var document = System.Text.Json.JsonDocument.Parse("{\"keys\":[" + keys.PublicKeys.Single().GetRawText() + "]}");
            return new(new() { Issuer = expected ?? issuer.Issuer, Endpoints = expected == null ? null : new(), Clock = clock ?? TimeProvider.System, ClientId = "app", IdTokenKeys = document.RootElement, TrustedHttpClient = http });
        }
        var trusted = Pinned(signing);
        var otherKeys = Pinned(new([SigningKey.Generate()]));
        var identity = Assert.IsType<Secret>(result.Tokens.IdToken);
        Assert.Equal("u", (await trusted.VerifyIdTokenAsync(identity, ct)).GetProperty("sub").GetString());
        await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => otherKeys.VerifyIdTokenAsync(identity, ct));
        var wrong = Pinned(signing, new Uri("https://other.example"));
        var mismatch = await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => wrong.VerifyIdTokenAsync(identity, ct));
        Assert.Contains("configured issuer", mismatch.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("other.example", mismatch.Message, StringComparison.Ordinal);
        var behind = Pinned(signing, clock: new Behind());
        var early = await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => behind.VerifyIdTokenAsync(identity, ct));
        Assert.Contains("clocks", early.Message, StringComparison.Ordinal);
        var userInfo = await client.GetUserInfoAsync(ct);
        Assert.Equal(verified.GetProperty("sub").GetString(), userInfo.GetProperty("sub").GetString());
        await client.RefreshAsync(cancellationToken: ct);
        await client.LogoutAsync(cancellationToken: ct);
        client.SessionChanged -= Collect;
        Assert.Equal(3, events.Count);
        Assert.Same(result.Tokens, Assert.IsType<ClientEventArgs.Authenticated>(events[0]).Tokens);
        Assert.IsType<ClientEventArgs.TokenRefreshed>(events[1]);
        Assert.Equal(LogoutReason.User, Assert.IsType<ClientEventArgs.LoggedOut>(events[2]).Reason);
        Assert.Null(await tokens.GetAsync(ct));
        using var missing = await http.GetAsync(new Uri("/unknown", UriKind.Relative), ct);
        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
        await Assert.ThrowsAsync<HttpRequestException>(() => http.GetAsync(new Uri("https://localhost/oauth2/token"), ct));
        using var foreign = new HttpRequestMessage(HttpMethod.Get, "https://foreign.example/oauth2/authorize");
        await Assert.ThrowsAsync<HttpRequestException>(() => issuer.HandleAsync(foreign, ct));
        var empty = new MemoryAuthorizationServer<Client, User>(new() { DeviceCode = false });
        await Assert.ThrowsAsync<InvalidOperationException>(() => empty.AuthorizeAsync(login.Url, cancellationToken: ct));
        empty.Users.Register(new("u"), "user", new("pw"));
        using var refused = await empty.AuthorizeAsync(login.Url, cancellationToken: ct);
        Assert.Null(refused.Headers.Location);
        Assert.Throws<ArgumentException>(() => new MemoryAuthorizationServer<Client, User>(new() { Endpoints = new() { Token = new("https://foreign.example/token") } }));
    }
}
