using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class MachineClient
{
    [Fact]
    public async Task ConfidentialRegistrationStoresMachineSessions()
    {
        var ct = TestContext.Current.CancellationToken;
        using var tenant = new FakeTenant();
        using var http = tenant.CreateHttpClient();
        var app = tenant.RegisterClient(new()
        {
            Id = "worker",
            Secret = Pkce.GenerateVerifier(),
            Grants = [GrantType.ClientCredentials],
            MachineScopes = ["identity:organizations:read", "identity:organizations:write"]
        });
        var storage = new MemoryTokenStorage();
        var client = new DirectClient(new()
        {
            Issuer = tenant.Issuer,
            ClientId = app.Id,
            ClientSecret = app.Secret,
            TrustedHttpClient = http,
            Scope = Scope.Parse("identity:organizations:read"),
            TokenStorage = storage
        });
        var events = new List<ClientEventArgs>();
        client.SessionChanged += (_, evt) => events.Add(evt);
        var first = await client.GetClientCredentialsTokenAsync(cancellationToken: ct);
        Assert.Equal("identity:organizations:read", first.Scope?.ToString());
        Assert.Same(first, Assert.IsType<ClientEventArgs.Authenticated>(Assert.Single(events)).Tokens);
        var next = await client.GetClientCredentialsTokenAsync(Scope.Parse("identity:organizations:write"), ct);
        Assert.Equal("identity:organizations:write", next.Scope?.ToString());
        Assert.Same(next, await storage.GetAsync(ct));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.GetClientCredentialsTokenAsync(cancellationToken: new(true)));
        var browser = new DirectClient(new() { Issuer = tenant.Issuer, ClientId = "public", TrustedHttpClient = http });
        await Assert.ThrowsAsync<InvalidOperationException>(() => browser.GetClientCredentialsTokenAsync(cancellationToken: ct));
    }

    [Fact]
    public async Task CallerOwnedTransactionsDoNotNotifyOrPersist()
    {
        var ct = TestContext.Current.CancellationToken;
        using var tenant = new FakeTenant();
        using var http = tenant.CreateHttpClient();
        var callback = new Uri("https://app.example/cb");
        var app = tenant.AddClient(callback);
        tenant.SignInAs(tenant.AddUser([]));
        var storage = new MemoryTokenStorage();
        var refresh = new MemoryRefreshTokenStorage();
        var client = new DirectClient(new()
        {
            Issuer = tenant.Issuer,
            ClientId = app.Id,
            ClientSecret = app.Secret,
            TrustedHttpClient = http,
            RedirectUri = callback,
            Scope = Scope.Parse("openid offline_access"),
            TokenStorage = storage,
            RefreshTokenStorage = refresh
        });
        var events = new List<ClientEventArgs>();
        client.SessionChanged += (_, evt) => events.Add(evt);
        var previous = new TokenBundle(new("prior"), TokenScheme.Bearer);
        await storage.SetAsync(previous, ct);
        var held = new Secret("prior-refresh");
        await refresh.SetAsync(held, ct);
        var login = await client.LoginAsync(new() { ReturnTo = "/posts" }, ct);
        using var approval = await http.GetAsync(login.Url, ct);
        var redirect = approval.Headers.Location!;
        await client.VerifyAuthorizationResponseIssuerAsync(redirect, ct);
        var code = new Secret(Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(redirect.Query)["code"].Single()!);
        var result = await client.ExchangeAuthorizationCodeAsync(code, login.State, ct);
        Assert.Equal("/posts", result.ReturnTo);
        Assert.Equal(Secret.Placeholder, result.Raw.ToString());
        Assert.NotNull(result.RefreshToken);
        await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => client.ExchangeAuthorizationCodeAsync(code, login.State, ct));
        var next = await client.ExchangeRefreshTokenAsync(result.RefreshToken, result.Tokens.IdToken, ct);
        Assert.False(next.Tokens.AccessToken.Matches(result.Tokens.AccessToken));
        Assert.Same(previous, await storage.GetAsync(ct));
        Assert.Same(held, await refresh.GetAsync(ct));
        Assert.Empty(events);
        await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => client.ExchangeRefreshTokenAsync(new(""), cancellationToken: ct));
        await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => client.ExchangeAuthorizationCodeAsync(new(""), login.State, ct));
    }
}
