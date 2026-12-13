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
}
