using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class BffFixtureTests
{
    private sealed record App(string Id) : IClient;
    private sealed record User(string Id) : IUser;
    [Fact]
    public async Task RenewedHeaderCarriesOnlyTheSimulatedExpiry()
    {
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var app = new App("app");
        var user = new User("u");
        var issuer = new MemoryAuthorizationServer<App, User>(new()
        {
            Clients = [(app, null, null)],
            Users = [(user, "user", new("pw"))],
            Clock = clock
        });
        using var sessions = new EncryptedCookieSessionStore(Pkce.GenerateVerifier(), clock: clock);
        var options = new BffOptions { Origin = new("https://app.example"), Issuer = issuer.Issuer, ClientId = app.Id, Sessions = sessions, Clock = clock, Pending = new MemoryAuthRequestStorage(shared: true) };
        var fixture = new BffTestSessions(options);
        var header = await fixture.CreateAuthenticatedAsync(issuer.Tokens, app, user, Scope.Parse("read"), claims: new() { ["name"] = "Alice" }, cancellationToken: ct);
        var current = await fixture.ReadAsync(new("other=1; " + header.Expose()), ct);
        Assert.NotNull(current);
        clock.Advance(TimeSpan.FromMinutes(1));
        var updated = await fixture.ForceTokenExpiryAsync(header, cancellationToken: ct);
        using var request = new HttpRequestMessage();
        request.Headers.Add("Cookie", updated.Expose());
        var state = await new Bff(options).ReadSessionAsync(request, ct);
        Assert.True(state.IsAuthenticated);
        Assert.Equal(0, state.SessionExpiresIn);
        Assert.Equal(options.Paths.Logout, state.LogoutPath);
        state.User!["name"] = "changed";
        Assert.Equal("Alice", (string?)state.User["name"]);
        var aged = await fixture.ReadAsync(updated, ct);
        Assert.NotNull(aged);
        Assert.Equal("Alice", (string?)aged.User!["name"]);
        Assert.Equal(current.Tokens.Scope, aged.Tokens.Scope);
        Assert.True(aged.Tokens.AccessTokenExpiresAt < clock.GetUtcNow());
        var saved = await issuer.Tokens.GetTokenAsync(aged.Tokens.AccessToken.Expose(), ct);
        Assert.Equal(current.Tokens.AccessTokenExpiresAt, saved?.AccessTokenExpiresAt);
        var temporary = await fixture.CreateAsync(cancellationToken: ct);
        Assert.NotNull(await fixture.ReadAsync(temporary, ct));
        Assert.Null(await fixture.ReadAsync(new("absent"), ct));
        await Assert.ThrowsAsync<ArgumentException>(() => fixture.ReadAsync(new("other=1"), ct));
        await Assert.ThrowsAsync<InvalidOperationException>(() => fixture.ForceTokenExpiryAsync(new("absent"), cancellationToken: ct));
    }
}
