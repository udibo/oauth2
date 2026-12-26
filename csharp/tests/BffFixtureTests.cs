using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class BffFixtureTests
{
    private sealed record App(string Id) : IClient
    {
        public IReadOnlySet<GrantType> Grants { get; } = new HashSet<GrantType> { GrantType.RefreshToken };
    }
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

    [Fact]
    public async Task LocalProtectionKeepsSessionCredentialsOffTheIncomingRequest()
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
        using var http = issuer.CreateHttpClient();
        using var sessions = new EncryptedCookieSessionStore(Pkce.GenerateVerifier(), clock: clock);
        var options = new BffOptions
        {
            Origin = new("https://app.example"),
            Issuer = issuer.Issuer,
            ClientId = app.Id,
            Sessions = sessions,
            Clock = clock,
            AllowInsecureEndpoints = true,
            TrustedHttpClient = http,
            Pending = new MemoryAuthRequestStorage(shared: true)
        };
        Assert.Throws<ArgumentException>(() => new Bff(options with { MaxRotatedCookies = 0 }));
        var backend = new Bff(options);
        var fixture = new BffTestSessions(options);
        var header = await fixture.CreateAuthenticatedAsync(issuer.Tokens, app, user, Scope.Parse("read"), cancellationToken: ct);
        var resource = new ResourceServer<App, User>(issuer.Tokens, new() { Clock = clock });
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://app.example/local");
        int calls = 0;
        Task<HttpResponseMessage> Handle(AuthenticatedContext<App, User> context, CancellationToken token)
        {
            Assert.Equal(ct, token);
            Assert.Equal(user, context.User);
            calls++;
            return Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.NoContent));
        }
        request.Headers.Add("Cookie", header.Expose());
        using var csrf = await backend.ProtectAsync(request, resource, Handle, cancellationToken: ct);
        Assert.Equal(System.Net.HttpStatusCode.Forbidden, csrf.StatusCode);
        using var refusal = System.Text.Json.JsonDocument.Parse(await csrf.Content.ReadAsStringAsync(ct));
        Assert.Equal("Send the x-csrf header. See https://www.udibo.com/docs/oauth2/csharp/guides/add-sign-in",
            refusal.RootElement.GetProperty("error_description").GetString());
        request.Headers.Add("x-csrf", "1");
        using var refused = await backend.ProtectAsync(request, resource, Handle, new() { Scope = Scope.Parse("write") }, ct);
        Assert.Equal(System.Net.HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Equal(0, calls);
        using var accepted = await backend.ProtectAsync(request, resource, Handle, new() { Scope = Scope.Parse("read") }, ct);
        Assert.Equal(System.Net.HttpStatusCode.NoContent, accepted.StatusCode);
        Assert.True(accepted.Headers.CacheControl?.NoStore);
        Assert.Null(request.Headers.Authorization);
        request.Headers.Authorization = new("Bearer", "unknown");
        using var invalid = await backend.ProtectAsync(request, resource, Handle, cancellationToken: ct);
        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, invalid.StatusCode);
        Assert.Equal(1, calls);
        request.Headers.Authorization = null;
        request.Headers.Remove("Cookie");
        var expired = await fixture.CreateAsync(new(new(new("old"), TokenScheme.Bearer) { AccessTokenExpiresAt = clock.GetUtcNow() }, clock.GetUtcNow()) { RefreshToken = new("invalid") }, ct);
        request.Headers.Add("Cookie", expired.Expose());
        using var signedOut = await backend.ProtectAsync(request, resource, Handle, cancellationToken: ct);
        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, signedOut.StatusCode);
        Assert.NotEmpty(signedOut.Headers.WwwAuthenticate);
        Assert.True(signedOut.Headers.Contains("Set-Cookie"));
        request.Headers.Host = "other.example";
        using var foreign = await backend.ProtectAsync(request, resource, Handle, cancellationToken: ct);
        Assert.Equal(System.Net.HttpStatusCode.BadRequest, foreign.StatusCode);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => backend.ProtectAsync(request, resource, Handle, cancellationToken: new(true)));
    }
}
