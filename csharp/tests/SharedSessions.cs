using System.Net;
using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class SharedSessions
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task SharedApplicationOwnsCookieAndLifetime(bool existing)
    {
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        using var tenant = new FakeTenant(clock: clock);
        using var http = tenant.CreateHttpClient();
        var app = tenant.AddClient(new("https://app.example/auth/callback"));
        tenant.SignInAs(tenant.AddUser([]));
        var store = new MemorySessionStore(clock);
        BffCallbackError? failure = null;
        using var random = new DirectClientConfiguration.LoginBytes();
        var options = new BffOptions
        {
            OnCallbackErrorAsync = (_, error, _) => { failure = error; return Task.FromResult(new HttpResponseMessage(HttpStatusCode.BadRequest)); },
            Origin = new("https://app.example"),
            Issuer = tenant.Issuer,
            ClientId = app.Id,
            ClientSecret = app.Secret,
            Scope = Scope.Parse("openid"),
            Clock = clock,
            LoginRandom = random,
            Sessions = store,
            SessionMode = BffSessionMode.Shared,
            SessionMaxAge = TimeSpan.FromSeconds(1),
            LoginStateLifetime = TimeSpan.FromMilliseconds(4500),
            Cookie = new() { Name = "app" },
            Pending = new MemoryAuthRequestStorage(clock, shared: true),
            TrustedHttpClient = http
        };
        Assert.Throws<ArgumentException>(() => new Bff(options with { SessionMode = (BffSessionMode)99 }));
        Assert.Throws<ArgumentException>(() => new Bff(options with { SharedCookieMaxAge = TimeSpan.Zero }));
        var backend = new Bff(options);
        using var start = new HttpRequestMessage(HttpMethod.Get, "https://app.example/auth/login");
        using var login = await backend.HandleAsync(start, ct);
        Assert.Equal(2, random.Buffers.Count);
        Assert.Contains("state=" + System.Buffers.Text.Base64Url.EncodeToString(Enumerable.Repeat((byte)1, 32).ToArray()), login.Headers.Location!.Query, StringComparison.Ordinal);
        var marker = Assert.Single(login.Headers.GetValues("Set-Cookie"));
        Assert.Contains("Max-Age=5", marker, StringComparison.Ordinal);
        using var authorization = await http.GetAsync(login.Headers.Location, ct);
        using var callback = new HttpRequestMessage(HttpMethod.Get, authorization.Headers.Location);
        var old = await store.CreateAsync(new(new(new("original"), TokenScheme.Bearer), clock.GetUtcNow()), ct);
        callback.Headers.Add("Cookie", marker.Split(';')[0] + (existing ? "; app=" + old.Expose() : ""));
        using var answer = await backend.HandleAsync(callback, ct);
        Assert.Null(failure?.Cause?.Message ?? failure?.Description);
        Assert.Equal(HttpStatusCode.Found, answer.StatusCode);
        var cookies = answer.Headers.GetValues("Set-Cookie").Where(c => c.StartsWith("app=", StringComparison.Ordinal)).ToArray();
        if (existing) Assert.Empty(cookies);
        else Assert.DoesNotContain("Max-Age", Assert.Single(cookies), StringComparison.Ordinal);
        var cookie = existing ? old : new Secret(Uri.UnescapeDataString(cookies[0].Split(';')[0][4..]));
        var data = Assert.IsType<SessionData>(await store.ReadAsync(cookie, ct));
        Assert.False(data.Tokens.AccessToken.MatchesPresented("original"));
        clock.Advance(TimeSpan.FromMinutes(1));
        using var session = new HttpRequestMessage(HttpMethod.Get, "https://app.example/auth/session");
        session.Headers.Add("Cookie", "app=" + cookie.Expose());
        Assert.True((await backend.ReadSessionAsync(session, ct)).IsAuthenticated);
        using var logout = new HttpRequestMessage(HttpMethod.Post, "https://app.example/auth/logout");
        logout.Headers.Add("Cookie", "app=" + cookie.Expose());
        logout.Headers.Add("x-csrf", "1");
        using var result = await backend.HandleAsync(logout, ct);
        Assert.Null(await store.ReadAsync(cookie, ct));
    }
}
