using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class BffConfiguration
{
    private static readonly BffOptions Valid = new()
    {
        Origin = new("https://app.example"),
        Issuer = new("https://op.example"),
        ClientId = "app",
        Pending = new MemoryAuthRequestStorage(TimeProvider.System, shared: true),
        Sessions = new MemorySessionStore(TimeProvider.System)
    };

    [Fact]
    public void EffectiveConfigurationUsesTheApplicationStoreAndClock()
    {
        var backend = new Bff(Valid);
        Assert.Same(Valid.Sessions, backend.SessionStore);
        Assert.Same(Valid.Clock, backend.Clock);
        Assert.Equal(Valid.CsrfHeader, backend.CsrfHeaderName);
        Assert.Equal("x-notes", new Bff(Valid with { CsrfHeader = "X-Notes" }).CsrfHeaderName);
        Assert.Equal(Valid.Cookie.Resolve("oauth2_session"), backend.CookieName);
        Assert.Equal(Valid.Cookie.Resolve("oauth2_login_state"), backend.LoginStateCookieName);
        Assert.Null(new Bff(Valid with { CsrfEnabled = false }).CsrfHeaderName);
    }

    [Fact]
    public async Task CallbackHookOwnsTheApplicationResponseAsync()
    {
        var oversized = new SessionCookieTooLargeException(4100, 3900);
        Assert.Equal(4100, oversized.Size);
        Assert.Equal(3900, oversized.Limit);
        var diagnostic = new BffCallbackError(ErrorCode.ServerError, "Session unavailable.") { Cause = oversized };
        Assert.Equal("server_error", diagnostic.ToString());
        Assert.DoesNotContain("Cause", System.Text.Json.JsonSerializer.Serialize(diagnostic), StringComparison.Ordinal);
        var ct = TestContext.Current.CancellationToken;
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(Valid.Origin, "/auth/callback"));
        var bff = new Bff(Valid with
        {
            OnCallbackErrorAsync = (incoming, error, token) =>
            {
                Assert.Same(request, incoming);
                Assert.Equal(ct, token);
                Assert.Equal(ErrorCode.InvalidRequest, error.Code);
                return Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.SeeOther) { Headers = { Location = new Uri("/sign-in", UriKind.Relative) } });
            }
        });
        using var response = await bff.HandleAsync(request, ct);
        Assert.Equal("/sign-in", response.Headers.Location?.OriginalString);
        Assert.True(response.Headers.CacheControl?.NoStore);
        Assert.Contains("Cookie", response.Headers.Vary);
    }

    [Fact]
    public void ParameterOptionsAreValidatedAndSnapshotted()
    {
        foreach (var name in new[] { "State", "login.hint", "scope ", "response_Mode", "request_uri", "MAX_age", "ACR_VALUES" })
            Assert.Throws<ArgumentException>(() => new Bff(Valid with { ForwardedAuthorizationParameters = [name] }));
        Assert.Throws<ArgumentException>(() => new Bff(Valid with
        {
            Scope = Scope.Parse("openid"),
            AuthorizationParameters = new Dictionary<string, string> { ["Scope"] = "email" }
        }));
        Assert.Throws<ArgumentException>(() => new Bff(Valid with
        {
            AuthorizationParameters = new Dictionary<string, string> { ["prompt"] = "login" },
            ForwardedAuthorizationParameters = ["PROMPT"]
        }));
        Assert.Throws<ArgumentException>(() => new Bff(Valid with
        {
            AuthorizationParameters = new Dictionary<string, string> { ["max_age"] = "-1" }
        }));
        var names = new List<string> { "Prompt", "scope", "custom", "ignored" };
        var pinned = new Dictionary<string, string> { ["MAX_Age"] = "0" };
        var bff = new Bff(Valid with { AuthorizationParameters = pinned, ForwardedAuthorizationParameters = names });
        names.Clear();
        pinned.Clear();
        var fields = bff.LoginParameters(new Uri(Valid.Origin, "/auth/login?Prompt=login&scope=openid&custom=y&ignored=a&ignored=b&other=x"));
        Assert.Equal(Scope.Parse("openid"), fields.Scope);
        Assert.Equal(3, fields.Extra.Count);
        Assert.Equal("0", fields.Extra["max_age"]);
        Assert.Equal("login", fields.Extra["prompt"]);
        Assert.Equal("y", fields.Extra["custom"]);
    }

    [Fact]
    public async Task RejectsIncompatibleOptionsAsync()
    {
        Assert.Throws<ArgumentException>(() => new Bff(Valid with { Pending = null }));
        Assert.Throws<ArgumentException>(() => new Bff(Valid with { Cookie = new() { Name = "__Host-oauth2_login_state" } }));
        Assert.Throws<ArgumentException>(() => new Bff(Valid with { CsrfHeader = "Sec-Fetch-Site" }));
        Assert.Throws<ArgumentException>(() => new Bff(Valid with { CsrfValue = "" }));
        Assert.Throws<ArgumentException>(() => new Bff(Valid with { DefaultReturnTo = "//example.org" }));
        Assert.Throws<ArgumentException>(() => new Bff(Valid with { SessionMaxAge = TimeSpan.Zero }));
        Assert.Throws<ArgumentException>(() => new Bff(Valid with { Origin = new("https://app.example/path") }));
        using var bounded = new EncryptedCookieSessionStore(Pkce.GenerateVerifier(), maxAge: TimeSpan.FromMilliseconds(1500));
        Assert.Throws<ArgumentException>(() => new Bff(Valid with { Sessions = bounded, SessionMaxAge = TimeSpan.FromSeconds(1) }));
        _ = new Bff(Valid with { Sessions = bounded, SessionMaxAge = TimeSpan.FromMilliseconds(1001) });
        _ = new Bff(Valid with { Sessions = bounded, SessionMaxAge = TimeSpan.FromSeconds(3) });
        Assert.Throws<ArgumentOutOfRangeException>(() => new Bff(Valid with { MaxReturnToLength = 0 }));
        var limited = new Bff(Valid with { MaxReturnToLength = 4, DefaultReturnTo = "/home", Paths = new() { Login = "/start" } });
        Assert.Equal("/start?return_to=%2Fhome", limited.LoginContinuation("/long"));
        var bff = new Bff(Valid);
        using var request = new HttpRequestMessage(HttpMethod.Get, Valid.Origin);
        Assert.False((await bff.ReadSessionAsync(request, TestContext.Current.CancellationToken)).IsAuthenticated);
        using var response = await bff.HandleAsync(request, TestContext.Current.CancellationToken);
        Assert.Equal(System.Net.HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public void ReplacementIsBoundToOutstandingTabs()
    {
        var options = Valid with { Cookie = new() { SameSite = BffSameSite.Strict }, SessionBinding = Pkce.GenerateVerifier() };
        var bff = new Bff(options);
        using var response = new HttpResponseMessage();
        var session = new Secret("private-session");
        bff.WritePending(response, ["first", "second"], session);
        var parts = response.Headers.GetValues("Set-Cookie").Single().Split(';')[0].Split('=')[1].Split('.');
        Assert.DoesNotContain(session.Expose(), parts[^1], StringComparison.Ordinal);
        var replica = new Bff(options);
        Assert.True(session.Matches(replica.Recorded(parts, ["first", "second"])!));
        Assert.Null(replica.Recorded(parts, ["other"]));
    }

    private sealed class CancelOnSpend(CancellationTokenSource source) : IDpopReplayStore
    {
        public async Task<bool> SpendAsync(string key, DateTimeOffset expiresAt, CancellationToken cancellationToken = default)
        {
            await source.CancelAsync().ConfigureAwait(false);
            return true;
        }
    }

    [Fact]
    public async Task CompleteLogoutAfterReplayCommitAsync()
    {
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        var sessions = new MemorySessionStore(TimeProvider.System);
        var now = TimeProvider.System.GetUtcNow();
        var cookie = await sessions.CreateAsync(new(new(new("access"), TokenScheme.Bearer), now) { Subject = "account" }, source.Token);
        var receiver = new BffBackchannelOptions
        {
            ReplayStore = new CancelOnSpend(source),
            VerifyAsync = (_, _) => Task.FromResult<LogoutTokenSubject?>(new("account", null, "identifier", now.AddMinutes(1)))
        };
        var bff = new Bff(Valid with { Sessions = sessions, BackchannelLogout = receiver });
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(Valid.Origin, "/auth/backchannel"))
        {
            Content = new FormUrlEncodedContent([new("logout_token", "provider")])
        };
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => bff.HandleAsync(request, source.Token));
        Assert.Null(await sessions.ReadAsync(cookie, TestContext.Current.CancellationToken));
    }
}
