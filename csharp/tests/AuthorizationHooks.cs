using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class AuthorizationHooks
{
    private sealed record Client(string Id) : IClient
    {
        public IReadOnlySet<GrantType> Grants { get; } = new HashSet<GrantType> { GrantType.AuthorizationCode };
        public IReadOnlyList<string> RedirectUris { get; } = ["https://app.example/callback?existing=one"];
    }
    private sealed record User(string Id) : IUser;
    [Fact]
    public async Task ChallengeRegistrationIsSnapshotted()
    {
        var ct = TestContext.Current.CancellationToken;
        var methods = new Dictionary<string, Func<Secret, CancellationToken, Task<string>>> { [""] = (value, _) => Task.FromResult(Pkce.Challenge(value)) };
        Assert.Throws<ArgumentException>(() => new AuthorizationCodeGrant { ChallengeMethods = methods });
        methods.Clear();
        var called = false;
        methods.Add("example", (value, token) => { called = true; Assert.Equal(ct, token); return Task.FromResult(Pkce.Challenge(value) + "="); });
        var grant = new AuthorizationCodeGrant { ChallengeMethods = methods, RequireClientAuthentication = false, AllowRefreshToken = false };
        methods.Clear();
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var users = new MemoryUserService<User>();
        var user = new User("person");
        users.Register(user, "alice", new("password"));
        var clients = new MemoryClientService<Client, User>(users);
        var client = new Client("web");
        clients.Register(client, new("secret"));
        var codes = new MemoryAuthorizationCodeService<Client, User>(clients, users, clock);
        var verifier = Pkce.GenerateVerifier();
        await codes.SaveAsync(new(new("code"), clock.GetUtcNow().AddMinutes(1), client, user) { Challenge = Pkce.Challenge(verifier) + "=", ChallengeMethod = "example" }, ct);
        var server = new AuthorizationServer<Client, User>(new()
        {
            Clock = clock,
            AuthorizationCode = grant,
            Services = new()
            {
                Clients = clients,
                Codes = codes,
                Tokens = new MemoryTokenStore<Client, User>(clients, users, clock, codes),
                Policy = new DefaultTokenPolicy<Client, User>(clock),
                Generator = new OpaqueTokenGenerator<Client, User>()
            }
        });
        using var message = new HttpRequestMessage(HttpMethod.Post, new Uri("https://issuer.example/token"))
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string> { { "client_id", "web" }, { "grant_type", "authorization_code" }, { "code", "code" }, { "code_verifier", verifier.Expose() } })
        };
        using var response = await server.HandleTokenRequestAsync(message, ct);
        Assert.True(called);
        Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
    }

    private sealed class LostWrite(TimeProvider clock) : IAuthorizationCodeService<Client, User>
    {
        public bool Revoked { get; private set; }
        public Task<Secret> GenerateCodeAsync(Client client, User user, Scope? scope = null, CancellationToken cancellationToken = default) => Task.FromResult(new Secret("fixture"));
        public Task<DateTimeOffset> ExpiresAtAsync(Client client, User user, Scope? scope = null, CancellationToken cancellationToken = default) => Task.FromResult(clock.GetUtcNow().AddMinutes(1));
        public Task<AuthorizationCode<Client, User>> SaveAsync(AuthorizationCode<Client, User> code, CancellationToken cancellationToken = default) => Task.FromResult(code);
        public Task<AuthorizationCode<Client, User>?> GetAsync(string code, CancellationToken cancellationToken = default) => Task.FromResult<AuthorizationCode<Client, User>?>(null);
        public Task<bool> RevokeAsync(string code, CancellationToken cancellationToken = default) { Revoked = true; return Task.FromResult(true); }
    }

    [Theory]
    [InlineData("login")]
    [InlineData("consent")]
    [InlineData("ambiguous")]
    [InlineData("lost")]
    public async Task NormalizedRequestAndHookOwnership(string mode)
    {
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var users = new MemoryUserService<User>();
        var user = new User("person");
        users.Register(user, "alice", new("password"));
        var clients = new MemoryClientService<Client, User>(users);
        clients.Register(new("web"), new("secret"));
        var codes = new LostWrite(clock);
        using var interactive = new HttpResponseMessage { Content = new StringContent("login") };
        var option = new HttpRequestOptionsKey<string>("context");
        var server = new AuthorizationServer<Client, User>(new()
        {
            Clock = clock,
            AuthorizationCode = new(),
            Services = new()
            {
                Clients = clients,
                Codes = codes,
                Tokens = new MemoryTokenStore<Client, User>(clients, users, clock),
                Policy = new DefaultTokenPolicy<Client, User>(clock),
                Generator = new OpaqueTokenGenerator<Client, User>(),
                AuthenticateUserAsync = (request, details, _) =>
                {
                    Assert.Equal(HttpMethod.Get, request.Method);
                    Assert.True(request.Options.TryGetValue(option, out var value));
                    Assert.Equal("app", value);
                    Assert.Equal("one", request.Headers.GetValues("X-Context").Single());
                    Assert.Contains("state=test", request.RequestUri!.Query, StringComparison.Ordinal);
                    Assert.True(details.IsSatisfiedBy(null, false, clock));
                    return Task.FromResult<LoginResult<User>?>(mode == "login" ? new(interactive) : new(user));
                },
                HandleConsentAsync = (_, _, _, _) => Task.FromResult(mode == "lost" ? new ConsentResult { Approved = true, Scope = Scope.Parse("read") } : new ConsentResult { Response = interactive, Approved = mode == "ambiguous" })
            }
        });
        using var message = new HttpRequestMessage(HttpMethod.Post, new Uri("https://issuer.example/authorize"))
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string> { { "client_id", "web" }, { "response_type", "code" }, { "state", "test" }, { "scope", "read write" }, { "prompt", "none" }, { "code_challenge", Pkce.Challenge(Pkce.GenerateVerifier()) } })
        };
        message.Options.Set(option, "app");
        message.Headers.Add("X-Context", "one");
        using var response = await server.HandleAuthorizeRequestAsync(message, ct);
        Assert.Equal(HttpMethod.Post, message.Method);
        Assert.NotNull(response.Headers.Location);
        Assert.Contains("existing=one", response.Headers.Location.Query, StringComparison.Ordinal);
        Assert.Equal(mode == "lost", codes.Revoked);
        if (mode != "lost") Assert.Throws<ObjectDisposedException>(() => interactive.Content.ReadAsStream(ct));
    }
}
