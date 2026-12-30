using System.Net;
using System.Text;
using System.Text.Json;
using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class TokenEndpointAdapter
{
    private sealed record Client(string Id) : IClient
    {
        public IReadOnlySet<GrantType> Grants { get; init; } = new HashSet<GrantType> { GrantType.ClientCredentials };
    }
    private interface IAccount : IUser { }
    private static readonly Uri Target = new("https://example.org/token");
    private const string Grant = "grant_type=client_credentials";
    private static HttpRequestMessage Post(string text = Grant)
    {
        var message = new HttpRequestMessage(HttpMethod.Post, Target) { Content = new StringContent(text, Encoding.UTF8, "application/x-www-form-urlencoded") };
        message.Headers.TryAddWithoutValidation("Authorization", new BasicAuth("app", new("secret")).Encode().Expose());
        return message;
    }
    private static AuthorizationServices<Client, IAccount> Services(TimeProvider clock)
    {
        var accounts = new MemoryUserService<IAccount>();
        var clients = new MemoryClientService<Client, IAccount>(accounts);
        clients.Register(new("app"), new("secret"));
        return new() { Clients = clients, Tokens = new MemoryTokenStore<Client, IAccount>(clients, accounts, clock), Policy = new DefaultTokenPolicy<Client, IAccount>(clock), Generator = new OpaqueTokenGenerator<Client, IAccount>() };
    }

    [Fact]
    public async Task ResponseSnapshotKeepsSecretsWrappedUntilSerialization()
    {
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var services = Services(clock);
        var server = new AuthorizationServer<Client, IAccount>(new() { Clock = clock, Services = services });
        var token = new Token<Client, IAccount>(new("test-access"), new("app"), new Person("u", "alice"))
        {
            AccessTokenExpiresAt = clock.GetUtcNow().AddSeconds(10)
        };
        var pair = new IssuedToken<Client, IAccount>.WithRefresh(new(token, new("test-refresh")));
        var snapshot = server.BearerToken(pair);
        Assert.Same(token.AccessToken, snapshot.AccessToken);
        Assert.Same(pair.Refresh.Credential, snapshot.RefreshToken);
        Assert.DoesNotContain("test-refresh", snapshot.ToString(), StringComparison.Ordinal);
        clock.Advance(TimeSpan.FromSeconds(2));
        Assert.Equal(10, snapshot.ExpiresIn);
        var prepared = await server.CreateTokenResponseAsync(pair, services, GrantType.RefreshToken, ct);
        Assert.Equal(8, prepared.ExpiresIn);
        using var response = prepared.ToHttpResponseMessage();
        Assert.True(response.Headers.CacheControl?.NoStore);
        Assert.Contains("test-refresh", await response.Content.ReadAsStringAsync(ct), StringComparison.Ordinal);
        var access = new IssuedToken<Client, IAccount>.Access(token);
        var exchange = await server.CreateTokenResponseAsync(access, services, GrantType.TokenExchange, ct);
        Assert.Equal(TokenExchangeTypes.AccessToken, exchange.IssuedTokenType);
        await Assert.ThrowsAsync<ArgumentException>(() => server.CreateTokenResponseAsync(pair, services, default, ct));
    }

    [Fact]
    public async Task ConvertedFormOwnsOnlyTheNewRequest()
    {
        var ct = TestContext.Current.CancellationToken;
        var issuer = new MemoryAuthorizationServer<Client, IAccount>(new() { Issuer = new("https://id.example/path") });
        const string body = "client_id=app&response_type=code&state=&prompt=login&max_age=0&acr_values=a+b";
        using var request = Post(body);
        request.RequestUri = new("https://id.example/authorize?scope=a%20b");
        request.Version = HttpVersion.Version20;
        request.Headers.TransferEncodingChunked = true;
        var key = new HttpRequestOptionsKey<int>("item");
        request.Options.Set(key, 42);
        using (var converted = await issuer.Server.ConvertAuthorizeFormAsync(request, ct))
        {
            Assert.NotNull(converted);
            Assert.Equal(HttpMethod.Get, converted.Method);
            Assert.Equal(HttpVersion.Version20, converted.Version);
            Assert.Null(converted.Content);
            Assert.Null(converted.Headers.TransferEncodingChunked);
            Assert.Equal(request.Headers.Authorization, converted.Headers.Authorization);
            Assert.True(converted.Options.TryGetValue(key, out var value));
            Assert.Equal(42, value);
            var parsed = AuthorizeParameters.Parse(converted);
            Assert.Equal("a b", parsed.Scope);
            Assert.Equal("app", parsed.ClientId);
            Assert.Equal("code", parsed.ResponseType);
            Assert.Equal("", parsed.State);
            Assert.Null(parsed.Nonce);
            Assert.Equal("login", parsed.Prompt);
            Assert.Equal("0", parsed.MaxAge);
            Assert.Equal("a b", parsed.AcrValues);
            Assert.Null(await issuer.Server.ConvertAuthorizeFormAsync(converted, ct));
        }
        Assert.Equal(body, await request.Content!.ReadAsStringAsync(ct));
        request.RequestUri = new("https://id.example/authorize?client_id=other");
        Assert.Null(await issuer.Server.ConvertAuthorizeFormAsync(request, ct));
        request.RequestUri = new("https://id.example/authorize?state=one&state=two");
        Assert.Throws<OAuth2Exception>(() => AuthorizeParameters.Parse(request));
        using var repeated = Post("client_id=a&client_id=b");
        using var copy = await issuer.Server.ConvertAuthorizeFormAsync(repeated, ct);
        Assert.NotNull(copy);
        Assert.Throws<OAuth2Exception>(() => AuthorizeParameters.Parse(copy));
        using var large = Post(new string('x', ProtocolDefaults.MaxRequestBodyBytes + 1));
        await Assert.ThrowsAsync<OAuth2Exception>(() => issuer.Server.ConvertAuthorizeFormAsync(large, ct));
    }

    [Fact]
    public async Task CustomEndpointResolvesOnceAndHonorsCancellation()
    {
        var ct = TestContext.Current.CancellationToken;
        var issuer = new MemoryAuthorizationServer<Client, IAccount>(new() { Issuer = new("https://id.example/path") });
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://id.example/path/custom");
        var services = await issuer.Server.ResolveServicesAsync(request, ct);
        int calls = 0;
        var server = new AuthorizationServer<Client, IAccount>(new()
        {
            DiscoveryCacheControl = "private, max-age=120",
            Resolve = (incoming, token) =>
            {
                Assert.Same(request, incoming);
                Assert.Equal(ct, token);
                calls++;
                return Task.FromResult(services);
            }
        });
        Assert.Equal("private, max-age=120", server.DiscoveryCacheControl);
        var missing = new AuthorizationServer<Client, IAccount>(new()
        {
            Resolve = (_, _) => Task.FromResult<AuthorizationServices<Client, IAccount>>(null!)
        });
        await Assert.ThrowsAsync<InvalidOperationException>(() => missing.ResolveServicesAsync(request, ct));
        var unsafeServices = new AuthorizationServices<Client, IAccount>
        {
            Clients = services.Clients,
            Tokens = services.Tokens,
            Policy = services.Policy,
            Generator = services.Generator,
            Endpoints = new() { Token = new("http://issuer.example/token") }
        };
        Assert.Throws<ArgumentException>(() => new AuthorizationServer<Client, IAccount>(new() { Services = unsafeServices }));
        var resolved = await server.ResolveServicesAsync(request, ct);
        Assert.Same(services, resolved);
        Assert.False(resolved.OidcEnabled);
        var endpoints = resolved.ResolveEndpoints();
        Assert.Equal(services.Endpoints.Token, endpoints.Token);
        Assert.Equal("https://id.example/path/jwks", endpoints.Jwks?.OriginalString);
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => server.ResolveServicesAsync(request, cancelled.Token));
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task MissingUserServiceFailsAtEachConfigurationBoundary()
    {
        var services = Services(TimeProvider.System);
        Assert.Throws<ArgumentException>(() => new AuthorizationServer<Client, IAccount>(new() { Services = services, Password = new() }));
        var server = new AuthorizationServer<Client, IAccount>(new() { Password = new(), Resolve = (_, _) => Task.FromResult(services) });
        using var request = Post("grant_type=password");
        using var response = await server.HandleTokenRequestAsync(request, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
    }

    [Fact]
    public async Task LogoutMessagePrivacyAndCookieLines()
    {
        var ct = TestContext.Current.CancellationToken;
        var count = 0;
        var server = new AuthorizationServer<Client, IAccount>(new()
        {
            Resolve = (_, _) => throw new InvalidOperationException(),
            EndSessionAsync = (context, _) =>
            {
                count++;
                Assert.DoesNotContain("sensitive", JsonSerializer.Serialize(context), StringComparison.Ordinal);
                var result = new EndSessionResult
                {
                    Headers = [new("Set-Cookie", "a=sensitive"), new("Set-Cookie", "b=sensitive"), new("Location", "https://untrusted.example"), new("Cache-Control", "public")]
                };
                Assert.DoesNotContain("sensitive", JsonSerializer.Serialize(result), StringComparison.Ordinal);
                return Task.FromResult(result);
            }
        });
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri("https://id.example/end_session?logout_hint=sensitive"));
        request.Headers.Add("Cookie", "sensitive");
        using var reply = await server.HandleEndSessionRequestAsync(request, ct);
        Assert.Equal(HttpStatusCode.NoContent, reply.StatusCode);
        Assert.Equal(["a=sensitive", "b=sensitive"], reply.Headers.GetValues("Set-Cookie"));
        Assert.True(reply.Headers.CacheControl!.NoStore);
        Assert.Null(reply.Headers.Location);
        request.Method = HttpMethod.Get;
        request.RequestUri = new("https://id.example/end_session?id_token_hint=sensitive");
        using var hint = await server.HandleEndSessionRequestAsync(request, ct);
        Assert.Equal(HttpStatusCode.NoContent, hint.StatusCode);
        request.Method = HttpMethod.Delete;
        using var refused = await server.HandleEndSessionRequestAsync(request, ct);
        Assert.Equal(HttpStatusCode.MethodNotAllowed, refused.StatusCode);
        Assert.Equal(2, count);
    }

    [Fact]
    public async Task ResolutionIsSingleAndKeepsContentReadableAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var services = Services(clock);
        int calls = 0;
        async Task<AuthorizationServices<Client, IAccount>> ResolveAsync(HttpRequestMessage message, CancellationToken token)
        {
            calls++;
            Assert.Equal(ct, token);
            Assert.Equal(Grant, await message.Content!.ReadAsStringAsync(token).ConfigureAwait(true));
            if (calls > 1) throw new OAuth2Exception(ErrorCode.AccessDenied);
            return services;
        }
        Assert.Throws<ArgumentException>(() => new AuthorizationServer<Client, IAccount>(new() { Services = services, Resolve = ResolveAsync }));
        Assert.Throws<ArgumentException>(() => new AuthorizationServer<Client, IAccount>(new() { Services = services, MaxBodyBytes = 0 }));
        var server = new AuthorizationServer<Client, IAccount>(new() { Resolve = ResolveAsync, ClientCredentials = new(), Clock = clock, MaxBodyBytes = 60 });
        using var tooLarge = Post(new string('a', 61));
        using var largeResponse = await server.HandleTokenRequestAsync(tooLarge, ct);
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, largeResponse.StatusCode);
        using var duplicate = Post(Grant + "&scope=a&scope=b");
        using var invalid = await server.HandleTokenRequestAsync(duplicate, ct);
        Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);
        Assert.Equal(0, calls);
        using var request = Post();
        using var response = await server.HandleTokenRequestAsync(request, ct);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(1, calls);
        var json = JsonElement.Parse(await response.Content.ReadAsStringAsync(ct));
        Assert.NotNull(await services.Tokens.GetTokenAsync(json.GetProperty("access_token").GetString()!, ct));
        using var unknown = Post();
        using var denied = await server.HandleTokenRequestAsync(unknown, ct);
        Assert.Equal(HttpStatusCode.Unauthorized, denied.StatusCode);
        Assert.Equal(2, calls);
    }

    [Fact]
    public async Task StaticOptionsAndHeaderHandlingAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var services = Services(clock);
        var server = new AuthorizationServer<Client, IAccount>(new() { Services = services, ClientCredentials = new(), Clock = clock, ScopesSupported = Scope.Parse("read") });
        using var request = Post(Grant + "&scope=read");
        using var response = await server.HandleTokenRequestAsync(request, ct);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        request.Headers.Authorization = new("Basic", "wrong");
        using var failure = await server.HandleTokenRequestAsync(request, ct);
        Assert.Equal("Basic realm=\"Service\"", failure.Headers.WwwAuthenticate.ToString());
        using var disabled = Post();
        using var unsupported = await new AuthorizationServer<Client, IAccount>(new() { Services = services }).HandleTokenRequestAsync(disabled, ct);
        Assert.Equal(HttpStatusCode.BadRequest, unsupported.StatusCode);
    }

    private sealed class FaultedBody : HttpContent
    {
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) => Task.FromException(new IOException("private"));
        protected override bool TryComputeLength(out long length) { length = 0; return false; }
    }
    [Fact]
    public async Task UnreadableBodyAndTokenLimitAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var server = new AuthorizationServer<Client, IAccount>(new() { Services = Services(clock), ClientCredentials = new(), Clock = clock, Logger = Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance, MaxAccessTokenBytes = 1 });
        using var broken = new HttpRequestMessage(HttpMethod.Post, Target) { Content = new FaultedBody() };
        using var wrongMedia = await server.HandleTokenRequestAsync(broken, ct);
        Assert.Equal(HttpStatusCode.BadRequest, wrongMedia.StatusCode);
        broken.Content.Headers.ContentType = new("application/x-www-form-urlencoded");
        using var failed = await server.HandleTokenRequestAsync(broken, ct);
        Assert.Equal(HttpStatusCode.BadRequest, failed.StatusCode);
        Assert.DoesNotContain("private", await failed.Content.ReadAsStringAsync(ct), StringComparison.Ordinal);
        using var request = Post();
        using var response = await server.HandleTokenRequestAsync(request, ct);
        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
    }

    private sealed class BrokenStore(bool readThrows, bool revokeThrows) : ITokenStore<Client, IAccount>
    {
        private Token<Client, IAccount>? saved;
        internal bool Cleanup;
        public Task<Token<Client, IAccount>> SaveAsync(Token<Client, IAccount> token, CancellationToken cancellationToken = default)
        {
            saved = token;
            return Task.FromResult(token);
        }
        public Task<Token<Client, IAccount>?> GetTokenAsync(string accessToken, CancellationToken cancellationToken = default)
        {
            Assert.True(cancellationToken.CanBeCanceled);
            if (readThrows) throw new IOException("read failure");
            return Task.FromResult<Token<Client, IAccount>?>(new(saved!.AccessToken, saved.Client) { Scope = saved.Scope, AccessTokenExpiresAt = saved.AccessTokenExpiresAt, Confirmation = saved.Confirmation });
        }
        public Task<bool> RevokeAsync(string value, TokenTypeHint tokenType, CancellationToken cancellationToken = default)
        {
            Cleanup = cancellationToken.CanBeCanceled && saved!.AccessToken.MatchesPresented(value);
            return revokeThrows ? throw new OAuth2Exception(ErrorCode.InvalidClient) : Task.FromResult(true);
        }
        public Task<RefreshToken<Client, IAccount>?> GetRefreshTokenAsync(string refreshToken, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<RefreshToken<Client, IAccount>?> GetRevokedRefreshTokenAsync(string refreshToken, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<RefreshToken<Client, IAccount>> SaveRefreshTokenAsync(RefreshToken<Client, IAccount> token, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<bool> RevokeFamilyAsync(string familyId, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<bool> RevokeByUserAsync(string userId, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task BrokenDriverCleanupIsBoundedAsync(bool readThrows, bool revokeThrows)
    {
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var original = Services(clock);
        var store = new BrokenStore(readThrows, revokeThrows);
        var server = new AuthorizationServer<Client, IAccount>(new()
        {
            Services = new()
            {
                Clients = original.Clients,
                Policy = original.Policy,
                Tokens = store,
                Generator = original.Generator,
                AcceptResourceAsync = (_, _, resource, _, _, _) => Task.FromResult(resource == "https://api.example")
            },
            Clock = clock,
            ClientCredentials = new(),
            Logger = Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance
        });
        using var request = Post(Grant + "&resource=https://api.example");
        using var response = await server.HandleTokenRequestAsync(request, ct);
        Assert.True(store.Cleanup);
        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
    }

    private sealed record Person(string Id, string Username) : IAccount;
    private sealed class ThrowingLogger : Microsoft.Extensions.Logging.ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(Microsoft.Extensions.Logging.LogLevel logLevel) => true;
        public void Log<TState>(Microsoft.Extensions.Logging.LogLevel logLevel, Microsoft.Extensions.Logging.EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) => throw new IOException("broken sink");
    }
    [Fact]
    public async Task CommittedNotificationAndLoggingFailuresAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var people = new MemoryUserService<IAccount>();
        var person = new Person("u", "alice");
        people.Register(person, person.Username, new("password"));
        var clients = new MemoryClientService<Client, IAccount>(people);
        var client = new Client("app");
        clients.Register(client, new("secret"));
        var store = new MemoryTokenStore<Client, IAccount>(clients, people, clock);
        RefreshToken<Client, IAccount> Pair(string id) => new(new(new("access" + id), client, person) { Actor = new("a", "b") }, new("refresh" + id)) { FamilyId = "family", FamilyCreatedAt = clock.GetUtcNow() };
        var first = await store.SaveRefreshTokenAsync(Pair("1"), ct);
        RotatedOutRevocationEvent<Client, IAccount>? seen = null;
        bool unsafeNumber = false;
        var server = new AuthorizationServer<Client, IAccount>(new()
        {
            Clock = clock,
            Logger = new ThrowingLogger(),
            Services = new()
            {
                Clients = clients,
                Tokens = store,
                Policy = new DefaultTokenPolicy<Client, IAccount>(clock),
                Generator = new OpaqueTokenGenerator<Client, IAccount>(),
                OnRotatedOutRevocationAsync = (evt, _) => { seen = evt; throw new IOException("observer"); },
                IntrospectionClaimsAsync = (_, _) => Task.FromResult(new System.Text.Json.Nodes.JsonObject { ["counter"] = unsafeNumber ? long.MaxValue : 1, ["cnf"] = "forbidden" })
            }
        });
        using var request = Post("token=refresh1&token_type_hint=refresh_token");
        using var active = await server.HandleIntrospectionRequestAsync(request, ct);
        Assert.Equal(HttpStatusCode.OK, active.StatusCode);
        var fields = JsonElement.Parse(await active.Content.ReadAsStringAsync(ct));
        Assert.Equal(1, fields.GetProperty("counter").GetInt32());
        Assert.False(fields.TryGetProperty("cnf", out _));
        unsafeNumber = true;
        using var invalid = await server.HandleIntrospectionRequestAsync(request, ct);
        Assert.Equal(HttpStatusCode.InternalServerError, invalid.StatusCode);
        Assert.NotNull(await store.RotateAsync(first, Pair("2"), ct));
        using var revoked = await server.HandleRevocationRequestAsync(request, ct);
        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        Assert.NotNull(seen);
        Assert.True(seen.FamilyRevoked);
        Assert.Equal(client.Id, seen.Client.Id);
        Assert.Equal(person, Assert.IsType<Person>(seen.User));
        Assert.Equal("family", seen.FamilyId);
        Assert.Null(await store.GetRefreshTokenAsync("refresh2", ct));
    }
}
