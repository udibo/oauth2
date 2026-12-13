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
}
