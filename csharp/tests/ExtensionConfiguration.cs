using System.Net;
using System.Text;
using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class ExtensionConfiguration
{
    private static readonly GrantType Custom = GrantType.Parse("urn:example:extension");
    private static readonly Uri Endpoint = new("https://example.org/token");
    private sealed record Client(string Id) : IClient
    {
        public IReadOnlySet<GrantType> Grants { get; } = new HashSet<GrantType> { Custom };
    }
    private sealed record Person(string Id) : IUser;
    [Fact]
    public async Task ExtensionGenerationUsesInjectedClockAndDefersCommit()
    {
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var people = new MemoryUserService<Person>();
        var clients = new MemoryClientService<Client, Person>(people);
        var client = new Client("app");
        var person = new Person("person");
        clients.Register(client, new("secret"));
        people.Register(person, "user", new("password"));
        var store = new MemoryTokenStore<Client, Person>(clients, people, clock);
        var policy = new DefaultTokenPolicy<Client, Person>(clock);
        var generator = new OpaqueTokenGenerator<Client, Person>();
        var settings = new GrantSettings { AllowRefreshToken = true, Clock = clock };
        var end = clock.GetUtcNow().AddMinutes(1);
        var request = new AccessTokenRequest<Client, Person>(client, person) { ExpiresAt = end };
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Grants.GenerateTokenAsync(policy, generator, request, settings, new(true)));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Grants.AcceptScopeAsync(policy, client, person, null, new(true)));
        var proposed = await Grants.GenerateTokenAsync(policy, generator, request, settings, ct);
        var pair = Assert.IsType<IssuedToken<Client, Person>.WithRefresh>(proposed);
        Assert.Equal(end, pair.Token.AccessTokenExpiresAt);
        Assert.Equal(end, pair.Refresh.RefreshTokenExpiresAt);
        Assert.Equal(clock.GetUtcNow(), pair.Refresh.FamilyCreatedAt);
        Assert.Null(await store.GetTokenAsync(pair.Token.AccessToken.Expose(), ct));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => Grants.SaveIssuedTokenAsync(store, proposed, new(true)));
        await Grants.SaveIssuedTokenAsync(store, proposed, ct);
        Assert.NotNull(await store.GetRefreshTokenAsync(pair.Refresh.Credential.Expose(), ct));
        Assert.IsType<IssuedToken<Client, Person>.Access>(await Grants.GenerateTokenAsync(policy, generator, new(client, null), settings, ct));
        Assert.IsType<IssuedToken<Client, Person>.Access>(await Grants.GenerateTokenAsync(policy, generator, request, cancellationToken: ct));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => Grants.GenerateTokenAsync(policy, generator, request, settings with { MaxAccessTokenBytes = 0 }, ct));
    }

    [Fact]
    public async Task ValidateRegistrationAndCommitOnlyAfterPreparation()
    {
        var ct = TestContext.Current.CancellationToken;
        var people = new MemoryUserService<Person>();
        var clients = new MemoryClientService<Client, Person>(people);
        var client = new Client("app");
        var person = new Person("person");
        clients.Register(client, new("secret"));
        people.Register(person, "user", new("password"));
        var store = new MemoryTokenStore<Client, Person>(clients, people, TimeProvider.System);
        var fail = true;
        var nonces = new List<string?>();
        var commits = 0;
        var checks = 0;
        var services = new AuthorizationServices<Client, Person>
        {
            Issuer = new("https://example.org"),
            Clients = clients,
            Tokens = store,
            Policy = new DefaultTokenPolicy<Client, Person>(TimeProvider.System),
            Generator = new OpaqueTokenGenerator<Client, Person>(),
            PrepareIdTokenAsync = (token, _) => { nonces.Add(token.Nonce); return fail ? throw new InvalidOperationException() : Task.FromResult<Secret?>(new("signed")); }
        };
        ExtensionGrant<Client, Person> Grant(GrantType type) => new()
        {
            Type = type,
            AuthenticateClientAsync = (input, _, _) => { Assert.Equal(Endpoint, input.BorrowRequest().RequestUri); return Task.FromResult(new AuthenticatedClient<Client>(client, ClientAuthenticationMethod.ClientSecretBasic)); },
            SingletonParameters = ["assertion"],
            IssuesIdToken = true,
            IssuedTokenType = "urn:example:credential",
            ValidateServices = s => { Assert.Same(services, s); checks++; },
            PrepareAsync = (request, token) =>
            {
                Assert.Same(services, request.Services);
                Assert.Equal(ct, token);
                Assert.True(request.Input.Values("assertion").Single().MatchesPresented("proof"));
                var proposed = new Token<Client, Person>(new("access"), request.Caller.Client, person) { Nonce = "first", Scope = request.Scope, Confirmation = request.Confirmation };
                return Task.FromResult(new GrantIssuance<Client, Person>
                {
                    Token = new IssuedToken<Client, Person>.Access(proposed),
                    CommitAsync = async cancellationToken =>
                    {
                        commits++;
                        await store.SaveAsync(proposed, cancellationToken).ConfigureAwait(true);
                        var persisted = await store.GetTokenAsync(proposed.AccessToken.Expose(), cancellationToken).ConfigureAwait(true);
                        return new IssuedToken<Client, Person>.Access(persisted!);
                    }
                });
            }
        };
        var grant = Grant(Custom);
        Assert.Throws<ArgumentException>(() => new AuthorizationServer<Client, Person>(new() { Services = services, ExtraGrants = [grant, grant] }));
        Assert.Throws<ArgumentException>(() => new AuthorizationServer<Client, Person>(new() { Services = services, ExtraGrants = [Grant(GrantType.Password)] }));
        var server = new AuthorizationServer<Client, Person>(new() { Services = services, ExtraGrants = [grant] });
        Assert.Equal(1, checks);
        using var metadataRequest = new HttpRequestMessage(HttpMethod.Get, Endpoint);
        var dynamicServer = new AuthorizationServer<Client, Person>(new()
        {
            Resolve = (_, _) => Task.FromResult(services),
            ExtraGrants = [grant]
        });
        using var metadata = await dynamicServer.HandleMetadataRequestAsync(metadataRequest, ct);
        Assert.Equal(HttpStatusCode.OK, metadata.StatusCode);
        Assert.Equal(2, checks);
        foreach (var error in new[] { true, false })
        {
            fail = error;
            using var request = new HttpRequestMessage(HttpMethod.Post, Endpoint) { Content = new StringContent($"grant_type={Custom}&scope=openid&assertion=proof", Encoding.UTF8, "application/x-www-form-urlencoded") };
            request.Headers.TryAddWithoutValidation("Authorization", new BasicAuth("app", new("secret")).Encode().Expose());
            using var response = await server.HandleTokenRequestAsync(request, ct);
            Assert.Equal(error ? HttpStatusCode.InternalServerError : HttpStatusCode.OK, response.StatusCode);
            Assert.Equal(error ? 0 : 1, commits);
            if (!error) Assert.Equal(new string?[] { "first", "first", null }, nonces);
        }
    }
}
