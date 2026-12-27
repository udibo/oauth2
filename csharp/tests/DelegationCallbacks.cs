using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class DelegationCallbacks
{
    private sealed record App(string Id) : IClient
    {
        public IReadOnlySet<GrantType> Grants { get; } = new HashSet<GrantType> { GrantType.TokenExchange };
    }
    private sealed record Person(string Id) : IUser;
    private static readonly Uri Endpoint = new("https://example.org/token");

    [Fact]
    public async Task SignedSubjectExpiry()
    {
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.FromUnixTimeSeconds(1000));
        var users = new MemoryUserService<Person>();
        var clients = new MemoryClientService<App, Person>(users);
        var person = new Person("person");
        var app = new App("app");
        users.Register(person, "person", new("password"));
        clients.Register(app, new("secret"));
        var key = SigningKey.Generate();
        foreach (var item in JsonNode.Parse(Replay.Load("vectors", "subject-expiry.json"))!["cases"]!.AsArray())
        {
            var row = item!.AsObject();
            var store = new MemoryTokenStore<App, Person>(clients, users, clock);
            var jwt = key.Sign(row["claims"]!.AsObject(), "at+jwt");
            await store.SaveAsync(new(jwt, app, person) { AccessTokenExpiresAt = clock.GetUtcNow().AddMinutes(1), Claims = new JsonObject() }, ct);
            var server = new AuthorizationServer<App, Person>(new()
            {
                Clock = clock,
                Services = new() { Issuer = new Uri("https://issuer.example"), SigningKeys = new([key]), Tokens = store, Clients = clients, Generator = new OpaqueTokenGenerator<App, Person>(), Policy = new DefaultTokenPolicy<App, Person>(clock) },
                TokenExchange = new() { AllowMissingSubjectExpiryForIssuer = row["allow"]?.GetValue<string>() }
            });
            using var request = new HttpRequestMessage(HttpMethod.Post, Endpoint) { Content = new StringContent($"grant_type={GrantType.TokenExchange}&subject_token={jwt.Expose()}&subject_token_type=urn:ietf:params:oauth:token-type:access_token", Encoding.UTF8, "application/x-www-form-urlencoded") };
            request.Headers.TryAddWithoutValidation("Authorization", new BasicAuth("app", new("secret")).Encode().Expose());
            using var response = await server.HandleTokenRequestAsync(request, ct);
            Assert.Equal(row["accepted"]!.GetValue<bool>() ? HttpStatusCode.OK : HttpStatusCode.BadRequest, response.StatusCode);
            if (!response.IsSuccessStatusCode)
                Assert.Equal("invalid_request", JsonNode.Parse(await response.Content.ReadAsStringAsync(ct))!["error"]!.GetValue<string>());
        }
    }

    [Fact]
    public async Task AuditFailureDoesNotMaskPolicyDecision()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new TokenExchangeGrant<App, Person> { MaxActorDepth = 9 });
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var users = new MemoryUserService<Person>();
        var clients = new MemoryClientService<App, Person>(users);
        var person = new Person("person");
        var app = new App("app");
        users.Register(person, "person", new("password"));
        clients.Register(app, new("secret"));
        var store = new MemoryTokenStore<App, Person>(clients, users, clock);
        var key = SigningKey.Generate();
        var issuer = new Uri("https://example.org");
        var jwt = key.Sign(new JsonObject { ["exp"] = 500, ["iat"] = 0, ["may_act"] = new JsonObject { ["sub"] = "app", ["client_id"] = "app", ["iss"] = issuer.OriginalString } }, "at+jwt");
        await store.SaveAsync(new(jwt, app, person) { AccessTokenExpiresAt = clock.GetUtcNow().AddMinutes(1) }, ct);
        TokenExchangeEvent<App, Person>? observed = null;
        var accept = false;
        var server = new AuthorizationServer<App, Person>(new()
        {
            Clock = clock,
            Services = new() { Issuer = issuer, SigningKeys = new([key]), Tokens = store, Clients = clients, Generator = new OpaqueTokenGenerator<App, Person>(), Policy = new DefaultTokenPolicy<App, Person>(clock) },
            TokenExchange = new()
            {
                MayActAsync = (context, token) => Task.FromResult(accept && context.Client == app && context.Subject.User == person && context.ActorToken == null && context.Resource == null && context.Scope == null && context.Actor.ClientId == "app" && token == ct),
                ImpersonationAsync = (_, _) => Task.FromResult(true),
                OnExchangeAsync = (entry, _) => { observed = entry; throw new InvalidOperationException(); }
            }
        });
        foreach (var outcome in new[] { false, true })
        {
            accept = outcome;
            using var request = new HttpRequestMessage(HttpMethod.Post, Endpoint) { Content = new StringContent($"grant_type={GrantType.TokenExchange}&subject_token={jwt.Expose()}&subject_token_type=urn:ietf:params:oauth:token-type:access_token", Encoding.UTF8, "application/x-www-form-urlencoded") };
            request.Headers.TryAddWithoutValidation("Authorization", new BasicAuth("app", new("secret")).Encode().Expose());
            using var response = await server.HandleTokenRequestAsync(request, ct);
            Assert.NotNull(observed);
            Assert.Equal(outcome, observed.Issued);
            Assert.Equal(outcome ? HttpStatusCode.OK : HttpStatusCode.BadRequest, response.StatusCode);
            Assert.Equal(person, observed.User);
            Assert.Equal(app.Id, observed.SubjectClientId);
            Assert.Equal(outcome, observed.Error == null);
            if (outcome)
            {
                Assert.Null(observed.Actor);
                Assert.Equal(clock.GetUtcNow().AddMinutes(1), observed.ExpiresAt);
            }
        }
    }
}
