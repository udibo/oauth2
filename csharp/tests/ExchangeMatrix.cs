using System.Text;
using System.Text.Json;
using Udibo.OAuth2.Testing;
using Xunit;
using YamlDotNet.RepresentationModel;

namespace Udibo.OAuth2.Tests;

public sealed class ExchangeMatrix
{
    private sealed record Client(string Id) : IClient
    {
        public IReadOnlySet<GrantType> Grants { get; } = new HashSet<GrantType> { GrantType.AuthorizationCode };
    }
    private sealed record User(string Id) : IUser;
    private sealed class Store(string outcome, MemoryTokenStore<Client, User> inner) : IAuthorizationCodeTokenStore<Client, User>
    {
        internal bool Replay;
        internal bool Called;
        public Task<CodeExchangeOutcome<Client, User>> ExchangeCodeAsync(string code, AuthorizationCode<Client, User> authorizationCode, IssuedToken<Client, User> token, CancellationToken cancellationToken = default)
        {
            Called = true;
            Assert.Null(token.Token.Nonce);
            CodeExchangeOutcome<Client, User> answer = outcome switch
            {
                "exchanged" => new CodeExchangeOutcome<Client, User>.Exchanged(token),
                "claimed" => new CodeExchangeOutcome<Client, User>.Claimed(),
                "refused" => new CodeExchangeOutcome<Client, User>.Refused(new(ErrorCode.InvalidScope)),
                "refused_server_error" => new CodeExchangeOutcome<Client, User>.Refused(new(ErrorCode.TemporarilyUnavailable)),
                "failed_client_error" => throw new OAuth2Exception(ErrorCode.InvalidScope),
                "failed_server_error" => throw new OAuth2Exception(ErrorCode.TemporarilyUnavailable),
                "failed_other" => throw new IOException("wrapped", new OAuth2Exception(ErrorCode.InvalidGrant)),
                _ => throw new NotSupportedException(outcome)
            };
            return Task.FromResult(answer);
        }
        public Task<bool> RevokeCodeAsync(string code, Client? client, string? codeVerifierHash, CancellationToken cancellationToken = default)
        {
            Replay = true;
            return Task.FromResult(true);
        }

        public Task<Token<Client, User>?> GetTokenAsync(string accessToken, CancellationToken cancellationToken = default) { return inner.GetTokenAsync(accessToken, cancellationToken); }
        public Task<RefreshToken<Client, User>?> GetRefreshTokenAsync(string refreshToken, CancellationToken cancellationToken = default)
        {

            return inner.GetRefreshTokenAsync(refreshToken, cancellationToken);
        }
        public Task<Token<Client, User>> SaveAsync(Token<Client, User> token, CancellationToken cancellationToken = default)
        {
            return inner.SaveAsync(token, cancellationToken);
        }
        public Task<RefreshToken<Client, User>> SaveRefreshTokenAsync(RefreshToken<Client, User> token, CancellationToken cancellationToken = default)
        {
            return inner.SaveRefreshTokenAsync(token, cancellationToken);
        }
        public Task<bool> RevokeAsync(string value, TokenTypeHint tokenType, CancellationToken cancellationToken = default)
        {
            return inner.RevokeAsync(value, tokenType, cancellationToken);
        }
        public Task<RefreshToken<Client, User>?> GetRevokedRefreshTokenAsync(string refreshToken, CancellationToken cancellationToken = default)
        {

            return inner.GetRevokedRefreshTokenAsync(refreshToken, cancellationToken);
        }
        public Task<bool> RevokeFamilyAsync(string familyId, CancellationToken cancellationToken = default)
        {
            return inner.RevokeFamilyAsync(familyId, cancellationToken);
        }
        public Task<bool> RevokeByUserAsync(string userId, CancellationToken cancellationToken = default)
        {
            return inner.RevokeByUserAsync(userId, cancellationToken);
        }
    }
    [Fact]
    public async Task CodeOutcomesAsync()
    {
        var yaml = new YamlStream();
        using var input = new StreamReader(new MemoryStream(Replay.Load("spec", "exchange.yaml")));
        yaml.Load(input);
        var rows = (YamlSequenceNode)Assert.Single(yaml.Documents).RootNode["outcomes"];
        Assert.NotEmpty(rows.Children);
        foreach (var row in rows.Children)
        {
            var kind = row["outcome"].ToString();
            var rule = row["grants"]["authorization_code"];
            await RunAsync(kind, rule, false);
            if (rule["replay_check"].ToString() == "lost_consume") await RunAsync(kind, rule, true);
        }
    }
    private static async Task RunAsync(string outcome, YamlNode rule, bool lost)
    {
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var people = new MemoryUserService<User>();
        var user = new User("person");
        people.Register(user, "alice", new("password"));
        var client = new Client("client");
        var clients = new MemoryClientService<Client, User>(people);
        clients.Register(client, new("secret"));
        var codes = new MemoryAuthorizationCodeService<Client, User>(clients, people, clock);
        var store = new Store(outcome, new(clients, people, clock, codes));
        var verifier = Pkce.GenerateVerifier();
        await codes.SaveAsync(new(new("code"), clock.GetUtcNow().AddMinutes(1), client, user) { Scope = Scope.Parse("openid"), Nonce = "nonce", Challenge = Pkce.Challenge(verifier), ChallengeMethod = "S256" }, ct).ConfigureAwait(false);
        bool prepareFailed = false, replayed = false;
        var server = new AuthorizationServer<Client, User>(new()
        {
            Services = new()
            {
                Clients = clients,
                Tokens = store,
                Policy = new DefaultTokenPolicy<Client, User>(clock, familyLifetime: TimeSpan.FromDays(15)),
                Generator = new OpaqueTokenGenerator<Client, User>(),
                Codes = codes,
                Issuer = new("https://issuer.example"),
                AcceptResourceAsync = (_, _, _, _, _, _) => Task.FromResult(true),
                PrepareIdTokenAsync = async (_, token) =>
                {
                    if (!prepareFailed) { prepareFailed = true; throw new IOException("signer"); }
                    if (lost) await codes.RevokeAsync("code", token).ConfigureAwait(false);
                    return new Secret("signed");
                },
                OnCodeReuseAsync = (_, _, _) => { replayed = true; return Task.CompletedTask; }
            },
            AuthorizationCode = new(),
            Clock = clock
        });
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri("https://issuer.example/token"))
        {
            Content = new StringContent("grant_type=authorization_code&code=code&code_verifier=" + verifier.Expose(), Encoding.UTF8, "application/x-www-form-urlencoded")
        };
        request.Headers.TryAddWithoutValidation("Authorization", new BasicAuth("client", new("secret")).Encode().Expose());
        using var first = await server.HandleTokenRequestAsync(request, ct).ConfigureAwait(false);
        Assert.Equal(500, (int)first.StatusCode);
        Assert.False(store.Called);
        Assert.NotNull(await codes.GetAsync("code", ct).ConfigureAwait(false));
        using var result = await server.HandleTokenRequestAsync(request, ct).ConfigureAwait(false);
        Assert.True(store.Called);
        var json = JsonElement.Parse(await result.Content.ReadAsStringAsync(ct).ConfigureAwait(false));
        string expected = rule["error"].ToString();
        if (expected == "store") expected = outcome.EndsWith("server_error", StringComparison.Ordinal) ? "temporarily_unavailable" : "invalid_scope";
        if (expected == "null") Assert.Equal("signed", json.GetProperty("id_token").GetString());
        else Assert.Equal(expected, json.GetProperty("error").GetString());
        Assert.Equal(bool.Parse(rule["consume"].ToString()), await codes.GetAsync("code", ct).ConfigureAwait(false) == null);
        Assert.Equal(rule["replay_check"].ToString() == "true" || lost, store.Replay);
        Assert.Equal(store.Replay, replayed);
    }
}
