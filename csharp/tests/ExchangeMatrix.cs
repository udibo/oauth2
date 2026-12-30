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
        public IReadOnlySet<GrantType> Grants { get; } = new HashSet<GrantType> { GrantType.AuthorizationCode, GrantType.DeviceCode, GrantType.RefreshToken };
    }
    private sealed record User(string Id) : IUser;
    private sealed class Store(string outcome, MemoryTokenStore<Client, User> inner) : IDeviceCodeTokenStore<Client, User>, IAuthorizationCodeTokenStore<Client, User>, IRefreshTokenStore<Client, User>
    {
        internal readonly TaskCompletionSource<string> Reading = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource Resume = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public Task<RefreshToken<Client, User>?> RotateAsync(RefreshToken<Client, User> current, RefreshToken<Client, User> successor, CancellationToken cancellationToken = default)
            => inner.RotateAsync(current, successor, cancellationToken);
        public Task<bool> HasLiveRefreshTokenAsync(string familyId, CancellationToken cancellationToken = default)
            => inner.HasLiveRefreshTokenAsync(familyId, cancellationToken);
        public Task<bool> IsWithinReplayGraceAsync(RefreshToken<Client, User> tombstone, TimeSpan grace, CancellationToken cancellationToken = default)
            => inner.IsWithinReplayGraceAsync(tombstone, grace, cancellationToken);
        internal bool Replay;
        internal bool Called;
        public Task<CodeExchangeOutcome<Client, User>> ExchangeDeviceCodeAsync(string deviceCode, DeviceAuthorization<Client, User> authorization, IssuedToken<Client, User> token, CancellationToken cancellationToken = default) => Outcome(token);
        public Task<CodeExchangeOutcome<Client, User>> ExchangeCodeAsync(string code, AuthorizationCode<Client, User> authorizationCode, IssuedToken<Client, User> token, CancellationToken cancellationToken = default) => outcome == "race" ? inner.ExchangeCodeAsync(code, authorizationCode, token, cancellationToken) : Outcome(token);
        private Task<CodeExchangeOutcome<Client, User>> Outcome(IssuedToken<Client, User> token)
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
            if (outcome == "race") return inner.RevokeCodeAsync(code, client, codeVerifierHash, cancellationToken);
            return Task.FromResult(true);
        }

        public async Task<Token<Client, User>?> GetTokenAsync(string accessToken, CancellationToken cancellationToken = default)
        {
            if (outcome == "access-lost") return null;
            if (outcome == "race")
            {
                Reading.TrySetResult(accessToken);
                await Resume.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            return await inner.GetTokenAsync(accessToken, cancellationToken).ConfigureAwait(false);
        }
        public async Task<RefreshToken<Client, User>?> GetRefreshTokenAsync(string refreshToken, CancellationToken cancellationToken = default)
        {
            if (outcome == "refresh-lost") return null;
            var stored = await inner.GetRefreshTokenAsync(refreshToken, cancellationToken).ConfigureAwait(false);
            return outcome == "access-lost" && stored != null ? new(new(stored.Token.AccessToken, stored.Token.Client, stored.Token.User), stored.Credential) : stored;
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
    [Theory]
    [InlineData("access-lost")]
    [InlineData("refresh-lost")]
    public async Task PartlyStoredPairIsRevokedAsync(string outcome)
    {
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var people = new MemoryUserService<User>();
        var user = new User("person");
        people.Register(user, "alice", new("password"));
        var client = new Client("client");
        var clients = new MemoryClientService<Client, User>(people);
        clients.Register(client, new("secret"));
        var inner = new MemoryTokenStore<Client, User>(clients, people, clock);
        var store = new Store(outcome, inner);
        var options = new AuthorizationServerOptions<Client, User>
        {
            Services = new()
            {
                Clients = clients,
                Tokens = store,
                Policy = new DefaultTokenPolicy<Client, User>(clock),
                Generator = new OpaqueTokenGenerator<Client, User>()
            },
            Clock = clock
        };
        var token = new Token<Client, User>(new("access"), client, user) { Confirmation = new("thumbprint") };
        var saved = await inner.SaveRefreshTokenAsync(new(token, new("refresh")) { FamilyId = "family", FamilyCreatedAt = clock.GetUtcNow() }, ct).ConfigureAwait(true);
        var issued = new IssuedToken<Client, User>.WithRefresh(saved);
        var refusal = await Assert.ThrowsAsync<OAuth2Exception>(() => ClientCredentialsGrant.VerifySavedAsync(store, issued, issued, options, ct, replayCanRevoke: true)).ConfigureAwait(true);
        Assert.Equal(outcome == "access-lost" ? ErrorCode.ServerError : ErrorCode.InvalidGrant, refusal.Code);
        Assert.Null(await inner.GetTokenAsync("access", ct).ConfigureAwait(true));
    }
    [Fact]
    public async Task NarrowRefreshRetainsFamilyScopeAsync()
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
        var inner = new MemoryTokenStore<Client, User>(clients, people, clock, codes);
        var endpoint = new Uri("https://issuer.example/token");
        var server = new AuthorizationServer<Client, User>(new()
        {
            Services = new()
            {
                Clients = clients,
                Tokens = inner,
                Policy = new DefaultTokenPolicy<Client, User>(clock),
                Generator = new OpaqueTokenGenerator<Client, User>(),
                Endpoints = new() { Token = endpoint }
            },
            RefreshToken = new(),
            Clock = clock
        });
        var token = new Token<Client, User>(new("initial"), client, user) { Scope = Scope.Parse("read write") };
        await inner.SaveRefreshTokenAsync(new(token, new("renew")) { FamilyId = "family", FamilyCreatedAt = clock.GetUtcNow() }, ct).ConfigureAwait(true);
        async Task<JsonElement> RotateAsync(string value, string suffix)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, endpoint)
            {
                Content = new StringContent($"grant_type=refresh_token&refresh_token={Uri.EscapeDataString(value)}{suffix}", Encoding.UTF8, "application/x-www-form-urlencoded")
            };
            request.Headers.Add("Authorization", new BasicAuth("client", new("secret")).Encode().Expose());
            using var response = await server.HandleTokenRequestAsync(request, ct).ConfigureAwait(true);
            return JsonSerializer.Deserialize<JsonElement>(await response.Content.ReadAsStringAsync(ct).ConfigureAwait(true));
        }
        var narrow = await RotateAsync("renew", "&scope=read").ConfigureAwait(true);
        Assert.Equal("read", narrow.GetProperty("scope").GetString());
        var next = narrow.GetProperty("refresh_token").GetString()!;
        var stored = await inner.GetRefreshTokenAsync(next, ct).ConfigureAwait(true);
        Assert.Equal(token.Scope, stored!.RefreshScope);
        Assert.Equal("read", stored.Token.Scope!.ToString());
        async Task<string?> InspectScopeAsync(string value, string hint)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(endpoint, "/introspect"))
            {
                Content = new StringContent($"token={Uri.EscapeDataString(value)}&token_type_hint={hint}", Encoding.UTF8, "application/x-www-form-urlencoded")
            };
            request.Headers.Add("Authorization", new BasicAuth("client", new("secret")).Encode().Expose());
            using var response = await server.HandleIntrospectionRequestAsync(request, ct).ConfigureAwait(true);
            response.EnsureSuccessStatusCode();
            var fields = JsonElement.Parse(await response.Content.ReadAsStringAsync(ct).ConfigureAwait(true));
            Assert.True(fields.GetProperty("active").GetBoolean());
            return fields.GetProperty("scope").GetString();
        }
        Assert.Equal("read write", await InspectScopeAsync(next, "refresh_token").ConfigureAwait(true));
        Assert.Equal("read", await InspectScopeAsync(narrow.GetProperty("access_token").GetString()!, "access_token").ConfigureAwait(true));
        var excess = await RotateAsync(next, "&scope=admin").ConfigureAwait(true);
        Assert.Equal("invalid_scope", excess.GetProperty("error").GetString());
        var full = await RotateAsync(next, "").ConfigureAwait(true);
        Assert.Equal("read write", full.GetProperty("scope").GetString());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ReplayDuringProofReadbackAsync(bool refresh)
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
        var inner = new MemoryTokenStore<Client, User>(clients, people, clock, codes);
        var endpoint = new Uri("https://issuer.example/token");
        using var key = DpopKey.Generate(clock);
        using var other = DpopKey.Generate(clock);
        for (var i = 0; i < 50; i++)
        {
            var store = new Store("race", inner);
            var server = new AuthorizationServer<Client, User>(new()
            {
                Services = new()
                {
                    Clients = clients,
                    Tokens = store,
                    Policy = new DefaultTokenPolicy<Client, User>(clock, familyLifetime: TimeSpan.FromDays(15)),
                    Generator = new OpaqueTokenGenerator<Client, User>(),
                    Codes = codes,
                    Endpoints = new() { Token = endpoint }
                },
                AuthorizationCode = new(),
                RefreshToken = new(),
                ProofVerifier = new DpopVerifier(new MemoryDpopReplayStore(clock), clock),
                Clock = clock
            });
            var code = Guid.NewGuid().ToString("N");
            var verifier = Pkce.GenerateVerifier();
            string form;
            if (refresh)
            {
                var accessToken = new Token<Client, User>(new("at-" + code), client, user) { Confirmation = new(key.Thumbprint) };
                await inner.SaveRefreshTokenAsync(new(accessToken, new(code)) { FamilyId = code, FamilyCreatedAt = clock.GetUtcNow() }, ct).ConfigureAwait(true);
                form = $"grant_type=refresh_token&refresh_token={code}";
            }
            else
            {
                await codes.SaveAsync(new(new(code), clock.GetUtcNow().AddMinutes(1), client, user)
                {
                    DpopJkt = key.Thumbprint,
                    Challenge = Pkce.Challenge(verifier),
                    ChallengeMethod = "S256"
                }, ct).ConfigureAwait(true);
                form = $"grant_type=authorization_code&code={code}&code_verifier={verifier.Expose()}";
            }
            async Task<HttpResponseMessage> RedeemAsync(string proof)
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, endpoint)
                {
                    Content = new StringContent(form, Encoding.UTF8, "application/x-www-form-urlencoded")
                };
                request.Headers.Add("Authorization", new BasicAuth("client", new("secret")).Encode().Expose());
                request.Headers.Add("DPoP", proof);
                return await server.HandleTokenRequestAsync(request, ct).ConfigureAwait(true);
            }
            var first = RedeemAsync(key.CreateProof(new(HttpMethod.Post, endpoint)).Expose());
            // Hold the first response after atomic exchange until replay has revoked its token.
            var access = await store.Reading.Task.WaitAsync(TimeSpan.FromSeconds(10), ct).ConfigureAwait(true);
            using var replay = await RedeemAsync((!refresh && i % 2 == 0 ? other : key).CreateProof(new(HttpMethod.Post, endpoint)).Expose()).ConfigureAwait(true);
            store.Resume.SetResult();
            using var original = await first.ConfigureAwait(true);
            if (refresh)
            {
                Assert.False(await inner.HasLiveRefreshTokenAsync(code, ct).ConfigureAwait(true));
            }
            else
            {
                Assert.True(store.Replay);
                Assert.Null(await codes.GetAsync(code, ct).ConfigureAwait(true));
            }
            Assert.Null(await inner.GetTokenAsync(access, ct).ConfigureAwait(true));
            foreach (var response in new[] { replay, original })
            {
                Assert.Equal(400, (int)response.StatusCode);
                var body = JsonElement.Parse(await response.Content.ReadAsStringAsync(ct).ConfigureAwait(true));
                Assert.Equal("invalid_grant", body.GetProperty("error").GetString());
                Assert.False(body.TryGetProperty("access_token", out _));
                Assert.False(body.TryGetProperty("refresh_token", out _));
            }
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
            await RunAsync(kind, row["grants"]["device_code"], false, true);
            var rule = row["grants"]["authorization_code"];
            await RunAsync(kind, rule, false);
            if (rule["replay_check"].ToString() == "lost_consume") await RunAsync(kind, rule, true);
        }
    }
    private static async Task RunAsync(string outcome, YamlNode rule, bool lost, bool device = false)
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
        var devices = new MemoryDeviceAuthorizationService<Client, User>(clients, people, clock);
        if (device) await devices.SaveAsync(new(new("device"), new("user"), clock.GetUtcNow().AddMinutes(1), client, TimeSpan.FromSeconds(5)) { User = user, Scope = Scope.Parse("openid") }, ct).ConfigureAwait(false);
        var store = new Store(outcome, new(clients, people, clock, codes, devices));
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
                Devices = devices,
                VerificationUri = new("https://issuer.example/device"),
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
            DeviceCode = new(),
            Clock = clock
        });
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri("https://issuer.example/token"))
        {
            Content = new StringContent(device ? "grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code=device" : "grant_type=authorization_code&code=code&code_verifier=" + verifier.Expose(), Encoding.UTF8, "application/x-www-form-urlencoded")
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
        if (device)
        {
            var live = await devices.GetByDeviceCodeAsync("device", ct).ConfigureAwait(false);
            Assert.Equal(bool.Parse(rule["consume"].ToString()), live == null);
            if (outcome is "refused_server_error" or "failed_server_error" or "failed_other")
                Assert.Equal(clock.GetUtcNow(), live?.LastPolled);
            Assert.False(store.Replay);
            return;
        }
        Assert.Equal(bool.Parse(rule["consume"].ToString()), await codes.GetAsync("code", ct).ConfigureAwait(false) == null);
        Assert.Equal(rule["replay_check"].ToString() == "true" || lost, store.Replay);
        Assert.Equal(store.Replay, replayed);
    }

    private sealed class ConcurrentPoll(bool readFault) : IDeviceAuthorizationService<Client, User>
    {
        public TimeSpan Lifetime => TimeSpan.FromMinutes(5);
        public TimeSpan Interval => TimeSpan.FromSeconds(5);
        private readonly TaskCompletionSource started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource claimed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public Task Started => started.Task;
        public void Claim() => claimed.SetResult();
        public Task<DeviceAuthorization<Client, User>?> GetByDeviceCodeAsync(string code, CancellationToken cancellationToken = default)
        {
            if (claimed.Task.IsCompleted && readFault) throw new IOException("read failed");
            return Task.FromResult<DeviceAuthorization<Client, User>?>(claimed.Task.IsCompleted ? null :
                new(new(code), new(""), DateTimeOffset.UnixEpoch.Add(Lifetime), new("tv"), Interval));
        }
        public async Task<DeviceAuthorization<Client, User>> UpdateLastPolledAsync(DeviceAuthorizationKey key, TimeSpan interval, CancellationToken cancellationToken = default)
        {
            started.SetResult();
            await claimed.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            throw new IOException("write failed");
        }
        public Task<Secret> GenerateDeviceCodeAsync(Client client, Scope? scope = null, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<Secret> GenerateUserCodeAsync(Client client, Scope? scope = null, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<DateTimeOffset> ExpiresAtAsync(Client client, Scope? scope = null, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<DeviceAuthorization<Client, User>> SaveAsync(DeviceAuthorization<Client, User> authorization, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<DeviceAuthorization<Client, User>?> GetByUserCodeAsync(string code, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<DeviceAuthorization<Client, User>> ApproveAsync(DeviceAuthorizationKey key, User user, Scope? scope = null, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<DeviceAuthorization<Client, User>> DenyAsync(DeviceAuthorizationKey key, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<bool> RevokeAsync(DeviceAuthorizationKey key, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ConcurrentClaimDuringFailedPoll(bool readFault)
    {
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var users = new MemoryUserService<User>();
        var clients = new MemoryClientService<Client, User>(users);
        clients.Register(new("tv"));
        var devices = new ConcurrentPoll(readFault);
        var server = new AuthorizationServer<Client, User>(new()
        {
            Clock = clock,
            DeviceCode = new(),
            Services = new()
            {
                Clients = clients,
                Devices = devices,
                VerificationUri = new("https://issuer.example/device"),
                Tokens = new MemoryTokenStore<Client, User>(clients, users, clock),
                Policy = new DefaultTokenPolicy<Client, User>(clock),
                Generator = new OpaqueTokenGenerator<Client, User>()
            }
        });
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri("https://issuer.example/token"))
        {
            Content = new StringContent("client_id=tv&grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code=device", Encoding.UTF8, "application/x-www-form-urlencoded")
        };
        async Task ClaimAsync()
        {
            await devices.Started.WaitAsync(TimeSpan.FromSeconds(5), ct).ConfigureAwait(true);
            devices.Claim();
        }
        var claim = ClaimAsync();
        using var response = await server.HandleTokenRequestAsync(request, ct).ConfigureAwait(true);
        await claim.ConfigureAwait(true);
        Assert.Equal(readFault ? 500 : 400, (int)response.StatusCode);
    }

    [Fact]
    public async Task FractionalPollIntervalIsNotRepresentable()
    {
        var users = new MemoryUserService<User>();
        var clients = new MemoryClientService<Client, User>(users);
        clients.Register(new("tv"));
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var devices = new MemoryDeviceAuthorizationService<Client, User>(clients, users, clock, interval: TimeSpan.FromMilliseconds(1500));
        var server = new AuthorizationServer<Client, User>(new()
        {
            Clock = clock,
            DeviceCode = new(),
            Services = new()
            {
                Clients = clients,
                Devices = devices,
                VerificationUri = new("https://issuer.example/device"),
                Tokens = new MemoryTokenStore<Client, User>(clients, users, clock, devices: devices),
                Policy = new DefaultTokenPolicy<Client, User>(clock),
                Generator = new OpaqueTokenGenerator<Client, User>()
            }
        });
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri("https://issuer.example/device_authorization"))
        {
            Content = new StringContent("client_id=tv", Encoding.UTF8, "application/x-www-form-urlencoded")
        };
        using var response = await server.HandleDeviceAuthorizationRequestAsync(request, TestContext.Current.CancellationToken);
        Assert.Equal(500, (int)response.StatusCode);
    }
}
