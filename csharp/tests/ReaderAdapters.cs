using System.Text.Json;
using System.Text.Json.Nodes;
using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class ReaderAdapters
{
    private sealed record Client(string Id) : IClient;
    private sealed record User(string Id) : IUser;
    private static readonly AccessTokenMapping<Client, User> Mapping = new()
    {
        GetClientAsync = (claims, _) => Task.FromResult<Client?>(new(claims.GetProperty("client_id").GetString()!)),
        GetUserAsync = (claims, _) => Task.FromResult<User?>(new(claims.GetProperty("sub").GetString()!))
    };
    private sealed class Handler : HttpMessageHandler
    {
        internal int Posts;
        internal string Keys = "{}";
        internal string Introspected = """{"active":false}""";
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.Method == HttpMethod.Post)
            {
                Assert.Equal("Basic", request.Headers.Authorization?.Scheme);
                Posts++;
                return Task.FromResult(new HttpResponseMessage() { Content = new StringContent(Introspected) });
            }
            return Task.FromResult(new HttpResponseMessage() { Content = new StringContent(Keys) });
        }
    }
    [Fact]
    public async Task RemoteJwsVectorsAsync()
    {
        var data = JsonElement.Parse(Replay.Load("vectors", "jws.json"));
        var clock = new ManualClock(DateTimeOffset.FromUnixTimeSeconds(data.GetProperty("now").GetInt64()));
        var issuer = new Uri(data.GetProperty("issuer").GetString()!);
        using var handler = new Handler();
        using var http = new HttpClient(handler, false);
        var settings = new JwksTokenReaderOptions
        {
            Issuer = issuer,
            Audience = data.GetProperty("audience").GetString()!,
            Clock = clock,
            ClockSkew = TimeSpan.Zero,
            TrustedHttpClient = http,
            Jwks = new(issuer, "keys")
        };
        foreach (var row in data.GetProperty("verify").EnumerateArray())
        {
            var key = JsonNode.Parse(data.GetProperty("keys").GetProperty(row.GetProperty("key").GetString()!).GetRawText())!.AsObject();
            foreach (var name in new[] { "d", "p", "q", "dp", "dq", "qi" }) key.Remove(name);
            handler.Keys = "{\"keys\":[" + key.ToJsonString() + "]}";
            var reader = new JwksTokenReader<Client, User>(settings, Mapping);
            var token = await reader.GetTokenAsync(row.GetProperty("token").GetString()!, TestContext.Current.CancellationToken);
            Assert.Equal(row.GetProperty("accepted").GetBoolean(), token != null);
        }
        var introspection = new IntrospectionTokenReader<Client, User>(new(issuer, "check"), "rp", new("secret"), Mapping, http, clock);
        var combined = new CombinedTokenReader<Client, User>(new JwksTokenReader<Client, User>(settings, Mapping), introspection);
        var ct = TestContext.Current.CancellationToken;
        var typed = data.GetProperty("verify")[0].GetProperty("token").GetString()!;
        Assert.Null(await combined.GetTokenAsync(typed + "!", ct));
        Assert.Equal(0, handler.Posts);
        Assert.Null(await combined.GetTokenAsync("opaque", ct));
        Assert.Null(await combined.GetTokenAsync("*.*.*", ct));
        Assert.Equal(2, handler.Posts);
        handler.Introspected = """{"active":true,"token_type":"DPoP","client_id":"app","sub":"u","act":{"sub":"a","client_id":"service"},"cnf":{"jkt":"thumbprint"},"scope":"read write","scp":["admin"]}""";
        var mapped = await combined.GetTokenAsync("reference", ct);
        Assert.Equal("read write", mapped?.Scope?.ToString());
        Assert.Equal("a", mapped?.Actor?.Sub);
        Assert.Equal("thumbprint", mapped?.Confirmation?.Jkt);
    }

    [Theory]
    [InlineData("""{"client_id":"app","sub":"u","scope":"","scp":["admin"]}""")]
    [InlineData("""{"client_id":"app","sub":"u","scp":[]}""")]
    [InlineData("""{"client_id":"app","sub":"u","scp":""}""")]
    public async Task EmptyScopeStaysEmptyAsync(string claims)
    {
        var token = await Mapping.MapAsync(new("credential"), JsonElement.Parse(claims), false, TestContext.Current.CancellationToken);
        Assert.Equal("", token?.Scope?.ToString());
    }

    [Fact]
    public async Task MalformedClaimsDoNotReachApplicationMappersAsync()
    {
        var map = new AccessTokenMapping<Client, User> { GetClientAsync = (_, _) => throw new InvalidOperationException() };
        foreach (var text in new[] { """{"act":{}}""", """{"exp":"1"}""", """{"exp":1e50}""", """{"cnf":null}""", """{"scp":[null]}""", """{"scope":"a  b"}""" })
            Assert.Null(await map.MapAsync(new("credential"), JsonElement.Parse(text), false, TestContext.Current.CancellationToken));
        Assert.Null(await map.MapAsync(new("credential"), JsonElement.Parse("{}"), true, TestContext.Current.CancellationToken));
    }
    private sealed class KeyHandler : HttpMessageHandler
    {
        internal List<string> Paths { get; } = [];
        internal bool Unavailable;
        internal TaskCompletionSource? Block;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string path = request.RequestUri!.AbsolutePath;
            Paths.Add(path);
            if (Block != null) await Block.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            if (Unavailable) return new(System.Net.HttpStatusCode.ServiceUnavailable);
            return new()
            {
                Content = new StringContent(path switch
                {
                    "/.well-known/oauth-authorization-server/tenant" => """{"issuer":"https://example.org/tenant/","jwks_uri":"https://example.org/wrong"}""",
                    "/.well-known/openid-configuration/tenant" => """{"issuer":"https://example.org/tenant","jwks_uri":"http://localhost/keys"}""",
                    "/tenant/.well-known/openid-configuration" => """{"issuer":"https://example.org/tenant","jwks_uri":"https://example.org/keys"}""",
                    "/keys" => """{"keys":[{"kid":"a"}]}""",
                    _ => throw new InvalidOperationException()
                })
            };
        }
    }

    [Fact]
    public async Task DiscoveryCacheAndBackgroundExpiryAsync()
    {
        using var handler = new KeyHandler { Unavailable = true };
        using var http = new HttpClient(handler, false);
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var cache = new ResourceKeys(new() { Issuer = new("https://example.org/tenant"), Audience = "api", Clock = clock, TrustedHttpClient = http });
        for (int i = 0; i < 2; i++)
        {
            var error = await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => cache.GetAsync(false, ct));
            Assert.Equal(ErrorCode.TemporarilyUnavailable, error.Code);
        }
        Assert.Equal(3, handler.Paths.Count);
        clock.Advance(TimeSpan.FromSeconds(30));
        handler.Unavailable = false;
        handler.Block = new(TaskCreationOptions.RunContinuationsAsynchronously);
        var load = cache.GetAsync(false, ct);
        var other = cache.GetAsync(false, ct);
        handler.Block.SetResult();
        var original = await load.ConfigureAwait(true);
        Assert.Equal(original, await other.ConfigureAwait(true));
        Assert.Equal(7, handler.Paths.Count);
        Assert.Equal(original, await cache.GetAsync(false, ct));
        Assert.Equal(original, await cache.GetAsync(true, ct));
        clock.Advance(TimeSpan.FromMinutes(11));
        handler.Unavailable = true;
        Assert.Equal(original, await cache.GetAsync(false, ct));
        Assert.Equal(8, handler.Paths.Count);
        clock.Advance(TimeSpan.FromHours(24));
        await Assert.ThrowsAsync<UpstreamOAuth2Exception>(() => cache.GetAsync(false, ct));
    }
    [Fact]
    public async Task DigestCacheUsesBothClocksAndReprojectsAsync()
    {
        using var handler = new Handler { Introspected = """{"active":true,"token_type":"Bearer","client_id":"client","sub":"user","exp":90,"scp":["admin"]}""" };
        using var http = new HttpClient(handler, false);
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var endpoint = new Uri("https://issuer.example/introspect");
        IntrospectionTokenReader<Client, User> Create(int seconds) => new(endpoint, "id", new("secret"), Mapping, http, clock, options: new() { CacheLifetime = TimeSpan.FromSeconds(seconds), CacheMaxEntries = 1 });
        Assert.Throws<ArgumentOutOfRangeException>(() => Create(301));
        var reader = Create(60);
        var first = await reader.GetTokenAsync("a", ct);
        Assert.NotNull(first);
        Assert.Null(first.Scope);
        Assert.NotSame(first.Client, (await reader.GetTokenAsync("a", ct))?.Client);
        Assert.Equal(1, handler.Posts);
        clock.Advance(TimeSpan.FromSeconds(60));
        clock.Set(DateTimeOffset.UnixEpoch);
        await reader.GetTokenAsync("a", ct);
        Assert.Equal(2, handler.Posts);
        await reader.GetTokenAsync("b", ct);
        await reader.GetTokenAsync("a", ct);
        Assert.Equal(4, handler.Posts);
        clock.Set(DateTimeOffset.FromUnixTimeSeconds(60));
        await reader.GetTokenAsync("a", ct);
        clock.Set(DateTimeOffset.FromUnixTimeSeconds(90));
        await reader.GetTokenAsync("a", ct);
        Assert.Equal(6, handler.Posts);
    }
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task DelayedMappingCannotRestoreRevokedCredentialAsync(bool revoked)
    {
        using var handler = new Handler { Introspected = """{"active":true,"token_type":"Bearer","client_id":"app"}""" };
        using var http = new HttpClient(handler, false);
        var resume = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var mapping = new AccessTokenMapping<Client, User>
        {
            GetClientAsync = async (_, ct) =>
        {
            if (started.TrySetResult()) await resume.Task.WaitAsync(ct).ConfigureAwait(true);
            return new Client("app");
        }
        };
        var reader = new IntrospectionTokenReader<Client, User>(new("https://issuer.example/check"), "id", new("secret"), mapping, http, options: new() { CacheLifetime = TimeSpan.FromMinutes(1) });
        var ct = TestContext.Current.CancellationToken;
        var slow = reader.GetTokenAsync("a", ct);
        await started.Task.WaitAsync(ct);
        if (revoked) handler.Introspected = """{"active":false}""";
        Assert.Equal(revoked, await reader.GetTokenAsync("a", ct) == null);
        resume.SetResult();
        Assert.Equal(revoked, await slow.ConfigureAwait(true) == null);
        Assert.Equal(revoked, await reader.GetTokenAsync("a", ct) == null);
        Assert.Equal(revoked ? 3 : 2, handler.Posts);
    }

    [Fact]
    public async Task ReaderSnapshotsIssuerProfileAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var key = JsonNode.Parse(Replay.Load("vectors", "jws.json"))!["keys"]!["es256-a"]!.AsObject();
        using var signer = JwsKey.ImportPrivate(new(key.ToJsonString()));
        key.Remove("d");
        using var handler = new Handler { Keys = new JsonObject { ["keys"] = new JsonArray(key.DeepClone()) }.ToJsonString() };
        using var http = new HttpClient(handler, false);
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        string[] types = ["application/custom"];
        string[] audiences = ["api"];
        var issuer = new Uri("https://issuer.example");
        var settings = new JwksTokenReaderOptions
        {
            Issuer = issuer,
            Audience = "other",
            AdditionalAudiences = audiences,
            Types = types,
            ClientIdClaim = "app",
            TokenIdClaim = "tid",
            Clock = clock,
            TrustedHttpClient = http,
            Jwks = new(issuer, "/keys")
        };
        var map = new AccessTokenMapping<Client, User> { GetClientAsync = (claims, _) => Task.FromResult<Client?>(new(claims.GetProperty("app").GetString()!)) };
        var reader = new JwksTokenReader<Client, User>(settings, map);
        var fallback = new IntrospectionTokenReader<Client, User>(new(issuer, "/introspect"), "rp", new("secret"), map, http, clock);
        var combined = new CombinedTokenReader<Client, User>(reader, fallback, types);
        types[0] = "other";
        audiences[0] = "other";
        var header = JsonElement.Parse("""{"alg":"ES256","typ":"CUSTOM"}""");
        var claims = JsonNode.Parse("""{"iss":"https://issuer.example","app":"client","sub":"u","tid":"id","aud":["api"],"exp":100,"iat":0}""")!.AsObject();
        string Sign() => signer.Sign(header, JsonElement.Parse(claims.ToJsonString())).Expose();
        Assert.Equal("client", (await combined.GetTokenAsync(Sign(), ct))?.Client.Id);
        claims["nonce"] = "id-only";
        Assert.Null(await combined.GetTokenAsync(Sign(), ct));
        var inferred = new CombinedTokenReader<Client, User>(reader, fallback);
        Assert.Null(await inferred.GetTokenAsync(Sign(), ct));
        Assert.Equal(0, handler.Posts);
        Assert.Throws<ArgumentException>(() => new CombinedTokenReader<Client, User>(reader, fallback, []));
    }
}
