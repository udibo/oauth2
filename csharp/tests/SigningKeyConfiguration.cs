using System.Net;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class SigningKeyConfiguration
{
    private sealed record App(string Id) : IClient;
    private sealed record Registration(string Id, AccessTokenFormat AccessTokenFormat) : IClient
    {
        public SigningAlgorithm? IdTokenSignedResponseAlgorithm => SigningAlgorithm.RS256;
    }

    [Fact]
    public void EstimatesMatchPlatformSignaturesAndRespectInclusiveLimits()
    {
        var registration = new Registration("app", AccessTokenFormat.Jwt);
        var ec = SigningKey.Generate();
        var rsa = SigningKey.Generate(SigningAlgorithm.RS256);
        var options = new ClientTokenSizeOptions
        {
            Issuer = new("https://issuer.example"),
            SigningKeys = new([ec, rsa]),
            Scope = Scope.Parse("read"),
            Clock = new ManualClock(DateTimeOffset.UnixEpoch),
            IdTokenClaims = new() { ["sub"] = "person", ["name"] = "René" }
        };
        var sizes = ClientTokenSizes.Check(registration, options);
        var id = Assert.IsType<TokenSize>(sizes.IdToken);
        var access = Assert.IsType<TokenSize>(sizes.AccessToken);
        Assert.Equal("ES256", access.Algorithm);
        Assert.Equal("RS256", id.Algorithm);
        var claims = new JsonObject
        {
            ["iss"] = "https://issuer.example",
            ["sub"] = "person",
            ["aud"] = "app",
            ["name"] = "René",
            ["nonce"] = new string('x', 43),
            ["auth_time"] = 0,
            ["iat"] = 0,
            ["exp"] = 3600
        };
        Assert.Equal(rsa.Sign(claims, "JWT").Expose().Length, id.Bytes);
        Assert.Equal(ec.Sign(claims, "at+jwt").Expose().Length, ec.CompactLength(claims, "at+jwt"));
        Assert.Equal(2, options.IdTokenClaims.Count);
        var mixed = new JsonObject(new JsonNodeOptions { PropertyNameCaseInsensitive = true }) { ["SUB"] = "distinct" };
        var withExtra = ClientTokenSizes.Check(registration, options with { Subject = "person", IdTokenClaims = mixed });
        var ordinal = new JsonObject { ["SUB"] = "distinct", ["sub"] = "person" };
        Assert.Equal(ClientTokenSizes.Check(registration, options with { Subject = "person", IdTokenClaims = ordinal }), withExtra);
        var missing = Assert.Throws<InvalidOperationException>(() => ClientTokenSizes.Check(registration, options with { SigningKeys = new([ec]) }));
        Assert.Contains("RS256", missing.Message, StringComparison.Ordinal);
        Assert.Equal(sizes, ClientTokenSizes.Check(registration, options with { MaxIdTokenBytes = id.Bytes, MaxAccessTokenBytes = access.Bytes }));
        Assert.Throws<InvalidOperationException>(() => ClientTokenSizes.Check(registration, options with { MaxIdTokenBytes = id.Bytes - 1 }));
        Assert.Throws<InvalidOperationException>(() => ClientTokenSizes.Check(registration, options with { MaxAccessTokenBytes = access.Bytes - 1 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => ClientTokenSizes.Check(registration, options with { MaxAccessTokenBytes = 0 }));
        var opaque = registration with { AccessTokenFormat = AccessTokenFormat.Opaque };
        Assert.Equal(new ClientTokenSizes(null, null), ClientTokenSizes.Check(opaque, options with { IncludeIdToken = false }));
    }

    private sealed record Person(string Id) : IUser;
    [Fact]
    public async Task InvalidUtf16AndTokenBudget()
    {
        var keys = new SigningKeys([SigningKey.Generate()]);
        var issuer = new Uri("https://issuer.example");
        Assert.Throws<System.Text.EncoderFallbackException>(() => new JwtTokenGenerator<App, Person>(new() { SigningKeys = keys, Issuer = issuer, Audience = "bad\ud800" }));
        var generator = new JwtTokenGenerator<App, Person>(new() { SigningKeys = keys, Issuer = issuer, MaxTokenBytes = 1 });
        var ct = TestContext.Current.CancellationToken;
        var app = new App("app");
        await Assert.ThrowsAsync<ArgumentException>(() => generator.GenerateAccessTokenAsync(new(app, null) { Resource = "https://example.org/\ud800" }, ct));
        var error = await Assert.ThrowsAsync<OAuth2Exception>(() => generator.GenerateAccessTokenAsync(new(app, null), ct));
        Assert.Contains("ES256", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void PlatformAndRotation()
    {
        var key = SigningKey.Generate();
        var second = SigningKey.Generate();
        var rsa = SigningKey.Generate(SigningAlgorithm.RS256);
        var privateKey = JsonNode.Parse(key.ExportPrivate().Expose())!.AsObject();
        privateKey.Remove("kid");
        var imported = SigningKey.Import(new(privateKey.ToJsonString()));
        Assert.Equal(Jwk.Thumbprint(key.PublicJwk), imported.KeyId);
        Assert.Equal(imported.KeyId, SigningKey.Import(imported.ExportPrivate()).KeyId);
        Assert.Throws<ArgumentException>(() => new SigningKeys([key, second]));
        Assert.Throws<ArgumentException>(() => new SigningKeys([]));
        var keys = new SigningKeys([second, rsa], [key, key]);
        Assert.Equal(3, keys.PublicKeys.Length);
        Assert.Same(second, keys.Select());
        Assert.Same(rsa, keys.Select(SigningAlgorithm.RS256));
        var conflicting = JsonNode.Parse(second.ExportPrivate().Expose())!.AsObject();
        conflicting["kid"] = key.KeyId;
        var reused = SigningKey.Import(new(conflicting.ToJsonString()));
        Assert.Throws<ArgumentException>(() => new SigningKeys([key], [reused]));
        Assert.Throws<ArgumentOutOfRangeException>(() => SigningKey.Generate((SigningAlgorithm)int.MaxValue));
        Assert.Throws<ArgumentOutOfRangeException>(() => keys.Select((SigningAlgorithm)int.MaxValue));
        foreach (var alg in new[] { SigningAlgorithm.MLDsa44, SigningAlgorithm.MLDsa65, SigningAlgorithm.MLDsa87 })
        {
            Assert.Throws<OAuth2Exception>(() => keys.Select(alg));
            if (!MLDsa.IsSupported) { Assert.Throws<PlatformNotSupportedException>(() => SigningKey.Generate(alg)); continue; }
            var ml = SigningKey.Generate(alg);
            Assert.Equal(ml.Sign([], "JWT").Expose().Length, ml.CompactLength([], "JWT"));
            Assert.Same(ml, new SigningKeys([ml]).Select(alg));
        }
    }

    [Fact]
    public async Task StaticAndResolvedKeyConfiguration()
    {
        var ct = TestContext.Current.CancellationToken;
        var people = new MemoryUserService<Person>();
        var clients = new MemoryClientService<App, Person>(people);
        var keys = new SigningKeys([SigningKey.Generate()]);
        AuthorizationServices<App, Person> Services(SigningKeys? selected) => new()
        {
            Clients = clients,
            Tokens = new MemoryTokenStore<App, Person>(clients, people),
            Policy = new DefaultTokenPolicy<App, Person>(),
            Generator = new OpaqueTokenGenerator<App, Person>(),
            Issuer = new("https://issuer.example"),
            SigningKeys = selected
        };
        Assert.Throws<ArgumentException>(() => new AuthorizationServer<App, Person>(new() { RequireOidc = true, Services = Services(null) }));
        var server = new AuthorizationServer<App, Person>(new() { RequireOidc = true, MaxIdTokenBytes = 16, Resolve = (_, _) => Task.FromResult(Services(null)) });
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri("https://issuer.example/jwks"));
        using var missing = await server.HandleJwksRequestAsync(request, ct);
        Assert.Equal(HttpStatusCode.InternalServerError, missing.StatusCode);
        request.Method = HttpMethod.Delete;
        using var wrong = await server.HandleJwksRequestAsync(request, ct);
        Assert.Equal(HttpStatusCode.MethodNotAllowed, wrong.StatusCode);
        using var userinfo = await server.HandleUserInfoRequestAsync(request, ct);
        Assert.Equal(HttpStatusCode.MethodNotAllowed, userinfo.StatusCode);
        var token = new Token<App, Person>(new("access"), new("web"), new("person")) { Scope = Scope.Parse("openid") };
        await Assert.ThrowsAsync<OAuth2Exception>(() => server.MintIdTokenAsync(token, Services(keys), ct));
    }
}
