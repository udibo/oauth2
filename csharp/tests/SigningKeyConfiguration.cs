using System.Net;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class SigningKeyConfiguration
{
    private sealed record App(string Id) : IClient;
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
