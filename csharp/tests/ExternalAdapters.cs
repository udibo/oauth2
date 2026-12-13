using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Buffers.Text;
using Udibo.OAuth2.Identity;
using Udibo.OAuth2.Testing;
using Xunit;

namespace Udibo.OAuth2.Tests;

public sealed class ExternalAdapters
{
    [Fact]
    public async Task StoredTransientRequiresExplicitExportAsync()
    {
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        var ct = TestContext.Current.CancellationToken;
        var provider = new OAuth2Provider(new()
        {
            Id = "example",
            DisplayName = "Example",
            DefaultScopes = Scope.Parse("profile"),
            AuthorizationEndpoint = "https://issuer.example/authorize",
            TokenEndpoint = "https://issuer.example/token",
            ClientId = "app",
            ClientSecret = new("test-credential"),
            UsesPkce = true,
            MapProfile = (_, _) => throw new InvalidOperationException()
        });
        Assert.Equal("Example", provider.DisplayName);
        var flow = new ExternalAuthFlow(provider, clock);
        var start = await flow.StartAsync("https://app.example/callback", cancellationToken: ct);
        var stored = start.Transient.ToStored();
        var verifier = start.Transient.CodeVerifier!.Expose();
        Assert.DoesNotContain(verifier, stored.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(verifier, start.ToString(), StringComparison.Ordinal);
        Assert.Equal(verifier, stored.ToJson()["codeVerifier"]!.GetValue<string>());
        Assert.Throws<ArgumentOutOfRangeException>(() => new ExternalAuthException("example", (ExternalAuthErrorCode)99));
        var profile = new ExternalProfile { Subject = "sensitive", Provider = "example" };
        var mapped = new OAuth2ProfileMapping { Subject = profile.Subject };
        Assert.DoesNotContain(profile.Subject, profile.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(profile.Subject, mapped.ToString(), StringComparison.Ordinal);
        await Assert.ThrowsAsync<ExternalAuthException>(() => provider.FetchProfileAsync(start.Transient with { CodeVerifier = null }, new Secret("code"), cancellationToken: ct));
    }

    [Fact]
    public async Task AppleFactoryUsesTheRegisteredCurveAndRenewsOnceAcrossWaitersAsync()
    {
        var ct = TestContext.Current.CancellationToken;
        var clock = new ManualClock(DateTimeOffset.UnixEpoch);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var settings = new AppleClientSecretOptions { TeamId = " team ", KeyId = " kid ", ClientId = " client ", PrivateKey = new(key.ExportPkcs8PrivateKeyPem()), Clock = clock, LifetimeSeconds = 120, RenewBeforeSeconds = 10 };
        var signer = new AppleClientSecretFactory(settings);
        var initial = await signer.GetAsync(ct);
        var segments = initial.Expose().Split('.');
        Assert.True(key.VerifyData(Encoding.ASCII.GetBytes(segments[0] + "." + segments[1]), Base64Url.DecodeFromChars(segments[2]), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        Assert.Equal("kid", JsonElement.Parse(Base64Url.DecodeFromChars(segments[0])).GetProperty("kid").GetString());
        var claims = JsonElement.Parse(Base64Url.DecodeFromChars(segments[1]));
        Assert.Equal("team", claims.GetProperty("iss").GetString());
        Assert.Equal("client", claims.GetProperty("sub").GetString());
        clock.Advance(TimeSpan.FromSeconds(110));
        var results = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(() => signer.GetAsync(ct), ct)));
        Assert.All(results, x => Assert.True(results[0].Matches(x)));
        Assert.False(initial.Matches(results[0]));
        using var wrong = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var invalid = new AppleClientSecretFactory(settings with { PrivateKey = new(wrong.ExportPkcs8PrivateKeyPem()) });
        await Assert.ThrowsAsync<ExternalAuthException>(() => invalid.GenerateAsync(ct));
    }
}
